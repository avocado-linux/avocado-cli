//! Configuration utilities for Avocado CLI.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::utils::container_dev::config::ContainerDevConfig;
use crate::utils::ext_source_reader::{DirOrigin, ExtSourceReader};
use crate::utils::ext_version_source::{ExtFileReader, VersionSource};
use crate::utils::kernel_version::KernelVersionSpec;
use crate::utils::output::{print_warning, OutputLevel};

/// The directory a config file lives in, for resolving paths relative to it.
///
/// `Path::parent()` on a single-component relative path (`"avocado.yaml"`,
/// which is `--config`'s own default - nothing users type explicitly ever
/// carries a `./` prefix) returns `Some("")`, not `None`. Every call site that
/// wrote `config_path.parent().unwrap_or(Path::new("."))` therefore skipped
/// its own fallback exactly when the default config path was in play, and
/// resolved every project-relative path against `""`.
///
/// Which callers that actually breaks is worth stating, because most of them
/// are fine and that is what hid this. `"".join(x)` is `x`, which resolves
/// against the cwd just as `"./x"` would, so a call site that only joins is
/// unaffected. The ones that walk or print the root are not: `WalkDir::new("")`
/// fails outright (the `package_files` glob hash), `canonicalize("")` fails so
/// a containment check falling back to the raw root compares against `""` and
/// admits everything, and a message interpolating it trails off mid-sentence.
/// Fold the empty case into the same fallback the `None` case already had.
pub(crate) fn config_file_dir(config_path: &Path) -> &Path {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Shape-inferred deserializer for top-level fields that accept either a
/// singleton config object (today's grammar) OR a map of `name → config`
/// (the new named-reference grammar).
///
/// The detection rule: if any top-level key in the YAML mapping matches one
/// of the inner config type's known field names, treat the whole mapping as
/// a singleton and synthesize the implicit name `default`. Otherwise, treat
/// it as a `name → config` map directly.
///
/// Mixing forms (some keys are field names, some are not) is a hard error —
/// it almost always indicates a typo and silently dropping unknown keys
/// would produce confusing partial-singleton state.
///
/// `override_keys_are_entries` decides what a `target-*` / `kernel-*` key
/// beside named entries is. `kernel:` names entries that way (`kernel-lts`),
/// so there they are entries. `rootfs:` passes `false`: there they are
/// override blocks, never entries, so they are neither counted toward a lone
/// entry nor selectable by a runtime ref.
mod named_or_single_deserializer {
    use serde::de::{self, Deserializer};
    use serde::Deserialize;
    use std::collections::HashMap;

    pub fn deserialize<'de, D, T>(
        deserializer: D,
        field_names: &[&str],
        kind_label: &str,
        override_keys_are_entries: bool,
    ) -> Result<Option<HashMap<String, T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: serde::de::DeserializeOwned,
    {
        let value: Option<serde_yaml::Value> = Option::deserialize(deserializer)?;
        let Some(value) = value else { return Ok(None) };
        if value.is_null() {
            return Ok(None);
        }
        let mut mapping = match value {
            serde_yaml::Value::Mapping(m) => m,
            _ => {
                return Err(de::Error::custom(format!(
                    "{kind_label}: expected mapping or null"
                )))
            }
        };

        let known: std::collections::HashSet<&str> = field_names.iter().copied().collect();
        let field_key_count = mapping
            .iter()
            .filter_map(|(k, _)| k.as_str())
            .filter(|s| known.contains(s))
            .count();
        let is_override_key =
            |k: &serde_yaml::Value| k.as_str().is_some_and(super::is_override_key);

        if field_key_count == 0 {
            // Named-map form: none of the top-level keys are config fields.
            // Override blocks beside the entries are resolved later on the raw
            // composed value, like the singleton form's.
            if !override_keys_are_entries && mapping.keys().any(is_override_key) {
                mapping.retain(|k, _| !is_override_key(k));
                if mapping.is_empty() {
                    // Override blocks alone: one block with no base fields.
                    let single: T = serde_yaml::from_value(serde_yaml::Value::Mapping(mapping))
                        .map_err(de::Error::custom)?;
                    return Ok(Some(HashMap::from([("default".to_string(), single)])));
                }
            }
            let named: HashMap<String, T> =
                serde_yaml::from_value(serde_yaml::Value::Mapping(mapping))
                    .map_err(de::Error::custom)?;
            return Ok(Some(named));
        }

        // Singleton form. Per-target / per-kernel override sub-keys
        // (`target-<name>:`, `kernel-<spec>:`) are resolved later by the image
        // commands on the raw composed value; strip them here so they don't
        // count as unknown singleton fields and falsely trip the mixed-form
        // guard below. Probe first so the common override-free config skips the
        // mutation entirely.
        if mapping.keys().any(is_override_key) {
            mapping.retain(|k, _| !is_override_key(k));
        }

        let total = mapping.len();
        let field_key_count = mapping
            .iter()
            .filter_map(|(k, _)| k.as_str())
            .filter(|s| known.contains(s))
            .count();

        if field_key_count != total {
            return Err(de::Error::custom(format!(
                "{kind_label}: cannot mix singleton form (with config field keys like `{}`) and \
                 named-map form (with entry name keys); use one form consistently",
                field_names.join("`, `")
            )));
        }

        // Singleton form — wrap as the implicit `default` entry.
        let single: T = serde_yaml::from_value(serde_yaml::Value::Mapping(mapping))
            .map_err(de::Error::custom)?;
        let mut result = HashMap::new();
        result.insert("default".to_string(), single);
        Ok(Some(result))
    }
}

/// Format a precise error message for an unresolved runtime ref. Lists the
/// names that *are* defined in the top-level map so the user can spot typos.
fn format_unresolved_ref_error<T>(
    runtime_name: &str,
    field: &str,
    ref_name: &str,
    map: Option<&HashMap<String, T>>,
) -> String {
    let available = map
        .map(|m| {
            let mut names: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
            names.sort_unstable();
            names.join(", ")
        })
        .unwrap_or_default();
    if field == "rootfs" && is_override_key(ref_name) {
        return format!(
            "runtime '{runtime_name}' references rootfs '{ref_name}', which is a per-target \
             override block under `rootfs:`, not a rootfs entry; reference an entry instead. \
             Available: {available}"
        );
    }
    if available.is_empty() {
        format!(
            "runtime '{runtime_name}' references {field} '{ref_name}', but no top-level \
             `{field}:` map is defined in avocado.yaml"
        )
    } else {
        format!(
            "runtime '{runtime_name}' references {field} '{ref_name}', which is not defined \
             in the top-level `{field}:` map. Available: {available}"
        )
    }
}

/// Look up the implicit `default` entry in a named-map field, falling back
/// to the sole entry when the map has exactly one (anonymous-singleton case
/// where the deserializer happened to produce a non-`default`-keyed entry —
/// rare, but lets old fixture-style configs round-trip cleanly).
fn get_default_or_singleton<T>(map: Option<&HashMap<String, T>>) -> Option<&T> {
    get_default_or_singleton_entry(map).map(|(_, value)| value)
}

fn get_default_or_singleton_entry<T>(map: Option<&HashMap<String, T>>) -> Option<(&String, &T)> {
    let map = map?;
    if let Some(entry) = map.get_key_value("default") {
        return Some(entry);
    }
    if map.len() == 1 {
        return map.iter().next();
    }
    None
}

/// Custom deserializer for top-level `kernel:` field.
fn deserialize_kernels<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, KernelConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    named_or_single_deserializer::deserialize(
        deserializer,
        // Every field of KernelConfig must appear here: this list is what
        // distinguishes `kernel: {<field>: ...}` (one anonymous block) from
        // `kernel: {<name>: {...}}` (a map of named kernels). Omitting a field
        // makes a block that sets only that field parse as a kernel *named*
        // after it, failing with "invalid type: string, expected struct
        // KernelConfig".
        KERNEL_CONFIG_FIELDS,
        "kernel",
        true,
    )
}

/// Every field of `KernelConfig`, by name. Shared by the `kernel:` deserializer
/// (to tell one anonymous block from a map of named kernels) and by the stamp
/// hashes, which must agree with it on what an inline block looks like.
pub const KERNEL_CONFIG_FIELDS: &[&str] = &[
    "package",
    "version",
    "compile",
    "install",
    "image",
    "cmdline",
    "cmdline_extra",
];

/// Every field of `ImageConfig`, by name: what tells one anonymous `rootfs:`
/// or `initramfs:` block from a map of named entries.
const IMAGE_CONFIG_FIELDS: &[&str] = &[
    "packages",
    "dependencies",
    "filesystem",
    "overlay",
    "image",
    "post_install",
    "permissions",
];

/// A `target-<name>:` / `kernel-<spec>:` override block key.
fn is_override_key(key: &str) -> bool {
    key.starts_with("target-") || key.starts_with("kernel-")
}

/// Keys a rootfs override replaces whole instead of merging into: a long-form
/// `overlay` must not inherit the base's `mode`, nor an inline `permissions`
/// profile the base's users.
const ROOTFS_REPLACED_KEYS: &[&str] = &["overlay", "permissions"];

/// Whether one block under an image section spells its package map
/// `dependencies` and another `packages`.
fn mixes_packages_spellings(value: &serde_yaml::Value) -> bool {
    fn walk(value: &serde_yaml::Value, seen: &mut (bool, bool)) {
        let Some(map) = value.as_mapping() else {
            return;
        };
        for (key, child) in map {
            match key.as_str() {
                Some("dependencies") => seen.0 = true,
                Some("packages") => seen.1 = true,
                Some(k) if !IMAGE_CONFIG_FIELDS.contains(&k) => walk(child, seen),
                _ => {}
            }
        }
    }
    let mut seen = (false, false);
    walk(value, &mut seen);
    seen.0 && seen.1
}

/// Rename the `dependencies` alias to `packages` in an image block and in
/// every entry or override block under it, so a base and a target override
/// that spell it differently merge as one package map rather than
/// deserializing as a duplicate field.
fn normalize_packages_alias(value: &mut serde_yaml::Value) {
    let Some(map) = value.as_mapping_mut() else {
        return;
    };
    if let Some(deps) = map.remove("dependencies") {
        let merged = match (deps, map.remove("packages")) {
            (serde_yaml::Value::Mapping(mut deps), Some(serde_yaml::Value::Mapping(packages))) => {
                deps.extend(packages);
                serde_yaml::Value::Mapping(deps)
            }
            (deps, packages) => packages.unwrap_or(deps),
        };
        map.insert("packages".into(), merged);
    }
    for (key, child) in map.iter_mut() {
        if key
            .as_str()
            .is_some_and(|k| !IMAGE_CONFIG_FIELDS.contains(&k))
        {
            normalize_packages_alias(child);
        }
    }
}

/// The named-entry form of a `rootfs:` mapping, by the deserializer's rule:
/// no config-field key, and at least one key that is not an override block.
fn rootfs_is_named_form(map: &serde_yaml::Mapping) -> bool {
    let keys = || map.keys().filter_map(|k| k.as_str());
    !keys().any(|k| IMAGE_CONFIG_FIELDS.contains(&k)) && keys().any(|k| !is_override_key(k))
}

/// `kernel-<spec>:` blocks [`Config::resolve_rootfs`] never applies: on the
/// section itself, and on the selected entry.
fn rootfs_kernel_override_paths(raw: &serde_yaml::Value, selected: Option<&str>) -> Vec<String> {
    let keys = |node: Option<&serde_yaml::Value>, prefix: String| {
        node.and_then(|n| n.as_mapping())
            .into_iter()
            .flatten()
            .filter_map(|(k, _)| k.as_str())
            .filter(|k| k.starts_with("kernel-"))
            .map(move |k| format!("{prefix}.{k}"))
            .collect::<Vec<_>>()
    };
    let mut paths = keys(Some(raw), "rootfs".to_string());
    if let Some(name) = selected {
        paths.extend(keys(raw.get(name), format!("rootfs.{name}")));
    }
    paths
}

fn warn_ignored_rootfs_kernel_overrides(raw: &serde_yaml::Value, selected: Option<&str>) {
    // Every rootfs reader resolves, so once per process.
    static WARNED: std::sync::Once = std::sync::Once::new();
    let paths = rootfs_kernel_override_paths(raw, selected);
    if paths.is_empty() {
        return;
    }
    WARNED.call_once(|| {
        print_warning(
            &format!(
                "`kernel-<spec>:` overrides in `rootfs:` are ignored (the kernel version isn't \
                 known when the rootfs is resolved); only `target-<name>:` overrides are \
                 honored: {}",
                paths.join(", ")
            ),
            OutputLevel::Normal,
        )
    });
}

/// The rootfs a build reads; see [`Config::resolve_rootfs`].
#[derive(Debug, Clone)]
pub struct ResolvedRootfs {
    /// The selected entry with its overrides applied: what install and the
    /// image step read, and what the image stamp hashes.
    pub node: serde_yaml::Value,
    /// `node`, typed, except that a runtime's inline `rootfs:` block supplies
    /// `permissions`.
    pub config: ImageConfig,
}

/// The rootfs image filesystem: `erofs-lz4` when unset or without a rootfs.
pub fn rootfs_filesystem(rootfs: Option<&ResolvedRootfs>) -> String {
    rootfs
        .and_then(|r| r.config.filesystem.clone())
        .unwrap_or_else(|| "erofs-lz4".to_string())
}

/// Custom deserializer for top-level `rootfs:` field.
fn deserialize_rootfs_map<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, ImageConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    named_or_single_deserializer::deserialize(deserializer, IMAGE_CONFIG_FIELDS, "rootfs", false)
}

/// Custom deserializer for top-level `initramfs:` field.
fn deserialize_initramfs_map<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, ImageConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    named_or_single_deserializer::deserialize(deserializer, IMAGE_CONFIG_FIELDS, "initramfs", true)
}

/// Custom deserializer for top-level `permissions:` field. Accepts either a
/// singleton form (`permissions: { users: ..., groups: ... }` — synthesized
/// as the implicit `default` entry) or a named-map form
/// (`permissions: { main: { users: ... } }`).
fn deserialize_permissions_map<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, PermissionsConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    named_or_single_deserializer::deserialize(
        deserializer,
        &["users", "groups"],
        "permissions",
        true,
    )
}

/// Custom deserializer module for container_args
mod container_args_deserializer {
    use serde::{Deserialize, Deserializer};

    /// Splits a string on unescaped spaces, respecting quotes
    ///
    /// Examples:
    /// - "-v /dev:/dev" -> ["-v", "/dev:/dev"]
    /// - "-v /path\\ with\\ spaces:/dev" -> ["-v", "/path with spaces:/dev"]
    /// - "-e \"VAR=value with spaces\"" -> ["-e", "VAR=value with spaces"]
    fn split_on_unescaped_spaces(s: &str) -> Vec<String> {
        let mut result = Vec::new();
        let mut current = String::new();
        let mut chars = s.chars().peekable();
        let mut in_single_quote = false;
        let mut in_double_quote = false;
        let mut escape_next = false;

        while let Some(ch) = chars.next() {
            if escape_next {
                current.push(ch);
                escape_next = false;
                continue;
            }

            match ch {
                '\\' => {
                    // Look ahead to see if we're escaping a space or quote
                    if let Some(&next_ch) = chars.peek() {
                        if next_ch == ' ' || next_ch == '"' || next_ch == '\'' || next_ch == '\\' {
                            escape_next = true;
                        } else {
                            current.push(ch);
                        }
                    } else {
                        current.push(ch);
                    }
                }
                '\'' if !in_double_quote => {
                    in_single_quote = !in_single_quote;
                }
                '"' if !in_single_quote => {
                    in_double_quote = !in_double_quote;
                }
                ' ' if !in_single_quote && !in_double_quote => {
                    if !current.is_empty() {
                        result.push(current.clone());
                        current.clear();
                    }
                }
                _ => {
                    current.push(ch);
                }
            }
        }

        if !current.is_empty() {
            result.push(current);
        }

        result
    }

    /// Deserializes container_args from either a string or an array
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StringOrVec {
            String(String),
            Vec(Vec<String>),
        }

        let value = Option::<StringOrVec>::deserialize(deserializer)?;

        Ok(value.map(|v| match v {
            StringOrVec::String(s) => split_on_unescaped_spaces(&s),
            StringOrVec::Vec(vec) => vec,
        }))
    }
}

/// Represents the location of an extension
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExtensionLocation {
    /// Extension defined in the main config file
    Local { name: String, config_path: String },
    /// Remote extension fetched from a source (package, git, or path)
    Remote {
        name: String,
        source: ExtensionSource,
    },
}

/// Represents the source configuration for fetching a remote extension
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ExtensionSource {
    /// Extension from the avocado package repository
    #[serde(alias = "repo")]
    Package {
        /// Version to fetch (e.g., "0.1.0" or "*")
        version: String,
        /// Optional RPM package name (defaults to extension name if not specified)
        #[serde(skip_serializing_if = "Option::is_none")]
        package: Option<String>,
        /// Optional custom repository name
        #[serde(skip_serializing_if = "Option::is_none")]
        repo_name: Option<String>,
        /// Optional list of config sections to include from the remote extension.
        /// Supports dot-separated paths (e.g., "provision_profiles.tegraflash") and wildcards (e.g., "provision_profiles.*").
        /// The extension's own `ext.<name>` section is always included.
        /// Referenced `sdk.compile.*` sections are auto-included based on compile dependencies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<Vec<String>>,
    },
    /// Extension from a git repository
    Git {
        /// Git repository URL
        url: String,
        /// Git ref (branch, tag, or commit hash)
        #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        /// Optional sparse checkout paths
        #[serde(skip_serializing_if = "Option::is_none")]
        sparse_checkout: Option<Vec<String>>,
        /// Optional list of config sections to include from the remote extension.
        /// Supports dot-separated paths (e.g., "provision_profiles.tegraflash") and wildcards (e.g., "provision_profiles.*").
        /// The extension's own `ext.<name>` section is always included.
        /// Referenced `sdk.compile.*` sections are auto-included based on compile dependencies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<Vec<String>>,
    },
    /// Extension from a local filesystem path
    Path {
        /// Path to the extension directory (relative to config or absolute)
        path: String,
        /// Optional list of config sections to include from the remote extension.
        /// Supports dot-separated paths (e.g., "provision_profiles.tegraflash") and wildcards (e.g., "provision_profiles.*").
        /// The extension's own `ext.<name>` section is always included.
        /// Referenced `sdk.compile.*` sections are auto-included based on compile dependencies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<Vec<String>>,
    },
}

impl ExtensionSource {
    /// Check if a config path matches any of the include patterns.
    ///
    /// Supports:
    /// - Exact matches: "provision_profiles.tegraflash" matches "provision_profiles.tegraflash"
    /// - Wildcard suffix: "provision_profiles.*" matches "provision_profiles.tegraflash", "provision_profiles.usb", etc.
    ///
    /// Returns true if the path matches at least one include pattern.
    /// The config sections merged from this extension besides its own
    /// `extensions.<name>`: its `include:` list, else the same default for
    /// every source type, so switching between package/path/git doesn't
    /// change the composed config hash. Provision profiles are in the
    /// default because a BSP's profiles carry what its board needs to be
    /// provisioned (e.g. the Rubicon run profiles to use); the project's
    /// own profile of the same name still wins whole.
    pub fn include_patterns(&self) -> Vec<String> {
        let (ExtensionSource::Path { include, .. }
        | ExtensionSource::Git { include, .. }
        | ExtensionSource::Package { include, .. }) = self;
        include.clone().unwrap_or_else(|| {
            ["sdk.packages.*", "sdk.compile.*", "provision_profiles.*"]
                .map(String::from)
                .to_vec()
        })
    }

    pub fn matches_include_pattern(config_path: &str, patterns: &[String]) -> bool {
        for pattern in patterns {
            if pattern.ends_with(".*") {
                // Wildcard pattern: check if config_path starts with the prefix
                let prefix = &pattern[..pattern.len() - 2]; // Remove ".*"
                if config_path.starts_with(prefix)
                    && (config_path.len() == prefix.len()
                        || config_path.chars().nth(prefix.len()) == Some('.'))
                {
                    return true;
                }
            } else if config_path == pattern {
                // Exact match
                return true;
            }
        }
        false
    }
}

/// Represents an extension dependency for a runtime with type information
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub enum RuntimeExtDep {
    /// Extension defined in the config (local or fetched remote)
    Local(String),
}

impl RuntimeExtDep {
    /// Get the extension name
    pub fn name(&self) -> &str {
        match self {
            RuntimeExtDep::Local(name) => name,
        }
    }
}

/// What [`Config::merge_installed_remote_extensions`] learned about each remote
/// extension it merged.
#[derive(Debug, Default)]
struct RemoteExtensionMerge {
    /// Extension name → the config file it was read from.
    extension_sources: std::collections::HashMap<String, String>,
    /// Extension name → a reader rooted at its source tree, for reading further
    /// files out of it (e.g. a `version: { file, key }` provider's target).
    ext_readers: std::collections::HashMap<String, ExtSourceReader>,
}

/// A composed configuration that merges the main config with external extension configs.
///
/// This struct provides a unified view where:
/// - `distro`, `default_target`, `supported_targets` come from the main config only
/// - `ext` sections are merged from both main and external configs
/// - `sdk.packages` and `sdk.compile` are merged from both main and external configs
///
/// Interpolation is applied after merging, so external configs can reference
/// `{{ config.distro.version }}` and resolve to the main config's values.
#[derive(Debug, Clone)]
pub struct ComposedConfig {
    /// The base Config (deserialized from the merged YAML)
    pub config: Config,
    /// The merged YAML value (with external configs merged in, after interpolation)
    pub merged_value: serde_yaml::Value,
    /// The path to the main config file
    pub config_path: String,
    /// Maps extension names to their source config file paths.
    ///
    /// This is used to resolve relative paths within extension configs.
    /// Extensions from the main config will map to the main config path.
    /// Extensions from remote/external sources will map to their respective config paths.
    pub extension_sources: std::collections::HashMap<String, String>,
    /// How each extension's `version` was derived, for those that used the
    /// `version: { file, key }` form.
    ///
    /// Resolution overwrites the mapping in `merged_value` with the resolved
    /// string, so this is the only remaining record that a version came from a
    /// file. Packaging needs it to guarantee that file ships in the RPM payload.
    pub ext_version_sources: std::collections::HashMap<String, VersionSource>,
}

impl ComposedConfig {
    /// Get the source config path for an extension.
    ///
    /// Returns the path to the config file where the extension is defined.
    /// Falls back to the main config path if the extension is not found.
    #[allow(dead_code)]
    pub fn get_extension_source_config(&self, ext_name: &str) -> &str {
        self.extension_sources
            .get(ext_name)
            .map(|s| s.as_str())
            .unwrap_or(&self.config_path)
    }
}

/// Configuration error type
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Configuration file '{0}' not found")]
    FileNotFound(String),
    #[error("Validation error: {0}")]
    ValidationError(String),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}

/// Signing configuration for runtime
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SigningConfig {
    /// Name of the signing key to use: an entry in the `signing_keys` mapping,
    /// or a key name in the machine's global signing-key registry.
    /// Required for Level 2 (user-controlled root). Optional at Level 1 (content-only).
    #[serde(default)]
    pub key: Option<String>,
    /// Checksum algorithm to use (sha256 or blake3, defaults to sha256)
    #[serde(default = "default_checksum_algorithm")]
    pub checksum_algorithm: String,
    /// Optional separate key for signing delegated-targets metadata only.
    /// Falls back to `key` if not set.
    #[serde(default)]
    pub content_key: Option<String>,
    /// Connect server's TUF signing public key (hex). When set, root.json trusts
    /// this key for targets/snapshot/timestamp roles. Overrides connect.server_key.
    #[serde(default)]
    pub server_key: Option<String>,
    /// Key that signs this runtime's boot FIT (FIT-booting machines only): a
    /// registry name or key id of an RSA PEM key (`avocado signing-keys import`
    /// / `create --algorithm rsa2048`). The build materializes it as the
    /// `FIT.key`/`FIT.crt` pair `mkimage -k` expects. Required when
    /// `rootfs.image.verity` is on, since the root hash rides in the FIT.
    #[serde(default)]
    pub fit_key: Option<String>,
    /// Build this runtime's boot FIT unsigned. Only boots on a U-Boot that
    /// enforces no key; mutually exclusive with `fit_key`. Explicit so an
    /// unsigned boot image is never the accidental result of a missing key.
    #[serde(default)]
    pub fit_unsigned: Option<bool>,
    /// Also rebuild the feed's bootloader so U-Boot enforces `fit_key`
    /// (i.MX8M: the public key goes into the control DTB and imx-boot is
    /// re-packed from the feed's own inputs, using the tooling the feed ships
    /// in `imx-boot-tools/`). Default true whenever `fit_key` is set: a signed
    /// FIT that the bootloader does not require is only half the feature.
    /// Set false to keep the distro bootloader (e.g. a feed built with
    /// `verified-boot`, where the distro key is the one enforced).
    #[serde(default)]
    pub fit_key_in_bootloader: Option<bool>,
}

fn default_checksum_algorithm() -> String {
    "sha256".to_string()
}

/// Kernel configuration for a runtime.
///
/// Two mutually exclusive modes:
/// - `package` (+`version`): kernel installed from an RPM package during `runtime install`
/// - `compile` (+`install`): kernel cross-compiled via `sdk.compile.<section>` during `runtime build`
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KernelConfig {
    /// Package name for kernel (e.g., "kernel-image"). Mutually exclusive with `compile`.
    pub package: Option<String>,
    /// Package version spec (e.g., "*"). Only used with `package`.
    pub version: Option<String>,
    /// SDK compile section name (references `sdk.compile.<section>`). Mutually exclusive with `package`.
    pub compile: Option<String>,
    /// Install script path (copies kernel artifacts to runtime build dir). Required when `compile` is set.
    pub install: Option<String>,
    /// Optional KAB-wrapper config. Same shape as the `image:` block on
    /// extensions and on rootfs/initramfs. When `type: kab` is set, the
    /// staged kernel `Image` is wrapped + signed via kabtool before it
    /// lands in the manifest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<serde_yaml::Value>,
    /// Complete kernel command line, replacing whatever the platform would
    /// otherwise boot with. Mutually exclusive with `cmdline_extra`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Kernel command line arguments appended to the platform's own line.
    ///
    /// The common case: a project wants `isolcpus=`/`nohz_full=` or an
    /// `earlycon` without restating the board-specific `root=`/`console=` that
    /// only the BSP knows. Mutually exclusive with `cmdline`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline_extra: Option<String>,
}

impl KernelConfig {
    /// Validate that the kernel config is well-formed:
    /// - `package` and `compile` are mutually exclusive
    /// - `compile` requires `install`
    /// - `cmdline` and `cmdline_extra` are mutually exclusive
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.package.is_some() && self.compile.is_some() {
            return Err(ConfigError::ValidationError(
                "kernel config: 'package' and 'compile' are mutually exclusive".to_string(),
            ));
        }
        if self.compile.is_some() && self.install.is_none() {
            return Err(ConfigError::ValidationError(
                "kernel config: 'compile' requires 'install' to be set".to_string(),
            ));
        }
        if self.cmdline.is_some() && self.cmdline_extra.is_some() {
            return Err(ConfigError::ValidationError(
                "kernel config: 'cmdline' and 'cmdline_extra' are mutually exclusive; \
                 'cmdline' replaces the platform's line, 'cmdline_extra' appends to it"
                    .to_string(),
            ));
        }
        // A block that only sets command line arguments is legitimate: the
        // kernel itself still comes from the resolver (or from the platform),
        // and the project is only amending how it boots. Requiring `package`
        // or `compile` here would force every project that wants an extra
        // kernel argument to also restate where its kernel comes from.
        let only_cmdline = self.cmdline.is_some() || self.cmdline_extra.is_some();
        if self.package.is_none() && self.compile.is_none() && !only_cmdline {
            return Err(ConfigError::ValidationError(
                "kernel config: either 'package' or 'compile' must be set".to_string(),
            ));
        }
        Ok(())
    }
}

/// Result of [`Config::runtime_kernel_selection`].
#[derive(Debug, Clone)]
pub struct KernelSelection {
    /// The runtime's kernel block, `None` when it declares none.
    pub config: Option<KernelConfig>,
}

/// A kernel reference on a runtime: either a name pointing at a top-level
/// `kernel.<name>` definition, or an inline anonymous override.
///
/// Untagged deserialization: a YAML scalar string parses as `Named`, a YAML
/// mapping parses as `Inline`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum KernelRef {
    /// Reference to a named top-level kernel entry by name (e.g. `yocto-6-6`).
    Named(String),
    /// Inline kernel definition. Equivalent to today's `kernel: { ... }`
    /// runtime-level syntax; treated as an anonymous override.
    Inline(KernelConfig),
}

/// An image (rootfs/initramfs) reference on a runtime: either a named
/// top-level entry or an inline anonymous override. Same untagged shape as
/// [`KernelRef`].
///
/// `Inline` is boxed because `ImageConfig` is significantly larger than
/// `String` and clippy's `large_enum_variant` lint otherwise flags the
/// size disparity. The indirection is free for the `Named` path (no
/// allocation) and adds one heap deref to the inline path (negligible
/// vs the work of building an image).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ImageRef {
    Named(String),
    Inline(Box<ImageConfig>),
}

/// A permissions reference on a rootfs/initramfs image: either a name
/// pointing at a top-level `permissions.<name>` entry, or an inline
/// anonymous block. Same untagged shape as [`KernelRef`] / [`ImageRef`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PermissionsRef {
    Named(String),
    Inline(Box<PermissionsConfig>),
}

/// Runtime configuration section
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeConfig {
    pub target: Option<String>,
    /// Targets this runtime is scoped to, when it spans more than one. Used by
    /// target-scoped opt-ins such as `var.encrypt`, which must be evaluated per
    /// target because sysroots are installed once per target and shared by every
    /// runtime on it.
    ///
    /// Precedence: `targets` > `target` > unscoped. Unscoped means every target
    /// the runtime is built for -- deliberately NOT `default_target`, which is
    /// "what to build when the user does not say" and has no bearing on which
    /// targets a runtime belongs to.
    pub targets: Option<Vec<String>>,
    /// Optional board variant within `target`. Surfaces through
    /// `{{ avocado.target.board }}` interpolation when this runtime is the
    /// resolved one; falls back to top-level `default_target_board`, then to
    /// the resolved target.
    pub target_board: Option<String>,
    /// Optional human-readable version label for this runtime (e.g. "1.0.0").
    /// When omitted, a short UUID is generated at build time.
    pub version: Option<String>,
    pub dependencies: Option<HashMap<String, serde_yaml::Value>>,
    pub stone_include_paths: Option<Vec<String>>,
    pub stone_manifest: Option<String>,
    /// Signing configuration for this runtime
    pub signing: Option<SigningConfig>,
    /// Kernel reference for this runtime. Accepts either a string ref to a
    /// top-level `kernel.<name>` entry or an inline `KernelConfig` (today's
    /// grammar). When omitted, the runtime falls back to the top-level
    /// `default` kernel entry, or — when no top-level kernel is set — to the
    /// avocado-runtime meta-package's legacy bootfiles behavior.
    pub kernel: Option<KernelRef>,
    /// Rootfs reference for this runtime. Same shape as `kernel`. When
    /// omitted, the runtime uses the top-level `default` rootfs entry.
    pub rootfs: Option<ImageRef>,
    /// Initramfs reference for this runtime. Same shape as `kernel`. When
    /// omitted, the runtime uses the top-level `default` initramfs entry.
    pub initramfs: Option<ImageRef>,
    /// Var partition configuration: default compression, subvolume definitions.
    pub var: Option<VarConfig>,
    /// Container Dev Mode configuration. Presence of this block enables the
    /// feature for this runtime; an absent block means the feature is off.
    pub container_dev: Option<ContainerDevConfig>,
    /// Post-update health gate carried into the OS bundle. Absent means the
    /// bundle declares no gate.
    pub health: Option<HealthConfig>,
}

/// A runtime's `health` block, the conditions the device must meet after an
/// update before it is committed. Bounds match stone's and avocadoctl's
/// `validate_health`; checked at load by [`HealthConfig::validate`].
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
pub struct HealthConfig {
    pub units: Option<Vec<String>>,
    pub commands: Option<Vec<Vec<String>>>,
    /// `none` (default) or `default-route`.
    pub network: Option<String>,
    pub settle_seconds: Option<u32>,
    pub deadline_seconds: Option<u32>,
    /// Keys this build does not know. Collected rather than denied so the
    /// error can name the runtime, which a serde `deny_unknown_fields` error
    /// cannot.
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, serde_yaml::Value>,
}

pub(crate) const HEALTH_DEFAULT_SETTLE_SECONDS: u32 = 10;
pub(crate) const HEALTH_DEFAULT_DEADLINE_SECONDS: u32 = 300;
const HEALTH_MIN_WINDOW_SECONDS: u32 = 30;
const HEALTH_MAX_ITEMS: usize = 16;
const HEALTH_MAX_UNIT_NAME_BYTES: usize = 255;

impl HealthConfig {
    /// Refuse a block stone would refuse, naming the runtime and the key.
    pub fn validate(&self, runtime: &str) -> Result<()> {
        let bad = |key: &str, msg: String| -> Result<()> {
            anyhow::bail!("runtimes.{runtime}.health.{key}: {msg}")
        };
        if let Some(key) = self.unknown.keys().next() {
            return bad(
                key,
                "unknown key (expected units, commands, network, settle_seconds, \
                 deadline_seconds)"
                    .to_string(),
            );
        }
        let settle = self.settle_seconds.unwrap_or(HEALTH_DEFAULT_SETTLE_SECONDS);
        let deadline = self
            .deadline_seconds
            .unwrap_or(HEALTH_DEFAULT_DEADLINE_SECONDS);
        if !(30..=3600).contains(&deadline) {
            return bad(
                "deadline_seconds",
                format!("must be between 30 and 3600, got {deadline}"),
            );
        }
        if deadline.saturating_sub(settle) < HEALTH_MIN_WINDOW_SECONDS {
            return bad(
                "deadline_seconds",
                format!(
                    "({deadline}) must be at least {HEALTH_MIN_WINDOW_SECONDS} more than \
                     settle_seconds ({settle})"
                ),
            );
        }
        let network_set = match self.network.as_deref() {
            None | Some("none") => false,
            Some("default-route") => true,
            Some(other) => {
                return bad(
                    "network",
                    format!("must be none or default-route, got {other:?}"),
                )
            }
        };
        let units = self.units.as_deref().unwrap_or_default();
        let commands = self.commands.as_deref().unwrap_or_default();
        if units.is_empty() && commands.is_empty() && !network_set {
            return bad(
                "units",
                "no condition: declare units, commands or a network check".to_string(),
            );
        }
        if units.len() > HEALTH_MAX_ITEMS {
            return bad(
                "units",
                format!(
                    "has {} entries, at most {HEALTH_MAX_ITEMS} are allowed",
                    units.len()
                ),
            );
        }
        for (i, unit) in units.iter().enumerate() {
            if let Err(why) = check_health_unit_name(unit) {
                return bad(&format!("units[{i}]"), format!("{unit:?} {why}"));
            }
        }
        if commands.len() > HEALTH_MAX_ITEMS {
            return bad(
                "commands",
                format!(
                    "has {} entries, at most {HEALTH_MAX_ITEMS} are allowed",
                    commands.len()
                ),
            );
        }
        for (i, cmd) in commands.iter().enumerate() {
            if cmd.first().is_none_or(|prog| prog.is_empty()) {
                return bad(
                    &format!("commands[{i}]"),
                    "must be a non-empty argument list with a non-empty program".to_string(),
                );
            }
        }
        Ok(())
    }
}

fn check_health_unit_name(unit: &str) -> std::result::Result<(), &'static str> {
    let charset_ok = !unit.is_empty()
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '@' | '\\'));
    if !charset_ok {
        return Err("must be a non-empty unit name of letters, digits and : - _ . @ \\");
    }
    if unit.len() > HEALTH_MAX_UNIT_NAME_BYTES {
        return Err("is longer than 255 characters");
    }
    if unit.starts_with('@') {
        return Err("has no unit prefix before '@'");
    }
    if unit.ends_with('@') || unit.contains("@.") {
        return Err("is a template unit without an instance");
    }
    Ok(())
}

/// Container settings by name, in Docker Compose's spelling. The structured
/// form of `container_args`, which stays for whatever has no key here.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContainerConfig {
    pub privileged: Option<bool>,
    /// Bind the host's `/dev` live, so a device that appears or changes
    /// identity after the container starts (a board re-enumerating out of
    /// USB recovery, its later mass-storage export) is still visible.
    /// `--privileged` alone only copies `/dev` as it was at container start.
    pub live_devices: Option<bool>,
    pub network_mode: Option<String>,
    pub volumes: Option<Vec<String>>,
    pub devices: Option<Vec<String>>,
    pub extra_hosts: Option<Vec<String>>,
    pub cap_add: Option<Vec<String>>,
    pub environment: Option<BTreeMap<String, serde_yaml::Value>>,
}

impl ContainerConfig {
    /// The block as `docker run` flags.
    fn to_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        match self.privileged {
            Some(true) => args.push("--privileged".to_string()),
            // Spelled out, so it overrides an earlier `--privileged` in a merge.
            Some(false) => args.push("--privileged=false".to_string()),
            // A `/dev` bind shows the device nodes, but docker's device cgroup
            // still denies opening block and USB devices without this.
            None if self.live_devices == Some(true) => args.push("--privileged".to_string()),
            None => {}
        }
        if self.live_devices == Some(true) {
            args.extend(["-v".to_string(), "/dev:/dev".to_string()]);
        }
        if let Some(network) = &self.network_mode {
            args.push(format!("--network={network}"));
        }
        for (flag, values) in [
            ("-v", &self.volumes),
            ("--device", &self.devices),
            ("--add-host", &self.extra_hosts),
            ("--cap-add", &self.cap_add),
        ] {
            for value in values.iter().flatten() {
                args.extend([flag.to_string(), atom(value)]);
            }
        }
        for (name, value) in self.environment.iter().flatten() {
            let value = value_to_string(value);
            args.extend(["-e".to_string(), atom(&format!("{name}={value}"))]);
        }
        args
    }

    /// `container_args` followed by the `container` block. Where both name
    /// one setting the block's is kept: docker refuses a second `--network`
    /// or a second mount on one path rather than taking the later one.
    // ponytail: only the network, privileged and mounts are taken out of
    // `container_args`. The block's other keys add to it, as docker does with
    // repeated devices, hosts and caps; repeated env takes the later value.
    fn with_args(args: &Option<Vec<String>>, block: &Option<Self>) -> Option<Vec<String>> {
        let Some(block) = block else {
            return args.clone();
        };
        let args = args.clone().unwrap_or_default();
        let tokens = entry_tokens(&args, false, 'v');
        let mut gone = vec![false; tokens.len()];
        let mut k = 0;
        while k < tokens.len() {
            let flag = flag_at(&tokens, k);
            let value = flag.value;
            let (hit, valued) = match flag.name {
                "--privileged" => (block.privileged.is_some(), false),
                "--network" | "--net" => (block.network_mode.is_some(), true),
                "-v" | "--volume" => (value.is_some_and(|v| block.mounts_on(v)), true),
                "--mount" => (
                    value.is_some_and(|v| block.live_devices.is_some() && mount_spec_onto_dev(v)),
                    true,
                ),
                _ => (false, false),
            };
            let end = (k + flag.span(valued)).min(tokens.len());
            if hit {
                gone[k..end].fill(true);
                k = end;
            } else {
                k += 1;
            }
        }
        let mut kept = rebuild_entries(&args, &tokens, &gone, false);
        kept.extend(block.to_args());
        Some(kept)
    }

    /// Whether one of the block's volumes, or its `live_devices`, mounts
    /// where `volume` does.
    fn mounts_on(&self, volume: &str) -> bool {
        let target = |v: &str| v.split(':').nth(1).map(str::to_string);
        target(volume).is_some_and(|t| {
            // Either setting of `live_devices` owns the `/dev` mount, so
            // `false` can strip a hand-written one without adding its own.
            (self.live_devices.is_some() && path_is_dev(&t))
                || self
                    .volumes
                    .iter()
                    .flatten()
                    .any(|v| target(v).as_ref() == Some(&t))
        })
    }
}

/// Whether a mount target is the container's `/dev`. Docker cleans the target
/// path, so compare it cleaned: `/dev/`, `//dev`, `/./dev` and `/x/../dev` are
/// all `/dev`.
pub(crate) fn path_is_dev(target: &str) -> bool {
    let mut parts = Vec::new();
    for c in target.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts == ["dev"]
}

/// Whether a `--mount` spec mounts onto the container's `/dev`. Docker reads
/// the spec as CSV with case-insensitive keys.
pub(crate) fn mount_spec_onto_dev(spec: &str) -> bool {
    spec.split(',').any(|field| {
        let field = field.trim_matches('"');
        field.split_once('=').is_some_and(|(key, t)| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "target" | "dst" | "destination"
            ) && path_is_dev(t)
        })
    })
}

/// One argument as a `container_args` entry. The entries are split on spaces
/// outside double quotes, and a bare `"` toggles quoting, so a value with
/// either is quoted, its quotes and backslashes escaped as in a shell.
pub(crate) fn atom(value: &str) -> String {
    if !value.contains(|c: char| c.is_whitespace() || c == '"') {
        return value.to_string();
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Split a short-flag cluster that ends in the value flag `-<letter>` into its
/// boolean flags and that flag with the rest of the token: `-itv` into `-i`,
/// `-t` and `-v`, `-ieK=V` into `-i` and `-eK=V`. Only the boolean short flags
/// docker takes without a value may precede the letter; any other letter
/// (`-p`, `-w`) takes the rest of the token as its own operand, so such a token
/// is not a cluster. `None` when the token is not one.
pub(crate) fn unpack_cluster(tok: &str, letter: char) -> Option<(Vec<String>, String)> {
    const BOOL_SHORT: &str = "dPqit";
    let rest = tok
        .strip_prefix('-')
        .filter(|r| !r.starts_with('-') && !r.is_empty())?;
    let at = rest.find(letter)?;
    let flags = &rest[..at];
    (!flags.is_empty() && flags.chars().all(|c| BOOL_SHORT.contains(c))).then(|| {
        (
            flags.chars().map(|c| format!("-{c}")).collect(),
            format!("-{}", &rest[at..]),
        )
    })
}

/// Every argument of every `container_args` entry as docker gets them, each
/// tagged with its entry's index, so a flag's value in the next entry still
/// pairs with it. `tokenized` says each entry is already one argument, which
/// is not split again (it may hold spaces). Short-flag clusters ending in
/// `cluster` are unpacked, so `-itv /dev:/dev` reads as `-i -t -v /dev:/dev`.
pub(crate) fn entry_tokens(
    args: &[String],
    tokenized: bool,
    cluster: char,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, entry) in args.iter().enumerate() {
        let split = if tokenized {
            vec![entry.clone()]
        } else {
            crate::utils::container::SdkContainer::parse_container_arg(entry)
        };
        for token in split {
            match unpack_cluster(&token, cluster) {
                Some((flags, last)) => out.extend(flags.into_iter().chain([last]).map(|t| (i, t))),
                None => out.push((i, token)),
            }
        }
    }
    out
}

/// A flag read from the token at some index, and its operand.
pub(crate) struct Flag<'a> {
    pub name: &'a str,
    /// The attached operand (`--name=V`, `-vV`, `-v=V`), else the next token.
    pub value: Option<&'a str>,
    inline: bool,
}

impl Flag<'_> {
    /// Tokens the flag takes up, given whether it takes an operand.
    pub fn span(&self, valued: bool) -> usize {
        if valued && !self.inline {
            2
        } else {
            1
        }
    }
}

/// Read the flag at `tokens[k]`: `--name=V`, the value flags `-v` and `-e`
/// with an attached operand, or a bare token whose operand is the next one.
pub(crate) fn flag_at(tokens: &[(usize, String)], k: usize) -> Flag<'_> {
    let token = tokens[k].1.as_str();
    if token.starts_with("--") {
        if let Some((name, value)) = token.split_once('=') {
            return Flag {
                name,
                value: Some(value),
                inline: true,
            };
        }
    } else {
        for name in ["-v", "-e"] {
            if let Some(value) = token.strip_prefix(name).filter(|v| !v.is_empty()) {
                return Flag {
                    name,
                    value: Some(value.strip_prefix('=').unwrap_or(value)),
                    inline: true,
                };
            }
        }
    }
    Flag {
        name: token,
        value: tokens.get(k + 1).map(|(_, t)| t.as_str()),
        inline: false,
    }
}

/// The entries left once the tokens marked `gone` are removed. An entry
/// nothing was taken from stays exactly as written; one that lost some is
/// rebuilt from the rest, each quoted by [`atom`] (or, when `tokenized`, one
/// entry per remaining token), and dropped when nothing is left.
pub(crate) fn rebuild_entries(
    args: &[String],
    tokens: &[(usize, String)],
    gone: &[bool],
    tokenized: bool,
) -> Vec<String> {
    let mut kept = Vec::new();
    for (i, entry) in args.iter().enumerate() {
        let mine = || tokens.iter().zip(gone).filter(move |((at, _), _)| *at == i);
        if mine().all(|(_, g)| !*g) {
            kept.push(entry.clone());
            continue;
        }
        let rest = mine().filter(|(_, g)| !**g).map(|((_, t), _)| t);
        if tokenized {
            kept.extend(rest.cloned());
        } else {
            let rest: Vec<String> = rest.map(|t| atom(t)).collect();
            if !rest.is_empty() {
                kept.push(rest.join(" "));
            }
        }
    }
    kept
}

impl SdkConfig {
    /// `live_devices` binds the host's `/dev` into the container, which only
    /// a provision profile may ask for: under `sdk.container` it would reach
    /// every `install`, `build` and `sdk run` container.
    pub(crate) fn reject_live_devices(&self) -> Result<()> {
        if self
            .container
            .as_ref()
            .is_some_and(|c| c.live_devices.is_some())
        {
            anyhow::bail!(
                "sdk.container.live_devices is not allowed: it binds the host's /dev into the \
                 container and applies only to provisioning. Set it under \
                 provision_profiles.<name>.container instead"
            );
        }
        Ok(())
    }

    /// `container_args` followed by the `container` block.
    pub fn all_container_args(&self) -> Option<Vec<String>> {
        ContainerConfig::with_args(&self.container_args, &self.container)
    }
}

/// SDK configuration section
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SdkConfig {
    pub image: Option<String>,
    #[serde(alias = "dependencies")]
    pub packages: Option<HashMap<String, serde_yaml::Value>>,
    pub compile: Option<HashMap<String, CompileConfig>>,
    pub repo_url: Option<String>,
    pub repo_release: Option<String>,
    #[serde(default, deserialize_with = "container_args_deserializer::deserialize")]
    pub container_args: Option<Vec<String>>,
    pub container: Option<ContainerConfig>,
    pub disable_weak_dependencies: Option<bool>,
    /// Host UID for bindfs permission translation (overrides libc::getuid())
    pub host_uid: Option<u32>,
    /// Host GID for bindfs permission translation (overrides libc::getgid())
    pub host_gid: Option<u32>,
}

/// Compile configuration for SDK
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CompileConfig {
    pub compile: Option<String>,
    /// Path to clean script relative to src_dir, executed during `ext clean`
    pub clean: Option<String>,
    #[serde(alias = "dependencies")]
    pub packages: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(default)]
    pub package: Option<PackageConfig>,
}

/// RPM packaging configuration for a compiled SDK section
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackageConfig {
    /// Script that stages files to $DESTDIR (required)
    pub install: String,
    /// RPM version in semver format (required)
    pub version: String,
    /// RPM package name (defaults to section name)
    pub name: Option<String>,
    /// RPM release tag (defaults to "1")
    pub release: Option<String>,
    /// RPM license field (defaults to "Unspecified")
    pub license: Option<String>,
    /// RPM summary line (auto-generated from name if missing)
    pub summary: Option<String>,
    /// RPM description (auto-generated from name if missing)
    pub description: Option<String>,
    /// RPM vendor field (defaults to "Unspecified")
    pub vendor: Option<String>,
    /// RPM URL field (optional)
    pub url: Option<String>,
    /// RPM target architecture (derived from target triple if not set)
    pub arch: Option<String>,
    /// RPM Requires dependencies
    pub requires: Option<Vec<String>>,
    /// RPM Provides entries (e.g. "foo = 1.0")
    pub provides: Option<Vec<String>>,
    /// RPM epoch (omitted from the spec when not set)
    pub epoch: Option<u32>,
    /// Script run before the package is installed (%pre)
    pub pre_install: Option<String>,
    /// Script run after the package is installed (%post)
    pub post_install: Option<String>,
    /// Script run before the package is removed (%preun)
    pub pre_uninstall: Option<String>,
    /// Script run after the package is removed (%postun)
    pub post_uninstall: Option<String>,
    /// Glob patterns for files included in main package (all staged files if omitted)
    pub files: Option<Vec<String>>,
    /// Sub-package definitions (Yocto-inspired splitting)
    pub split: Option<HashMap<String, SplitPackageConfig>>,
}

/// Sub-package configuration for split RPM packages
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SplitPackageConfig {
    pub summary: Option<String>,
    pub description: Option<String>,
    pub requires: Option<Vec<String>>,
    /// Glob patterns for files belonging to this sub-package (required)
    pub files: Vec<String>,
}

/// Rootfs or initramfs image configuration (top-level)
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ImageConfig {
    #[serde(alias = "dependencies")]
    pub packages: Option<HashMap<String, serde_yaml::Value>>,
    /// Filesystem format for the image (e.g., "erofs-zst", "erofs-lz4", "cpio", "cpio.zst").
    /// Defaults depend on context: rootfs defaults to "erofs-lz4", initramfs to "cpio.zst".
    pub filesystem: Option<String>,
    /// Optional overlay to merge into the sysroot after package installation.
    ///
    /// Short form (merge mode): `overlay: "path/to/dir"`
    /// Long form: `overlay: { dir: "path/to/dir", mode: "merge" | "opaque" }`
    ///
    /// Merge mode (default): `rsync -a` — adds/replaces files, leaves unrelated files alone.
    /// Opaque mode: `cp -r` — fully replaces directory contents.
    /// Path is relative to the project root (src_dir), resolved as `/opt/src/<path>` inside
    /// the SDK container.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay: Option<serde_yaml::Value>,
    /// Optional KAB-wrapper config. Same shape as the `image:` block on
    /// extensions:
    ///   image:
    ///     type: kab               # "kab" wraps the produced image with
    ///                             # kabtool; absent / "raw" keeps the
    ///                             # raw artifact.
    ///     args: `"-b -t kos.layer.basefs -v <ver> --tag <target>"`
    /// Read dynamically via `get_ext_image_type` / `get_ext_image_args`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<serde_yaml::Value>,
    /// Post-install hook for the rootfs/initramfs work directory. Path
    /// to a script (relative to `/opt/src`, the project root inside the
    /// SDK container). Mirrors upstream's `post_build:` shape.
    ///
    /// Runs after package install + overlay, before `mkfs` (Yocto
    /// analogue: `ROOTFS_POSTPROCESS_COMMAND`). The script gets
    /// `$ROOTFS_WORK` / `$INITRAMFS_WORK`, `$ROOTFS_SYSROOT`,
    /// `$AVOCADO_PREFIX`, `$AVOCADO_SDK_PREFIX`, `$RUNTIME_NAME`,
    /// `$RUNTIME_VERSION`, `$TARGET_ARCH` available. `set -euo
    /// pipefail` is in effect — script failure aborts the build.
    ///
    /// Override semantics: if set, the built-in default commands
    /// (usrmerge symlinks, /etc/machine-id, systemd preset, ldconfig,
    /// etc.) are NOT run — the script is fully responsible. If absent,
    /// the defaults run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_install: Option<String>,
    /// Optional permissions reference. Either a string name pointing at a
    /// top-level `permissions.<name>` entry, or an inline `PermissionsConfig`.
    /// When present, users/groups are provisioned into this image's work
    /// directory (`/etc/passwd`, `/etc/shadow`, `/etc/group`) during build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsRef>,
}

/// Permissions block: users and groups to provision into a built image
/// (rootfs or initramfs). Values are kept as raw YAML so the existing
/// dynamic field parser in [`crate::utils::permissions`] can consume them
/// without re-typing every shadow attribute.
///
/// `BTreeMap` (not `HashMap`) so users/groups are provisioned in a stable,
/// key-sorted order: `render_users_groups_script` appends to /etc/passwd and
/// /etc/group in iteration order and auto-assigns UID/GID in that order, so a
/// random per-process `HashMap` order would otherwise reshuffle the generated
/// script — and the auto-assigned UIDs — on every build.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PermissionsConfig {
    pub users: Option<BTreeMap<String, serde_yaml::Value>>,
    pub groups: Option<BTreeMap<String, serde_yaml::Value>>,
}

/// Provision profile configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProvisionProfileConfig {
    #[serde(default, deserialize_with = "container_args_deserializer::deserialize")]
    pub container_args: Option<Vec<String>>,
    pub container: Option<ContainerConfig>,
    /// Path to state file relative to src_dir for persisting state between provision runs.
    /// Defaults to `.avocado/provision-{profile}.state` when not specified.
    /// The state file is copied into the container before provisioning and copied back after.
    pub state_file: Option<String>,
    /// Rubicon run profiles (`rubicon.run.<name>`) a hub runs around this
    /// profile when provisioning through a Rubicon (`--rubicon`).
    pub rubicon: Option<ProvisionRubicon>,
}

/// The Rubicon run profiles a provision profile uses, by name.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRubicon {
    /// Run before provisioning: bring the DUT into its provisioning mode.
    pub before: Option<String>,
    /// Run after a successful provision: e.g. check that the DUT boots.
    pub after: Option<String>,
}

/// Project-level Rubicon settings.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RubiconConfig {
    /// Named run profiles: steps a hub runs against one Rubicon and its DUT.
    /// Extensions (BSPs) contribute them; a project's own entry of the same
    /// name replaces the extension's whole. Steps are single-key maps
    /// (`- power: "off"`), not YAML tags.
    #[serde(default, with = "serde_yaml::with::singleton_map_recursive")]
    pub run: BTreeMap<String, Vec<RubiconStep>>,
    /// The board `--rubicon` and `avocado rubicon` use when none is named
    /// (name, label or address).
    pub default: Option<String>,
    pub console: Option<RubiconConsole>,
    /// What each of the Rubicon's pins is wired to on this target
    /// (`ssr1: "REC button"`, `in1: "power LED"`): shown beside the pin by
    /// `avocado rubicon show` and in a hub's job log. Extensions (BSPs)
    /// contribute it with their run profiles; the project wins per pin.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wiring: BTreeMap<String, String>,
    /// Buses on the Rubicon's logic-analyzer channels, by name
    /// (`i2c-gp: { protocol: i2c, sda: la12, scl: la13 }`). The hub sets
    /// those channels as plain inputs (no pull) so they don't load the bus;
    /// every other channel keeps its pull-down. Extensions contribute them
    /// like the wiring; the project wins per bus.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub analyzer: BTreeMap<String, RubiconBus>,
    /// What this CLI can't read, set aside at load (see
    /// `set_aside_unknown_rubicon`): `rubicon.run.<name>` or
    /// `provision.<profile>.rubicon` → the step or key it doesn't know.
    /// Using one fails; loading a config that merely has one doesn't.
    #[serde(skip)]
    pub unsupported: BTreeMap<String, String>,
}

/// A bus on the logic-analyzer channels: its protocol and which channel
/// (`la0`..`la15`) carries each of its signals.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct RubiconBus {
    pub protocol: String,
    #[serde(flatten)]
    pub signals: BTreeMap<String, String>,
}

/// The logic-analyzer channel a signal name means: `la0`..`la15`.
fn la_channel(s: &str) -> Option<u32> {
    let n: u32 = s.strip_prefix("la")?.parse().ok()?;
    (n < 16 && s == format!("la{n}")).then_some(n)
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RubiconConsole {
    /// The DUT's serial console rate (default 115200).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baud: Option<u32>,
    /// Which UART of a multi-port USB serial adapter is the console
    /// (0, the default, is the first: FT4232H port A).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u32>,
}

/// The step kinds [`RubiconStep`] knows, as written in YAML.
const RUBICON_STEPS: [&str; 12] = [
    "out",
    "pulse",
    "servo",
    "run",
    "wait_ms",
    "hold_usb",
    "wait_usb",
    "console_expect",
    "console_send",
    "sd_mux",
    "mode",
    "with_usb",
];

/// Take out of the composed config what a newer extension can carry and this
/// CLI can't deserialize: a run profile with an unknown step kind, an unknown
/// key in a provision profile's `rubicon:`. Extensions merge into every
/// project, so failing the whole load would break every command for a user
/// whose BSP is newer than their CLI; what is set aside fails when used.
fn set_aside_unknown_rubicon(v: &mut serde_yaml::Value) -> BTreeMap<String, String> {
    use serde_yaml::Value;
    let mut out = BTreeMap::new();
    if let Some(run) = v
        .get_mut("rubicon")
        .and_then(|r| r.get_mut("run"))
        .and_then(Value::as_mapping_mut)
    {
        run.retain(|name, steps| {
            let unknown = steps.as_sequence().into_iter().flatten().find_map(|st| {
                let k = st.as_mapping()?.keys().next()?.as_str()?;
                (!RUBICON_STEPS.contains(&k)).then(|| k.to_string())
            });
            match (name.as_str(), unknown) {
                (Some(n), Some(k)) => {
                    out.insert(format!("rubicon.run.{n}"), format!("step `{k}`"));
                    false
                }
                _ => true,
            }
        });
    }
    for key in PROVISION_KEYS {
        let Some(profiles) = v.get_mut(key).and_then(Value::as_mapping_mut) else {
            continue;
        };
        for (p, prof) in profiles.iter_mut() {
            let Some(r) = prof.get_mut("rubicon").and_then(Value::as_mapping_mut) else {
                continue;
            };
            let unknown: Vec<Value> = r
                .keys()
                .filter(|k| !matches!(k.as_str(), Some("before" | "after")))
                .cloned()
                .collect();
            if let (Some(p), Some(k)) = (p.as_str(), unknown.first().and_then(Value::as_str)) {
                out.insert(format!("provision.{p}.rubicon"), format!("key `{k}`"));
            }
            for k in unknown {
                r.remove(&k);
            }
        }
    }
    out
}

/// One step of a Rubicon run profile. A Rubicon has generic outputs
/// (`power`, `ssr1`…, `od1`…; which ones depends on the board) and knows
/// nothing of the DUT: what each output is wired to on a target is what
/// that target's run profiles say. Waits, USB and the console are handled
/// by the hub that drives the board.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RubiconStep {
    /// Switch outputs: `out: { power: "on", ssr1: "off" }`.
    Out(BTreeMap<String, RubiconSwitch>),
    /// Turn outputs on for this many ms, then off (a button press):
    /// `pulse: { ssr3: 200 }`.
    Pulse(BTreeMap<String, u64>),
    /// Set servo / linear-actuator outputs to a pulse width in us
    /// (`servo: { sv1: 1800 }`, about 1000-2000 for a hobby servo); 0 stops
    /// the pulses so it goes limp.
    Servo(BTreeMap<String, u32>),
    /// Another run profile's steps, here.
    Run(String),
    WaitMs(u64),
    /// Keep the board's exported USB devices matching these ids
    /// (`vvvv:pppp`, `vvvv:*` for any product, or `*` for every device on
    /// the board's USB port) attached to the hub for the rest of the job,
    /// re-attaching them as the DUT re-enumerates. `*` suits a port wired
    /// to the DUT alone: a DUT that re-enumerates under ids nobody listed
    /// (a flashing gadget, a vendor tool) stays held.
    HoldUsb(Vec<String>),
    /// Wait until a held device with this id is attached.
    WaitUsb(RubiconWaitUsb),
    /// Wait until the DUT's serial console prints one of these markers.
    ConsoleExpect(RubiconConsoleExpect),
    /// Type this on the DUT's serial console, as is: write the line ending
    /// (`"boot\r"`) and any escape sequence (`"\e[B"`, down arrow).
    ConsoleSend(String),
    /// Hand the card in an SDWire3 on the board's USB port to the hub
    /// (`host`: a disk there, `AVOCADO_PROVISION_DEVICE` for the provision
    /// that follows) or to the DUT (`dut`).
    SdMux(RubiconSdMux),
    /// The Rubicon's mode: `transfer` (its whole USB/IP buffer pool, for
    /// flashing; provision jobs switch to it themselves) or `monitor` (part
    /// of the pool lent to on-board analysis while a DUT runs).
    Mode(RubiconMode),
    /// Attach the board's USB device `id` to the hub, run `run` in the
    /// job's SDK container with it, then let it go (the console pauses
    /// meanwhile): `with_usb: { id: "0955:7045", run: [boardctl, --target,
    /// thor-jetson-devkit, recovery] }` presses a Jetson devkit's buttons
    /// through its debug MCU. Provision jobs only.
    WithUsb(RubiconWithUsb),
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RubiconWithUsb {
    pub id: String,
    pub run: Vec<String>,
    /// Seconds the command may take (the hub's default: 120).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RubiconMode {
    Transfer,
    Monitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RubiconSdMux {
    Host,
    Dut,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RubiconSwitch {
    On,
    Off,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RubiconWaitUsb {
    pub id: String,
    pub timeout_s: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RubiconConsoleExpect {
    pub markers: Vec<String>,
    pub timeout_s: u64,
}

/// The provision profiles' key and its serde alias, as written in YAML.
const PROVISION_KEYS: [&str; 2] = ["provision_profiles", "provision"];

/// A Rubicon output name: lowercase letters, then digits (`power`, `ssr2`).
fn valid_output(s: &str) -> bool {
    let digits = s.trim_start_matches(|c: char| c.is_ascii_lowercase());
    !s.is_empty() && digits.len() < s.len() && digits.chars().all(|c| c.is_ascii_digit())
}

/// A Rubicon pin name for `rubicon.wiring`: an output, an input or a bus
/// (`power`, `ssr1`, `ain1`, `uart`, `i2c1`).
fn valid_pin(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// A USB id pattern from a run profile: `vvvv:pppp` or `vvvv:*`, hex.
fn valid_usb_id(s: &str, allow_any_pid: bool) -> bool {
    let hex4 = |p: &str| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit());
    if s == "*" {
        return allow_any_pid;
    }
    match s.split_once(':') {
        Some((v, "*")) => allow_any_pid && hex4(v),
        Some((v, p)) => hex4(v) && hex4(p),
        None => false,
    }
}

/// Distribution configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DistroConfig {
    pub channel: Option<String>,
    #[serde(
        alias = "version",
        default,
        deserialize_with = "deserialize_string_or_int"
    )]
    pub release: Option<String>,
    /// The distro feed: either an inline `{url, releasever, ca, tls_verify}`
    /// block (today's grammar) or the name of a feed defined under `repos:`.
    #[serde(default)]
    pub repo: Option<DistroRepoRef>,
    /// Ordered list of enabled feed names; position is dnf priority (first
    /// wins). The distro feed is implicitly first unless listed explicitly.
    /// Absent with `repos:` present means only the distro feed is enabled.
    #[serde(default)]
    pub feeds: Option<Vec<String>>,
    /// The organization whose private feed serves the whole distro (SDK and
    /// target repositories). Omitted means Avocado's public feed. With it, the
    /// repository base is [`Config::PRIVATE_REPO_URL`], the releasever is
    /// `<release>/orgs/<org>/<channel>`, and every distro repository is fetched
    /// with a Connect feed token.
    #[serde(default)]
    pub org: Option<String>,
}

impl DistroConfig {
    /// The inline repo block, when `distro.repo` is not a name reference.
    pub fn repo_inline(&self) -> Option<&DistroRepoConfig> {
        match self.repo.as_ref()? {
            DistroRepoRef::Inline(c) => Some(c),
            DistroRepoRef::Named(_) => None,
        }
    }
}

/// `distro.repo`: a feed name or an inline repo block. Untagged so a bare
/// string and a mapping both parse.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum DistroRepoRef {
    Named(String),
    Inline(DistroRepoConfig),
}

/// Deserialize a value that may be a string or integer into Option<String>
fn deserialize_string_or_int<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;

    struct StringOrInt;

    impl<'de> de::Visitor<'de> for StringOrInt {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a string or integer")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
    }

    deserializer.deserialize_any(StringOrInt)
}

/// Repository configuration for package feeds
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DistroRepoConfig {
    pub url: Option<String>,
    /// Explicit releasever override. When not set, derived from distro.release/channel.
    pub releasever: Option<String>,
    /// Path to a CA cert (PEM) to trust for the repo endpoint (self-signed / private CA).
    /// Env override: AVOCADO_REPO_CA. Appended to the SDK trust bundle for all dnf phases.
    pub ca: Option<String>,
    /// TLS verification toggle for the repo endpoint. Set false to skip verification
    /// (testing only). Env override: AVOCADO_REPO_INSECURE=1. Default: verify.
    pub tls_verify: Option<bool>,
}

/// A named package feed under `repos:`. Exactly one locator — `url`, `org`,
/// or `path` — selects the kind; `release`/`channel` present makes it
/// distro-shaped. Config names a credential and never holds one: `username`
/// and `password` are meant to be `{{ env.X }}` references. See
/// `utils::feeds` for resolution.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
pub struct RepoDef {
    /// Remote feed. `$releasever` and `$target` are expanded CLI-side.
    pub url: Option<String>,
    /// Connect-hosted private feed, resolved through the logged-in profile.
    pub org: Option<String>,
    /// Directory of RPMs (with `repodata/`) on disk, relative to the config
    /// file; bind-mounted into the container.
    pub path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_int")]
    pub release: Option<String>,
    pub channel: Option<String>,
    pub releasever: Option<String>,
    pub gpgkey: Option<String>,
    /// Defaults to true when `gpgkey` is set, false otherwise.
    pub gpgcheck: Option<bool>,
    /// Only enable for these targets.
    pub targets: Option<Vec<String>>,
    /// Only enable during these stages; absent = all.
    pub stages: Option<Vec<crate::utils::feeds::FeedStage>>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub ca: Option<String>,
    pub tls_verify: Option<bool>,
    /// Rewrite a loopback host in `url` to one the build container can reach.
    pub rewrite_loopback: Option<bool>,
}

/// Reference to a Docker image for priming on the var partition at provision time.
#[derive(Debug, Clone)]
pub struct DockerImageRef {
    pub image: String,
    pub tag: String,
}

/// Mapping of a source file/directory to a destination on the var partition.
#[derive(Debug, Clone)]
pub struct VarFileMapping {
    pub source: String,
    pub dest: String,
}

/// Var partition configuration for a runtime.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct VarConfig {
    /// Default compression for all subvolumes when not set per-subvolume.
    /// Valid values: "no", "zstd", "zstd:3", "lzo", "zlib", "zlib:6", etc.
    pub compression: Option<String>,
    /// Subvolumes keyed by path relative to var root (e.g. "lib/mydata").
    pub subvolumes: Option<HashMap<String, SubvolumeEntry>>,
    /// Encrypt the var partition on the device (LUKS2, key sealed to the
    /// target's hardware key store - e.g. the OP-TEE fTPM on Jetson). How the
    /// key is sealed is a machine fact owned by the target's BSP, so this is a
    /// plain opt-in. Unset/false leaves today's plaintext behaviour untouched.
    /// When set, the initramfs carries `cryptsetup-var` and an
    /// `/etc/avocado/var-encrypt` marker; on first boot the flashed var image
    /// is encrypted in place, so seeded content (subvolumes, var_files,
    /// primed images) survives.
    pub encrypt: Option<bool>,
    /// Name of a registry secret (`avocado signing-keys create <name>
    /// --algorithm hmac-sha256`) that is the *master* for an operator-held
    /// recovery keyslot. Nothing derived from it enters the build: `avocado
    /// var-key enroll --device` derives this unit's passphrase as
    /// HMAC(master, SoC UID) and enrols it over the device session. Recovers a
    /// unit whose hardware keyslot is lost, and lets the SoC-UID-derived slot
    /// be retired. Omitted: no recovery slot, today's behaviour.
    #[serde(default)]
    pub recovery: Option<String>,
    /// Which hardware key engine binds /var: `auto` (default: whatever the
    /// machine ships and probes OK, degrade to Argon2id and report), `caam`
    /// or `tpm2` (fail closed if that engine is missing), `none` (no hardware
    /// slot; requires `recovery`).
    #[serde(default)]
    pub hardware: Option<String>,
    /// Whether the provisioned var image carries the OS bundle (default
    /// true). It is what `runtime activate` rolls the device back to this OS
    /// with after an OS update; false saves its size (rootfs, initramfs and
    /// kernel again) and gives that rollback up. OTA is unaffected.
    #[serde(default)]
    pub initial_os_rollback: Option<bool>,
}

/// Accepted values of `runtimes.<r>.var.hardware`.
pub const VAR_HARDWARE_VALUES: &[&str] = &["auto", "caam", "tpm2", "none"];

/// A subvolume entry supporting shorthand and full forms.
///
/// Shorthand: `true` means rw with defaults, `false` means disabled.
/// String shorthand: `"ro"` means read-only with defaults.
/// Full form: a `SubvolumeConfig` object with all options.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SubvolumeEntry {
    /// Shorthand: `true` = rw with defaults, `false` = disabled
    Bool(bool),
    /// Shorthand: "ro" = read-only with defaults
    String(String),
    /// Full configuration object
    Full(SubvolumeConfig),
}

impl SubvolumeEntry {
    /// Normalize any shorthand form into a full SubvolumeConfig.
    pub fn to_config(&self) -> SubvolumeConfig {
        match self {
            SubvolumeEntry::Bool(true) => SubvolumeConfig {
                writable: Some(true),
                ..Default::default()
            },
            SubvolumeEntry::Bool(false) => SubvolumeConfig {
                enabled: Some(false),
                ..Default::default()
            },
            SubvolumeEntry::String(s) if s == "ro" => SubvolumeConfig {
                writable: Some(false),
                ..Default::default()
            },
            SubvolumeEntry::String(_) => SubvolumeConfig {
                writable: Some(true),
                ..Default::default()
            },
            SubvolumeEntry::Full(config) => config.clone(),
        }
    }
}

/// Full configuration for a single btrfs subvolume.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SubvolumeConfig {
    /// Whether the subvolume is writable (default: true).
    pub writable: Option<bool>,
    /// Compression algorithm: "no", "zstd", "zstd:3", "lzo", "zlib:6", etc.
    /// When not set, inherits from the runtime's `var.compression` or none.
    pub compression: Option<String>,
    /// Set NOCOW inode flag (default: false). Useful for databases, VM images.
    pub nodatacow: Option<bool>,
    /// Qgroup size limit, e.g. "500M", "5G", "none". Default: none.
    pub quota: Option<String>,
    /// Whether this subvolume is enabled (default: true).
    /// Set to false to suppress an extension-declared subvolume from the runtime.
    pub enabled: Option<bool>,
}

impl SubvolumeConfig {
    /// Deep-merge another config on top of this one (other wins for set fields).
    pub fn merge_over(&self, other: &SubvolumeConfig) -> SubvolumeConfig {
        SubvolumeConfig {
            writable: other.writable.or(self.writable),
            compression: other.compression.clone().or(self.compression.clone()),
            nodatacow: other.nodatacow.or(self.nodatacow),
            quota: other.quota.clone().or(self.quota.clone()),
            enabled: other.enabled.or(self.enabled),
        }
    }

    /// Returns true if this subvolume is enabled (default: true).
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Returns true if this subvolume is writable (default: true).
    pub fn is_writable(&self) -> bool {
        self.writable.unwrap_or(true)
    }

    /// Returns true if NOCOW is set.
    pub fn is_nodatacow(&self) -> bool {
        self.nodatacow.unwrap_or(false)
    }
}

/// A fully resolved subvolume ready for mkfs.btrfs flag generation.
#[derive(Debug, Clone)]
pub struct ResolvedSubvolume {
    pub path: String,
    pub writable: bool,
    pub compression: Option<String>,
    pub nodatacow: bool,
    pub quota: Option<String>,
}

/// Extract subvolumes map from an extension config value.
/// Normalizes shorthand forms into SubvolumeConfig.
/// Returns an empty HashMap if no subvolumes are configured.
pub fn get_ext_subvolumes(ext_config: &serde_yaml::Value) -> HashMap<String, SubvolumeConfig> {
    let Some(subvols) = ext_config.get("subvolumes").and_then(|v| v.as_mapping()) else {
        return HashMap::new();
    };
    subvols
        .iter()
        .filter_map(|(key, value)| {
            let path = key.as_str()?.to_string();
            let entry: SubvolumeEntry = serde_yaml::from_value(value.clone()).ok()?;
            Some((path, entry.to_config()))
        })
        .collect()
}

/// Extract var config from a runtime config value.
/// Returns the default compression and subvolumes map from the runtime's `var` section.
fn get_runtime_var_config(
    merged_runtime: &serde_yaml::Value,
) -> (Option<String>, HashMap<String, SubvolumeConfig>) {
    let Some(var) = merged_runtime.get("var") else {
        return (None, HashMap::new());
    };
    let default_compression = var
        .get("compression")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let subvolumes = var
        .get("subvolumes")
        .and_then(|v| v.as_mapping())
        .map(|mapping| {
            mapping
                .iter()
                .filter_map(|(key, value)| {
                    let path = key.as_str()?.to_string();
                    let entry: SubvolumeEntry = serde_yaml::from_value(value.clone()).ok()?;
                    Some((path, entry.to_config()))
                })
                .collect()
        })
        .unwrap_or_default();

    (default_compression, subvolumes)
}

/// Resolve subvolumes from extensions + runtime into a final list.
///
/// Returns `(resolved_subvolumes, warnings)`.
///
/// Merge order:
/// 1. Built-in implicit `lib/avocado` (writable: true)
/// 2. Extension subvolumes (first-listed extension wins on path conflicts)
/// 3. Runtime `var.subvolumes` deep-merges on top (always wins)
/// 4. Partition-level `var.compression` applied as default
/// 5. `enabled: false` subvolumes filtered out
///
/// Warnings are emitted for:
/// - Exact path conflicts between extensions (first wins, others skipped)
/// - Nested subvolume paths (parent/child quota isolation)
///   Paths explicitly declared in runtime `var.subvolumes` suppress warnings.
pub fn resolve_subvolumes(
    ext_list: &[&str],
    parsed: &serde_yaml::Value,
    merged_runtime: &serde_yaml::Value,
) -> Result<(Vec<ResolvedSubvolume>, Vec<String>)> {
    let mut warnings: Vec<String> = Vec::new();

    // Step 1: Start with the built-in implicit lib/avocado subvolume
    let mut merged: HashMap<String, SubvolumeConfig> = HashMap::new();
    merged.insert(
        "lib/avocado".to_string(),
        SubvolumeConfig {
            writable: Some(true),
            ..Default::default()
        },
    );

    // Track which extension claimed each path (for conflict warnings)
    let mut path_owners: HashMap<String, String> = HashMap::new();
    path_owners.insert("lib/avocado".to_string(), "(built-in)".to_string());

    // Step 2: Collect from extensions in list order; first-listed wins
    let (default_compression, runtime_subvolumes) = get_runtime_var_config(merged_runtime);
    let runtime_paths: std::collections::HashSet<&String> = runtime_subvolumes.keys().collect();

    for ext_name in ext_list {
        let ext_subvols = parsed
            .get("extensions")
            .and_then(|e| e.get(*ext_name))
            .map(get_ext_subvolumes)
            .unwrap_or_default();

        for (path, config) in ext_subvols {
            if let Some(owner) = path_owners.get(&path) {
                // Exact path conflict -- emit warning unless runtime resolves it
                if !runtime_paths.contains(&path) {
                    warnings.push(format!(
                        "extensions '{}' and '{}' both declare subvolume '{}'; \
                         using config from '{}' (listed first in runtime)",
                        ext_name, owner, path, owner
                    ));
                }
            } else {
                // First extension to claim this path
                if merged.contains_key(&path) {
                    // Path exists from built-in -- extension overrides built-in defaults
                    let existing = merged.get(&path).unwrap();
                    merged.insert(path.clone(), existing.merge_over(&config));
                } else {
                    merged.insert(path.clone(), config);
                }
                path_owners.insert(path.clone(), ext_name.to_string());
            }
        }
    }

    // Step 3: Runtime var.subvolumes deep-merges on top (always wins)
    for (path, runtime_config) in &runtime_subvolumes {
        if let Some(existing) = merged.get(path) {
            merged.insert(path.clone(), existing.merge_over(runtime_config));
        } else {
            merged.insert(path.clone(), runtime_config.clone());
        }
    }

    // Step 4: Apply partition-level default compression
    // Skip subvolumes with nodatacow -- NOCOW and compression are mutually exclusive on btrfs.
    if let Some(ref default_comp) = default_compression {
        for config in merged.values_mut() {
            if config.compression.is_none() && config.is_enabled() && !config.is_nodatacow() {
                config.compression = Some(default_comp.clone());
            }
        }
    }

    // Step 5: Check for nested path overlaps (warn about quota isolation)
    let enabled_paths: Vec<String> = merged
        .iter()
        .filter(|(_, c)| c.is_enabled())
        .map(|(p, _)| p.clone())
        .collect();
    for i in 0..enabled_paths.len() {
        for j in (i + 1)..enabled_paths.len() {
            let (a, b) = (&enabled_paths[i], &enabled_paths[j]);
            let nested = if b.starts_with(&format!("{}/", a)) {
                Some((a, b))
            } else if a.starts_with(&format!("{}/", b)) {
                Some((b, a))
            } else {
                None
            };
            if let Some((parent, child)) = nested {
                // Suppress if runtime explicitly declared the child
                if !runtime_paths.contains(child) {
                    warnings.push(format!(
                        "subvolume '{}' is nested inside '{}'; \
                         quota on parent will not cover child subvolume",
                        child, parent
                    ));
                }
            }
        }
    }

    // Step 6: Filter out disabled subvolumes and sort by path for deterministic output
    let mut resolved: Vec<ResolvedSubvolume> = merged
        .into_iter()
        .filter(|(_, config)| config.is_enabled())
        .map(|(path, config)| {
            let writable = config.is_writable();
            let nodatacow = config.is_nodatacow();
            ResolvedSubvolume {
                path,
                writable,
                compression: config.compression,
                nodatacow,
                quota: config.quota,
            }
        })
        .collect();
    resolved.sort_by(|a, b| a.path.cmp(&b.path));

    // lib/avocado holds the manifest + images. Disabling it as a *subvolume*
    // is allowed -- runtime build still creates the directory (see the manifest
    // section), so you only forgo btrfs snapshot/rollback of that path.
    if !resolved.iter().any(|s| s.path == "lib/avocado") {
        warnings.push(
            "subvolume 'lib/avocado' is disabled; it will be a plain directory \
             (no btrfs snapshot/rollback of manifest and images)"
                .to_string(),
        );
    }

    Ok((resolved, warnings))
}

/// Extract var_files glob patterns from an extension config value.
/// Returns an empty Vec if no var_files are configured.
pub fn get_ext_var_files(ext_config: &serde_yaml::Value) -> Vec<String> {
    ext_config
        .get("var_files")
        .and_then(|v| v.as_sequence())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Extract image type from extension config (image.type field).
/// Returns None if no image config (defaults to raw).
pub fn get_ext_image_type(ext_config: &serde_yaml::Value) -> Option<String> {
    ext_config
        .get("image")
        .and_then(|v| v.get("type"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// Whether the image is dm-verity protected (image.verity: true).
/// Orthogonal to image.type: the hash tree is computed over the filesystem
/// image itself, so it applies equally to a bare .raw and to the layer inside
/// a .kab. Absent means false. A present but non-boolean value is an error:
/// this is a security opt-in, and `verity: "true"`, `verity: 1` or `verity: yes`
/// (a string under serde_yaml 0.9) silently reading as "off" would ship an
/// unprotected image the author believed was protected.
pub fn get_ext_image_verity(ext_config: &serde_yaml::Value) -> anyhow::Result<bool> {
    match ext_config.get("image").and_then(|v| v.get("verity")) {
        None => Ok(false),
        Some(serde_yaml::Value::Bool(b)) => Ok(*b),
        Some(other) => Err(anyhow::anyhow!(
            "image.verity must be a boolean (true/false), got {:?}",
            other
        )),
    }
}

/// Extract image args from extension config (image.args field).
/// These are passed directly to kabtool (before -k and -z which are appended by CLI).
pub fn get_ext_image_args(ext_config: &serde_yaml::Value) -> Option<String> {
    ext_config
        .get("image")
        .and_then(|v| v.get("args"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// Extract the `post_install:` script path for a rootfs/initramfs
/// config node. The value is a path relative to `/opt/src` (the
/// project root inside the SDK container). Returns `None` when the
/// key is absent or the value is not a scalar string, in which case
/// the caller falls back to defaults.
pub fn get_post_install(config_node: Option<&serde_yaml::Value>) -> Option<String> {
    config_node
        .and_then(|n| n.get("post_install"))
        .and_then(|v| v.as_str())
        .map(String::from)
}

/// Extract docker_images from a config value (extension or runtime).
/// Returns an empty Vec if no docker_images are configured.
pub fn get_docker_images(config: &serde_yaml::Value) -> Vec<DockerImageRef> {
    config
        .get("docker_images")
        .and_then(|v| v.as_sequence())
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let image = entry.get("image")?.as_str()?.to_string();
                    let tag = entry.get("tag")?.as_str()?.to_string();
                    Some(DockerImageRef { image, tag })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Extract var_files source/dest mappings from a runtime config value.
/// Returns an empty Vec if no var_files are configured.
pub fn get_runtime_var_files(runtime_config: &serde_yaml::Value) -> Vec<VarFileMapping> {
    runtime_config
        .get("var_files")
        .and_then(|v| v.as_sequence())
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let source = entry.get("source")?.as_str()?.to_string();
                    let dest = entry.get("dest")?.as_str()?.to_string();
                    Some(VarFileMapping { source, dest })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Helper module for deserializing signing keys list
mod signing_keys_deserializer {
    use serde::{Deserialize, Deserializer};
    use std::collections::HashMap;

    /// Deserialize signing_keys from a list of single-key maps
    /// Example YAML:
    /// ```yaml
    /// signing_keys:
    ///   - my-key: sha256-abc123
    ///   - other-key: sha256-def456
    /// ```
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<HashMap<String, String>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let list = Option::<Vec<HashMap<String, String>>>::deserialize(deserializer)?;

        Ok(list.map(|items| {
            let mut result = HashMap::new();
            for item in items {
                for (key, value) in item {
                    result.insert(key, value);
                }
            }
            result
        }))
    }
}

/// Supported targets configuration - can be either "*" (all targets) or a list of specific targets
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SupportedTargets {
    All(String),       // "*"
    List(Vec<String>), // ["target1", "target2", ...]
}

/// Connect platform configuration (org/project defaults for `connect upload`)
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ConnectConfig {
    pub org: Option<String>,
    pub project: Option<String>,
    /// Default server signing public key (hex) for all runtimes.
    /// Per-runtime signing.server_key overrides this.
    #[serde(default)]
    pub server_key: Option<String>,
}

/// Main configuration structure
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub cli_requirement: Option<String>,
    pub source_date_epoch: Option<u64>,
    pub default_target: Option<String>,
    /// Optional board variant within a target. Lowest-priority resolution path
    /// for `{{ avocado.target.board }}`; overridden by `AVOCADO_TARGET_BOARD`.
    /// Falls back to the resolved target when unset.
    pub default_target_board: Option<String>,
    pub supported_targets: Option<SupportedTargets>,
    pub src_dir: Option<String>,
    pub distro: Option<DistroConfig>,
    /// Named package feeds. Definitions only — `distro.feeds` orders and
    /// enables them. A map so composed/board configs merge by name.
    #[serde(default)]
    pub repos: Option<HashMap<String, RepoDef>>,
    #[serde(alias = "runtime")]
    pub runtimes: Option<HashMap<String, RuntimeConfig>>,
    /// Default runtime name for commands that scope by runtime. Mirrors
    /// `default_target` semantics: lowest-priority resolution path, used when
    /// no `-r/--runtime` flag and no `AVOCADO_RUNTIME` env var are set. When
    /// set, must reference a runtime defined in `runtimes:`; validated at
    /// config-load.
    pub default_runtime: Option<String>,
    pub sdk: Option<SdkConfig>,
    /// Top-level rootfs image configuration(s). Accepts either a singleton
    /// config object (today's grammar — synthesized as the implicit `default`
    /// entry) or a `name → config` map (new named-reference grammar). When
    /// absent, callers default to `{ packages: { "avocado-pkg-rootfs": "*" } }`.
    #[serde(default, deserialize_with = "deserialize_rootfs_map")]
    pub rootfs: Option<HashMap<String, ImageConfig>>,
    /// Top-level initramfs image configuration(s). Same singleton-or-map
    /// shape as `rootfs`. When absent, callers default to
    /// `{ packages: { "avocado-pkg-initramfs": "*" } }`.
    #[serde(default, deserialize_with = "deserialize_initramfs_map")]
    pub initramfs: Option<HashMap<String, ImageConfig>>,
    #[serde(alias = "provision")]
    pub provision_profiles: Option<HashMap<String, ProvisionProfileConfig>>,
    /// Signing keys mapping friendly names to key IDs
    /// Acts as a local bridge between the config and the global signing keys registry
    #[serde(default, deserialize_with = "signing_keys_deserializer::deserialize")]
    pub signing_keys: Option<HashMap<String, String>>,
    pub connect: Option<ConnectConfig>,
    /// Rubicon settings: named run profiles a hub runs against a Rubicon.
    pub rubicon: Option<RubiconConfig>,
    /// Top-level kernel definition(s). Accepts either a singleton `KernelConfig`
    /// (today's grammar — synthesized as the implicit `default` entry) or a
    /// `name → KernelConfig` map (new named-reference grammar). Applies to any
    /// runtime/sysroot that doesn't override with its own `kernel:` block.
    /// A top-level config with only `version:` set acts as a version constraint
    /// applied across runtimes that don't pin their own.
    #[serde(default, deserialize_with = "deserialize_kernels")]
    pub kernel: Option<HashMap<String, KernelConfig>>,
    /// Top-level permissions definition(s). Accepts either a singleton
    /// `PermissionsConfig` (synthesized as the implicit `default` entry) or a
    /// `name → PermissionsConfig` map. Referenced by name from rootfs or
    /// initramfs entries via their `permissions:` field. Users/groups
    /// declared here are baked into the corresponding image's
    /// `/etc/passwd|shadow|group` during build.
    #[serde(default, deserialize_with = "deserialize_permissions_map")]
    pub permissions: Option<HashMap<String, PermissionsConfig>>,
    /// The feed snapshot that `avocado.lock` pins for the loaded target, as
    /// `{release}/{channel}/snapshots/<id>`. [`Self::load_composed`] sets it
    /// and [`Self::get_releasever`] returns it, so every command fetches from
    /// the snapshot that `avocado install` used. `None` when there is no pin,
    /// the pin is for another feed, or the user sets releasever explicitly.
    #[serde(skip)]
    pub locked_releasever: Option<String>,
}

impl Config {
    /// Default prod package-feed base URL, used when neither config
    /// (`distro.repo.url`/`sdk.repo_url`) nor env sets one. Single source of
    /// truth: the container env-builder and the snapshot resolver both derive
    /// the default from here, so the resolver pins against the same feed the
    /// container's dnf fetches from.
    pub const DEFAULT_REPO_URL: &'static str = "https://repo.avocadolinux.org";
    /// Base of the private feeds, which `distro.org` selects. An org's feed hangs
    /// off it as `<release>/orgs/<org>/<channel>`, with the same layout as the
    /// public feed, so the SDK image's built-in `.repo` files resolve unchanged.
    pub const PRIVATE_REPO_URL: &'static str = "https://repos.peridio.com/private";

    /// Validate that the running CLI version satisfies the `cli_requirement` if set.
    pub fn validate_cli_requirement(&self) -> Result<()> {
        if let Some(ref requirement) = self.cli_requirement {
            crate::utils::version::check_cli_requirement(requirement)?;
        }
        Ok(())
    }

    /// Parse the effective kernel version spec for a given runtime, applying
    /// precedence: `runtimes.<runtime_name>.kernel.version` overrides top-level
    /// `kernel.version`. Returns `Ok(None)` when neither level sets a spec
    /// (callers interpret `None` as "pick latest available in the repo").
    ///
    /// Passing `runtime_name = None` resolves only against the top-level spec,
    /// which is the appropriate policy for non-runtime sysroots (rootfs,
    /// initramfs, target-sysroot, extensions).
    pub fn effective_kernel_spec(
        &self,
        runtime_name: Option<&str>,
    ) -> Result<Option<crate::utils::kernel_version::KernelVersionSpec>> {
        // 1. Runtime-level wins when present (resolves either named ref or inline override).
        if let Some(name) = runtime_name {
            if let Some(kc) = self.resolve_runtime_kernel(name) {
                if let Some(v) = &kc.version {
                    return Ok(Some(
                        crate::utils::kernel_version::KernelVersionSpec::parse(v)?,
                    ));
                }
            }
        }

        // 2. Fall through to top-level (the `default` named entry, or the
        //    sole entry when shape-inference produced one).
        if let Some(top) = self.kernel_default() {
            if let Some(v) = &top.version {
                return Ok(Some(
                    crate::utils::kernel_version::KernelVersionSpec::parse(v)?,
                ));
            }
        }

        Ok(None)
    }

    /// The kernel command line this project wants, as (replace, append).
    ///
    /// Same precedence as [`Self::effective_kernel_spec`]: a runtime-level
    /// `kernel:` wins over the top-level one, so one project can boot two
    /// runtimes with different arguments off the same kernel. Returns the
    /// pair rather than a merged string because the two mean different things
    /// to the platform hook -- `cmdline` replaces the board's line outright,
    /// `cmdline_extra` is appended to it -- and only the hook knows the base.
    pub fn effective_kernel_cmdline(
        &self,
        runtime_name: Option<&str>,
    ) -> (Option<String>, Option<String>) {
        if let Some(name) = runtime_name {
            if let Some(kc) = self.resolve_runtime_kernel(name) {
                if kc.cmdline.is_some() || kc.cmdline_extra.is_some() {
                    return (kc.cmdline.clone(), kc.cmdline_extra.clone());
                }
            }
        }
        if let Some(top) = self.kernel_default() {
            if top.cmdline.is_some() || top.cmdline_extra.is_some() {
                return (top.cmdline.clone(), top.cmdline_extra.clone());
            }
        }
        (None, None)
    }

    /// The kernel command line as it resolves FOR THIS TARGET, and the pair
    /// the hooks are handed.
    ///
    /// [`Self::effective_kernel_cmdline`] reads the typed fields, and those are
    /// the STRIPPED document: the `kernel:` deserializer removes every
    /// `target-<name>:` and `kernel-<spec>:` sub-key, stating that they are
    /// "resolved later by the image commands on the raw composed value". So a
    /// per-target command line cannot be read from it at all, at either level.
    ///
    /// Both levels are resolved here instead, in the same precedence the typed
    /// accessor uses:
    ///
    /// 1. the runtime's own `kernel:` block, already target-resolved by
    ///    `get_merged_runtime_config`;
    /// 2. the top-level `kernel:` section, resolved through
    ///    [`Self::resolve_image_section`] -- the same reader `runtime build`
    ///    already uses for that section, so one run stops reading it two ways.
    ///
    /// Errors only on `cmdline` together with `cmdline_extra`. The rest of
    /// [`KernelConfig::validate`] is deliberately not run: it rejects shapes
    /// this has no opinion on (`version:` alone, an `image:`-only block), and
    /// those build today because the one caller that validates discards the
    /// error. Turning them into failures belongs at config load, not here.
    pub fn effective_kernel_cmdline_for_target(
        &self,
        parsed: Option<&serde_yaml::Value>,
        merged_runtime: Option<&serde_yaml::Value>,
        runtime_name: &str,
        target: &str,
    ) -> Result<(Option<String>, Option<String>), ConfigError> {
        let pair = merged_runtime
            .and_then(|v| v.get("kernel"))
            .and_then(|node| self.kernel_cmdline_pair(node))
            .or_else(|| {
                parsed
                    .and_then(|p| self.resolve_image_section(p, "kernel", target))
                    .and_then(|node| self.kernel_cmdline_pair(&node))
            })
            // Nothing declared for this target at either level: fall back to
            // the typed accessor so an override-free config behaves exactly as
            // before, named refs on the runtime included.
            .unwrap_or_else(|| self.effective_kernel_cmdline(Some(runtime_name)));

        if pair.0.is_some() && pair.1.is_some() {
            return Err(ConfigError::ValidationError(
                "kernel config: 'cmdline' and 'cmdline_extra' are mutually exclusive; \
                 'cmdline' replaces the platform's line, 'cmdline_extra' appends to it"
                    .to_string(),
            ));
        }
        Ok(pair)
    }

    /// The `cmdline`/`cmdline_extra` pair carried by one resolved `kernel:`
    /// node, or `None` when it names neither. Handles the three shapes the
    /// section can take: a named ref (`kernel: yocto-6-6`), an inline block,
    /// and the named map (`kernel: { default: {...} }`, or a sole entry) that
    /// [`Self::kernel_default`] resolves.
    fn kernel_cmdline_pair(
        &self,
        node: &serde_yaml::Value,
    ) -> Option<(Option<String>, Option<String>)> {
        if let Some(name) = node.as_str() {
            let kc = self.kernel.as_ref()?.get(name)?;
            return (kc.cmdline.is_some() || kc.cmdline_extra.is_some())
                .then(|| (kc.cmdline.clone(), kc.cmdline_extra.clone()));
        }
        let m = node.as_mapping()?;
        let has_field = KERNEL_CONFIG_FIELDS
            .iter()
            .any(|k| m.contains_key(serde_yaml::Value::String((*k).to_string())));
        if !has_field {
            if let Some(d) = m.get("default") {
                return self.kernel_cmdline_pair(d);
            }
            if m.len() == 1 {
                return self.kernel_cmdline_pair(m.values().next()?);
            }
            return None;
        }
        let get = |k: &str| node.get(k).and_then(|v| v.as_str()).map(str::to_string);
        let (c, e) = (get("cmdline"), get("cmdline_extra"));
        (c.is_some() || e.is_some()).then_some((c, e))
    }

    /// Resolve a runtime's `kernel:` field to a concrete [`KernelConfig`],
    /// following named refs to the top-level `kernel.<name>` map.
    ///
    /// Returns `None` when the runtime doesn't exist, has no `kernel:` field,
    /// or the named ref doesn't resolve. (Phase 0e adds load-time validation
    /// so unresolved named refs become hard errors before reaching this path.)
    pub fn resolve_runtime_kernel(&self, runtime_name: &str) -> Option<&KernelConfig> {
        let rt = self.runtimes.as_ref()?.get(runtime_name)?;
        match rt.kernel.as_ref()? {
            KernelRef::Inline(kc) => Some(kc),
            KernelRef::Named(name) => self.kernel.as_ref()?.get(name),
        }
    }

    /// Resolve a runtime's `rootfs:` field to a concrete [`ImageConfig`].
    /// See [`Self::resolve_runtime_kernel`] for ref semantics.
    #[cfg(test)]
    pub fn resolve_runtime_rootfs(&self, runtime_name: &str) -> Option<&ImageConfig> {
        let rt = self.runtimes.as_ref()?.get(runtime_name)?;
        match rt.rootfs.as_ref()? {
            ImageRef::Inline(c) => Some(c.as_ref()),
            ImageRef::Named(_) => self
                .select_rootfs_entry(Some(runtime_name))
                .ok()
                .flatten()
                .map(|(_, c)| c),
        }
    }

    /// Resolve a runtime's `initramfs:` field to a concrete [`ImageConfig`].
    /// See [`Self::resolve_runtime_kernel`] for ref semantics.
    #[allow(dead_code)] // Consumed by per-runtime layout work (Phase 1+).
    pub fn resolve_runtime_initramfs(&self, runtime_name: &str) -> Option<&ImageConfig> {
        let rt = self.runtimes.as_ref()?.get(runtime_name)?;
        match rt.initramfs.as_ref()? {
            ImageRef::Inline(c) => Some(c.as_ref()),
            ImageRef::Named(name) => self.initramfs.as_ref()?.get(name),
        }
    }

    /// Returns true if the runtime's kernel is built from source via the SDK
    /// compile section (runtime `kernel.compile` set). Such runtimes bypass
    /// repo-based kernel version resolution — the KERNEL_VERSION comes from
    /// what the compile step produced, not from a repo query.
    pub fn runtime_kernel_is_compiled(&self, runtime_name: &str) -> bool {
        self.resolve_runtime_kernel(runtime_name)
            .map(|kc| kc.compile.is_some())
            .unwrap_or(false)
    }

    /// Get merged configuration for any section type with target-specific overrides.
    ///
    /// This function implements the hierarchical merging pattern:
    /// - Base section: `[section_name]`
    /// - Target-specific: `[section_name.<target>]`
    /// - For named sections: `[section_type.name]` + `[section_type.name.<target>]`
    ///
    /// # Arguments
    /// * `section_path` - The base section path (e.g., "sdk", "runtimes.prod", "extensions.avocado-dev")
    /// * `target` - The target architecture
    /// * `config_path` - Path to the configuration file for raw TOML access
    ///
    /// # Returns
    /// Merged value with target-specific overrides applied
    #[allow(dead_code)] // Future API for command integration
    pub fn get_merged_section(
        &self,
        section_path: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Option<serde_yaml::Value>> {
        self.get_merged_section_with_board(section_path, target, config_path, None)
    }

    /// Like [`Self::get_merged_section`], but threads a CLI `--target-board`
    /// override into the interpolation so a section value referencing
    /// `{{ avocado.target.board }}` resolves to the flag's board.
    pub fn get_merged_section_with_board(
        &self,
        section_path: &str,
        target: &str,
        config_path: &str,
        cli_target_board: Option<&str>,
    ) -> Result<Option<serde_yaml::Value>> {
        // Read the raw config to access target-specific sections
        let content = fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;

        let mut parsed = Self::parse_config_value(config_path, &content)?;

        // Apply interpolation to the parsed config
        crate::utils::interpolation::interpolate_config(
            &mut parsed,
            Some(target),
            cli_target_board,
        )
        .with_context(|| "Failed to interpolate configuration values")?;

        let mut base_section = match self.get_nested_section(&parsed, section_path) {
            Some(v) => v.clone(),
            None => return Ok(None),
        };

        // This path re-reads the file directly rather than going through
        // `load_composed`, so it has to resolve `version: { file, key }` itself.
        // `ext package` reaches a *local* extension this way — miss it and an
        // in-source extension packages with an unresolved mapping.
        // Only a direct `extensions.<name>` block is an extension; a deeper path
        // would otherwise be read as an extension named `<name>.<sub>`.
        if let Some(ext_name) = section_path
            .strip_prefix("extensions.")
            .filter(|name| !name.contains('.'))
        {
            let root = config_file_dir(Path::new(config_path));
            let reader = ExtSourceReader::dir(root, DirOrigin::LocalConfig);
            crate::utils::ext_version_source::resolve_in_ext_value(
                &mut base_section,
                ext_name,
                &reader,
            )?;
        }

        // Apply target-merge and strip override sub-keys. kernel-merge is a
        // no-op here — get_merged_section runs without a resolved kernel
        // version. Install paths that need kernel-conditional packages call
        // resolve_overrides_in_value directly with Some(kver) after the
        // kernel resolver has run.
        let merged = self.resolve_overrides_in_value(base_section, target, None, section_path);
        if merged.as_mapping().is_some_and(|m| m.is_empty()) {
            Ok(None)
        } else {
            Ok(Some(merged))
        }
    }

    /// Parse a config file content into a YAML value
    fn parse_config_value(path: &str, content: &str) -> Result<serde_yaml::Value> {
        serde_yaml::from_str(content)
            .with_context(|| format!("Failed to parse config file: {path}"))
    }

    /// Parse config content and apply interpolation with the given target.
    ///
    /// This is used when we need to read raw config values with interpolation applied,
    /// particularly for extension SDK dependencies that may contain templates like
    /// `{{ avocado.target }}` in their keys.
    fn parse_config_value_with_interpolation(
        path: &str,
        content: &str,
        target: Option<&str>,
    ) -> Result<serde_yaml::Value> {
        let mut parsed = Self::parse_config_value(path, content)?;

        // Apply interpolation with the target
        crate::utils::interpolation::interpolate_config(&mut parsed, target, None)
            .with_context(|| "Failed to interpolate configuration values")?;

        Ok(parsed)
    }

    /// Load a composed configuration that merges the main config with external extension configs.
    ///
    /// This method:
    /// 1. Loads the main config (raw, without interpolation)
    /// 2. Discovers installed remote extensions in avocado-extensions/ and merges their configs
    /// 3. Discovers all external config references in runtime and ext dependencies
    /// 4. Loads each external config (raw)
    /// 5. Merges external `extensions.*`, `sdk.packages`, and `sdk.compile` sections
    /// 6. Applies interpolation to the composed model
    ///
    /// The `distro`, `default_target`, and `supported_targets` sections come from the main config only,
    /// allowing external configs to reference `{{ config.distro.version }}` and resolve to main config values.
    pub fn load_composed<P: AsRef<Path>>(
        config_path: P,
        target: Option<&str>,
    ) -> Result<ComposedConfig> {
        Self::load_composed_with_board(config_path, target, None)
    }

    /// Like [`Self::load_composed`], but also accepts a CLI `--target-board`
    /// override that takes precedence over env/config when resolving
    /// `{{ avocado.target.board }}` during interpolation.
    pub fn load_composed_with_board<P: AsRef<Path>>(
        config_path: P,
        target: Option<&str>,
        cli_target_board: Option<&str>,
    ) -> Result<ComposedConfig> {
        let path = config_path.as_ref();
        let config_path_str = path.to_string_lossy().to_string();

        // Track which config file each extension comes from
        let mut extension_sources: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        // Load main config content. Interpolation runs immediately so every
        // downstream consumer (extension discovery, source parsing, external
        // config refs) operates on a fully-resolved tree. A second pass is
        // applied below after merging external configs so any templates those
        // configs introduce are also resolved.
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        crate::utils::config_lint::warn_ignored_keys_once(path, &content);
        let mut main_config =
            Self::parse_config_value_with_interpolation(&config_path_str, &content, target)?;

        // Resolve `source: { type: path, path: ... }` on rootfs / initramfs /
        // kernel — pulls each fragment's section in over the path-source
        // declaration before any downstream merger or the typed
        // deserializer sees it.
        Self::merge_path_based_image_sections(&mut main_config, path)?;

        // Readers rooted at each extension's source tree, used to resolve a
        // `version: { file, key }` provider once everything is merged.
        let mut ext_readers: HashMap<String, ExtSourceReader> = HashMap::new();
        let main_config_dir = config_file_dir(path).to_path_buf();

        // Record extensions from the main config
        if let Some(ext_section) = main_config.get("extensions").and_then(|e| e.as_mapping()) {
            for (ext_key, _) in ext_section {
                if let Some(ext_name) = ext_key.as_str() {
                    extension_sources.insert(ext_name.to_string(), config_path_str.clone());
                    // An extension defined in place is rooted alongside the
                    // config that defines it. A remote source overwrites this
                    // below with a reader for the fetched tree.
                    ext_readers.insert(
                        ext_name.to_string(),
                        ExtSourceReader::dir(main_config_dir.clone(), DirOrigin::LocalConfig),
                    );
                }
            }
        }

        // Discover and merge installed remote extension configs
        // Remote extensions are those with a 'source' field that have been fetched
        // to $AVOCADO_PREFIX/includes/<ext_name>/
        let remote = Self::merge_installed_remote_extensions(&mut main_config, path, target)?;
        extension_sources.extend(remote.extension_sources);
        ext_readers.extend(remote.ext_readers);

        // Discover all external config references
        let external_refs = Self::discover_external_config_refs(&main_config);

        // Load and merge each external config
        for (ext_name, external_config_path) in &external_refs {
            // Resolve the external config path relative to the main config's directory
            let main_config_dir = config_file_dir(path);
            let resolved_path = main_config_dir.join(external_config_path);

            if !resolved_path.exists() {
                // Skip non-existent external configs with a warning (they may be optional)
                continue;
            }

            // Load external config (raw)
            let external_content = fs::read_to_string(&resolved_path).with_context(|| {
                format!(
                    "Failed to read external config: {}",
                    resolved_path.display()
                )
            })?;
            let external_config = Self::parse_config_value(
                resolved_path.to_str().unwrap_or(external_config_path),
                &external_content,
            )?;

            // For external configs (deprecated `config: path` syntax), use permissive include patterns
            // to maintain backward compatibility - merge all sections
            let legacy_include_patterns = vec![
                "provision_profiles.*".to_string(),
                "sdk.packages.*".to_string(),
                "sdk.compile.*".to_string(),
            ];
            let auto_include_compile =
                Self::find_compile_dependencies_in_ext(&external_config, ext_name);

            // Merge external config into main config
            let mut external_config = external_config;
            Self::resolve_extension_profile_names(
                &mut external_config,
                &main_config,
                ext_name,
                target,
            );
            Self::merge_external_config(
                &mut main_config,
                &external_config,
                ext_name,
                &legacy_include_patterns,
                &auto_include_compile,
            );

            // Record this extension's source (the external config path)
            let resolved_path_str = resolved_path.to_string_lossy().to_string();
            extension_sources.insert(ext_name.clone(), resolved_path_str.clone());

            // An extension pulled in by a legacy `config: <path>` ref is rooted
            // beside that file, not beside the main config.
            let external_dir = resolved_path
                .parent()
                .unwrap_or(Path::new("."))
                .to_path_buf();
            ext_readers.insert(
                ext_name.clone(),
                ExtSourceReader::dir(external_dir.clone(), DirOrigin::LocalConfig),
            );

            // Also record any extensions defined within this external config
            if let Some(nested_ext_section) = external_config
                .get("extensions")
                .and_then(|e| e.as_mapping())
            {
                for (nested_ext_key, nested_ext_value) in nested_ext_section {
                    if let Some(nested_ext_name) = nested_ext_key.as_str() {
                        // A sibling that carries its own `source:` is a stub
                        // pointing at ANOTHER remote — this file does not
                        // define it. Recording it here would mark it as
                        // fetched (`extension_sources` under a non-main path
                        // is the graph's fetched-proof), so its dependency
                        // subtree would silently resolve as empty even though
                        // its real config was never read. Its entry is written
                        // when its own config is discovered and merged.
                        if nested_ext_value.get("source").is_some() {
                            continue;
                        }
                        extension_sources
                            .insert(nested_ext_name.to_string(), resolved_path_str.clone());
                        ext_readers.insert(
                            nested_ext_name.to_string(),
                            ExtSourceReader::dir(external_dir.clone(), DirOrigin::LocalConfig),
                        );
                    }
                }
            }
        }

        // Resolve `version: { file, key }` providers before the final
        // interpolation pass, so every downstream consumer sees `version` as a
        // plain string exactly as if it had been written literally.
        let readers: HashMap<String, Box<dyn ExtFileReader>> = ext_readers
            .iter()
            .map(|(name, reader)| {
                (
                    name.clone(),
                    Box::new(reader.clone()) as Box<dyn ExtFileReader>,
                )
            })
            .collect();
        let ext_version_sources =
            crate::utils::ext_version_source::resolve_in_config(&mut main_config, &readers)?;

        // Apply interpolation to the composed model
        crate::utils::interpolation::interpolate_config(&mut main_config, target, cli_target_board)
            .with_context(|| "Failed to interpolate composed configuration")?;

        Self::validate_source_date_epoch(&main_config)?;

        let unsupported = set_aside_unknown_rubicon(&mut main_config);
        // Deserialize the merged config into the Config struct
        let mut config: Config = serde_yaml::from_value(main_config.clone())
            .with_context(|| "Failed to deserialize composed configuration")?;
        if !unsupported.is_empty() {
            config
                .rubicon
                .get_or_insert_with(Default::default)
                .unsupported = unsupported;
        }
        config.locked_releasever = config.read_locked_releasever(path, target);

        config.validate_cli_requirement()?;
        // `avocado build` and `avocado install` load exclusively through this
        // path, and BuildCommand threads its composed config into every
        // RuntimeBuildCommand, so the per-runtime Config::load never runs.
        // Without this, an empty `targets:` reached the build: the scope
        // filtered the runtime out of the package union, the encrypt guard
        // could not trip because no in-scope target had opted in, and /var came
        // up plaintext from config asking for encryption.
        config.validate_runtime_refs()?;
        config.validate_rubicon()?;
        config.validate_sdk_container()?;

        // Promote config-file repo TLS settings (distro.repo.ca / tls_verify) to the process
        // env so the container env-builders pick them up the same as the env-var form.
        config.promote_repo_tls_env();
        Ok(ComposedConfig {
            config,
            merged_value: main_config,
            config_path: config_path_str,
            extension_sources,
            ext_version_sources,
        })
    }

    /// Merge installed remote extension configs into the main config
    ///
    /// Resolve `source: { type: path, path: <relative-dir> }` declarations
    /// on top-level `rootfs:` / `initramfs:` / `kernel:` sections.
    ///
    /// Mirrors the path-source pattern extensions use, but scoped to these
    /// three single-entry sections — no multi-source resolution, no path
    /// mounts, no chained sources. When a section declares a path source,
    /// the section is replaced wholesale with the same-named section from
    /// the fragment's avocado.yaml at `<config_dir>/<path>/avocado.yaml`
    /// (falling back to `.yml`).
    ///
    /// The fragment is expected to itself wrap the section under the same
    /// top-level key, so an `os-kabs/avocado-os-rootfs/avocado.yaml` looks
    /// like:
    ///
    /// ```yaml
    /// rootfs:
    ///   image: { type: kab, args: '...' }
    ///   packages: { ... }
    ///   filesystem: erofs-lz4
    /// ```
    ///
    /// Runs BEFORE deserialization so the typed structs never see the
    /// `source:` block (which isn't in their schema).
    pub(crate) fn merge_path_based_image_sections(
        main_config: &mut serde_yaml::Value,
        config_path: &Path,
    ) -> Result<()> {
        let config_dir = config_file_dir(config_path).to_path_buf();

        // Resolve path sources relative to `src_dir` when set (falling back to
        // the config file's directory), so rootfs/initramfs/kernel `source.path`
        // use the SAME base as extension `source: { type: path }` sources (see
        // ext_fetch::ExtensionPathState). Without this they resolve against the
        // config dir, which breaks configs that live in a subdirectory whose
        // `src_dir` points at a parent (e.g. one runtime per directory).
        let base_dir = match main_config.get("src_dir").and_then(|v| v.as_str()) {
            Some(s) => {
                let p = Path::new(s);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    let joined = config_dir.join(p);
                    joined.canonicalize().unwrap_or(joined)
                }
            }
            None => config_dir,
        };

        for key in ["rootfs", "initramfs", "kernel"] {
            // Read the source.path declaration; skip the section entirely
            // when no `source: { type: path, ... }` is present.
            let path_str: String = match main_config.get(key) {
                Some(serde_yaml::Value::Mapping(m)) => {
                    let source = m.get(serde_yaml::Value::String("source".to_string()));
                    let Some(serde_yaml::Value::Mapping(s)) = source else {
                        continue;
                    };
                    let ty = s
                        .get(serde_yaml::Value::String("type".to_string()))
                        .and_then(|v| v.as_str());
                    if ty != Some("path") {
                        continue;
                    }
                    match s
                        .get(serde_yaml::Value::String("path".to_string()))
                        .and_then(|v| v.as_str())
                    {
                        Some(p) => p.to_string(),
                        None => {
                            anyhow::bail!(
                                "{key}.source.type is 'path' but {key}.source.path is missing"
                            );
                        }
                    }
                }
                _ => continue,
            };

            // Resolve the fragment file (.yaml preferred, .yml fallback).
            let fragment_dir = base_dir.join(&path_str);
            let fragment_yaml = fragment_dir.join("avocado.yaml");
            let fragment_yml = fragment_dir.join("avocado.yml");
            let fragment_path = if fragment_yaml.is_file() {
                fragment_yaml
            } else if fragment_yml.is_file() {
                fragment_yml
            } else {
                anyhow::bail!(
                    "{key}.source.path '{path_str}' resolves to '{}' but neither \
                     avocado.yaml nor avocado.yml exists there",
                    fragment_dir.display(),
                );
            };

            let content = fs::read_to_string(&fragment_path).with_context(|| {
                format!(
                    "Failed to read {} fragment at {}",
                    key,
                    fragment_path.display()
                )
            })?;
            let fragment: serde_yaml::Value =
                serde_yaml::from_str(&content).with_context(|| {
                    format!(
                        "Failed to parse {} fragment as YAML",
                        fragment_path.display()
                    )
                })?;

            let Some(fragment_section) = fragment.get(key) else {
                anyhow::bail!(
                    "{key} fragment at {} has no top-level '{key}:' block",
                    fragment_path.display(),
                );
            };

            // Disallow chained sources for now — keeps semantics easy to
            // reason about. A fragment that itself sets source:{type:path}
            // would silently get its own section replaced, which is
            // surprising. Surface it instead.
            let chained = fragment_section
                .get("source")
                .and_then(|v| v.get("type"))
                .and_then(|v| v.as_str())
                == Some("path");
            if chained {
                anyhow::bail!(
                    "{key} fragment at {} declares its own `source: {{ type: path }}` — \
                     chained path sources are not supported",
                    fragment_path.display(),
                );
            }

            let resolved = fragment_section.clone();
            let root = main_config
                .as_mapping_mut()
                .expect("main config root must be a mapping");
            root.insert(serde_yaml::Value::String(key.to_string()), resolved);
        }

        Ok(())
    }

    /// For each extension with a `source` field that has been installed to
    /// `$AVOCADO_PREFIX/includes/<ext_name>/`, load and merge its avocado.yaml
    ///
    /// Returns the source config path for each extension, plus the reader that
    /// found it — the reader is kept so a `version: { file, key }` provider can
    /// later read the version file out of the very same tree.
    fn merge_installed_remote_extensions(
        main_config: &mut serde_yaml::Value,
        config_path: &Path,
        target: Option<&str>,
    ) -> Result<RemoteExtensionMerge> {
        let mut extension_sources: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut ext_readers: std::collections::HashMap<String, ExtSourceReader> =
            std::collections::HashMap::new();

        // Get the src_dir and target to find the extensions directory
        // First deserialize just to get src_dir and default_target
        let temp_config: Config =
            serde_yaml::from_value(main_config.clone()).unwrap_or_else(|_| Config {
                cli_requirement: None,
                source_date_epoch: None,
                default_target: None,
                default_target_board: None,
                supported_targets: None,
                src_dir: None,
                distro: None,
                repos: None,
                runtimes: None,
                default_runtime: None,
                sdk: None,
                rootfs: None,
                initramfs: None,
                provision_profiles: None,
                signing_keys: None,
                connect: None,
                rubicon: None,
                kernel: None,
                permissions: None,
                locked_releasever: None,
            });

        // Resolve target: CLI arg > env var > config default
        let resolved_target = target
            .map(|s| s.to_string())
            .or_else(|| std::env::var("AVOCADO_TARGET").ok())
            .or_else(|| temp_config.default_target.clone());

        // If we don't have a target, we can't determine the extensions path
        let resolved_target = match resolved_target {
            Some(t) => t,
            None => {
                // No target available - can't locate extensions, skip merging
                return Ok(RemoteExtensionMerge::default());
            }
        };

        // Discover remote extensions from the main config. The caller must have
        // already interpolated `main_config` so extension names and source fields
        // (url, ref, sparse_checkout, ...) are fully resolved.
        let remote_extensions = Self::discover_remote_extensions_from_value(main_config)?;

        if remote_extensions.is_empty() {
            return Ok(RemoteExtensionMerge::default());
        }

        // `src_dir` is the base for `path:` sources. The volume state is keyed
        // on the working directory, not on `src_dir`.
        let config_path_str = config_path.to_string_lossy();
        let src_dir = temp_config
            .get_resolved_src_dir::<&str>(config_path_str.as_ref())
            .unwrap_or_else(|| config_file_dir(config_path).to_path_buf());

        // Try to load volume state for container-based config reading
        let volume_state = crate::utils::volume::VolumeState::load_from_current_dir()
            .ok()
            .flatten();

        // Check for verbose/debug mode via environment variable
        let verbose =
            std::env::var("AVOCADO_DEBUG").is_ok() || std::env::var("AVOCADO_VERBOSE").is_ok();

        if verbose {
            eprintln!(
                "[DEBUG] merge_installed_remote_extensions: found {} remote extensions: {:?}",
                remote_extensions.len(),
                remote_extensions.iter().map(|(n, _)| n).collect::<Vec<_>>()
            );
        }

        // For each remote extension, locate its source tree and read its config.
        // `ExtSourceReader` owns the strategy ladder (host source path, in-container
        // includes dir, SDK volume, dev fallback); the reader it hands back is kept
        // so a `version: { file, key }` provider can read the version file out of
        // that same tree later, by that same route.
        // Worklist rather than a fixed list. The depsolver can install
        // extensions the consumer never declared — `app-a` requiring
        // `avocado-ext(weston-base)` lands weston-base in `includes/` on its
        // own — and those arrive with no declaration anywhere in the config.
        // Discovery driven purely by declarations would leave them physically
        // present but invisible, so every `depends_on` seen while merging is
        // queued and read with the same machinery.
        //
        // Scoped to the dependency closure, not everything in `includes/`: a
        // stale extension left on disk after being removed from the config
        // must not resurrect itself.
        let mut queue: std::collections::VecDeque<(String, ExtensionSource)> =
            remote_extensions.into_iter().collect();
        let mut queued: std::collections::HashSet<String> =
            queue.iter().map(|(n, _)| n.clone()).collect();

        while let Some((ext_name, source)) = queue.pop_front() {
            // The SDK image to read the extension's config with. Skipped when it
            // still carries `{{ ... }}`: this runs mid-composition, so the value
            // may not be interpolated yet, and a literal template is not a
            // runnable image. The reader falls back in that case.
            let sdk_image = temp_config
                .get_sdk_image()
                .map(String::as_str)
                .filter(|img| !img.contains("{{"));
            let Some(discovered) = ExtSourceReader::discover(
                &ext_name,
                &source,
                &src_dir,
                &resolved_target,
                volume_state.as_ref(),
                sdk_image,
                verbose,
            ) else {
                // Not fetched yet (or unreadable). Skip it — the missing
                // definition surfaces later with a better diagnostic.
                continue;
            };
            let config_name = discovered.config_name;
            let ext_content = discovered.config_content;
            let reader = discovered.reader;

            // Use a .yaml extension so parse_config_value knows to parse as YAML
            let ext_config_path = format!("{ext_name}/avocado.yaml");
            let ext_config = match Self::parse_config_value(&ext_config_path, &ext_content) {
                Ok(cfg) => {
                    if verbose {
                        eprintln!("[DEBUG] Successfully parsed config for '{ext_name}'");
                        // Show what extensions are defined in this remote config
                        if let Some(ext_section) =
                            cfg.get("extensions").and_then(|e| e.as_mapping())
                        {
                            let ext_names: Vec<_> =
                                ext_section.keys().filter_map(|k| k.as_str()).collect();
                            eprintln!("[DEBUG]   Remote config defines extensions: {ext_names:?}");
                            // Show the extension section that matches our name
                            if let Some(our_ext) =
                                ext_section.get(serde_yaml::Value::String(ext_name.clone()))
                            {
                                eprintln!(
                                    "[DEBUG]   Extension '{}' in remote config:\n{}",
                                    ext_name,
                                    serde_yaml::to_string(our_ext).unwrap_or_default()
                                );
                            } else {
                                eprintln!(
                                    "[DEBUG]   Extension '{ext_name}' NOT found in remote config's ext section"
                                );
                            }
                        } else {
                            eprintln!("[DEBUG]   Remote config has no 'ext' section");
                        }
                    }
                    cfg
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "Failed to parse config for remote extension '{ext_name}': {e}\n\
                         Check the extension's avocado.yaml for syntax errors."
                    ));
                }
            };

            // Queue this extension's own `depends_on` targets. They may live in
            // a different repo entirely, so they will not be found among its
            // siblings — but if the depsolver installed them they are sitting
            // in `includes/` and the next iteration reads them from there.
            // A dependency that is not installed simply fails its read and is
            // skipped; the resolver then reports it by name with the chain.
            // Template-aware: a remote extension may key its own section with
            // a template (`avocado-bsp-{{ avocado.target }}`) while `ext_name`
            // is already interpolated. An exact-key lookup silently misses
            // those, and their `depends_on` targets would never be queued —
            // which is precisely the BSP-shaped case.
            if let Some(this_ext) = ext_config
                .get("extensions")
                .and_then(|e| e.as_mapping())
                .and_then(|m| Self::find_matching_ext_key(m, &ext_name).and_then(|k| m.get(&k)))
            {
                for dep_name in crate::utils::ext_deps::dependency_names(this_ext) {
                    // Interpolate before checking or queuing: this loop runs on
                    // configs parsed BEFORE the final interpolation pass, so a
                    // dependency declared as `avocado-bsp-{{ avocado.target }}`
                    // arrives verbatim — and a queued template name would send
                    // ExtSourceReader hunting for a literal `{{ … }}` directory
                    // while the concrete installed BSP sat unresolved.
                    let dep_name =
                        crate::utils::interpolation::interpolate_name(&dep_name, &resolved_target);
                    if queued.contains(&dep_name) {
                        continue;
                    }
                    // Already declared by the consumer — their declaration and
                    // its own source win; nothing to discover.
                    if main_config
                        .get("extensions")
                        .and_then(|e| e.as_mapping())
                        .map(|m| Self::find_matching_ext_key(m, &dep_name).is_some())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if verbose {
                        eprintln!(
                            "[DEBUG] Queuing dependency '{dep_name}' of '{ext_name}' for discovery"
                        );
                    }
                    queued.insert(dep_name.clone());
                    // Version "*" — whatever the depsolver actually installed.
                    queue.push_back((
                        dep_name,
                        ExtensionSource::Package {
                            version: "*".to_string(),
                            package: None,
                            repo_name: None,
                            include: None,
                        },
                    ));
                }
            }

            // Record this extension's source path. The reader reports the real
            // location of the config it actually read — the host path for a
            // path-based extension (under its real name, since avocado.yml is a
            // valid alternative), the container path otherwise — so downstream
            // relative-path resolution reads the same file we did.
            let ext_config_path_str = reader.config_path(&config_name);
            extension_sources.insert(ext_name.clone(), ext_config_path_str.clone());
            ext_readers.insert(ext_name.clone(), reader.clone());

            // Also record any extensions defined within this remote extension's config
            if let Some(nested_ext_section) =
                ext_config.get("extensions").and_then(|e| e.as_mapping())
            {
                for (nested_ext_key, nested_ext_value) in nested_ext_section {
                    if let Some(nested_ext_name) = nested_ext_key.as_str() {
                        // A sibling that carries its own `source:` is a stub
                        // pointing at ANOTHER remote — this file does not
                        // define it. Recording it here would mark it as
                        // fetched (`extension_sources` under a non-main path
                        // is the graph's fetched-proof), so its dependency
                        // subtree would silently resolve as empty even though
                        // its real config was never read. Its entry is written
                        // when its own config is discovered and merged.
                        if nested_ext_value.get("source").is_some() {
                            continue;
                        }
                        extension_sources
                            .insert(nested_ext_name.to_string(), ext_config_path_str.clone());
                        // A nested extension ships inside the same tree, so it
                        // resolves its version file through the same reader.
                        ext_readers.insert(nested_ext_name.to_string(), reader.clone());
                    }
                }
            }

            let include_patterns = source.include_patterns();
            let include_patterns = include_patterns.as_slice();

            // Find compile dependencies to auto-include from the extension's own section
            let auto_include_compile =
                Self::find_compile_dependencies_in_ext(&ext_config, &ext_name);

            if verbose {
                eprintln!(
                    "[DEBUG] Merging '{ext_name}' with include_patterns: {include_patterns:?}, auto_include_compile: {auto_include_compile:?}"
                );
            }

            // Merge the remote extension config with include patterns
            let mut ext_config = ext_config;
            Self::resolve_extension_profile_names(
                &mut ext_config,
                main_config,
                &ext_name,
                Some(&resolved_target),
            );
            Self::merge_external_config(
                main_config,
                &ext_config,
                &ext_name,
                include_patterns,
                &auto_include_compile,
            );

            if verbose {
                // Show what the main config's ext section looks like after merge
                if let Some(main_ext) = main_config.get("extensions").and_then(|e| e.get(&ext_name))
                {
                    eprintln!(
                        "[DEBUG] After merge, main config ext.{}:\n{}",
                        ext_name,
                        serde_yaml::to_string(main_ext).unwrap_or_default()
                    );
                }
            }
        }

        Ok(RemoteExtensionMerge {
            extension_sources,
            ext_readers,
        })
    }

    /// Discover all external config references in runtime and ext dependencies.
    ///
    /// Scans these locations:
    /// - `runtime.<name>.dependencies.<dep>.config`
    /// - `runtime.<name>.<target>.dependencies.<dep>.config`
    /// - `ext.<name>.dependencies.<dep>.config`
    ///
    /// Returns a list of (extension_name, config_path) tuples.
    pub(crate) fn discover_external_config_refs(
        config: &serde_yaml::Value,
    ) -> Vec<(String, String)> {
        let mut refs = Vec::new();
        let mut visited = std::collections::HashSet::new();

        // Scan runtime dependencies
        if let Some(runtime_section) = config.get("runtimes").and_then(|r| r.as_mapping()) {
            for (_runtime_name, runtime_config) in runtime_section {
                Self::collect_external_refs_from_dependencies(
                    runtime_config,
                    &mut refs,
                    &mut visited,
                );

                // Also check target-specific sections within runtime
                if let Some(runtime_table) = runtime_config.as_mapping() {
                    for (key, value) in runtime_table {
                        // Skip known non-target keys
                        if let Some(key_str) = key.as_str() {
                            if ![
                                "packages",
                                "target",
                                "stone_include_paths",
                                "stone_manifest",
                                "signing",
                                "var_files",
                                "var",
                                "container_dev",
                            ]
                            .contains(&key_str)
                            {
                                // This might be a target-specific section
                                Self::collect_external_refs_from_dependencies(
                                    value,
                                    &mut refs,
                                    &mut visited,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Scan ext dependencies
        if let Some(ext_section) = config.get("extensions").and_then(|e| e.as_mapping()) {
            for (_ext_name, ext_config) in ext_section {
                Self::collect_external_refs_from_dependencies(ext_config, &mut refs, &mut visited);

                // Also check target-specific sections within ext
                if let Some(ext_table) = ext_config.as_mapping() {
                    for (key, value) in ext_table {
                        // Skip known non-target keys
                        if let Some(key_str) = key.as_str() {
                            if ![
                                "version",
                                "release",
                                "summary",
                                "description",
                                "license",
                                "url",
                                "vendor",
                                "types",
                                "packages",
                                "sdk",
                                "enable_services",
                                "on_merge",
                                "on_unmerge",
                                "sysusers",
                                "kernel_modules",
                                "reload_service_manager",
                                "ld_so_conf_d",
                                "confext",
                                "sysext",
                                "overlay",
                                "var_files",
                                "docker_images",
                                "subvolumes",
                            ]
                            .contains(&key_str)
                            {
                                // This might be a target-specific section
                                Self::collect_external_refs_from_dependencies(
                                    value,
                                    &mut refs,
                                    &mut visited,
                                );
                            }
                        }
                    }
                }
            }
        }

        refs
    }

    /// Collect external config references from a dependencies section.
    fn collect_external_refs_from_dependencies(
        section: &serde_yaml::Value,
        refs: &mut Vec<(String, String)>,
        visited: &mut std::collections::HashSet<String>,
    ) {
        let dependencies = section.get("packages").and_then(|d| d.as_mapping());

        if let Some(deps_map) = dependencies {
            for (_dep_name, dep_spec) in deps_map {
                if let Some(spec_map) = dep_spec.as_mapping() {
                    // Check for external extension reference
                    if let (Some(ext_name), Some(config_path)) = (
                        spec_map.get("extensions").and_then(|v| v.as_str()),
                        spec_map.get("config").and_then(|v| v.as_str()),
                    ) {
                        let key = format!("{ext_name}:{config_path}");
                        if !visited.contains(&key) {
                            visited.insert(key);
                            refs.push((ext_name.to_string(), config_path.to_string()));
                        }
                    }
                }
            }
        }
    }

    /// Pull in extension declarations that the just-merged extension
    /// `depends_on`, when they are defined alongside it in the same external
    /// config.
    ///
    /// A remote extension's `avocado.yaml` normally declares both itself and
    /// the platform bases it binds to:
    ///
    /// ```yaml
    /// extensions:
    ///   app-a:
    ///     depends_on: [weston-base]
    ///   weston-base:
    ///     source: { type: package, version: "1.2.0" }
    /// ```
    ///
    /// [`Self::merge_external_config`] otherwise merges *only*
    /// `extensions.app-a`, so `weston-base` would never appear in the composed
    /// config — never be discovered as a remote extension, never be fetched,
    /// and the dependency would be unresolvable no matter how many times
    /// `avocado ext fetch` runs.
    ///
    /// Scoped deliberately to the `depends_on` closure rather than every
    /// sibling: a remote repo may define a whole catalog of extensions, and
    /// dumping all of them into the consumer's namespace would be a surprising
    /// side effect of depending on one. Consumer declarations always win — an
    /// extension already present in the main config is left untouched, so the
    /// author keeps the final say on version and source.
    fn merge_external_dependency_declarations(
        main_ext_map: &mut serde_yaml::Mapping,
        external_ext: &serde_yaml::Mapping,
        root_ext_value: &serde_yaml::Value,
    ) {
        let mut queue: Vec<String> = crate::utils::ext_deps::dependency_names(root_ext_value);
        let mut visited: std::collections::HashSet<String> = queue.iter().cloned().collect();

        while let Some(dep_name) = queue.pop() {
            // The dependency name and the sibling key come from the same file,
            // so any `{{ … }}` templating is textually identical on both sides
            // and a direct key match is sufficient — no interpolation needed.
            let dep_key = serde_yaml::Value::String(dep_name.clone());
            let Some(dep_value) = external_ext.get(&dep_key) else {
                continue;
            };

            // Already declared by the consumer (possibly under a template
            // key) — their declaration wins, and its own dependencies will be
            // resolved from wherever they declared it.
            if Self::find_matching_ext_key(main_ext_map, &dep_name).is_some() {
                continue;
            }

            for next in crate::utils::ext_deps::dependency_names(dep_value) {
                if visited.insert(next.clone()) {
                    queue.push(next);
                }
            }

            main_ext_map.insert(dep_key, dep_value.clone());
        }
    }

    /// Resolve the templates in an extension's run and provision profile
    /// names (`enter-{{ avocado.target }}`, `flash-{{ avocado.target }}`) as
    /// the composed config's interpolation will, before they merge: matched
    /// as written, the project's `enter-jetson` and the extension's template
    /// both went in, and the final interpolation let the extension's replace
    /// the project's.
    ///
    /// Names resolve against the project with the extension's own section
    /// merged in (project wins), so `boot-{{ config.extensions.bsp.version }}`
    /// sees a version the BSP supplies. A name still unresolvable here (a
    /// value only composition provides) stays raw for the final pass.
    fn resolve_extension_profile_names(
        ext_config: &mut serde_yaml::Value,
        main_config: &serde_yaml::Value,
        ext_name: &str,
        target: Option<&str>,
    ) {
        use crate::utils::interpolation::{preprocess_text, AvocadoContext};
        // The name maps: `rubicon.run`, and the provision section under
        // either of its keys.
        fn maps(c: &mut serde_yaml::Value) -> Vec<&mut serde_yaml::Mapping> {
            let Some(c) = c.as_mapping_mut() else {
                return vec![];
            };
            c.iter_mut()
                .filter_map(|(k, v)| match k.as_str() {
                    Some("rubicon") => v.get_mut("run").and_then(|r| r.as_mapping_mut()),
                    Some(k) if PROVISION_KEYS.contains(&k) => v.as_mapping_mut(),
                    _ => None,
                })
                .collect()
        }
        if maps(ext_config).is_empty() {
            return;
        }
        let mut tree = main_config.clone();
        Self::merge_external_config(&mut tree, ext_config, ext_name, &[], &[]);
        let context = AvocadoContext::from_main_config(&tree, target, None);
        for map in maps(ext_config) {
            *map = std::mem::take(map)
                .into_iter()
                .map(|(name, body)| {
                    let name = match name.as_str() {
                        Some(n) => preprocess_text(n, &tree, &context)
                            .map(Into::into)
                            .unwrap_or(name),
                        None => name,
                    };
                    (name, body)
                })
                .collect();
        }
    }

    /// Merge an external config into the main config.
    ///
    /// Always merges:
    /// - `ext.<ext_name>` section (the extension's own section)
    ///
    /// Conditionally merges (based on include_patterns):
    /// - `provision.<profile>` sections (if pattern matches)
    /// - `sdk.packages.<dep>` (if pattern matches)
    /// - `sdk.compile.<section>` (if pattern matches)
    ///
    /// Does NOT merge (main config only):
    /// - `distro`
    /// - `default_target`
    /// - `supported_targets`
    /// - `sdk.image`, `sdk.container_args`, etc. (base SDK settings)
    ///
    /// # Arguments
    /// * `main_config` - The main config to merge into
    /// * `external_config` - The external config to merge from
    /// * `ext_name` - The name of the extension (its `ext.<name>` is always merged)
    /// * `include_patterns` - Patterns for additional sections to include (e.g., "provision_profiles.*")
    /// * `auto_include_compile` - List of sdk.compile section names to auto-include (from compile deps)
    fn merge_external_config(
        main_config: &mut serde_yaml::Value,
        external_config: &serde_yaml::Value,
        ext_name: &str,
        include_patterns: &[String],
        auto_include_compile: &[String],
    ) {
        // Always merge the extension's own extensions.<ext_name> section
        if let Some(external_ext) = external_config
            .get("extensions")
            .and_then(|e| e.as_mapping())
        {
            let main_ext = main_config
                .as_mapping_mut()
                .and_then(|m| {
                    if !m.contains_key(serde_yaml::Value::String("extensions".to_string())) {
                        m.insert(
                            serde_yaml::Value::String("extensions".to_string()),
                            serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
                        );
                    }
                    m.get_mut(serde_yaml::Value::String("extensions".to_string()))
                })
                .and_then(|e| e.as_mapping_mut());

            if let Some(main_ext_map) = main_ext {
                // Deep-merge the extension's own section (ext.<ext_name>)
                // This handles the case where main config has a stub with just `source:`
                // and the remote extension has the full definition with `dependencies:` etc.
                let ext_key = serde_yaml::Value::String(ext_name.to_string());

                // Try to find the extension's config in the remote extension's config.
                // We use multiple strategies:
                // 1. Exact match (e.g., "avocado-bsp-raspberrypi4")
                // 2. Base name match (e.g., "avocado-bsp" when looking for "avocado-bsp-raspberrypi4")
                // 3. Single extension in remote config (if there's only one, use it)
                let ext_value = external_ext
                    .get(&ext_key)
                    .or_else(|| {
                        // Try base name: strip common target suffixes from ext_name
                        let base_names = Self::get_base_extension_names(ext_name);
                        for base in &base_names {
                            let base_key = serde_yaml::Value::String(base.clone());
                            if let Some(val) = external_ext.get(&base_key) {
                                return Some(val);
                            }
                        }
                        None
                    })
                    .or_else(|| {
                        // If remote config has exactly one extension defined, use it
                        if external_ext.len() == 1 {
                            external_ext.values().next()
                        } else {
                            None
                        }
                    });

                if let Some(ext_value) = ext_value {
                    let ext_value = ext_value.clone();

                    // Try to find the existing key in main config that matches ext_name.
                    // This handles template keys like "avocado-bsp-{{ avocado.target }}"
                    // that interpolate to "avocado-bsp-raspberrypi4".
                    let existing_key = Self::find_matching_ext_key(main_ext_map, ext_name);

                    if let Some(existing_key) = existing_key {
                        // Found an existing key (possibly a template) - merge into it
                        if let Some(existing_ext) = main_ext_map.get_mut(&existing_key) {
                            // Deep-merge: add fields from remote that don't exist in main
                            // Main config values take precedence on conflicts
                            Self::deep_merge_ext_section(existing_ext, &ext_value);
                        }
                    } else {
                        // Extension not in main config, just add it
                        main_ext_map.insert(ext_key, ext_value.clone());
                    }

                    Self::merge_external_dependency_declarations(
                        main_ext_map,
                        external_ext,
                        &ext_value,
                    );
                }
            }
        }

        // Merge provision sections based on include patterns. `provision` is
        // the serde alias of `provision_profiles` and either may be written,
        // in the extension or the project; patterns may use either name.
        for ext_key in PROVISION_KEYS {
            let Some(external_provision) =
                external_config.get(ext_key).and_then(|p| p.as_mapping())
            else {
                continue;
            };
            for (profile_key, profile_value) in external_provision {
                let Some(profile_name) = profile_key.as_str() else {
                    continue;
                };
                let included = PROVISION_KEYS.iter().any(|k| {
                    ExtensionSource::matches_include_pattern(
                        &format!("{k}.{profile_name}"),
                        include_patterns,
                    )
                });
                if !included {
                    continue;
                }
                let main_key = Self::ensure_provision_section(main_config);
                if let Some(main_provision) = main_config
                    .get_mut(main_key)
                    .and_then(|p| p.as_mapping_mut())
                {
                    // Only add if not already present (main takes precedence)
                    if !main_provision.contains_key(profile_key) {
                        main_provision.insert(profile_key.clone(), profile_value.clone());
                    }
                }
            }
        }

        // Rubicon run profiles always merge, by name, main first: they are
        // inert until a provision profile names one, and a project replaces
        // an extension's run profile by defining the same name. The wiring
        // that goes with them merges the same way, per pin, and the
        // analyzer's buses per bus.
        for (key, external_run) in ["run", "wiring", "analyzer"].into_iter().filter_map(|k| {
            Some((
                k,
                external_config
                    .get("rubicon")
                    .and_then(|r| r.get(k))
                    .and_then(|r| r.as_mapping())?,
            ))
        }) {
            let main_map = main_config.as_mapping_mut();
            if let Some(main_map) = main_map {
                // An empty `rubicon:` (or `run:`) is null in YAML: a section
                // to merge into, not a reason to skip the extension's.
                let empty = || serde_yaml::Value::Mapping(Default::default());
                let rubicon = main_map
                    .entry(serde_yaml::Value::String("rubicon".into()))
                    .or_insert_with(empty);
                if rubicon.is_null() {
                    *rubicon = empty();
                }
                if let Some(rubicon) = rubicon.as_mapping_mut() {
                    let run = rubicon
                        .entry(serde_yaml::Value::String(key.into()))
                        .or_insert_with(empty);
                    if run.is_null() {
                        *run = empty();
                    }
                    if let Some(run) = run.as_mapping_mut() {
                        for (name, steps) in external_run {
                            if !run.contains_key(name) {
                                run.insert(name.clone(), steps.clone());
                            }
                        }
                    }
                }
            }
        }

        // Merge sdk.packages based on include patterns
        if let Some(external_sdk_deps) = external_config
            .get("sdk")
            .and_then(|s| s.get("packages"))
            .and_then(|d| d.as_mapping())
        {
            for (dep_key, dep_value) in external_sdk_deps {
                if let Some(dep_name) = dep_key.as_str() {
                    let config_path = format!("sdk.packages.{dep_name}");
                    if ExtensionSource::matches_include_pattern(&config_path, include_patterns) {
                        Self::ensure_sdk_packages_section(main_config);
                        if let Some(main_sdk_deps) = main_config
                            .get_mut("sdk")
                            .and_then(|s| s.get_mut("packages"))
                            .and_then(|d| d.as_mapping_mut())
                        {
                            // Only add if not already present (main takes precedence)
                            if !main_sdk_deps.contains_key(dep_key) {
                                main_sdk_deps.insert(dep_key.clone(), dep_value.clone());
                            }
                        }
                    }
                }
            }
        }

        // Merge sdk.compile based on include patterns OR auto_include_compile list
        if let Some(external_sdk_compile) = external_config
            .get("sdk")
            .and_then(|s| s.get("compile"))
            .and_then(|c| c.as_mapping())
        {
            for (compile_key, compile_value) in external_sdk_compile {
                if let Some(compile_name) = compile_key.as_str() {
                    let config_path = format!("sdk.compile.{compile_name}");
                    let should_include =
                        ExtensionSource::matches_include_pattern(&config_path, include_patterns)
                            || auto_include_compile.contains(&compile_name.to_string());

                    if should_include {
                        Self::ensure_sdk_compile_section(main_config);
                        if let Some(main_sdk_compile) = main_config
                            .get_mut("sdk")
                            .and_then(|s| s.get_mut("compile"))
                            .and_then(|c| c.as_mapping_mut())
                        {
                            // Only add if not already present (main takes precedence)
                            if !main_sdk_compile.contains_key(compile_key) {
                                main_sdk_compile.insert(compile_key.clone(), compile_value.clone());
                            }
                        }
                    }
                }
            }
        }

        // Merge rootfs section based on include patterns
        if let Some(external_rootfs) = external_config.get("rootfs") {
            if ExtensionSource::matches_include_pattern("rootfs", include_patterns) {
                let main_map = main_config.as_mapping_mut().unwrap();
                let rootfs_key = serde_yaml::Value::String("rootfs".to_string());
                if !main_map.contains_key(&rootfs_key) {
                    // Main config has no rootfs section — use the external one
                    main_map.insert(rootfs_key, external_rootfs.clone());
                } else if let (Some(main_rootfs), Some(ext_rootfs_map)) = (
                    main_map
                        .get_mut(&rootfs_key)
                        .and_then(|v| v.as_mapping_mut()),
                    external_rootfs.as_mapping(),
                ) {
                    // Deep merge: add fields from external that don't exist in main
                    for (k, v) in ext_rootfs_map {
                        if !main_rootfs.contains_key(k) {
                            main_rootfs.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }

        // Merge initramfs section based on include patterns
        if let Some(external_initramfs) = external_config.get("initramfs") {
            if ExtensionSource::matches_include_pattern("initramfs", include_patterns) {
                let main_map = main_config.as_mapping_mut().unwrap();
                let initramfs_key = serde_yaml::Value::String("initramfs".to_string());
                if !main_map.contains_key(&initramfs_key) {
                    main_map.insert(initramfs_key, external_initramfs.clone());
                } else if let (Some(main_initramfs), Some(ext_initramfs_map)) = (
                    main_map
                        .get_mut(&initramfs_key)
                        .and_then(|v| v.as_mapping_mut()),
                    external_initramfs.as_mapping(),
                ) {
                    for (k, v) in ext_initramfs_map {
                        if !main_initramfs.contains_key(k) {
                            main_initramfs.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
    }

    /// Find a matching extension key in the main config's ext section.
    ///
    /// This handles the case where the main config has template keys like
    /// "avocado-bsp-{{ avocado.target }}" that should match the interpolated
    /// name "avocado-bsp-raspberrypi4".
    ///
    /// Returns the original key (possibly a template) if found.
    fn find_matching_ext_key(
        ext_map: &serde_yaml::Mapping,
        interpolated_name: &str,
    ) -> Option<serde_yaml::Value> {
        // First try exact match
        let exact_key = serde_yaml::Value::String(interpolated_name.to_string());
        if ext_map.contains_key(&exact_key) {
            return Some(exact_key);
        }

        // Look for template keys that would match after interpolation
        // Common template patterns: {{ avocado.target }}, {{ config.* }}
        for key in ext_map.keys() {
            if let Some(key_str) = key.as_str() {
                // Check if this is a template key
                if key_str.contains("{{") && key_str.contains("}}") {
                    // Try to match by replacing common template patterns
                    // with regex-like patterns

                    // Handle {{ avocado.target }} - this is the most common case
                    // The key might be "avocado-bsp-{{ avocado.target }}"
                    // and we're looking for "avocado-bsp-raspberrypi4"
                    if key_str.contains("{{ avocado.target }}")
                        || key_str.contains("{{avocado.target}}")
                    {
                        // Extract the prefix and suffix around the template
                        let parts: Vec<&str> = if key_str.contains("{{ avocado.target }}") {
                            key_str.split("{{ avocado.target }}").collect()
                        } else {
                            key_str.split("{{avocado.target}}").collect()
                        };

                        if parts.len() == 2 {
                            let prefix = parts[0];
                            let suffix = parts[1];

                            // Check if the interpolated name matches the pattern
                            if interpolated_name.starts_with(prefix)
                                && interpolated_name.ends_with(suffix)
                            {
                                // Verify the middle part (the target) is reasonable
                                let middle_len =
                                    interpolated_name.len() - prefix.len() - suffix.len();
                                if middle_len > 0 {
                                    return Some(key.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }

    /// Ensure the provision section exists in the config and return its key:
    /// whichever of `provision_profiles` / `provision` the config already
    /// uses (adding the other would be a duplicate field), else the former.
    fn ensure_provision_section(config: &mut serde_yaml::Value) -> &'static str {
        let key = PROVISION_KEYS
            .into_iter()
            .find(|k| config.get(k).is_some())
            .unwrap_or(PROVISION_KEYS[0]);
        if let Some(main_map) = config.as_mapping_mut() {
            let section = main_map
                .entry(serde_yaml::Value::String(key.to_string()))
                .or_insert_with(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
            // An empty `provision:` is null in YAML: a section to merge into,
            // not a reason to drop the extension's profiles.
            if section.is_null() {
                *section = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
            }
        }
        key
    }

    /// Get possible base extension names by stripping common target suffixes.
    ///
    /// For an extension like "avocado-bsp-raspberrypi4", this returns:
    /// - "avocado-bsp" (common pattern for BSP packages)
    /// - Names with common target suffixes stripped
    fn get_base_extension_names(ext_name: &str) -> Vec<String> {
        let mut names = Vec::new();

        // Common target suffixes to try stripping
        let target_suffixes = [
            "-raspberrypi4",
            "-raspberrypi5",
            "-rpi4",
            "-rpi5",
            "-jetson-orin-nano",
            "-jetson-orin-nx",
            "-jetson",
            "-x86_64",
            "-aarch64",
        ];

        for suffix in &target_suffixes {
            if let Some(base) = ext_name.strip_suffix(suffix) {
                if !base.is_empty() && !names.contains(&base.to_string()) {
                    names.push(base.to_string());
                }
            }
        }

        // Also try splitting on last dash as a generic approach
        // e.g., "my-ext-target" -> "my-ext"
        if let Some(last_dash) = ext_name.rfind('-') {
            if last_dash > 0 {
                let base = &ext_name[..last_dash];
                if !names.contains(&base.to_string()) {
                    names.push(base.to_string());
                }
            }
        }

        names
    }

    /// Deep-merge an extension section from external config into main config.
    ///
    /// This handles the case where main config has a stub definition (with just `source:`)
    /// and the remote extension has the full definition (with `dependencies:`, `version:`, etc.).
    ///
    /// Main config values take precedence on conflicts.
    fn deep_merge_ext_section(main_ext: &mut serde_yaml::Value, external_ext: &serde_yaml::Value) {
        // Only merge if both are mappings
        if let (Some(main_map), Some(external_map)) =
            (main_ext.as_mapping_mut(), external_ext.as_mapping())
        {
            for (key, external_value) in external_map {
                if !main_map.contains_key(key) {
                    // Key doesn't exist in main, add it from external
                    main_map.insert(key.clone(), external_value.clone());
                }
                // If key exists in main, keep main's value (main takes precedence)
            }
        }
    }

    /// Find compile dependencies in an extension's dependencies section.
    ///
    /// Scans `ext.<ext_name>.dependencies` for entries with a `compile` key
    /// and returns the list of compile section names that should be auto-included.
    pub fn find_compile_dependencies_in_ext(
        ext_config: &serde_yaml::Value,
        ext_name: &str,
    ) -> Vec<String> {
        let mut compile_deps = Vec::new();

        if let Some(ext_section) = ext_config
            .get("extensions")
            .and_then(|e| e.get(ext_name))
            .and_then(|e| e.get("packages"))
            .and_then(|d| d.as_mapping())
        {
            for (_dep_name, dep_spec) in ext_section {
                if let Some(compile_name) = dep_spec.get("compile").and_then(|c| c.as_str()) {
                    compile_deps.push(compile_name.to_string());
                }
            }
        }

        compile_deps
    }

    /// Ensure the sdk.packages section exists in the config.
    fn ensure_sdk_packages_section(config: &mut serde_yaml::Value) {
        if let Some(main_map) = config.as_mapping_mut() {
            // Ensure sdk section exists
            if !main_map.contains_key(serde_yaml::Value::String("sdk".to_string())) {
                main_map.insert(
                    serde_yaml::Value::String("sdk".to_string()),
                    serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
                );
            }

            // Ensure sdk.packages section exists
            if let Some(sdk) = main_map.get_mut(serde_yaml::Value::String("sdk".to_string())) {
                if let Some(sdk_map) = sdk.as_mapping_mut() {
                    if !sdk_map.contains_key(serde_yaml::Value::String("packages".to_string())) {
                        sdk_map.insert(
                            serde_yaml::Value::String("packages".to_string()),
                            serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
                        );
                    }
                }
            }
        }
    }

    /// Ensure the sdk.compile section exists in the config.
    fn ensure_sdk_compile_section(config: &mut serde_yaml::Value) {
        if let Some(main_map) = config.as_mapping_mut() {
            // Ensure sdk section exists
            if !main_map.contains_key(serde_yaml::Value::String("sdk".to_string())) {
                main_map.insert(
                    serde_yaml::Value::String("sdk".to_string()),
                    serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
                );
            }

            // Ensure sdk.compile section exists
            if let Some(sdk) = main_map.get_mut(serde_yaml::Value::String("sdk".to_string())) {
                if let Some(sdk_map) = sdk.as_mapping_mut() {
                    if !sdk_map.contains_key(serde_yaml::Value::String("compile".to_string())) {
                        sdk_map.insert(
                            serde_yaml::Value::String("compile".to_string()),
                            serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
                        );
                    }
                }
            }
        }
    }

    /// Helper function to get a nested section from YAML using dot notation
    #[allow(dead_code)] // Helper for merging system
    fn get_nested_section<'a>(
        &self,
        yaml: &'a serde_yaml::Value,
        path: &str,
    ) -> Option<&'a serde_yaml::Value> {
        let parts: Vec<&str> = path.split('.').collect();
        let mut current = yaml;

        for part in parts {
            current = current.get(part)?;
        }

        Some(current)
    }

    /// Merge two YAML values with the target value taking precedence
    #[allow(dead_code)] // Helper for merging system
    #[allow(clippy::only_used_in_recursion)] // Recursive merge function needs self parameter
    fn merge_values(
        &self,
        mut base: serde_yaml::Value,
        target: serde_yaml::Value,
    ) -> serde_yaml::Value {
        match (&mut base, target) {
            // If both are mappings, merge them recursively
            (serde_yaml::Value::Mapping(base_map), serde_yaml::Value::Mapping(target_map)) => {
                for (key, target_value) in target_map {
                    if let Some(base_value) = base_map.get_mut(&key) {
                        // Recursively merge if both are mappings, otherwise override
                        *base_value = self.merge_values(base_value.clone(), target_value);
                    } else {
                        // Add new key from target
                        base_map.insert(key, target_value);
                    }
                }
                base
            }
            // For any other combination, target overrides base
            (_, target_value) => target_value,
        }
    }
    /// [`Self::merge_values`], except a `replaced` key the override sets
    /// replaces the base's value whole instead of merging into it.
    fn merge_override(
        &self,
        mut base: serde_yaml::Value,
        over: serde_yaml::Value,
        replaced: &[&str],
    ) -> serde_yaml::Value {
        if let (Some(base_map), Some(over_map)) = (base.as_mapping_mut(), over.as_mapping()) {
            for key in replaced {
                if over_map.contains_key(*key) {
                    base_map.remove(*key);
                }
            }
        }
        self.merge_values(base, over)
    }

    /// The one place a rootfs entry is chosen: the entry `runtime` names with
    /// `rootfs: <name>`, else the `default` entry, else the only one. A flat
    /// `rootfs:` block is the implicit `default`. `None` when no entry is
    /// selectable; an unresolved runtime ref is an error.
    fn select_rootfs_entry(&self, runtime: Option<&str>) -> Result<Option<(&str, &ImageConfig)>> {
        let entry = match runtime.zip(self.runtime_rootfs_ref(runtime)) {
            Some((rt, ImageRef::Named(name))) => Some(
                self.rootfs
                    .as_ref()
                    .and_then(|m| m.get_key_value(name))
                    .ok_or_else(|| {
                        anyhow::anyhow!(format_unresolved_ref_error(
                            rt,
                            "rootfs",
                            name,
                            self.rootfs.as_ref(),
                        ))
                    })?,
            ),
            _ => get_default_or_singleton_entry(self.rootfs.as_ref()),
        };
        Ok(entry.map(|(name, config)| (name.as_str(), config)))
    }

    fn runtime_rootfs_ref(&self, runtime: Option<&str>) -> Option<&ImageRef> {
        self.runtimes.as_ref()?.get(runtime?)?.rootfs.as_ref()
    }

    /// The rootfs `runtime` builds for `target` (the default or only entry
    /// when `runtime` is `None` or names no entry). Every rootfs reader goes
    /// through this, so install, the image step and both stamps agree on the
    /// entry and on its overrides. `None` when there is no `rootfs:` section.
    ///
    /// Precedence, lowest first: the entry, a `target-<name>:` block beside
    /// the named entries, the entry's own `target-<name>:` block. Package maps
    /// and `image:` blocks merge key by key; `overlay`, `permissions` and
    /// scalar fields replace. The `dependencies` alias is folded into `packages` only when
    /// the section spells it both ways, so a flat section hashes as before.
    pub fn resolve_rootfs(
        &self,
        composed: &serde_yaml::Value,
        target: &str,
        runtime: Option<&str>,
    ) -> Result<Option<ResolvedRootfs>> {
        let mut raw = match composed.get("rootfs") {
            None | Some(serde_yaml::Value::Null) => return Ok(None),
            Some(raw) => raw.clone(),
        };
        if mixes_packages_spellings(&raw) {
            normalize_packages_alias(&mut raw);
        }
        let selected = self.select_rootfs_entry(runtime)?.map(|(name, _)| name);
        warn_ignored_rootfs_kernel_overrides(&raw, selected);
        let node = match raw.as_mapping_mut() {
            Some(map) if rootfs_is_named_form(map) => {
                let entry = selected
                    .and_then(|name| map.get(name).cloned())
                    .filter(|entry| !entry.is_null())
                    .unwrap_or_else(|| serde_yaml::Value::Mapping(Default::default()));
                map.retain(|k, _| k.as_str().is_some_and(is_override_key));
                let enclosing = self.resolve_overrides_replacing(
                    raw,
                    target,
                    None,
                    "rootfs",
                    ROOTFS_REPLACED_KEYS,
                );
                self.merge_override(entry, enclosing, ROOTFS_REPLACED_KEYS)
            }
            _ => raw,
        };
        let node =
            self.resolve_overrides_replacing(node, target, None, "rootfs", ROOTFS_REPLACED_KEYS);
        let mut config: ImageConfig = serde_yaml::from_value(node.clone())
            .context("Failed to read the resolved rootfs configuration")?;
        if let Some(ImageRef::Inline(inline)) = self.runtime_rootfs_ref(runtime) {
            config.permissions = inline.permissions.clone();
        }
        Ok(Some(ResolvedRootfs { node, config }))
    }

    /// Pull a top-level image section (`rootfs` / `initramfs` / `kernel`) out of
    /// a composed value and fold in its `target-<name>:` overrides for `target`.
    ///
    /// Shared by the standalone `avocado <role> image` commands and
    /// `runtime build` so every reader of the section (image tag/type *and*
    /// `post_install`) sees the same per-target-resolved node. Returns `None`
    /// when the section is absent.
    ///
    /// These build paths don't know the kernel version at CLI time (it's only
    /// discovered inside the container from the `Image-*` glob), so
    /// `kernel-<spec>:` overrides can't be resolved here. Rather than dropping
    /// them silently, warn: only `target-<name>:` overrides are honored for
    /// image builds.
    pub fn resolve_image_section(
        &self,
        composed: &serde_yaml::Value,
        section: &str,
        target: &str,
    ) -> Option<serde_yaml::Value> {
        let node = composed.get(section)?.clone();
        if node.as_mapping().is_some_and(|m| {
            m.keys()
                .any(|k| k.as_str().is_some_and(|s| s.starts_with("kernel-")))
        }) {
            print_warning(
                &format!(
                    "`kernel-<spec>:` overrides in `{section}:` are ignored when building images \
                     (the kernel version isn't known at build time); only `target-<name>:` \
                     overrides are honored here."
                ),
                OutputLevel::Normal,
            );
        }
        Some(self.resolve_overrides_in_value(node, target, None, section))
    }

    /// Apply prefix-dispatched override sub-sections in `value`. Supports:
    ///
    /// - **`target-<name>:`** — merged when `<name>` equals `current_target`.
    /// - **`kernel-<spec>:`** — merged when `<spec>` (a `KernelVersionSpec`)
    ///   matches `resolved_kver`. Skipped silently when `resolved_kver` is `None`.
    /// - **Bare `<target-name>:`** (legacy) — merged when the bare key matches
    ///   `current_target` AND the key is a known supported target. Emits a
    ///   deprecation warning naming the section path so users can migrate to
    ///   the explicit `target-<name>:` form.
    ///
    /// All recognized override sub-keys (matching or not) are stripped from
    /// the result so they never leak as package names or other section content.
    /// Unrecognized sub-keys (anything that's not a target-, kernel-, or known
    /// supported target name) pass through unchanged.
    ///
    /// Merge precedence (later overrides earlier when keys collide):
    ///   1. Base section (the parent's own keys)
    ///   2. Legacy bare-target match
    ///   3. `target-<name>:` match
    ///   4. `kernel-<spec>:` matches (in source order)
    ///
    /// Every matched block — `target-<name>:`, legacy bare-target, and
    /// `kernel-<spec>:` alike — is resolved RECURSIVELY with the same target +
    /// resolved kernel before being merged, so override keys nested inside it
    /// compose in either direction (per-board × per-kernel). Without this a
    /// nested override key would leak through as a literal key instead of being
    /// applied/stripped, and the block it guards would be silently dropped.
    ///
    /// `section_path` is for diagnostic context only.
    pub fn resolve_overrides_in_value(
        &self,
        value: serde_yaml::Value,
        current_target: &str,
        resolved_kver: Option<&str>,
        section_path: &str,
    ) -> serde_yaml::Value {
        self.resolve_overrides_replacing(value, current_target, resolved_kver, section_path, &[])
    }

    /// [`Self::resolve_overrides_in_value`], with `replaced` keys taken whole
    /// from a matched block (see [`Self::merge_override`]).
    fn resolve_overrides_replacing(
        &self,
        value: serde_yaml::Value,
        current_target: &str,
        resolved_kver: Option<&str>,
        section_path: &str,
        replaced: &[&str],
    ) -> serde_yaml::Value {
        let mut map = match value {
            serde_yaml::Value::Mapping(m) => m,
            other => return other,
        };

        let supported_targets = self.get_supported_targets().unwrap_or_default();
        let mut target_match: Option<serde_yaml::Value> = None;
        let mut kernel_matches: Vec<serde_yaml::Value> = Vec::new();
        let mut legacy_target_match: Option<serde_yaml::Value> = None;
        let mut keys_to_remove: Vec<serde_yaml::Value> = Vec::new();

        for (key, sub_value) in &map {
            let key_str = match key.as_str() {
                Some(s) => s,
                None => continue,
            };

            if let Some(name) = key_str.strip_prefix("target-") {
                keys_to_remove.push(key.clone());
                if name == current_target {
                    target_match = Some(sub_value.clone());
                }
                continue;
            }

            if let Some(spec_str) = key_str.strip_prefix("kernel-") {
                keys_to_remove.push(key.clone());
                if let Some(kver) = resolved_kver {
                    match KernelVersionSpec::parse(spec_str) {
                        Ok(spec) if spec.matches(kver) => {
                            kernel_matches.push(sub_value.clone());
                        }
                        Ok(_) => {}
                        Err(e) => {
                            print_warning(
                                &format!(
                                    "Invalid kernel spec 'kernel-{spec_str}' in {section_path}: {e}; \
                                     skipping override"
                                ),
                                OutputLevel::Normal,
                            );
                        }
                    }
                }
                continue;
            }

            // Legacy bare-target-name. Match if the bare key equals the
            // current target — that's the override-detection signal users
            // have always relied on, even when supported_targets isn't
            // declared. For SIBLING targets (bare keys equal to OTHER
            // declared targets), strip them so they don't leak as content.
            // Bare keys that match neither current_target nor any declared
            // target are left alone — they're presumed to be legitimate
            // content (a package name, a regular config field, etc.).
            if key_str == current_target {
                keys_to_remove.push(key.clone());
                print_warning(
                    &format!(
                        "Bare target sub-key '{key_str}' in {section_path} is deprecated; \
                         use 'target-{key_str}:' instead"
                    ),
                    OutputLevel::Normal,
                );
                legacy_target_match = Some(sub_value.clone());
            } else if supported_targets.iter().any(|t| t == key_str) {
                // Sibling target — strip but don't merge.
                keys_to_remove.push(key.clone());
            }
        }

        for k in keys_to_remove {
            map.remove(&k);
        }

        let mut merged = serde_yaml::Value::Mapping(map);
        let resolve = |v| {
            self.resolve_overrides_replacing(
                v,
                current_target,
                resolved_kver,
                section_path,
                replaced,
            )
        };
        if let Some(v) = legacy_target_match {
            // Recurse so override keys nested inside the target block (e.g.
            // kernel-<spec>:) resolve against the same target + kernel instead
            // of leaking through as literal keys.
            merged = self.merge_override(merged, resolve(v), replaced);
        }
        if let Some(v) = target_match {
            merged = self.merge_override(merged, resolve(v), replaced);
        }
        for v in kernel_matches {
            // Same recursion as the target blocks above: a matched kernel block
            // may nest its own override keys (target-<name>:, or a narrower
            // kernel-<spec>:), which must resolve rather than leak.
            merged = self.merge_override(merged, resolve(v), replaced);
        }
        merged
    }

    /// Get merged runtime configuration for a specific runtime and target
    #[allow(dead_code)] // Future API for command integration
    pub fn get_merged_runtime_config(
        &self,
        runtime_name: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Option<serde_yaml::Value>> {
        let section_path = format!("runtimes.{runtime_name}");
        self.get_merged_section(&section_path, target, config_path)
    }

    /// Extract and validate the kernel configuration from a merged runtime config value.
    ///
    /// Accepts either form:
    /// - **Inline mapping** (today's grammar): `kernel: { version: ..., package: ... }` —
    ///   parsed directly as a [`KernelConfig`].
    /// - **Named string ref** (new grammar): `kernel: yocto-6-6` — resolved against
    ///   `top_level_kernels`, returning the named entry's [`KernelConfig`].
    ///
    /// `top_level_kernels` is the top-level `kernel:` map from [`Config`]
    /// (`config.kernel.as_ref()`). Pass `None` when no top-level kernel map
    /// exists; named refs error in that case.
    ///
    /// Returns `None` if no kernel section is present (legacy behavior applies).
    /// Returns an error if the kernel section is present but invalid, or a
    /// named ref doesn't resolve.
    pub fn get_kernel_config_from_runtime(
        merged_runtime: &serde_yaml::Value,
        top_level_kernels: Option<&HashMap<String, KernelConfig>>,
    ) -> Result<Option<KernelConfig>> {
        let Some(kernel_val) = merged_runtime.get("kernel") else {
            return Ok(None);
        };
        if kernel_val.is_null() {
            return Ok(None);
        }

        // String ref → named lookup against top-level map.
        if let Some(name) = kernel_val.as_str() {
            let map = top_level_kernels.ok_or_else(|| {
                anyhow::anyhow!(
                    "runtime references kernel '{name}' by name, but no top-level \
                     `kernel:` map is defined in avocado.yaml"
                )
            })?;
            let kc = map.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "runtime references kernel '{name}', which is not defined in \
                     the top-level `kernel:` map"
                )
            })?;
            kc.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
            return Ok(Some(kc.clone()));
        }

        // Inline mapping → parse as KernelConfig.
        let kernel_config: KernelConfig = serde_yaml::from_value(kernel_val.clone())
            .context("Failed to parse kernel configuration")?;
        kernel_config
            .validate()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Some(kernel_config))
    }

    /// [`Self::get_kernel_config_from_runtime`] for a named runtime: every
    /// error carries the runtime name so a failure reads the same wherever
    /// the lookup runs. Callers propagate it rather than treating an invalid
    /// kernel block as an absent one.
    pub fn runtime_kernel_selection(
        runtime_name: &str,
        merged_runtime: &serde_yaml::Value,
        top_level_kernels: Option<&HashMap<String, KernelConfig>>,
    ) -> Result<KernelSelection> {
        let config = Self::get_kernel_config_from_runtime(merged_runtime, top_level_kernels)
            .map_err(|e| {
                // `{e:#}` keeps the cause chain: a parse failure is wrapped in
                // a context, and `to_string` would print only the context.
                let msg = format!("{e:#}");
                // A block with neither `package` nor `compile` installs no
                // kernel image, so say how to fix it. Matched on the
                // validate() text, which is kept stable for this purpose.
                if msg.contains("either 'package' or 'compile' must be set") {
                    anyhow::anyhow!(
                        "runtime '{runtime_name}': {msg}; add `package:` (for example \
                         `package: kernel-image`) or `compile:`"
                    )
                } else {
                    anyhow::anyhow!("runtime '{runtime_name}': {msg}")
                }
            })?;
        Ok(KernelSelection { config })
    }

    /// The top-level `kernel.package` that `merged_runtime` leaves uninstalled.
    ///
    /// A runtime installs a kernel image only through its own `kernel:` entry;
    /// the top-level block is reached by reference, never inherited. A runtime
    /// with no entry silently skips the package while the top-level version
    /// still pins kernel-versioned packages, so callers warn with this name.
    /// `merged_runtime` is the target-merged value, so a `kernel:` inside a
    /// `target-<t>:` block counts as set.
    pub fn ignored_top_level_kernel_package(
        &self,
        merged_runtime: &serde_yaml::Value,
    ) -> Option<String> {
        let package = self.kernel_default()?.package.as_ref()?;
        match merged_runtime.get("kernel") {
            None => Some(package.clone()),
            Some(v) if v.is_null() => Some(package.clone()),
            Some(_) => None,
        }
    }

    /// Get all runtime names defined in the configuration
    ///
    /// Returns a sorted list of runtime names from the `runtimes` section.
    pub fn get_runtime_names(config_path: &str) -> Result<Vec<String>> {
        let content = fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;
        let parsed: serde_yaml::Value = serde_yaml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {config_path}"))?;

        let mut runtimes: Vec<String> = parsed
            .get("runtimes")
            .and_then(|v| v.as_mapping())
            .map(|m| {
                m.keys()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        runtimes.sort();
        Ok(runtimes)
    }

    /// Validate that a runtime exists in the configuration
    ///
    /// Returns an error if the runtime does not exist, with a helpful message
    /// listing available runtimes.
    pub fn validate_runtime_exists(config_path: &str, runtime_name: &str) -> Result<()> {
        let runtimes = Self::get_runtime_names(config_path)?;

        if runtimes.contains(&runtime_name.to_string()) {
            Ok(())
        } else {
            let available = if runtimes.is_empty() {
                "No runtimes are defined in the configuration.".to_string()
            } else {
                format!("Available runtimes: {}", runtimes.join(", "))
            };
            Err(anyhow::anyhow!(
                "Runtime '{runtime_name}' not found in configuration. {available}"
            ))
        }
    }

    /// Get merged provision configuration for a specific profile and target
    #[cfg(test)]
    pub fn get_merged_provision_config(
        &self,
        profile_name: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Option<serde_yaml::Value>> {
        let section_path = format!("provision_profiles.{profile_name}");
        self.get_merged_section(&section_path, target, config_path)
    }

    /// Get merged extension configuration for a specific extension and target
    pub fn get_merged_ext_config(
        &self,
        ext_name: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Option<serde_yaml::Value>> {
        self.get_merged_ext_config_with_board(ext_name, target, config_path, None)
    }

    /// Like [`Self::get_merged_ext_config`], but threads a CLI `--target-board`
    /// override so an extension section referencing `{{ avocado.target.board }}`
    /// (e.g. `overlay: "overlays/{{ avocado.target.board }}"`) resolves to the
    /// flag's board rather than the env/config value.
    pub fn get_merged_ext_config_with_board(
        &self,
        ext_name: &str,
        target: &str,
        config_path: &str,
        cli_target_board: Option<&str>,
    ) -> Result<Option<serde_yaml::Value>> {
        let section_path = format!("extensions.{ext_name}");
        self.get_merged_section_with_board(&section_path, target, config_path, cli_target_board)
    }

    /// Get detailed extension dependencies for a runtime (with type information)
    ///
    /// Returns a list of extension dependencies from the `extensions` array.
    /// All extensions are returned as Local type - extension source configuration
    /// (repo, git, path) is defined in the ext section, not in the runtime.
    ///
    /// New format (extensions array):
    /// ```yaml
    /// runtime:
    ///   dev:
    ///     extensions:
    ///       - avocado-ext-dev
    ///       - avocado-ext-sshd-dev
    ///     packages:
    ///       avocado-runtime: '0.1.0'
    /// ```
    pub fn get_runtime_extension_dependencies_detailed(
        &self,
        runtime_name: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Vec<RuntimeExtDep>> {
        let merged_runtime = self.get_merged_runtime_config(runtime_name, target, config_path)?;

        let Some(runtime_config) = merged_runtime else {
            return Ok(vec![]);
        };

        let mut ext_deps = Vec::new();

        // New way: Read from the `extensions` array
        if let Some(extensions) = runtime_config
            .get("extensions")
            .and_then(|e| e.as_sequence())
        {
            for ext in extensions {
                if let Some(spec) =
                    crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(ext)
                {
                    ext_deps.push(RuntimeExtDep::Local(spec.name));
                }
            }
        }

        // Sort by name for consistent ordering
        ext_deps.sort_by(|a, b| a.name().cmp(b.name()));

        Ok(ext_deps)
    }

    /// Get merged section for nested paths (e.g., "extensions.name.packages", "runtimes.name.packages")
    /// For target-specific overrides, the target is inserted between base_path and nested_path:
    /// Base: [extensions.name.packages] + Target: [extensions.name.<target>.packages]
    #[cfg(test)]
    pub fn get_merged_nested_section(
        &self,
        base_path: &str,
        nested_path: &str,
        target: &str,
        config_path: &str,
    ) -> Result<Option<serde_yaml::Value>> {
        // Read the raw config to access target-specific sections
        let content = fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;
        let mut parsed = Self::parse_config_value(config_path, &content)?;

        // Apply interpolation to the parsed config
        crate::utils::interpolation::interpolate_config(&mut parsed, Some(target), None)
            .with_context(|| "Failed to interpolate configuration values")?;

        // Get the base section: base_path.nested_path
        let base_section_path = format!("{base_path}.{nested_path}");
        let base_section = self.get_nested_section(&parsed, &base_section_path);

        // Get the target-specific section: base_path.target.nested_path
        let target_section_path = format!("{base_path}.{target}.{nested_path}");
        let target_section = self.get_nested_section(&parsed, &target_section_path);

        // Merge the sections
        match (base_section, target_section) {
            (Some(base), Some(target_override)) => Ok(Some(
                self.merge_values(base.clone(), target_override.clone()),
            )),
            (Some(base), None) => Ok(Some(base.clone())),
            (None, Some(target_override)) => Ok(Some(target_override.clone())),
            (None, None) => Ok(None),
        }
    }

    /// Load configuration from a file (supports YAML and TOML)
    pub fn load<P: AsRef<Path>>(config_path: P) -> Result<Self> {
        Self::load_for_target(config_path, None)
    }

    /// [`Self::load`], with `{{ avocado.target }}` resolved to `target`
    /// (`None`: `AVOCADO_TARGET`, then `default_target`).
    pub fn load_for_target<P: AsRef<Path>>(config_path: P, target: Option<&str>) -> Result<Self> {
        let path = config_path.as_ref();

        if !path.exists() {
            return Err(ConfigError::FileNotFound(path.display().to_string()).into());
        }

        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        crate::utils::config_lint::warn_ignored_keys_once(path, &content);

        Self::load_from_yaml_str_for_target(&content, target)
            .with_context(|| format!("Failed to parse YAML config file: {}", path.display()))
    }

    /// Load configuration from a YAML string
    pub fn load_from_yaml_str(content: &str) -> Result<Self> {
        Self::load_from_yaml_str_for_target(content, None)
    }

    /// serde's own message for a bad epoch omits the key name, so both load
    /// paths check it here after interpolation.
    fn validate_source_date_epoch(parsed: &serde_yaml::Value) -> Result<()> {
        if let Some(epoch) = parsed.get("source_date_epoch") {
            if !epoch.is_null() && !epoch.is_u64() {
                anyhow::bail!(
                    "Invalid source_date_epoch: expected a non-negative integer (Unix seconds), got {epoch:?}"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn load_from_yaml_str_for_target(
        content: &str,
        target: Option<&str>,
    ) -> Result<Self> {
        // Parse YAML into a Value first
        let mut parsed: serde_yaml::Value =
            serde_yaml::from_str(content).with_context(|| "Failed to parse YAML configuration")?;

        // Perform interpolation before deserializing to Config struct
        crate::utils::interpolation::interpolate_config(&mut parsed, target, None)
            .with_context(|| "Failed to interpolate configuration values")?;

        Self::validate_source_date_epoch(&parsed)?;

        // Deserialize to Config struct
        let mut config: Config = serde_yaml::from_value(parsed)
            .with_context(|| "Failed to deserialize configuration after interpolation")?;

        config.validate_cli_requirement()?;
        config.synthesize_implicit_default_runtime();
        config.validate_runtime_refs()?;

        // Promote config-file repo TLS settings (distro.repo.ca / tls_verify) to the process
        // env so the container env-builders pick them up the same as the env-var form.
        config.promote_repo_tls_env();

        Ok(config)
    }

    /// Synthesize an implicit `runtimes.default` entry when the project uses
    /// only top-level singletons (`kernel:`, `rootfs:`, `initramfs:`) without
    /// declaring any runtimes. Keeps today's zero-runtime projects working
    /// after the runtime resolver becomes a load-bearing CLI primitive.
    ///
    /// Detection rule: `runtimes:` is missing or empty AND `default_target`
    /// is set AND at least one top-level singleton (or named entry) exists.
    /// The synthesized runtime references the top-level entries by their
    /// `default` (or sole) name, so all of the existing accessor paths
    /// continue to resolve.
    ///
    /// This is an in-memory transformation — the on-disk avocado.yaml is
    /// unchanged.
    fn synthesize_implicit_default_runtime(&mut self) {
        let needs_default = self.runtimes.as_ref().is_none_or(|m| m.is_empty());
        if !needs_default {
            return;
        }
        let Some(target) = self.default_target.clone() else {
            return;
        };
        let has_top_level = self.kernel_default().is_some()
            || self.rootfs_default().is_some()
            || self.initramfs_default().is_some();
        if !has_top_level {
            return;
        }

        let kernel_ref = self.kernel.as_ref().and_then(|m| {
            if m.contains_key("default") {
                Some(KernelRef::Named("default".to_string()))
            } else if m.len() == 1 {
                Some(KernelRef::Named(m.keys().next().unwrap().clone()))
            } else {
                None
            }
        });
        let rootfs_ref = self
            .select_rootfs_entry(None)
            .ok()
            .flatten()
            .map(|(name, _)| ImageRef::Named(name.to_string()));
        let initramfs_ref = self.initramfs.as_ref().and_then(|m| {
            if m.contains_key("default") {
                Some(ImageRef::Named("default".to_string()))
            } else if m.len() == 1 {
                Some(ImageRef::Named(m.keys().next().unwrap().clone()))
            } else {
                None
            }
        });

        let synth = RuntimeConfig {
            target: Some(target),
            targets: None,
            target_board: None,
            version: None,
            dependencies: None,
            stone_include_paths: None,
            stone_manifest: None,
            signing: None,
            kernel: kernel_ref,
            rootfs: rootfs_ref,
            initramfs: initramfs_ref,
            var: None,
            container_dev: None,
            health: None,
        };
        let mut map = self.runtimes.take().unwrap_or_default();
        map.insert("default".to_string(), synth);
        self.runtimes = Some(map);
    }

    pub fn validate_sdk_container(&self) -> Result<()> {
        self.sdk.iter().try_for_each(SdkConfig::reject_live_devices)
    }

    /// Check Rubicon run profiles and the provision profiles' references to
    /// them. Runs on the composed config, where extensions' run profiles are
    /// merged in; step names and shapes are already checked by serde.
    pub fn validate_rubicon(&self) -> Result<()> {
        let mut used = BTreeMap::new();
        for (bus, b) in self.rubicon.iter().flat_map(|r| &r.analyzer) {
            for (sig, ch) in &b.signals {
                let n = la_channel(ch).with_context(|| {
                    format!("rubicon.analyzer.{bus}.{sig}: {ch:?} is not a channel (la0..la15)")
                })?;
                if let Some(other) = used.insert(n, format!("{bus}.{sig}")) {
                    anyhow::bail!("rubicon.analyzer: {ch} is both {other} and {bus}.{sig}");
                }
            }
        }
        let wiring = self.rubicon.as_ref().map(|r| &r.wiring);
        if let Some(pin) = wiring
            .into_iter()
            .flatten()
            .map(|(p, _)| p)
            .find(|p| !valid_pin(p))
        {
            anyhow::bail!(
                "rubicon.wiring: bad pin name {pin:?} (pins are named like power, ssr1, in1, \
                 ain1, la0, uart2, i2c1)"
            );
        }
        let run = self.rubicon.as_ref().map(|r| &r.run);
        for (name, steps) in run.into_iter().flatten() {
            for step in steps {
                let bad = match step {
                    RubiconStep::HoldUsb(ids) => ids.iter().find(|i| !valid_usb_id(i, true)),
                    RubiconStep::WaitUsb(w) => (!valid_usb_id(&w.id, false)).then_some(&w.id),
                    RubiconStep::WithUsb(w) => (!valid_usb_id(&w.id, false)).then_some(&w.id),
                    _ => None,
                };
                if let Some(id) = bad {
                    anyhow::bail!(
                        "rubicon.run.{name}: bad USB id {id:?} (want vvvv:pppp in hex; \
                         hold_usb also takes vvvv:* and *)"
                    );
                }
                if let RubiconStep::WithUsb(w) = step {
                    if w.run.first().is_none_or(|c| c.is_empty()) {
                        anyhow::bail!("rubicon.run.{name}: with_usb needs a command to run");
                    }
                }
                if let RubiconStep::Servo(sv) = step {
                    if let Some((n, us)) = sv
                        .iter()
                        .find(|(_, us)| **us != 0 && !(400..=2600).contains(*us))
                    {
                        anyhow::bail!(
                            "rubicon.run.{name}: servo {n} {us} us (want 400-2600, or 0 for off)"
                        );
                    }
                }
                let outputs: Vec<&String> = match step {
                    RubiconStep::Out(o) => o.keys().collect(),
                    RubiconStep::Pulse(p) => p.keys().collect(),
                    RubiconStep::Servo(s) => s.keys().collect(),
                    _ => vec![],
                };
                if let Some(o) = outputs.into_iter().find(|o| !valid_output(o)) {
                    anyhow::bail!(
                        "rubicon.run.{name}: bad output name {o:?} (outputs are named like \
                         power, ssr1, od1)"
                    );
                }
            }
        }
        // No loops. A name nothing defines may come from an extension that is
        // not installed yet (a fresh clone, a hub's `sdk install`):
        // `check_rubicon_refs` catches it where it is used. Each profile is
        // walked once, unexpanded: a chain of profiles that each run the one
        // before twice expands exponentially.
        fn visit<'a>(
            run: &'a BTreeMap<String, Vec<RubiconStep>>,
            name: &'a str,
            stack: &mut Vec<&'a str>,
            done: &mut HashSet<&'a str>,
        ) -> Result<()> {
            if stack.contains(&name) {
                anyhow::bail!("rubicon.run: {} -> {name} loops", stack.join(" -> "));
            }
            let Some(steps) = run.get(name).filter(|_| !done.contains(name)) else {
                return Ok(());
            };
            stack.push(name);
            for step in steps {
                if let RubiconStep::Run(inner) = step {
                    visit(run, inner, stack, done)?;
                }
            }
            stack.pop();
            done.insert(name);
            Ok(())
        }
        if let Some(run) = run {
            let mut done = HashSet::new();
            for name in run.keys() {
                visit(run, name, &mut Vec::new(), &mut done)?;
            }
        }
        Ok(())
    }

    /// Every `run:` and provision profile reference resolves: run at pack
    /// time, once extensions are installed.
    pub fn check_rubicon_refs(&self) -> Result<()> {
        let run = self.rubicon.as_ref().map(|r| &r.run);
        for (from, steps) in run.into_iter().flatten() {
            for step in steps {
                if let RubiconStep::Run(name) = step {
                    if !self.has_run_profile(name) {
                        anyhow::bail!(
                            "no run profile {name:?} (from rubicon.run.{from}) under rubicon.run \
                             (defined: {})",
                            self.rubicon_run_names()
                        );
                    }
                }
            }
        }
        for (profile, cfg) in self.provision_profiles.iter().flatten() {
            let Some(r) = &cfg.rubicon else { continue };
            for (when, name) in [("before", &r.before), ("after", &r.after)] {
                let Some(name) = name else { continue };
                if !self.has_run_profile(name) {
                    anyhow::bail!(
                        "provision.{profile}.rubicon.{when}: no run profile {name:?} under \
                         rubicon.run (defined: {})",
                        self.rubicon_run_names()
                    );
                }
            }
        }
        Ok(())
    }

    /// Whether `name` is a run profile, including one set aside unread.
    fn has_run_profile(&self, name: &str) -> bool {
        self.rubicon.as_ref().is_some_and(|r| {
            r.run.contains_key(name) || r.unsupported.contains_key(&format!("rubicon.run.{name}"))
        })
    }

    /// Fails if `what` (`rubicon.run.<name>`, `provision.<p>.rubicon`) uses
    /// something this CLI doesn't know.
    pub fn check_rubicon_supported(&self, what: &str) -> Result<()> {
        if let Some(k) = self.rubicon.as_ref().and_then(|r| r.unsupported.get(what)) {
            anyhow::bail!(
                "{what} uses {k}, which this avocado CLI doesn't know; update avocado \
                 (it likely comes from an extension newer than this CLI)"
            );
        }
        Ok(())
    }

    fn rubicon_run_names(&self) -> String {
        let mut known: Vec<&str> = self
            .rubicon
            .iter()
            .flat_map(|r| r.run.keys().map(String::as_str))
            .collect();
        known.sort_unstable();
        if known.is_empty() {
            "none".into()
        } else {
            known.join(", ")
        }
    }

    /// Run profile `name` as the hub runs it: `run:` steps replaced by the
    /// steps of the run profile they name, recursively.
    pub fn rubicon_steps(&self, name: &str) -> Result<Vec<RubiconStep>> {
        fn expand(
            c: &Config,
            name: &str,
            stack: &mut Vec<String>,
            out: &mut Vec<RubiconStep>,
        ) -> Result<()> {
            if stack.iter().any(|n| n == name) {
                anyhow::bail!("rubicon.run: {} -> {name} loops", stack.join(" -> "));
            }
            c.check_rubicon_supported(&format!("rubicon.run.{name}"))?;
            let steps = c.rubicon.as_ref().and_then(|r| r.run.get(name));
            let steps = steps.with_context(|| {
                let from = stack
                    .last()
                    .map(|f| format!(" (from rubicon.run.{f})"))
                    .unwrap_or_default();
                format!(
                    "no run profile {name:?}{from} under rubicon.run (defined: {})",
                    c.rubicon_run_names()
                )
            })?;
            stack.push(name.to_string());
            for step in steps {
                match step {
                    RubiconStep::Run(inner) => expand(c, inner, stack, out)?,
                    s => out.push(s.clone()),
                }
            }
            stack.pop();
            Ok(())
        }
        let mut out = Vec::new();
        expand(self, name, &mut Vec::new(), &mut out)?;
        Ok(out)
    }

    /// Validate that every named ref in `runtimes.<r>.{kernel,rootfs,initramfs}`
    /// resolves to a definition in the corresponding top-level map.
    ///
    /// Also verifies `default_runtime` (when set) references a defined runtime.
    ///
    /// Run at config-load to catch typos before they surface as confusing
    /// downstream "no kernel pinned" / "no rootfs sysroot" errors. Inline
    /// runtime overrides and unset fields skip this check; only `Named(...)`
    /// refs are validated here.
    pub fn validate_runtime_refs(&self) -> Result<()> {
        for (name, rt) in self.runtimes.iter().flatten() {
            if let Some(health) = &rt.health {
                health.validate(name)?;
            }
        }
        if let Some(default_rt) = self.default_runtime.as_deref() {
            let defined = self
                .runtimes
                .as_ref()
                .is_some_and(|m| m.contains_key(default_rt));
            if !defined {
                let available = self
                    .runtimes
                    .as_ref()
                    .map(|m| {
                        let mut names: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
                        names.sort_unstable();
                        names.join(", ")
                    })
                    .unwrap_or_default();
                if available.is_empty() {
                    return Err(anyhow::anyhow!(
                        "`default_runtime: {default_rt}` is set but no `runtimes:` block is \
                         defined in avocado.yaml"
                    ));
                } else {
                    return Err(anyhow::anyhow!(
                        "`default_runtime: {default_rt}` does not match any defined runtime. \
                         Available: {available}"
                    ));
                }
            }
        }

        let Some(runtimes) = self.runtimes.as_ref() else {
            return Ok(());
        };

        for (rt_name, rt) in runtimes {
            if let Some(KernelRef::Named(name)) = rt.kernel.as_ref() {
                let map = self.kernel.as_ref();
                if map.is_none_or(|m| !m.contains_key(name)) {
                    return Err(anyhow::anyhow!(format_unresolved_ref_error(
                        rt_name, "kernel", name, map,
                    )));
                }
            }
            if let Some(ImageRef::Named(name)) = rt.rootfs.as_ref() {
                let map = self.rootfs.as_ref();
                if map.is_none_or(|m| !m.contains_key(name)) {
                    return Err(anyhow::anyhow!(format_unresolved_ref_error(
                        rt_name, "rootfs", name, map,
                    )));
                }
            }
            if let Some(ImageRef::Named(name)) = rt.initramfs.as_ref() {
                let map = self.initramfs.as_ref();
                if map.is_none_or(|m| !m.contains_key(name)) {
                    return Err(anyhow::anyhow!(format_unresolved_ref_error(
                        rt_name,
                        "initramfs",
                        name,
                        map,
                    )));
                }
            }
        }

        // Validate permissions refs on top-level rootfs/initramfs entries.
        let check_perms =
            |owner_kind: &str, entries: Option<&HashMap<String, ImageConfig>>| -> Result<()> {
                let Some(entries) = entries else {
                    return Ok(());
                };
                for (entry_name, img) in entries {
                    let Some(PermissionsRef::Named(pname)) = img.permissions.as_ref() else {
                        continue;
                    };
                    let map = self.permissions.as_ref();
                    if map.is_none_or(|m| !m.contains_key(pname)) {
                        let available = map
                            .map(|m| {
                                let mut names: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
                                names.sort_unstable();
                                names.join(", ")
                            })
                            .unwrap_or_default();
                        return Err(if available.is_empty() {
                            anyhow::anyhow!(
                                "{owner_kind} '{entry_name}' references permissions '{pname}', \
                             but no top-level `permissions:` map is defined in avocado.yaml"
                            )
                        } else {
                            anyhow::anyhow!(
                                "{owner_kind} '{entry_name}' references permissions '{pname}', \
                             which is not defined in the top-level `permissions:` map. \
                             Available: {available}"
                            )
                        });
                    }
                }
                Ok(())
            };
        check_perms("rootfs", self.rootfs.as_ref())?;
        check_perms("initramfs", self.initramfs.as_ref())?;

        // var.hardware / var.recovery: only the combinations that leave /var
        // recoverable are accepted, and typos fail here rather than on a
        // device's first boot.
        if let Some(runtimes) = &self.runtimes {
            for (name, rt) in runtimes {
                // An empty `targets:` scopes the runtime to nothing, so every
                // target-scoped opt-in on it silently does nothing: var_encrypt_runtimes
                // filters it out for every target, and the build guard cannot trip
                // either because there is no target in scope to have opted in. For
                // `var.encrypt` that means a plaintext /var from config that reads as
                // asking for an encrypted one. Omit the key to mean "every target".
                if rt.targets.as_deref().is_some_and(<[String]>::is_empty) {
                    return Err(anyhow::anyhow!(
                        "runtimes.{name}.targets is empty - that scopes the runtime to no \
                         target at all, so anything scoped to it (var.encrypt) would be \
                         silently skipped. Omit `targets:` to mean every target, or list \
                         the targets it is for"
                    ));
                }
                let Some(var) = rt.var.as_ref() else { continue };
                if let Some(hw) = var.hardware.as_deref() {
                    if !VAR_HARDWARE_VALUES.contains(&hw) {
                        return Err(anyhow::anyhow!(
                            "runtimes.{name}.var.hardware: '{hw}' is not one of {}",
                            VAR_HARDWARE_VALUES.join(", ")
                        ));
                    }
                    if hw == "none" && var.recovery.as_deref().is_none_or(|r| r.trim().is_empty()) {
                        return Err(anyhow::anyhow!(
                            "runtimes.{name}.var.hardware: 'none' needs var.recovery - without a \
                             hardware keyslot or an operator recovery key /var would be unrecoverable"
                        ));
                    }
                }
                if var.recovery.is_some() && var.encrypt != Some(true) {
                    return Err(anyhow::anyhow!(
                        "runtimes.{name}.var.recovery is set but var.encrypt is not true - there is \
                         no encrypted /var to enrol a recovery key on"
                    ));
                }
            }
        }

        Ok(())
    }

    /// `runtimes.<r>.var.recovery`: the registry secret that is this runtime's
    /// /var recovery master, if configured.
    pub fn get_runtime_var_recovery(&self, runtime_name: &str) -> Option<String> {
        self.runtimes
            .as_ref()
            .and_then(|r| r.get(runtime_name))
            .and_then(|r| r.var.as_ref())
            .and_then(|v| v.recovery.clone())
            .filter(|k| !k.trim().is_empty())
    }

    /// `runtimes.<r>.var.hardware`, defaulting to `auto`.
    pub fn get_runtime_var_hardware(&self, runtime_name: &str) -> String {
        self.runtimes
            .as_ref()
            .and_then(|r| r.get(runtime_name))
            .and_then(|r| r.var.as_ref())
            .and_then(|v| v.hardware.clone())
            .unwrap_or_else(|| "auto".to_string())
    }

    /// `var.hardware` for a runtime as it resolves FOR THIS TARGET.
    ///
    /// The typed field above is the base document, so a `target-<name>`
    /// override of `var.hardware` is invisible to it. `var.encrypt` right next
    /// to it is read through the resolved value (see `var_encrypt_runtimes`),
    /// so reading this one unresolved silently drops a per-target `caam` and
    /// builds an initramfs that degrades to `auto` instead of failing closed.
    pub fn get_runtime_var_hardware_for_target(
        &self,
        parsed: Option<&serde_yaml::Value>,
        runtime_name: &str,
        target: &str,
    ) -> String {
        let resolved = parsed
            .and_then(|p| p.get("runtimes")?.get(runtime_name))
            .cloned()
            .map(|node| {
                self.resolve_overrides_in_value(
                    node,
                    target,
                    None,
                    &format!("runtimes.{runtime_name}"),
                )
            })
            .and_then(|v| {
                v.get("var")
                    .and_then(|v| v.get("hardware"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        resolved.unwrap_or_else(|| self.get_runtime_var_hardware(runtime_name))
    }

    /// Resolve an [`ImageConfig`]'s `permissions:` reference to a borrowed
    /// [`PermissionsConfig`]. Returns the inline body for `Inline(_)`, looks
    /// up the top-level map for `Named(_)`, and `None` when no permissions
    /// are configured on the image. Assumes `validate_runtime_refs` has
    /// already run — an unresolved named ref returns `None` here rather
    /// than erroring (callers in build paths treat absence as "no
    /// permissions to apply").
    pub fn resolve_image_permissions<'a>(
        &'a self,
        image: &'a ImageConfig,
    ) -> Option<&'a PermissionsConfig> {
        match image.permissions.as_ref()? {
            PermissionsRef::Inline(b) => Some(b.as_ref()),
            PermissionsRef::Named(name) => self.permissions.as_ref()?.get(name),
        }
    }

    /// Load configuration from a YAML string
    /// Used primarily in tests
    #[cfg(test)]
    pub fn load_from_str(content: &str) -> Result<Self> {
        serde_yaml::from_str::<Config>(content)
            .with_context(|| "Failed to parse YAML configuration")
    }

    /// Get the SDK image from configuration
    pub fn get_sdk_image(&self) -> Option<&String> {
        self.sdk.as_ref()?.image.as_ref()
    }

    /// Get SDK dependencies
    pub fn get_sdk_dependencies(&self) -> Option<&HashMap<String, serde_yaml::Value>> {
        self.sdk.as_ref()?.packages.as_ref()
    }

    /// Get SDK dependencies with target interpolation.
    ///
    /// This method re-reads the config file and interpolates `{{ avocado.target }}`
    /// templates with the provided target value.
    ///
    /// # Arguments
    /// * `config_path` - Path to the configuration file
    /// * `target` - The target architecture to use for interpolation
    ///
    /// # Returns
    /// Interpolated SDK dependencies, or None if no dependencies are defined
    pub fn get_sdk_dependencies_for_target(
        &self,
        config_path: &str,
        target: &str,
    ) -> Result<Option<HashMap<String, serde_yaml::Value>>> {
        // Re-read the config file to get raw (uninterpolated) values
        let content = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;

        // Parse YAML into a Value
        let mut parsed: serde_yaml::Value =
            serde_yaml::from_str(&content).with_context(|| "Failed to parse YAML configuration")?;

        // Perform interpolation with the target
        crate::utils::interpolation::interpolate_config(&mut parsed, Some(target), None)
            .with_context(|| "Failed to interpolate configuration values")?;

        // Extract SDK dependencies from the interpolated config
        let sdk_deps = parsed
            .get("sdk")
            .and_then(|sdk| sdk.get("packages"))
            .and_then(|deps| deps.as_mapping())
            .map(|mapping| {
                mapping
                    .iter()
                    .filter_map(|(k, v)| k.as_str().map(|key| (key.to_string(), v.clone())))
                    .collect::<HashMap<String, serde_yaml::Value>>()
            });

        Ok(sdk_deps)
    }

    /// Get the repo URL.
    /// Priority: AVOCADO_REPO_URL > AVOCADO_SDK_REPO_URL (legacy) > distro.repo.url > sdk.repo_url (legacy)
    pub fn get_repo_url(&self) -> Option<String> {
        if let Ok(url) = env::var("AVOCADO_REPO_URL") {
            return Some(url);
        }
        if let Ok(url) = env::var("AVOCADO_SDK_REPO_URL") {
            return Some(url);
        }
        if let Some(url) = self
            .distro
            .as_ref()
            .and_then(|d| d.repo_inline())
            .and_then(|r| r.url.as_ref())
        {
            return Some(url.clone());
        }
        if let Some(url) = self.distro_feed_def().and_then(|d| d.url.as_ref()) {
            return Some(url.clone());
        }
        // Legacy fallback: sdk.repo_url
        if let Some(url) = self.sdk.as_ref().and_then(|s| s.repo_url.as_ref()) {
            return Some(url.clone());
        }
        // An org feed with no explicit URL is served from the private base.
        self.get_distro_org()
            .map(|_| Self::PRIVATE_REPO_URL.to_string())
    }

    /// Effective repo base URL: the configured value, or [`Self::DEFAULT_REPO_URL`]
    /// when none is set. Single source of truth for the prod-feed default — used by
    /// the snapshot resolver and the container env-builder so the resolver pins
    /// against the same feed the container's dnf actually fetches from.
    pub fn effective_repo_url(&self) -> String {
        self.get_repo_url()
            .unwrap_or_else(|| Self::DEFAULT_REPO_URL.to_string())
    }

    /// Path to a CA cert to trust for the repo endpoint.
    /// Priority: AVOCADO_REPO_CA (env) > distro.repo.ca (config).
    pub fn get_repo_ca(&self) -> Option<String> {
        if let Ok(p) = env::var("AVOCADO_REPO_CA") {
            if !p.is_empty() {
                return Some(p);
            }
        }
        self.distro
            .as_ref()
            .and_then(|d| d.repo_inline())
            .and_then(|r| r.ca.as_ref())
            .or_else(|| self.distro_feed_def().and_then(|d| d.ca.as_ref()))
            .cloned()
    }

    /// Whether to skip TLS verification for the repo endpoint (testing only).
    /// Priority: AVOCADO_REPO_INSECURE (env, truthy) > distro.repo.tls_verify == false.
    pub fn get_repo_insecure(&self) -> bool {
        if let Ok(v) = env::var("AVOCADO_REPO_INSECURE") {
            return matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        self.distro
            .as_ref()
            .and_then(|d| d.repo_inline())
            .and_then(|r| r.tls_verify)
            .or_else(|| self.distro_feed_def().and_then(|d| d.tls_verify))
            .map(|verify| !verify)
            .unwrap_or(false)
    }

    /// The `repos:` definition `distro.repo` names, when it is a name reference.
    pub(crate) fn distro_feed_def(&self) -> Option<&RepoDef> {
        // No `distro.repo` at all means the default name: `repos.avocado` is the
        // distro feed, exactly as if `distro.repo: avocado` had been written.
        let name = match self.distro.as_ref().and_then(|d| d.repo.as_ref()) {
            Some(DistroRepoRef::Named(n)) => n.as_str(),
            Some(DistroRepoRef::Inline(_)) => return None,
            None => crate::utils::feeds::DEFAULT_DISTRO_FEED_NAME,
        };
        self.repos.as_ref()?.get(name)
    }
}

/// Write the resolved feed set into the lock, and say so when it changed.
///
/// Per target, because a feed's resolved URL contains `$target` and `targets:`
/// can exclude a feed outright, so two targets in one project genuinely resolve
/// different sets. `repo-snapshot` pins the distro feed's content; nothing
/// equivalent exists for a third-party or on-disk feed, so without this the lock
/// records a package's version and nothing about where it came from — and since
/// declaration order is a strict priority override, the same name and version can
/// be different bytes purely because the list was reordered.
///
/// Failures here are reported and not fatal: a build should not stop because a
/// provenance record could not be written. A command that must not write the
/// lock (`ext fetch --locked`) does not call this at all.
fn record_feed_set_in_lock(
    target: &str,
    set: Option<&crate::utils::feeds::ResolvedFeedSet>,
    project_root: &Path,
) {
    use crate::utils::lockfile::LockedFeed;
    // `None` is the "this project declares no named feeds" path, and it has to
    // write too: removing the last feed from a config must clear the record, or
    // the lock keeps describing a set the build no longer uses.
    let locked: Vec<LockedFeed> = set.map(|s| s.locked_feeds()).unwrap_or_default();
    let mut lock = match crate::utils::lockfile::LockFile::load(project_root) {
        Ok(l) => l,
        Err(e) => {
            crate::utils::output::print_info(
                &format!("could not read the lock to record the feed set: {e}"),
                crate::utils::output::OutputLevel::Normal,
            );
            return;
        }
    };
    let previous = lock.get_feeds(target);
    let recorded = lock.has_feed_record(target);
    // A pin names a feed of this set. One that left it (removed, renamed, scoped
    // to another target) is dropped, which is the only place that happens: the
    // pin step only adds.
    let live: Vec<&str> = set
        .map(|s| s.org_feeds().into_iter().map(|f| f.name).collect())
        .unwrap_or_default();
    let stale_pins = lock.targets.get(target).is_some_and(|t| {
        t.feed_snapshots
            .keys()
            .any(|feed| !live.contains(&feed.as_str()))
    });
    // A project with no named feeds and no record should not gain an empty
    // `feeds` key it will never use; there is nothing to clear.
    if set.is_none() && !recorded && !stale_pins {
        return;
    }
    // And nothing to write when the lock already says exactly this. Comparing
    // the record's presence against `set.is_some()` was wrong: `set_feeds`
    // always writes `Some(..)`, so on the no-feeds path that test never
    // matched and every invocation re-saved the lock.
    if recorded && previous == locked.as_slice() && !stale_pins {
        return;
    }
    // Reported whenever a record existed before, empty or not. Gating on
    // `!previous.is_empty()` stayed silent when a target that had resolved no
    // feeds started resolving some — which is a change, and the message exists
    // for exactly the changes a user would not otherwise notice. Not when only a
    // stale pin is being dropped: the feed set itself did not change then.
    if recorded && previous != locked.as_slice() {
        // A recorded value nobody reads is only half a record. The reason to write
        // it down is that reordering feeds silently changes which artifact a name
        // and version resolve to, and that is the change a user would not notice.
        //
        // Names and order first, because that is the change worth reading. But the
        // record also carries each feed's locator, digest and stage scope, and any
        // of those moving is equally a change — so when the name list is identical
        // the message has to say what actually moved, or it prints two identical
        // lists and reads as a bug.
        let names = |fs: &[LockedFeed]| {
            fs.iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut message = format!(
            "feeds for '{target}' changed since the lock was written: [{}] -> [{}]",
            names(previous),
            names(&locked)
        );
        if names(previous) == names(&locked) {
            let fields = |a: &LockedFeed, b: &LockedFeed| {
                [
                    ("url", a.url != b.url),
                    ("digest", a.digest != b.digest),
                    ("stages", a.stages != b.stages),
                    ("position", a.position != b.position),
                ]
                .into_iter()
                .filter(|(_, moved)| *moved)
                .map(|(f, _)| f)
                .collect::<Vec<_>>()
            };
            let moved: Vec<String> = previous
                .iter()
                .zip(&locked)
                .filter_map(|(a, b)| {
                    let f = fields(a, b);
                    (!f.is_empty()).then(|| format!("{} ({})", a.name, f.join(", ")))
                })
                .collect();
            message = format!(
                "feeds for '{target}' changed since the lock was written: {}",
                moved.join("; ")
            );
        }
        crate::utils::output::print_info(&message, crate::utils::output::OutputLevel::Normal);
    }
    lock.retain_feed_snapshots(target, &live);
    if set.is_some() || recorded {
        lock.set_feeds(target, locked);
    }
    if let Err(e) = lock.save(project_root) {
        crate::utils::output::print_info(
            &format!("could not record the feed set in the lock: {e}"),
            crate::utils::output::OutputLevel::Normal,
        );
    }
}

/// Targets whose feed record has already been reconciled this invocation.
///
/// Only the no-feeds path needs this: when feeds resolve, the per-target
/// `OnceCell` in [`invocation_feeds`] already makes the recording happen once.
/// Without it, every container run of a project with no named feeds would load
/// and re-check the lock.
static FEEDS_RECORDED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn record_empty_feed_set_once(target: &str, project_root: &Path) {
    let seen = FEEDS_RECORDED.get_or_init(Default::default);
    {
        let Ok(mut guard) = seen.lock() else { return };
        if !guard.insert(target.to_string()) {
            return;
        }
    }
    record_feed_set_in_lock(target, None, project_root);
}

/// One resolved, minted feed set per invocation, per target.
///
/// Resolution is cheap and repeatable; minting is neither. A `.repo` set is
/// materialized once per stage, but `avocado build` runs many containers, and
/// re-minting for each one meant five feed tokens for a single build — enough
/// that a naive per-minute limit on the mint endpoint would refuse an ordinary
/// build. It also gave every dnf step a different bind mount, which is part of a
/// container's shape, so sharing a container between steps became impossible
/// exactly where it saves the most.
///
/// The tempdir lives here, so it survives for the whole invocation and is removed
/// when the process ends. Credentials therefore live as long as the invocation
/// rather than as long as one step — see `materialize_in` for why that trade is
/// acceptable and what would invalidate it.
struct InvocationFeeds {
    /// Behind a mutex because minting is now per stage: the first stage that
    /// needs a private feed mints it and later stages reuse the token, so the set
    /// is mutated after it is shared.
    set: tokio::sync::Mutex<crate::utils::feeds::ResolvedFeedSet>,
    root: std::sync::Arc<tempfile::TempDir>,
}

type FeedCell = std::sync::Arc<tokio::sync::OnceCell<std::sync::Arc<InvocationFeeds>>>;

static INVOCATION_FEEDS: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, FeedCell>>> =
    std::sync::OnceLock::new();

/// The org feeds already pinned in this invocation, per project and target. The
/// inner lock is held across a pin pass, so concurrent stages take turns: the
/// second finds what the first pinned and reads no pointer of its own, and only
/// one of them rewrites the lock at a time.
type PinnedFeeds = std::sync::Arc<tokio::sync::Mutex<std::collections::HashSet<String>>>;

static ORG_PINS: std::sync::OnceLock<tokio::sync::Mutex<HashMap<(PathBuf, String), PinnedFeeds>>> =
    std::sync::OnceLock::new();

/// Pin the org feeds `stage` reads in the lock, each once per project and
/// target per invocation. A feed no stage of this command reads is never pinned
/// (nor minted for) by it. A failure is not recorded, so the next caller tries
/// again, but a failed pin ends the command anyway.
async fn pin_org_feeds_once(
    set: &crate::utils::feeds::ResolvedFeedSet,
    project_root: &Path,
    locked: bool,
    stage: crate::utils::feeds::FeedStage,
) -> Result<()> {
    let map = ORG_PINS.get_or_init(Default::default);
    let pinned = {
        let mut guard = map.lock().await;
        guard
            .entry((project_root.to_path_buf(), set.target.clone()))
            .or_default()
            .clone()
    };
    let mut pinned = pinned.lock().await;
    let todo: Vec<String> = set
        .org_feeds_for(stage)
        .into_iter()
        .map(|f| f.name.to_string())
        .filter(|name| !pinned.contains(name))
        .collect();
    if todo.is_empty() {
        return Ok(());
    }
    crate::utils::snapshot::pin_org_feeds(set, project_root, locked, Some(&todo)).await?;
    pinned.extend(todo);
    Ok(())
}

/// Feeds dirs are named `avocado-feeds-<pid>-<random>`, so a later run can tell
/// which ones a dead process left behind.
const FEED_DIR_PREFIX: &str = "avocado-feeds-";

/// Feeds dirs this process made. `InvocationFeeds` sits in a static, and Rust
/// never drops statics, so the `TempDir` never removes itself. The `.repo` files
/// in it can hold feed passwords, so they are removed at exit here.
static FEED_DIRS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
static FEED_DIRS_ATEXIT: std::sync::Once = std::sync::Once::new();

/// Registered with libc `atexit`, which also runs for `std::process::exit`
/// (the Ctrl-C reaper exits that way). A signal that kills the process skips
/// it; [`sweep_abandoned_feed_dirs`] covers that on the next run.
extern "C" fn remove_feed_dirs() {
    // `try_lock`: another thread could hold it while the process exits, and
    // waiting here would hang the exit. A missed dir is swept next run.
    if let Ok(dirs) = FEED_DIRS.try_lock() {
        for d in dirs.iter() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Where the feeds dir goes. It is a docker bind source, so under the avocado-vm
/// it must be in the shared workspace. `$TMPDIR` on macOS is not. It is not in
/// the project either: `avocado save` archives `.avocado/` and the source tree,
/// and the `.repo` files can hold feed passwords. Elsewhere `$TMPDIR` is kept.
fn feeds_dir_parent(vm_workspace: Option<&Path>) -> PathBuf {
    match vm_workspace {
        Some(ws) => ws.join(".avocado").join("tmp"),
        None => std::env::temp_dir(),
    }
}

/// Remove feeds dirs whose process is gone: a run killed by a signal skips
/// `atexit`. Dirs from older CLIs have no pid after the prefix and stay.
fn sweep_abandoned_feed_dirs(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(FEED_DIR_PREFIX))
            .and_then(|rest| rest.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<i32>().ok())
        else {
            continue;
        };
        if pid != std::process::id() as i32 && !crate::utils::container::pid_is_alive(pid) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Get this invocation's feed set for `target`, resolving it once.
///
/// One set per target per invocation, and the first caller's set is the one that
/// wins — every later caller gets it back rather than its own. That is what makes
/// the invocation coherent: the canonical document, the stamp hash, the mint and
/// the `.repo` files all describe the same set. Writing the document on every
/// call while keeping only the first set was the incoherent version — resolution
/// can move mid-invocation (an on-disk feed's repodata digest, an env-driven
/// releasever) and the document would then describe a set the build was not
/// using.
async fn invocation_feeds(
    target: &str,
    set: crate::utils::feeds::ResolvedFeedSet,
    project_root: &Path,
    client: &reqwest::Client,
    locked: bool,
) -> Result<std::sync::Arc<InvocationFeeds>> {
    // The map lock is released before the mint starts; it is held only long enough
    // to hand out this target's cell. The single-mint guarantee comes from the
    // per-target `OnceCell`, not from the lock — concurrent callers for the same
    // target await the same initialization, which matters because `sdk install`
    // runs the rootfs and initramfs installs at once. A different target is never
    // blocked behind someone else's network call.
    let map = INVOCATION_FEEDS.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    let cell = {
        let mut guard = map.lock().await;
        guard.entry(target.to_string()).or_default().clone()
    };
    cell.get_or_try_init(|| async {
        // An add-on the target does not publish is refused here, once per target,
        // and before anything below records the set in the document or the lock.
        set.check_addons(client).await?;
        // The canonical document describes the set this invocation adopted, so it
        // is written here, where that set is decided, and not by the caller.
        set.write_canonical(project_root)?;
        // Same for the lock, and once per target per invocation for the same
        // reason: this is the only place that always runs when feeds resolve,
        // whichever command is running. Doing it in each install command missed
        // every other path, which is how the first attempt recorded nothing for a
        // `sdk install`.
        if !locked {
            record_feed_set_in_lock(target, Some(&set), project_root);
        }
        // No minting here: it is per stage, and this cell is per target.
        let parent = feeds_dir_parent(crate::utils::container::vm_workspace().as_deref());
        std::fs::create_dir_all(&parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        sweep_abandoned_feed_dirs(&parent);
        let root = std::sync::Arc::new(
            tempfile::Builder::new()
                .prefix(&format!("{FEED_DIR_PREFIX}{}-", std::process::id()))
                .tempdir_in(&parent)
                .context("creating the invocation's feeds directory")?,
        );
        if let Ok(mut dirs) = FEED_DIRS.lock() {
            dirs.push(root.path().to_path_buf());
        }
        FEED_DIRS_ATEXIT.call_once(|| unsafe {
            libc::atexit(remove_feed_dirs);
        });
        Ok(std::sync::Arc::new(InvocationFeeds {
            set: tokio::sync::Mutex::new(set),
            root,
        }))
    })
    .await
    .cloned()
}

/// The stages whose feeds one target's probes covered, and whether they covered
/// the extension repository too.
type FeedsProbed = (
    std::collections::BTreeSet<crate::utils::feeds::FeedStage>,
    bool,
);

/// Targets whose feed repositories this process has already probed.
static FEEDS_PROBED: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, FeedsProbed>>> =
    std::sync::OnceLock::new();

/// Set once the `--runs-on` preflight skip has been announced, so the
/// per-extension and per-runtime install tasks do not repeat it.
static RUNS_ON_SKIP_PRINTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Set once the `--offline` preflight skip has been announced.
static OFFLINE_SKIP_PRINTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

impl Config {
    /// Print a preflight skip notice unless `flag` says it already was.
    /// Returns true when it printed. Takes the flag so a test can use its own.
    fn preflight_skip_with(flag: &std::sync::atomic::AtomicBool, message: &str) -> bool {
        if flag.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        crate::utils::output::print_info_stderr(message);
        true
    }

    /// Whether any of the `active` extensions is fetched from the extension
    /// repository: one declaring a package `source` without `repo_name`. A local
    /// extension (no `source`, as `avocado init --minimal` keeps), a git or path
    /// source, and a package source with `repo_name` (dnf then runs `--repo=<name>`
    /// and never reads that repository) never touch it, so a feed without one must
    /// not be refused for them.
    /// `enabled: false` does not exempt a sourced extension; it is fetched anyway.
    ///
    /// `parsed` must already be interpolated.
    pub fn extensions_need_extension_repo<'a>(
        parsed: &serde_yaml::Value,
        active: impl IntoIterator<Item = &'a str>,
    ) -> Result<bool> {
        let packages: std::collections::HashSet<String> =
            Self::discover_remote_extensions_from_value(parsed)?
                .into_iter()
                .filter(|(_, source)| {
                    matches!(
                        source,
                        ExtensionSource::Package {
                            repo_name: None,
                            ..
                        }
                    )
                })
                .map(|(name, _)| name)
                .collect();
        Ok(active.into_iter().any(|name| packages.contains(name)))
    }

    /// Fail before the first download when a feed repository is unreachable.
    ///
    /// `install`, `sdk install`, `ext install`, `runtime install`, `rootfs
    /// install`, `initramfs install`, `fetch` and `ext fetch` call this on the
    /// way in, and `install` runs several of them, so the probes are keyed by
    /// target and run once per invocation. The lock is held across the probes so
    /// two concurrent callers do not both run them. Only a pass is recorded; a
    /// failure ends the command.
    /// Only feeds that apply to one of `stages` are probed. A later call that
    /// names a stage, or needs the extension repository, which no earlier pass
    /// covered runs again, so the second caller is not told yes on the first's
    /// narrower check.
    /// Resolution is repeated here rather than shared with `materialize_feeds`,
    /// which runs later and needs the mint this check must precede.
    ///
    /// With `runs_on` the probes are skipped: dnf runs on the remote runner,
    /// which may reach feeds this host cannot. With `--offline` they are skipped
    /// too, before anything is recorded, so no feed is asked about at all.
    pub async fn preflight_feeds_once(
        &self,
        target: &str,
        config_path: &str,
        stages: &[crate::utils::feeds::FeedStage],
        needs_extension_repo: bool,
        runs_on: bool,
    ) -> Result<()> {
        if runs_on {
            Self::preflight_skip_with(
                &RUNS_ON_SKIP_PRINTED,
                "skipping the feed preflight: with --runs-on, dnf runs on the remote runner, which this host cannot probe for",
            );
            return Ok(());
        }
        if crate::utils::offline::is_offline() {
            Self::preflight_skip_with(
                &OFFLINE_SKIP_PRINTED,
                "skipping the feed preflight: --offline is set, so no feed is probed",
            );
            return Ok(());
        }
        let probed = FEEDS_PROBED.get_or_init(Default::default);
        let mut done = probed.lock().await;
        if let Some((stages_probed, ext_probed)) = done.get(target) {
            if stages.iter().all(|s| stages_probed.contains(s))
                && (*ext_probed || !needs_extension_repo)
            {
                return Ok(());
            }
        }
        let project_root = self.project_root(config_path);
        let container_args = self.feed_container_args(target, config_path);
        let set = crate::utils::feeds::ResolvedFeedSet::resolve_with_container_args(
            self,
            target,
            &project_root,
            None,
            &container_args,
        )?;
        crate::utils::feeds::preflight_feeds(
            self,
            set.as_ref(),
            target,
            stages,
            needs_extension_repo,
        )
        .await?;
        let entry = done.entry(target.to_string()).or_default();
        entry.0.extend(stages.iter().copied());
        entry.1 |= needs_extension_repo;
        Ok(())
    }

    /// The project's container arguments as docker receives them for `target`:
    /// `sdk.<target>.container_args` replacing the base list, then the
    /// `container:` block, variables expanded. An unreadable config file falls back to the base list, since
    /// the loaded `Config` already parsed it once.
    fn feed_container_args(&self, target: &str, config_path: &str) -> Vec<String> {
        let args = match self.get_merged_sdk_config(target, config_path) {
            Ok(merged) => merged.all_container_args(),
            Err(_) => self.get_sdk_container_args(),
        };
        Self::process_container_args(args.as_ref()).unwrap_or_default()
    }

    /// Resolve, record, and materialize the named feeds for one container run.
    /// `None` when the project declares no feeds — the zero-cost path. The first
    /// call for a target writes the canonical document to
    /// `<config_dir>/.avocado/feeds/<target>.json` and pins that set for the rest
    /// of the invocation; later calls reuse it, so the document and the build
    /// cannot describe different sets.
    pub async fn materialize_feeds(
        &self,
        target: &str,
        stage: crate::utils::feeds::FeedStage,
        config_path: &str,
    ) -> Result<Option<crate::utils::feeds::FeedMaterialization>> {
        self.materialize_feeds_for(target, stage, config_path, false)
            .await
    }

    /// [`Self::materialize_feeds`] for a command that must not write the lock
    /// (`ext fetch --locked`). With `locked`, an org feed that has no recorded
    /// pin is an error and no pointer is read, and nothing is written to the
    /// lock: not a pin, not the drop of a stale pin, not the feed record.
    pub async fn materialize_feeds_for(
        &self,
        target: &str,
        stage: crate::utils::feeds::FeedStage,
        config_path: &str,
        locked: bool,
    ) -> Result<Option<crate::utils::feeds::FeedMaterialization>> {
        // `path:` feeds resolve against project_root, like every other relative
        // path in the config; the canonical document goes under <config_dir>/.avocado/.
        // Both the resolved feeds and the canonical document key off project_root,
        // not the config file's directory. `avocado.lock` lives at the top of
        // `src_dir` and the legacy `.avocado/lock.json` did too, so a project that
        // sets `src_dir` would otherwise get its feed document beside the config
        // file while the rest of its build state sits somewhere else.
        let project_root = self.project_root(config_path);
        let container_args = self.feed_container_args(target, config_path);
        let Some(mut set) = crate::utils::feeds::ResolvedFeedSet::resolve_with_container_args(
            self,
            target,
            &project_root,
            None,
            &container_args,
        )?
        else {
            // No named feeds. Still a fact worth recording, because it is the fact
            // that removes a set the lock may still be carrying from a config that
            // used to declare one.
            if !locked {
                record_empty_feed_set_once(target, &project_root);
            }
            return Ok(None);
        };
        // An org feed is read from the snapshot the lock pins for it, so the pin is
        // recorded before anything below describes or reads the set. Whichever
        // concurrent stage got here first wrote it; resolving again picks it up in
        // every one of them, and the first set adopted is then the pinned one.
        if !set.org_feeds_for(stage).is_empty() {
            pin_org_feeds_once(&set, &project_root, locked, stage).await?;
            set = crate::utils::feeds::ResolvedFeedSet::resolve_with_container_args(
                self,
                target,
                &project_root,
                None,
                &container_args,
            )?
            .ok_or_else(|| {
                anyhow::anyhow!("internal error: the feed set vanished after pinning its org feeds")
            })?;
        }
        // The canonical document and the lock record are both written inside
        // `invocation_feeds`, before the mint, so they record what the build
        // depended on (`connect:<org>`) and never the short-lived token or the
        // host it was served from today.
        let client = crate::utils::snapshot::build_client(self)?;
        let fresh = set.clone();
        let shared = invocation_feeds(target, set, &project_root, &client, locked).await?;
        // Mint inside the lock: two stages starting at once must not both mint the
        // same feed, and the second must see the first one's token.
        let mut guard = shared.set.lock().await;
        // The first stage of the invocation decided the adopted set. A feed it did
        // not read is still unpinned there, and this stage may have pinned it.
        if guard.adopt_pins_from(&fresh) {
            guard.write_canonical(&project_root)?;
        }
        guard.resolve_connect_credentials(stage).await?;
        Ok(Some(guard.materialize_in(stage, &shared.root)?))
    }

    /// Promote config-file repo TLS settings to the process env so the container
    /// env-builders (which don't see the avocado Config) pick them up uniformly with
    /// the env-var form. Env values already set always win; we never override them.
    pub fn promote_repo_tls_env(&self) {
        // When the env var isn't already set, get_repo_ca()/get_repo_insecure() return the
        // config-file value; promote it so the container env-builders see it uniformly.
        if env::var_os("AVOCADO_REPO_CA").is_none() {
            if let Some(ca) = self.get_repo_ca() {
                env::set_var("AVOCADO_REPO_CA", ca);
            }
        }
        if env::var_os("AVOCADO_REPO_INSECURE").is_none() && self.get_repo_insecure() {
            env::set_var("AVOCADO_REPO_INSECURE", "1");
        }
    }

    /// Get the releasever for DNF --releasever.
    /// Priority: AVOCADO_RELEASEVER > AVOCADO_SDK_REPO_RELEASE (legacy)
    ///         > snapshot pinned in avocado.lock
    ///         > distro.repo.releasever > sdk.repo_release (legacy)
    ///         > derived {release}/{channel}
    ///
    /// The lock pin is only set when none of the explicit values is, so its
    /// place in this order only matters against the env vars.
    pub fn get_releasever(&self) -> Option<String> {
        if let Ok(rv) = env::var("AVOCADO_RELEASEVER") {
            return Some(rv);
        }
        if let Ok(rv) = env::var("AVOCADO_SDK_REPO_RELEASE") {
            return Some(rv);
        }
        if let Some(rv) = &self.locked_releasever {
            return Some(rv.clone());
        }
        if let Some(rv) = self
            .distro
            .as_ref()
            .and_then(|d| d.repo_inline())
            .and_then(|r| r.releasever.as_ref())
        {
            return Some(rv.clone());
        }
        if let Some(d) = self.distro_feed_def() {
            if let Some(rv) = &d.releasever {
                return Some(rv.clone());
            }
            if let (Some(r), Some(c)) = (&d.release, &d.channel) {
                return Some(format!("{r}/{c}"));
            }
        }
        // Legacy fallback: sdk.repo_release
        if let Some(rv) = self.sdk.as_ref().and_then(|s| s.repo_release.as_ref()) {
            return Some(rv.clone());
        }
        // Derive from distro.release/distro.channel (and distro.org)
        let release = self.get_distro_release()?;
        let channel = self.get_distro_feed_channel()?;
        Some(format!("{release}/{channel}"))
    }

    /// The releasever that `avocado.lock` pins for `target` (or the target
    /// that `resolve_target` picks), read with no network access and no
    /// write. Install commands export the same value through
    /// `AVOCADO_RELEASEVER`; this gives it to the commands that do not call
    /// `snapshot::resolve_and_apply`. An unreadable lock gives `None`, and
    /// the install that reads it next reports the error.
    fn read_locked_releasever(&self, config_path: &Path, target: Option<&str>) -> Option<String> {
        let target = crate::utils::target::resolve_target(target, self)?;
        let lock = crate::utils::lockfile::LockFile::load(&self.project_root(config_path)).ok()?;
        crate::utils::snapshot::pinned_releasever(self, &lock, &target)
    }

    /// Get distro release (feed year).
    /// Priority: AVOCADO_DISTRO_RELEASE > distro.release (aliased from distro.version)
    pub fn get_distro_release(&self) -> Option<String> {
        if let Ok(release) = env::var("AVOCADO_DISTRO_RELEASE") {
            return Some(release);
        }
        self.distro.as_ref()?.release.as_ref().cloned()
    }

    /// Get distro channel.
    /// Priority: AVOCADO_DISTRO_CHANNEL > distro.channel
    pub fn get_distro_channel(&self) -> Option<String> {
        if let Ok(channel) = env::var("AVOCADO_DISTRO_CHANNEL") {
            return Some(channel);
        }
        self.distro.as_ref()?.channel.as_ref().cloned()
    }

    /// The organization whose private feed serves the distro.
    /// Priority: AVOCADO_DISTRO_ORG > distro.org. An empty value means none, so
    /// CI can clear it with `AVOCADO_DISTRO_ORG=`.
    pub fn get_distro_org(&self) -> Option<String> {
        if let Ok(org) = env::var("AVOCADO_DISTRO_ORG") {
            return (!org.is_empty()).then_some(org);
        }
        self.distro
            .as_ref()?
            .org
            .as_ref()
            .filter(|o| !o.is_empty())
            .cloned()
    }

    /// The channel as it appears in feed paths: `orgs/<org>/<channel>` for an
    /// org's private feed, the channel itself otherwise. Everything that builds
    /// a path under `<repo_url>/<release>/` (the releasever, the snapshot
    /// pointer, a pinned snapshot, the add-on index) goes through this, so an
    /// org feed composes with snapshot pinning like the public one.
    pub fn get_distro_feed_channel(&self) -> Option<String> {
        let channel = self.get_distro_channel()?;
        Some(match self.get_distro_org() {
            Some(org) => format!("orgs/{org}/{channel}"),
            None => channel,
        })
    }

    /// Publish writes an organization UUID into the channel path in lowercase and feed
    /// paths are case-sensitive, so a UUID written in uppercase would be read from a
    /// directory nothing was published to. A slug is left as typed.
    pub fn validate_org_uuid_case(org: &str, subject: &str) -> Result<()> {
        let lower = org.to_ascii_lowercase();
        if org.len() == 36 && org != lower && uuid::Uuid::parse_str(org).is_ok() {
            anyhow::bail!(
                "{subject}: '{org}' is an organization UUID and must be written in lowercase \
                 ('{lower}'): the published feed path uses the lowercase form"
            );
        }
        Ok(())
    }

    /// `distro.org` is interpolated into the feed path, the token-mint URL and
    /// the generated dnf configuration, so it must be one URL-safe segment.
    pub fn validate_distro_org(&self) -> Result<()> {
        if let Some(org) = self.get_distro_org() {
            Self::validate_org_uuid_case(&org, "distro.org")?;
            let ok = org.starts_with(|c: char| c.is_ascii_alphanumeric())
                && org
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !ok {
                anyhow::bail!(
                    "distro.org: '{org}' must be a single path segment matching \
                     [A-Za-z0-9][A-Za-z0-9._-]* (it is part of the feed URL)"
                );
            }
        }
        Ok(())
    }

    /// Deprecated: use get_repo_url() instead
    pub fn get_sdk_repo_url(&self) -> Option<String> {
        self.get_repo_url()
    }

    /// Deprecated: use get_releasever() instead
    pub fn get_sdk_repo_release(&self) -> Option<String> {
        self.get_releasever()
    }

    /// Deprecated: use get_distro_release() instead
    pub fn get_distro_version(&self) -> Option<String> {
        self.get_distro_release()
    }

    /// Get the SDK container args from configuration: `sdk.container_args`
    /// followed by the `sdk.container` block.
    pub fn get_sdk_container_args(&self) -> Option<Vec<String>> {
        self.sdk.as_ref()?.all_container_args()
    }

    /// Get the disable_weak_dependencies setting from SDK configuration
    /// Returns the configured value or false (enable weak deps) if not set
    pub fn get_sdk_disable_weak_dependencies(&self) -> bool {
        self.sdk
            .as_ref()
            .and_then(|sdk| sdk.disable_weak_dependencies)
            .unwrap_or(false) // Default to false (enable weak dependencies)
    }

    /// Get the default rootfs definition from top-level config (entry named
    /// `default`, or — when only one entry exists — that single entry).
    /// Returns `None` when no rootfs is defined.
    pub fn rootfs_default(&self) -> Option<&ImageConfig> {
        self.select_rootfs_entry(None)
            .ok()
            .flatten()
            .map(|(_, c)| c)
    }

    /// Get the default initramfs definition from top-level config.
    pub fn initramfs_default(&self) -> Option<&ImageConfig> {
        get_default_or_singleton(self.initramfs.as_ref())
    }

    /// Get the default kernel definition from top-level config.
    pub fn kernel_default(&self) -> Option<&KernelConfig> {
        get_default_or_singleton(self.kernel.as_ref())
    }

    /// Get rootfs packages from top-level config.
    /// Defaults to `{ "avocado-pkg-rootfs": "*" }` when the section is absent.
    ///
    /// `target` is the sysroot's target and `parsed` the composed YAML: the set
    /// unions in `cryptsetup-var-udev` only when a runtime *for that target*
    /// opts into `var.encrypt` — see [`Self::var_encrypt_runtimes`].
    pub fn get_rootfs_packages(
        &self,
        parsed: Option<&serde_yaml::Value>,
        target: &str,
    ) -> Result<HashMap<String, serde_yaml::Value>> {
        let declared = match parsed {
            Some(parsed) => self
                .resolve_rootfs(parsed, target, None)?
                .and_then(|r| r.config.packages),
            None => self.rootfs_default().and_then(|r| r.packages.clone()),
        };
        let mut packages = match declared {
            Some(packages) => packages,
            None => {
                let mut default = HashMap::new();
                default.insert(
                    "avocado-pkg-rootfs".to_string(),
                    serde_yaml::Value::String("*".to_string()),
                );
                default
            }
        };
        if !self.var_encrypt_runtimes(parsed, target).is_empty() {
            // Re-creates /dev/mapper/var after switch-root (udev rule).
            packages
                .entry("cryptsetup-var-udev".to_string())
                .or_insert_with(|| serde_yaml::Value::String("*".to_string()));
        }
        Ok(packages)
    }

    /// Runtimes built for `target` that opt into `var.encrypt: true`.
    ///
    /// The one source for both halves of the feature — the sysroot package
    /// union ([`Self::get_rootfs_packages`] / [`Self::get_initramfs_packages`])
    /// and the initramfs marker `runtime build` writes — so they can never
    /// disagree on the flag or on the target.
    ///
    /// Target: sysroots are installed once per target and shared by every
    /// runtime on it, so a runtime counts iff this target is in its declared
    /// scope — `targets:` if present, else `target:`, else every target. Only
    /// some feeds publish `cryptsetup-var`, so a runtime that must not reach a
    /// given sysroot says so with `targets:`/`target:`; an unscoped opt-in that
    /// lands on a feed without the package fails loudly at install rather than
    /// being silently narrowed here.
    ///
    /// Flag: read from `parsed` (the composed YAML) with `target-<x>:`
    /// overrides resolved, exactly as `var.compression` / `var.subvolumes` /
    /// `var_files` are read at build time. Without `parsed` it falls back to
    /// the typed `runtimes.<r>.var.encrypt`, where overrides are invisible.
    /// Is `var.encrypt` true for this one runtime on this one target, with
    /// `target-<x>:` overrides resolved and **no scope filtering**?
    ///
    /// [`Self::var_encrypt_runtimes`] drops out-of-scope runtimes before it
    /// ever resolves the flag, so an override opting in for a target outside
    /// the declared scope is invisible there. The build guard needs to see
    /// exactly that case to refuse it instead of quietly building plaintext.
    pub fn var_encrypt_for_target(
        &self,
        parsed: Option<&serde_yaml::Value>,
        runtime: &str,
        target: &str,
    ) -> bool {
        let node = parsed
            .and_then(|p| p.get("runtimes")?.get(runtime))
            .cloned();
        match node {
            Some(node) => self
                .resolve_overrides_in_value(node, target, None, &format!("runtimes.{runtime}"))
                .get("var")
                .and_then(|v| v.get("encrypt"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            None => self
                .runtimes
                .as_ref()
                .and_then(|r| r.get(runtime))
                .and_then(|r| r.var.as_ref())
                .and_then(|v| v.encrypt)
                .unwrap_or(false),
        }
    }

    pub fn var_encrypt_runtimes(
        &self,
        parsed: Option<&serde_yaml::Value>,
        target: &str,
    ) -> Vec<String> {
        let Some(runtimes) = self.runtimes.as_ref() else {
            return Vec::new();
        };
        let mut names: Vec<String> = runtimes
            .iter()
            .filter(|(_, r)| {
                // Scope is declared, never inferred: `targets:` (a list) wins,
                // then `target:`, and an unscoped runtime counts for every
                // target it is built for.
                //
                // `default_target` is deliberately NOT consulted. It means "what
                // to build when the user does not say", so using it here made an
                // unrelated convenience field silently narrow a security opt-in:
                // a project with several supported_targets could encrypt on only
                // one of them, and a `target-<x>:` override for any other target
                // was rejected by this filter before its flag was ever read.
                runtime_in_scope(r, target)
            })
            .filter(|(name, r)| {
                let node = parsed
                    .and_then(|p| p.get("runtimes")?.get(name.as_str()))
                    .cloned();
                match node {
                    Some(node) => self
                        .resolve_overrides_in_value(node, target, None, &format!("runtimes.{name}"))
                        .get("var")
                        .and_then(|v| v.get("encrypt"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    None => r.var.as_ref().and_then(|v| v.encrypt).unwrap_or(false),
                }
            })
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    /// Get initramfs packages from top-level config.
    /// Defaults to `{ "avocado-pkg-initramfs": "*" }` when the section is absent.
    ///
    /// `parsed`/`target` scope the `cryptsetup-var` union — see [`Self::get_rootfs_packages`].
    pub fn get_initramfs_packages(
        &self,
        parsed: Option<&serde_yaml::Value>,
        target: &str,
    ) -> HashMap<String, serde_yaml::Value> {
        let mut packages = match self.initramfs_default().and_then(|i| i.packages.clone()) {
            Some(packages) => packages,
            None => {
                let mut default = HashMap::new();
                default.insert(
                    "avocado-pkg-initramfs".to_string(),
                    serde_yaml::Value::String("*".to_string()),
                );
                default
            }
        };
        if !self.var_encrypt_runtimes(parsed, target).is_empty() {
            // First-boot encrypt + unlock of /var. Its RDEPENDS bring the
            // target's key-store tooling (e.g. tpm2-tools on Jetson).
            packages
                .entry("cryptsetup-var".to_string())
                .or_insert_with(|| serde_yaml::Value::String("*".to_string()));
        }
        packages
    }

    /// Get initramfs filesystem format from top-level config.
    /// Defaults to `"cpio.zst"` when the section or field is absent.
    pub fn get_initramfs_filesystem(&self) -> String {
        self.initramfs_default()
            .and_then(|i| i.filesystem.clone())
            .unwrap_or_else(|| "cpio.zst".to_string())
    }

    /// Get signing keys mapping (name -> keyid or global name)
    #[cfg(test)]
    pub fn get_signing_keys(&self) -> Option<&HashMap<String, String>> {
        self.signing_keys.as_ref()
    }

    /// Get signing key ID by local config name.
    ///
    /// Returns the raw value from the signing_keys mapping. The value can be either:
    /// - A key ID (64-char hex hash of the public key)
    /// - A global registry key name (which should be resolved via `resolve_signing_key_reference`)
    #[allow(dead_code)] // Public API for future use
    pub fn get_signing_key_id(&self, name: &str) -> Option<&String> {
        self.signing_keys.as_ref()?.get(name)
    }

    /// Get all signing key names
    #[cfg(test)]
    pub fn get_signing_key_names(&self) -> Vec<String> {
        self.signing_keys
            .as_ref()
            .map(|keys| keys.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Resolve a signing key reference to an actual key ID.
    ///
    /// The reference can be:
    /// - A key ID directly (64-char hex hash of the public key)
    /// - A global registry key name (resolved to its key ID)
    ///
    /// Returns (key_name, key_id) where key_name is the name in the global registry.
    #[allow(dead_code)] // Public API for future use
    pub fn resolve_signing_key_reference(reference: &str) -> Option<(String, String)> {
        use crate::utils::signing_keys::KeysRegistry;

        let registry = KeysRegistry::load().ok()?;

        // First, try to find by global registry name
        if let Some(entry) = registry.get_key(reference) {
            return Some((reference.to_string(), entry.keyid.clone()));
        }

        // Reverse lookup by key ID. Several names can hold the same key, so
        // which alias comes back is unspecified.
        registry
            .keys
            .iter()
            .find(|(_, entry)| entry.keyid == reference)
            .map(|(name, entry)| (name.clone(), entry.keyid.clone()))
    }

    /// Resolve a runtime's signing configuration to `(declared name, key ID)`.
    ///
    /// The declared name — what the user wrote in `signing.key` — is what
    /// `.sig` files record and what build/deploy resolve against the registry,
    /// so it is never recovered by reverse lookup from the key ID.
    ///
    /// - `Ok(None)` — the runtime does not exist or declares no signing key.
    /// - `Err` — a key is declared but does not resolve on this host, or the
    ///   `signing_keys` mapping and the key registry disagree about which key
    ///   the declared name refers to.
    pub fn resolve_runtime_signing_key(
        &self,
        runtime_name: &str,
    ) -> Result<Option<(String, String)>> {
        let Some(declared) = self.get_runtime_signing_key_name(runtime_name) else {
            return Ok(None);
        };
        // Re-check resolvability: `get_runtime_signing_key` hands back an
        // unresolved mapping value as-is, and the signing service loads key
        // files by key ID.
        let resolved = self
            .get_runtime_signing_key(runtime_name)
            .filter(|keyid| Self::resolve_signing_key_reference(keyid).is_some());
        match resolved {
            Some(keyid) => {
                // The declared name can resolve two ways: through the
                // `signing_keys` mapping and directly in the key registry.
                // build/deploy use only the registry, so if the two disagree
                // this command would sign with a different key than they do.
                if let Some((_, direct)) = Self::resolve_signing_key_reference(&declared) {
                    if direct != keyid {
                        anyhow::bail!(
                            "Signing key '{declared}' for runtime '{runtime_name}' is \
                             ambiguous: the signing_keys mapping resolves it to key ID \
                             {keyid}, but the key registry resolves '{declared}' to \
                             {direct}. Remove or update the signing_keys entry so both \
                             agree"
                        );
                    }
                }
                Ok(Some((declared, keyid)))
            }
            None => {
                // Name the mapping value when the declared name is an alias:
                // `signing-keys list` will never show the alias.
                let via = self
                    .get_signing_key_id(&declared)
                    .filter(|value| *value != &declared)
                    .map(|value| format!(" (signing_keys maps it to '{value}')"))
                    .unwrap_or_default();
                anyhow::bail!(
                    "Signing key '{declared}'{via} is configured for runtime \
                     '{runtime_name}' but could not be resolved; run `avocado signing-keys \
                     list` to view available keys"
                )
            }
        }
    }

    /// Get the declared version for a runtime, if any.
    /// Returns None if the runtime doesn't exist or has no version field.
    pub fn get_runtime_version(&self, runtime_name: &str) -> Option<String> {
        let runtime_config = self.runtimes.as_ref()?.get(runtime_name)?;
        runtime_config.version.clone()
    }

    /// Returns Some(key_name) if the runtime has a signing configuration declared,
    /// None if the runtime doesn't exist or has no signing section. An empty or
    /// whitespace-only key (e.g. an env interpolation that expanded to nothing)
    /// is treated as undeclared, not as an unresolvable key.
    #[allow(dead_code)] // Public API for future use
    pub fn get_runtime_signing_key_name(&self, runtime_name: &str) -> Option<String> {
        let runtime_config = self.runtimes.as_ref()?.get(runtime_name)?;
        runtime_config
            .signing
            .as_ref()?
            .key
            .clone()
            .filter(|key| !key.trim().is_empty())
    }

    /// The runtime's boot-FIT signing choice: `(fit_key, fit_unsigned)`.
    /// Both set is a configuration error, reported by the caller.
    pub fn get_runtime_fit_signing(&self, runtime_name: &str) -> (Option<String>, bool) {
        let signing = self
            .runtimes
            .as_ref()
            .and_then(|r| r.get(runtime_name))
            .and_then(|r| r.signing.as_ref());
        (
            signing
                .and_then(|s| s.fit_key.clone())
                .filter(|k| !k.trim().is_empty()),
            signing.and_then(|s| s.fit_unsigned).unwrap_or(false),
        )
    }

    /// Whether the bootloader should be rebuilt to enforce `fit_key`
    /// (`signing.fit_key_in_bootloader`, default true).
    pub fn get_runtime_fit_key_in_bootloader(&self, runtime_name: &str) -> bool {
        self.runtimes
            .as_ref()
            .and_then(|r| r.get(runtime_name))
            .and_then(|r| r.signing.as_ref())
            .and_then(|s| s.fit_key_in_bootloader)
            .unwrap_or(true)
    }

    /// Get the declared content key name for a runtime (for signing delegated-targets only).
    ///
    /// Returns Some(key_name) if the runtime has a content_key configured,
    /// None if not set (caller should fall back to the signing key or auto-generate).
    pub fn get_runtime_content_key_name(&self, runtime_name: &str) -> Option<String> {
        let runtime_config = self.runtimes.as_ref()?.get(runtime_name)?;
        runtime_config.signing.as_ref()?.content_key.clone()
    }

    /// Resolve the Connect server key for a runtime.
    /// Per-runtime signing.server_key takes priority, falls back to connect.server_key.
    pub fn get_server_key_for_runtime(&self, runtime_name: &str) -> Option<String> {
        // Per-runtime override
        if let Some(runtime_config) = self.runtimes.as_ref().and_then(|r| r.get(runtime_name)) {
            if let Some(signing) = &runtime_config.signing {
                if signing.server_key.is_some() {
                    return signing.server_key.clone();
                }
            }
        }
        // Global fallback
        self.connect.as_ref()?.server_key.clone()
    }

    /// Get signing key for a specific runtime
    ///
    /// The signing key reference in the config can be either:
    /// - A key ID (64-char hex hash)
    /// - A global registry key name
    ///
    /// Returns the resolved key ID.
    #[allow(dead_code)] // Public API for future use
    pub fn get_runtime_signing_key(&self, runtime_name: &str) -> Option<String> {
        let runtime_config = self.runtimes.as_ref()?.get(runtime_name)?;
        let signing_key_name = runtime_config.signing.as_ref()?.key.as_ref()?;

        // First, check the local signing_keys mapping
        if let Some(key_ref) = self.get_signing_key_id(signing_key_name) {
            // The value can be a key ID or a global name, resolve it
            if let Some((_, keyid)) = Self::resolve_signing_key_reference(key_ref) {
                return Some(keyid);
            }
            // If resolution fails, return the value as-is (might be a key ID not yet in registry)
            return Some(key_ref.clone());
        }

        // If not in local mapping, try resolving signing_key_name directly as a global reference
        if let Some((_, keyid)) = Self::resolve_signing_key_reference(signing_key_name) {
            return Some(keyid);
        }

        None
    }

    /// Get provision profile configuration
    pub fn get_provision_profile(&self, profile_name: &str) -> Option<&ProvisionProfileConfig> {
        self.provision_profiles.as_ref()?.get(profile_name)
    }

    /// Get container args from provision profile, on their own; the merge
    /// applies the profile's block over the SDK's args as well.
    #[cfg(test)]
    pub fn get_provision_profile_container_args(&self, profile_name: &str) -> Option<Vec<String>> {
        let profile = self.get_provision_profile(profile_name)?;
        ContainerConfig::with_args(&profile.container_args, &profile.container)
    }

    /// Get the state file path for a provision profile.
    /// Returns the configured state_file path, or the default `.avocado/provision-{profile}.state` if not set.
    /// The path is relative to src_dir.
    pub fn get_provision_state_file(&self, profile_name: &str) -> String {
        self.get_provision_profile(profile_name)
            .and_then(|p| p.state_file.clone())
            .unwrap_or_else(|| format!(".avocado/provision-{profile_name}.state"))
    }

    /// Get the resolved source directory path
    /// Best-effort project root for resolving project-relative paths
    /// (`post_install` / `post_build` scripts, etc.) when reading them off
    /// disk on the host. Uses the resolved `src_dir` when set, otherwise
    /// falls back to the directory containing the config file.
    pub fn project_root<P: AsRef<Path>>(&self, config_path: P) -> PathBuf {
        self.get_resolved_src_dir(&config_path)
            .unwrap_or_else(|| config_file_dir(config_path.as_ref()).to_path_buf())
    }

    /// If src_dir is configured, it resolves relative paths relative to the config file
    /// If not configured, returns None (use default behavior)
    pub fn get_resolved_src_dir<P: AsRef<Path>>(&self, config_path: P) -> Option<PathBuf> {
        self.src_dir.as_ref().map(|src_dir| {
            let path = Path::new(src_dir);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                // Resolve relative to config file directory
                let config_dir = config_file_dir(config_path.as_ref());
                config_dir.join(path).canonicalize().unwrap_or_else(|_| {
                    // If canonicalize fails, just join the paths
                    config_dir.join(path)
                })
            }
        })
    }

    /// Resolve a path relative to src_dir if it's relative, or use as-is if absolute
    /// If src_dir is not configured, resolve relative to config file directory
    pub fn resolve_path_relative_to_src_dir<P: AsRef<Path>>(
        &self,
        config_path: P,
        path: &str,
    ) -> PathBuf {
        let target_path = Path::new(path);

        if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            // Try to resolve relative to src_dir first
            if let Some(src_dir) = self.get_resolved_src_dir(&config_path) {
                src_dir.join(target_path)
            } else {
                // Fallback to config file directory
                let config_dir = config_file_dir(config_path.as_ref());
                config_dir.join(target_path)
            }
        }
    }

    /// Get stone include paths for a runtime and convert them to container paths.
    ///
    /// Returns a **colon-separated** string of paths from the container's
    /// perspective, matching the `IFS=':'` split every `avocado-build-<target>`
    /// and `avocado-provision-<target>` hook performs on it. A path containing
    /// a colon cannot be expressed; a path containing a space survives this
    /// join but not every reader (see `var_image.rs`, which flattens the list
    /// into one scalar).
    ///
    /// The composed list is built from two origins, in this
    /// priority order (earlier entries win on stone's first-hit search):
    ///
    /// 1. **Runtime-level** `runtimes.<name>.stone_include_paths` — paths
    ///    declared by the consumer's own avocado.yaml. Resolved relative to
    ///    the consumer's src_dir and emitted as `/opt/src/<path>`.
    /// 2. **Per-extension** `extensions.<ext>.stone_include_paths`, walked
    ///    in the order extensions appear in the runtime's `extensions: [...]`
    ///    array. Each path is emitted *scoped to that extension's location*:
    ///    - **Local / inline** extensions (defined in the consumer's own
    ///      avocado.yaml) emit `/opt/src/<path>` — same project as the
    ///      consumer.
    ///    - **Remote** extensions (Package / Git / Path source, fetched
    ///      into the SDK at `/opt/_avocado/<target>/includes/<ext-name>/`)
    ///      emit `/opt/_avocado/<target>/includes/<ext-name>/<path>`. This
    ///      is the same scoping rule the existing `overlay:` field uses,
    ///      so an extension's relative path always resolves to the
    ///      extension's own working tree, never to a coincidentally-named
    ///      directory in the consumer's project. (Absolute path rather
    ///      than `$AVOCADO_PREFIX/...` because the recipe scripts that
    ///      consume `AVOCADO_STONE_INCLUDE_PATHS` don't re-expand shell
    ///      variables embedded in env var values.)
    ///
    /// Absolute paths are emitted verbatim regardless of origin.
    /// Duplicates are de-duplicated, preserving the highest-priority
    /// occurrence.
    pub fn get_stone_include_paths_for_runtime<P: AsRef<Path>>(
        &self,
        runtime_name: &str,
        target: &str,
        config_path: P,
    ) -> Result<Option<String>> {
        let config_path_str = config_path
            .as_ref()
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in config path"))?;
        let merged_runtime =
            self.get_merged_runtime_config(runtime_name, target, config_path_str)?;
        let Some(merged_runtime) = merged_runtime else {
            return Ok(None);
        };

        // Resolve the consumer project's src_dir once for the /opt/src/ path
        // emission used by both runtime-level entries and local-extension
        // entries.
        let consumer_src_dir = self.get_resolved_src_dir(&config_path).unwrap_or_else(|| {
            config_path
                .as_ref()
                .parent()
                .unwrap_or(Path::new("."))
                .to_path_buf()
        });

        // Helper: convert a path declared against the consumer project's
        // src_dir into a /opt/src/<...> container path. Mirrors the legacy
        // resolution behavior so existing runtime-level paths stay byte-
        // identical to the previous CLI output.
        //
        // The result is a path inside the container, so it is judged and
        // written by POSIX rules whatever the host: a leading `/` means
        // absolute (the host's own test says otherwise on Windows), and the
        // relative part is joined with `/`, never the host's separator.
        let is_container_absolute = |path: &str| path.starts_with('/');
        let to_consumer_opt_src = |path: &str| -> String {
            if is_container_absolute(path) {
                return path.to_string();
            }
            let resolved = self.resolve_path_relative_to_src_dir(&config_path, path);
            if let Ok(relative) = resolved.strip_prefix(&consumer_src_dir) {
                let relative = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                format!("/opt/src/{relative}")
            } else {
                format!("/opt/src/{path}")
            }
        };

        // Helper: convert a path declared by a remote extension into the
        // absolute container path under /opt/_avocado/<target>/includes/.
        //
        // Why absolute and not "$AVOCADO_PREFIX/...": this string ends up
        // as an entry inside the AVOCADO_STONE_INCLUDE_PATHS env var. The
        // recipe scripts split that var with `IFS=':' read -ra PATHS` — bash
        // does NOT perform variable
        // expansion on the contents of an env var value, so a literal
        // "$AVOCADO_PREFIX" survives unchanged into stone's `-i` flag and
        // resolves to a non-existent path. The SDK convention is
        // `/opt/_avocado/<MACHINE_SHORT_NAME>/`, where MACHINE_SHORT_NAME
        // is the target name (set by meta-avocado/conf/distro/avocado.inc
        // as `MACHINE - "avocado-"`), so we emit that path directly.
        //
        // Extension working trees are bind-mounted/fetched into
        // /opt/_avocado/<target>/includes/<ext-name>/ at SDK prep time —
        // any relative path the extension declares resolves there, not to
        // /opt/src (the consumer's project).
        let to_remote_extension_path = |ext_name: &str, path: &str| -> String {
            if is_container_absolute(path) {
                return path.to_string();
            }
            format!("/opt/_avocado/{target}/includes/{ext_name}/{path}")
        };

        let mut composed_paths: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let push_unique =
            |composed: &mut Vec<String>, seen: &mut HashSet<String>, value: String| {
                if seen.insert(value.clone()) {
                    composed.push(value);
                }
            };

        // 1. Runtime-level paths (highest priority).
        if let Some(arr) = merged_runtime
            .get("stone_include_paths")
            .and_then(|v| v.as_sequence())
        {
            for v in arr {
                if let Some(path) = v.as_str() {
                    push_unique(&mut composed_paths, &mut seen, to_consumer_opt_src(path));
                }
            }
        }

        // 2. Per-extension paths, in the order extensions appear in the
        //    runtime's `extensions: [...]` array.
        //
        //    Critical: read extension content from the **composed** merged
        //    value, not the raw on-disk consumer config. Remote extensions
        //    (`source: { type: path | git | package, ... }`) only have their
        //    `source:` block in the consumer's yaml; their actual fields —
        //    including their own `stone_include_paths` — live in the fetched
        //    extension's avocado.yaml and are merged into `merged_value`
        //    during `load_composed`. Reading from `get_merged_ext_config`
        //    here would silently drop those entries.
        if let Some(extensions) = merged_runtime
            .get("extensions")
            .and_then(|v| v.as_sequence())
        {
            // Lazily load the composed config — only if the runtime
            // actually references at least one extension. Skips the load
            // entirely for runtime-only configurations.
            let composed = Self::load_composed(config_path.as_ref(), Some(target))
                .with_context(|| format!("Failed to load composed config: {config_path_str}"))?;

            for ext_val in extensions {
                let Some(spec) =
                    crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(ext_val)
                else {
                    continue;
                };
                let ext_name = spec.name.as_str();

                // Look up the extension's content in the composed merged
                // value. Handles template keys like
                // `avocado-bsp-{{ avocado.target }}` via the same direct-
                // then-interpolated pattern used by `find_ext_in_mapping`
                // in commands/ext/mod.rs.
                let Some(ext_value) = composed.merged_value.get("extensions").and_then(|exts| {
                    exts.get(ext_name).or_else(|| {
                        use crate::utils::interpolation::interpolate_name;
                        exts.as_mapping().and_then(|m| {
                            m.iter().find_map(|(k, v)| {
                                let key_str = k.as_str()?;
                                if key_str.contains("{{")
                                    && interpolate_name(key_str, target) == ext_name
                                {
                                    Some(v)
                                } else {
                                    None
                                }
                            })
                        })
                    })
                }) else {
                    continue;
                };

                let Some(arr) = ext_value
                    .get("stone_include_paths")
                    .and_then(|v| v.as_sequence())
                else {
                    continue;
                };

                // Determine local vs remote by the presence of a `source:`
                // field on the extension. Remote extensions (path / git /
                // package source) are installed under
                // $AVOCADO_PREFIX/includes/<ext-name>/ at SDK preparation
                // time — relative paths the extension declares must
                // resolve there, never against the consumer project's
                // src_dir. Inline extensions have no `source:` and live in
                // the consumer's own avocado.yaml, so /opt/src/<path>
                // applies. (Using the merged_value field avoids depending
                // on extension_sources being populated, which only happens
                // after `avocado ext install` for some sources.)
                let is_remote = ext_value.get("source").is_some();

                for v in arr {
                    if let Some(path) = v.as_str() {
                        let container_path = if is_remote {
                            to_remote_extension_path(ext_name, path)
                        } else {
                            // Local / inline extension: defined in the
                            // consumer's own avocado.yaml, so its relative
                            // paths resolve against the consumer src_dir
                            // exactly like a runtime-level entry.
                            to_consumer_opt_src(path)
                        };
                        push_unique(&mut composed_paths, &mut seen, container_path);
                    }
                }
            }
        }

        if composed_paths.is_empty() {
            Ok(None)
        } else {
            // Colon, not space. The `avocado-build-<target>` hooks that consume
            // this read it as `IFS=':' read -ra PATHS`, so a space-joined value
            // with two entries reached stone as one `-i` argument naming a path
            // that does not exist. A path holding a space is likewise one entry
            // here and one there.
            Ok(Some(composed_paths.join(":")))
        }
    }

    /// Get stone manifest for a runtime and convert it to a container path
    /// Returns the absolute path from the container's perspective (e.g., "/opt/src/stone-qemux86-64.json")
    pub fn get_stone_manifest_for_runtime<P: AsRef<Path>>(
        &self,
        runtime_name: &str,
        target: &str,
        config_path: P,
    ) -> Result<Option<String>> {
        // Get merged runtime config to include target-specific overrides
        let config_path_str = config_path
            .as_ref()
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid UTF-8 in config path"))?;
        let merged_runtime =
            self.get_merged_runtime_config(runtime_name, target, config_path_str)?;

        // Extract stone_manifest value
        let stone_manifest: Option<String> = merged_runtime
            .as_ref()
            .and_then(|runtime| runtime.get("stone_manifest"))
            .and_then(|manifest| manifest.as_str())
            .map(|s| s.to_string());

        if let Some(manifest_path) = stone_manifest {
            // Convert to container path (/opt/src/<path>)
            Ok(Some(format!("/opt/src/{manifest_path}")))
        } else {
            Ok(None)
        }
    }

    /// Load and parse external extension configuration from a config file
    /// Returns a map of extension name to extension configuration
    pub fn load_external_extensions<P: AsRef<Path>>(
        &self,
        config_path: P,
        external_config_path: &str,
    ) -> Result<HashMap<String, serde_yaml::Value>> {
        let resolved_path =
            self.resolve_path_relative_to_src_dir(&config_path, external_config_path);

        if !resolved_path.exists() {
            return Err(anyhow::anyhow!(
                "External extension config file not found: {}",
                resolved_path.display()
            ));
        }

        let content = std::fs::read_to_string(&resolved_path).with_context(|| {
            format!(
                "Failed to read external config file: {}",
                resolved_path.display()
            )
        })?;

        let parsed = Self::parse_config_value(
            resolved_path.to_str().unwrap_or(external_config_path),
            &content,
        )?;

        let mut external_extensions = HashMap::new();

        // Find all ext.* sections in the external config
        if let Some(ext_section) = parsed.get("extensions").and_then(|e| e.as_mapping()) {
            for (ext_name_key, ext_config) in ext_section {
                if let Some(ext_name) = ext_name_key.as_str() {
                    external_extensions.insert(ext_name.to_string(), ext_config.clone());
                }
            }
        }

        Ok(external_extensions)
    }

    /// Parse the source field from an extension configuration
    ///
    /// Returns Some(ExtensionSource) if the extension has a source field,
    /// None if it's a local extension (no source field).
    ///
    /// `ext_config` must already be interpolated. Templates inside source
    /// fields (e.g. `url`, `ref`, `sparse_checkout`, `version`, `path`,
    /// `include`) are deserialized verbatim — they are not resolved here.
    pub fn parse_extension_source(
        ext_name: &str,
        ext_config: &serde_yaml::Value,
    ) -> Result<Option<ExtensionSource>> {
        let source = ext_config.get("source");

        match source {
            None => Ok(None), // Local extension
            Some(source_value) => {
                // Deserialize the source block into ExtensionSource
                let source: ExtensionSource = serde_yaml::from_value(source_value.clone())
                    .with_context(|| {
                        format!("Failed to parse source configuration for extension '{ext_name}'")
                    })?;
                Ok(Some(source))
            }
        }
    }

    /// Discover all remote extensions in the configuration
    ///
    /// Returns a list of (extension_name, ExtensionSource) tuples for extensions
    /// that have a `source` field in their configuration.
    ///
    /// If `target` is provided, extension names containing `{{ avocado.target }}`
    /// will be interpolated with the target value.
    pub fn discover_remote_extensions(
        config_path: &str,
        target: Option<&str>,
    ) -> Result<Vec<(String, ExtensionSource)>> {
        let content = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;
        let parsed = Self::parse_config_value_with_interpolation(config_path, &content, target)?;

        Self::discover_remote_extensions_from_value(&parsed)
    }

    /// Discover remote extensions from a parsed config value.
    ///
    /// The caller is responsible for ensuring `parsed` has already been
    /// interpolated (e.g. via `parse_config_value_with_interpolation` or
    /// `interpolation::interpolate_config`). All template strings inside
    /// extension names and source blocks must be resolved before this runs;
    /// otherwise they will be passed verbatim into `ExtensionSource` fields
    /// like `Git.url` and `Git.sparse_checkout`.
    pub fn discover_remote_extensions_from_value(
        parsed: &serde_yaml::Value,
    ) -> Result<Vec<(String, ExtensionSource)>> {
        let mut remote_extensions = Vec::new();

        if let Some(ext_section) = parsed.get("extensions").and_then(|e| e.as_mapping()) {
            for (ext_name_key, ext_config) in ext_section {
                if let Some(ext_name) = ext_name_key.as_str() {
                    if let Some(source) = Self::parse_extension_source(ext_name, ext_config)? {
                        remote_extensions.push((ext_name.to_string(), source));
                    }
                }
            }
        }

        Ok(remote_extensions)
    }

    /// Get the path where remote extensions should be installed on the host filesystem.
    ///
    /// This resolves the Docker volume mountpoint to access `$AVOCADO_PREFIX/includes` from the host.
    /// Returns: `<volume_mountpoint>/<target>/includes/`
    ///
    /// Falls back to `<src_dir>/.avocado/<target>/includes/` if volume state is not available.
    pub fn get_extensions_dir(&self, config_path: &str, target: &str) -> PathBuf {
        let src_dir = self.get_resolved_src_dir(config_path).unwrap_or_else(|| {
            PathBuf::from(config_path)
                .parent()
                .unwrap_or(Path::new("."))
                .to_path_buf()
        });

        // Try to load volume state and get the mountpoint. The state file is
        // keyed on the working directory, not on `src_dir`.
        if let Ok(Some(volume_state)) = crate::utils::volume::VolumeState::load_from_current_dir() {
            // Use synchronous Docker inspect to get the mountpoint
            if let Ok(mountpoint) =
                crate::utils::ext_source_reader::volume_mountpoint(&volume_state)
            {
                return mountpoint.join(target).join("includes");
            }
        }

        // Fallback: use a local path in src_dir for development/testing
        src_dir.join(".avocado").join(target).join("includes")
    }

    /// Get the path where a specific remote extension should be installed
    ///
    /// Returns: `<volume_mountpoint>/<target>/includes/<ext_name>/`
    pub fn get_extension_install_path(
        &self,
        config_path: &str,
        ext_name: &str,
        target: &str,
    ) -> PathBuf {
        self.get_extensions_dir(config_path, target).join(ext_name)
    }

    /// Find an extension in the full dependency tree (local and external)
    /// This is a comprehensive search that looks through all runtime dependencies
    /// and their transitive extension dependencies
    /// Whether `extensions.<name>` exists in an already-interpolated value.
    fn find_ext_key(parsed: &serde_yaml::Value, extension_name: &str) -> Option<()> {
        parsed
            .get("extensions")?
            .as_mapping()?
            .keys()
            .filter_map(|k| k.as_str())
            .any(|k| k == extension_name)
            .then_some(())
    }

    pub fn find_extension_in_dependency_tree(
        &self,
        config_path: &str,
        extension_name: &str,
        target: &str,
    ) -> Result<Option<ExtensionLocation>> {
        let content = std::fs::read_to_string(config_path)?;
        let mut parsed =
            Self::parse_config_value_with_interpolation(config_path, &content, Some(target))?;

        // Reading only the on-disk file misses extensions the depsolver pulled
        // in: a `depends_on` target is named nowhere in the consumer's yaml, so
        // `ext install <that name>` reported "not found in configuration" for
        // an extension `ext list` had just shown. Fall back to the composed
        // value, which merges the installroot.
        //
        // Composition is the slower path, so it is only consulted when the
        // cheap lookup comes up empty.
        if Self::find_ext_key(&parsed, extension_name).is_none() {
            if let Ok(composed) = Self::load_composed(config_path, Some(target)) {
                if Self::find_ext_key(&composed.merged_value, extension_name).is_some() {
                    parsed = composed.merged_value;
                }
            }
        }

        // First check if it's defined in the ext section.
        // Keys are already interpolated by parse_config_value_with_interpolation.
        if let Some(ext_section) = parsed.get("extensions") {
            if let Some(ext_map) = ext_section.as_mapping() {
                for (ext_key, ext_config) in ext_map {
                    if let Some(name) = ext_key.as_str() {
                        if name == extension_name {
                            if let Some(source) =
                                Self::parse_extension_source(extension_name, ext_config)?
                            {
                                return Ok(Some(ExtensionLocation::Remote {
                                    name: extension_name.to_string(),
                                    source,
                                }));
                            }
                            return Ok(Some(ExtensionLocation::Local {
                                name: extension_name.to_string(),
                                config_path: config_path.to_string(),
                            }));
                        }
                    }
                }
            }
        }

        // If not found in ext section, search through runtime extensions array
        let runtime_section = parsed.get("runtimes").and_then(|r| r.as_mapping());

        if let Some(runtime_section) = runtime_section {
            for (runtime_name_key, _) in runtime_section {
                if let Some(runtime_name) = runtime_name_key.as_str() {
                    let merged_runtime =
                        self.get_merged_runtime_config(runtime_name, target, config_path)?;
                    if let Some(merged_value) = merged_runtime {
                        if let Some(extensions) =
                            merged_value.get("extensions").and_then(|e| e.as_sequence())
                        {
                            for ext in extensions {
                                if let Some(spec) =
                                    crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(ext)
                                {
                                    if spec.name == extension_name {
                                        if let Some(ext_section) = parsed.get("extensions") {
                                            if let Some(ext_map) = ext_section.as_mapping() {
                                                for (ext_key, ext_config) in ext_map {
                                                    if let Some(name) = ext_key.as_str() {
                                                        if name == extension_name {
                                                            if let Some(source) =
                                                                Self::parse_extension_source(
                                                                    extension_name,
                                                                    ext_config,
                                                                )?
                                                            {
                                                                return Ok(Some(
                                                                    ExtensionLocation::Remote {
                                                                        name: extension_name
                                                                            .to_string(),
                                                                        source,
                                                                    },
                                                                ));
                                                            }
                                                            return Ok(Some(
                                                                ExtensionLocation::Local {
                                                                    name: extension_name
                                                                        .to_string(),
                                                                    config_path: config_path
                                                                        .to_string(),
                                                                },
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    /// Expand environment variables in a string
    pub fn expand_env_vars(input: &str) -> String {
        let mut result = input.to_string();

        // Find and replace $VAR and ${VAR} patterns
        while let Some(start) = result.find('$') {
            let after_dollar = &result[start + 1..];

            let (var_name, end_pos) = if after_dollar.starts_with('{') {
                // Handle ${VAR} format
                if let Some(close_brace) = after_dollar.find('}') {
                    let var_name = &after_dollar[1..close_brace];
                    (var_name, start + close_brace + 2)
                } else {
                    // Malformed ${VAR without closing brace, skip this $
                    result.replace_range(start..start + 1, "\\$");
                    continue;
                }
            } else {
                // Handle $VAR format (alphanumeric + underscore)
                let var_end = after_dollar
                    .find(|c: char| !c.is_alphanumeric() && c != '_')
                    .unwrap_or(after_dollar.len());

                if var_end == 0 {
                    // Just a lone $, skip it
                    result.replace_range(start..start + 1, "\\$");
                    continue;
                }

                let var_name = &after_dollar[..var_end];
                (var_name, start + var_end + 1)
            };

            // Get the environment variable value
            let var_value = std::env::var(var_name).unwrap_or_default();

            // Replace the variable reference with its value
            let pattern_start = start;
            result.replace_range(pattern_start..end_pos, &var_value);
        }

        // Unescape any literal $ that were escaped
        result.replace("\\$", "$")
    }

    /// Process container args by expanding environment variables
    /// This is a universal function that can be used by any command
    pub fn process_container_args(args: Option<&Vec<String>>) -> Option<Vec<String>> {
        args.map(|args_vec| {
            args_vec
                .iter()
                .map(|arg| Self::expand_env_vars(arg))
                .collect()
        })
    }

    /// Merge SDK container args from config with CLI args, expanding environment variables
    /// Returns a new Vec containing config args first, then CLI args
    pub fn merge_sdk_container_args(&self, cli_args: Option<&Vec<String>>) -> Option<Vec<String>> {
        let config_args = self.get_sdk_container_args();

        match (config_args.as_ref(), cli_args) {
            (Some(config), Some(cli)) => {
                let mut merged = Self::process_container_args(Some(config)).unwrap_or_default();
                merged.extend(Self::process_container_args(Some(cli)).unwrap_or_default());
                Some(merged)
            }
            (Some(config), None) => Self::process_container_args(Some(config)),
            (None, Some(cli)) => Self::process_container_args(Some(cli)),
            (None, None) => None,
        }
    }

    /// Merge SDK container args, provision profile container args, and CLI args
    /// Returns a new Vec containing: SDK args first, then provision profile args, then CLI args
    /// This ensures SDK defaults are used as a base, with provision profiles and CLI overriding
    /// Duplicate args are removed (later args take precedence for flags with values)
    pub fn merge_provision_container_args(
        &self,
        provision_profile: Option<&str>,
        cli_args: Option<&Vec<String>>,
    ) -> Option<Vec<String>> {
        // SDK first, then the profile's `container_args`, then its block, which
        // replaces what it names in both: a profile's network or mount must
        // not end up beside the SDK's, which docker refuses.
        let profile = provision_profile.and_then(|name| self.get_provision_profile(name));
        let mut inherited = self.get_sdk_container_args();
        if let Some(args) = profile.and_then(|p| p.container_args.as_ref()) {
            inherited
                .get_or_insert_with(Vec::new)
                .extend(args.iter().cloned());
        }
        let inherited = match profile {
            Some(profile) => ContainerConfig::with_args(&inherited, &profile.container),
            None => inherited,
        };

        // Then CLI
        let mut all_args: Vec<String> =
            Self::process_container_args(inherited.as_ref()).unwrap_or_default();

        if let Some(cli) = cli_args {
            all_args.extend(Self::process_container_args(Some(cli)).unwrap_or_default());
        }

        if all_args.is_empty() {
            return None;
        }

        // Deduplicate args, keeping the last occurrence for flags with values
        // This allows provision profile and CLI to override SDK defaults
        let deduped = Self::deduplicate_container_args(all_args);

        if deduped.is_empty() {
            None
        } else {
            Some(deduped)
        }
    }

    /// Deduplicate container args, keeping the last occurrence for each unique arg or flag
    /// Handles both standalone flags (--privileged) and flag-value pairs (-v /dev:/dev, --network=host)
    fn deduplicate_container_args(args: Vec<String>) -> Vec<String> {
        use std::collections::HashSet;

        // First pass: identify which args are flags that take a separate value argument
        // (e.g., -v, -e, --volume, --env, etc.)
        let flags_with_separate_values: HashSet<&str> = [
            "-v",
            "--volume",
            "-e",
            "--env",
            "-p",
            "--publish",
            "-w",
            "--workdir",
            "-u",
            "--user",
            "-l",
            "--label",
            "--mount",
            "--device",
            "--add-host",
            "--dns",
            "--cap-add",
            "--cap-drop",
            "--security-opt",
            "--ulimit",
        ]
        .iter()
        .cloned()
        .collect();

        // Parse args into (key, full_representation) pairs for deduplication
        // key is used for deduplication, full_representation is what we keep
        let mut parsed_args: Vec<(String, Vec<String>)> = Vec::new();
        let mut i = 0;

        while i < args.len() {
            let arg = &args[i];

            if flags_with_separate_values.contains(arg.as_str()) && i + 1 < args.len() {
                // Flag with separate value: combine flag and value as key
                let value = &args[i + 1];
                let key = format!("{arg} {value}");
                parsed_args.push((key, vec![arg.clone(), value.clone()]));
                i += 2;
            } else if arg.starts_with('-') && arg.contains('=') {
                // Flag with inline value (e.g., --network=host)
                // Use just the flag name as key for network/other single-value flags
                let flag_name = arg.split('=').next().unwrap_or(arg);
                let key = flag_name.to_string();
                parsed_args.push((key, vec![arg.clone()]));
                i += 1;
            } else if arg.starts_with('-') {
                // Standalone flag (e.g., --privileged, --rm)
                parsed_args.push((arg.clone(), vec![arg.clone()]));
                i += 1;
            } else {
                // Non-flag argument (shouldn't happen normally, but handle it)
                parsed_args.push((arg.clone(), vec![arg.clone()]));
                i += 1;
            }
        }

        // Deduplicate by key, keeping the last occurrence
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut result: Vec<Vec<String>> = Vec::new();

        // Iterate in reverse to keep last occurrence, then reverse the result
        for (key, values) in parsed_args.into_iter().rev() {
            if !seen_keys.contains(&key) {
                seen_keys.insert(key);
                result.push(values);
            }
        }

        result.reverse();
        result.into_iter().flatten().collect()
    }

    /// Get compile section dependencies
    pub fn get_compile_dependencies(&self) -> HashMap<String, &HashMap<String, serde_yaml::Value>> {
        let mut compile_deps = HashMap::new();

        if let Some(sdk) = &self.sdk {
            if let Some(compile) = &sdk.compile {
                for (section_name, compile_config) in compile {
                    if let Some(dependencies) = &compile_config.packages {
                        compile_deps.insert(section_name.clone(), dependencies);
                    }
                }
            }
        }

        compile_deps
    }

    /// Check if there are any compile sections defined (regardless of whether they have dependencies)
    ///
    /// This is used to determine if the target-sysroot should be installed.
    /// The target-sysroot is needed whenever there's any `sdk.compile.<name>` section,
    /// even if it doesn't define any dependencies.
    pub fn has_compile_sections(&self) -> bool {
        if let Some(sdk) = &self.sdk {
            if let Some(compile) = &sdk.compile {
                return !compile.is_empty();
            }
        }
        false
    }

    /// Get extension SDK dependencies from configuration
    /// Returns a HashMap where keys are extension names and values are their SDK dependencies
    pub fn get_extension_sdk_dependencies(
        &self,
        config_content: &str,
    ) -> Result<HashMap<String, HashMap<String, serde_yaml::Value>>> {
        self.get_extension_sdk_dependencies_with_config_path(config_content, None)
    }

    /// Get extension SDK dependencies from configuration, including nested external extension dependencies
    /// Returns a HashMap where keys are extension names and values are their SDK dependencies
    pub fn get_extension_sdk_dependencies_with_config_path(
        &self,
        config_content: &str,
        config_path: Option<&str>,
    ) -> Result<HashMap<String, HashMap<String, serde_yaml::Value>>> {
        self.get_extension_sdk_dependencies_with_config_path_and_target(
            config_content,
            config_path,
            None,
        )
    }

    /// Get extension SDK dependencies from configuration, including nested external extension dependencies and target-specific dependencies
    /// Returns a HashMap where keys are extension names and values are their SDK dependencies
    /// Merge an extension's per-target `sdk.packages` into `merged_deps`,
    /// honoring BOTH the preferred `target-<name>:` override key and the legacy
    /// bare `<name>:` key. This mirrors how runtime `packages:` overrides resolve
    /// (via `resolve_overrides_in_value`), so a `target-`-keyed `sdk.packages`
    /// block is not silently dropped when collecting SDK dependencies.
    fn merge_target_sdk_packages(
        ext_config_table: &serde_yaml::Mapping,
        target: &str,
        merged_deps: &mut HashMap<String, serde_yaml::Value>,
    ) {
        // Bare `<name>:` first, then `target-<name>:`, so the preferred prefixed
        // form wins if both happen to be present.
        for key in [target.to_string(), format!("target-{target}")] {
            let Some(deps_table) = ext_config_table
                .get(key.as_str())
                .and_then(|s| s.as_mapping())
                .and_then(|t| t.get("sdk"))
                .and_then(|s| s.as_mapping())
                .and_then(|s| s.get("packages"))
                .and_then(|p| p.as_mapping())
            else {
                continue;
            };
            for (k, v) in deps_table.iter() {
                if let Some(key_str) = k.as_str() {
                    merged_deps.insert(key_str.to_string(), v.clone());
                }
            }
        }
    }

    pub fn get_extension_sdk_dependencies_with_config_path_and_target(
        &self,
        config_content: &str,
        config_path: Option<&str>,
        target: Option<&str>,
    ) -> Result<HashMap<String, HashMap<String, serde_yaml::Value>>> {
        // Parse config with interpolation applied (including target for {{ avocado.target }} in keys)
        let parsed = if let Some(path) = config_path {
            Self::parse_config_value_with_interpolation(path, config_content, target)?
        } else {
            // Default to YAML parsing with interpolation
            let mut value: serde_yaml::Value = serde_yaml::from_str(config_content)
                .with_context(|| "Failed to parse configuration")?;
            crate::utils::interpolation::interpolate_config(&mut value, target, None)
                .with_context(|| "Failed to interpolate configuration values")?;
            value
        };

        let mut extension_sdk_deps = HashMap::new();
        let mut visited = std::collections::HashSet::new();

        // Process local extensions in the current config
        if let Some(ext_section) = parsed.get("extensions") {
            if let Some(ext_table) = ext_section.as_mapping() {
                for (ext_name_val, ext_config) in ext_table {
                    if let Some(ext_name) = ext_name_val.as_str() {
                        if let Some(ext_config_table) = ext_config.as_mapping() {
                            // Extract SDK dependencies for this extension (base and target-specific)
                            let mut merged_deps = HashMap::new();

                            // First, collect base SDK dependencies from [extensions.<ext_name>.sdk.packages]
                            if let Some(sdk_section) = ext_config_table.get("sdk") {
                                if let Some(sdk_table) = sdk_section.as_mapping() {
                                    if let Some(dependencies) = sdk_table.get("packages") {
                                        if let Some(deps_table) = dependencies.as_mapping() {
                                            for (k, v) in deps_table.iter() {
                                                if let Some(key_str) = k.as_str() {
                                                    merged_deps
                                                        .insert(key_str.to_string(), v.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Then, if we have a target, merge target-specific SDK
                            // packages -- honoring both `target-<name>:` and the
                            // legacy bare `<name>:` override keys.
                            if let Some(target) = target {
                                Self::merge_target_sdk_packages(
                                    ext_config_table,
                                    target,
                                    &mut merged_deps,
                                );
                            }

                            // Add the merged dependencies if any exist
                            if !merged_deps.is_empty() {
                                extension_sdk_deps.insert(ext_name.to_string(), merged_deps);
                            }

                            // If we have a config path, traverse external extension dependencies
                            if let Some(config_path) = config_path {
                                if let Some(dependencies) = ext_config_table.get("packages") {
                                    if let Some(deps_table) = dependencies.as_mapping() {
                                        self.collect_external_extension_sdk_dependencies_with_target(
                                            config_path,
                                            deps_table,
                                            &mut extension_sdk_deps,
                                            &mut visited,
                                            target,
                                        )?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Also process extensions referenced in runtime dependencies
        if let Some(config_path) = config_path {
            if let Some(runtime_section) = parsed.get("runtimes") {
                if let Some(runtime_table) = runtime_section.as_mapping() {
                    for (_runtime_name, runtime_config) in runtime_table {
                        if let Some(runtime_config_table) = runtime_config.as_mapping() {
                            // Check base runtime dependencies
                            if let Some(dependencies) = runtime_config_table.get("packages") {
                                if let Some(deps_table) = dependencies.as_mapping() {
                                    self.collect_external_extension_sdk_dependencies_with_target(
                                        config_path,
                                        deps_table,
                                        &mut extension_sdk_deps,
                                        &mut visited,
                                        target,
                                    )?;
                                }
                            }

                            // Check target-specific runtime dependencies
                            if let Some(target) = target {
                                if let Some(target_section) = runtime_config_table.get(target) {
                                    if let Some(target_table) = target_section.as_mapping() {
                                        if let Some(dependencies) = target_table.get("packages") {
                                            if let Some(deps_table) = dependencies.as_mapping() {
                                                self.collect_external_extension_sdk_dependencies_with_target(
                                                    config_path,
                                                    deps_table,
                                                    &mut extension_sdk_deps,
                                                    &mut visited,
                                                    Some(target),
                                                )?;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(extension_sdk_deps)
    }

    /// Recursively collect SDK dependencies from external extension configurations with target support
    fn collect_external_extension_sdk_dependencies_with_target(
        &self,
        base_config_path: &str,
        dependencies: &serde_yaml::Mapping,
        extension_sdk_deps: &mut HashMap<String, HashMap<String, serde_yaml::Value>>,
        visited: &mut std::collections::HashSet<String>,
        target: Option<&str>,
    ) -> Result<()> {
        for (_dep_name, dep_spec) in dependencies {
            if let Some(dep_spec_table) = dep_spec.as_mapping() {
                // Check for external extension dependency
                if let Some(ext_name) = dep_spec_table.get("extensions").and_then(|v| v.as_str()) {
                    if let Some(external_config) =
                        dep_spec_table.get("config").and_then(|v| v.as_str())
                    {
                        // Cycle detection
                        let ext_key = format!("{ext_name}:{external_config}");
                        if visited.contains(&ext_key) {
                            continue;
                        }
                        visited.insert(ext_key);

                        // Load the external extension configuration
                        let resolved_external_config_path = self
                            .resolve_path_relative_to_src_dir(base_config_path, external_config);

                        match std::fs::read_to_string(&resolved_external_config_path) {
                            Ok(external_config_content) => {
                                let ext_config_path_str = resolved_external_config_path
                                    .to_str()
                                    .unwrap_or(external_config);
                                // Use interpolation-aware parsing to handle {{ avocado.target }} in keys
                                match Self::parse_config_value_with_interpolation(
                                    ext_config_path_str,
                                    &external_config_content,
                                    target,
                                ) {
                                    Ok(external_parsed) => {
                                        // Create a temporary Config object for the external config
                                        if let Ok(external_config_obj) =
                                            serde_yaml::from_value::<Config>(
                                                external_parsed.clone(),
                                            )
                                        {
                                            // Only process the specific extension that's being referenced
                                            if let Some(ext_section) =
                                                external_parsed.get("extensions")
                                            {
                                                if let Some(ext_table) = ext_section.as_mapping() {
                                                    if let Some(external_ext_config) =
                                                        ext_table.get(ext_name)
                                                    {
                                                        if let Some(external_ext_config_table) =
                                                            external_ext_config.as_mapping()
                                                        {
                                                            // Extract SDK dependencies for this specific external extension (base and target-specific)
                                                            let mut merged_deps = HashMap::new();

                                                            // First, collect base SDK dependencies from [extensions.<ext_name>.sdk.packages]
                                                            if let Some(sdk_section) =
                                                                external_ext_config_table.get("sdk")
                                                            {
                                                                if let Some(sdk_table) =
                                                                    sdk_section.as_mapping()
                                                                {
                                                                    if let Some(dependencies) =
                                                                        sdk_table.get("packages")
                                                                    {
                                                                        if let Some(deps_table) =
                                                                            dependencies
                                                                                .as_mapping()
                                                                        {
                                                                            for (k, v) in
                                                                                deps_table.iter()
                                                                            {
                                                                                if let Some(
                                                                                    key_str,
                                                                                ) = k.as_str()
                                                                                {
                                                                                    merged_deps.insert(
                                                                                        key_str.to_string(),
                                                                                        v.clone(),
                                                                                    );
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }

                                                            // Then, if we have a target, merge
                                                            // target-specific SDK packages --
                                                            // honoring both `target-<name>:` and
                                                            // the legacy bare `<name>:` keys.
                                                            if let Some(target) = target {
                                                                Self::merge_target_sdk_packages(
                                                                    external_ext_config_table,
                                                                    target,
                                                                    &mut merged_deps,
                                                                );
                                                            }

                                                            // Add the merged dependencies if any exist
                                                            if !merged_deps.is_empty() {
                                                                extension_sdk_deps.insert(
                                                                    ext_name.to_string(),
                                                                    merged_deps,
                                                                );
                                                            }

                                                            // Recursively process dependencies of this specific external extension
                                                            if let Some(nested_dependencies) =
                                                                external_ext_config_table
                                                                    .get("packages")
                                                            {
                                                                if let Some(nested_deps_table) =
                                                                    nested_dependencies.as_mapping()
                                                                {
                                                                    external_config_obj.collect_external_extension_sdk_dependencies_with_target(
                                                                        &resolved_external_config_path.to_string_lossy(),
                                                                        nested_deps_table,
                                                                        extension_sdk_deps,
                                                                        visited,
                                                                        target,
                                                                    )?;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        // If we can't parse the external config, skip it silently
                                        // This prevents the SDK installation from failing due to malformed external configs
                                    }
                                }
                            }
                            Err(_) => {
                                // If we can't read the external config file, skip it silently
                                // This prevents the SDK installation from failing due to missing external configs
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Get target from configuration
    /// Returns the target if there's exactly one runtime configuration
    #[cfg(test)]
    pub fn get_target(&self) -> Option<String> {
        let runtime = self.runtimes.as_ref()?;

        // Find all runtime configurations (nested dictionaries)
        let runtime_configs: Vec<&RuntimeConfig> = runtime.values().collect();

        // If exactly one runtime configuration, use its target
        if runtime_configs.len() == 1 {
            runtime_configs[0].target.clone()
        } else {
            // If multiple or no runtime configurations, return None
            None
        }
    }

    /// Get the default target from configuration.
    ///
    /// # Returns
    /// Returns the default_target from the configuration file
    pub fn get_default_target(&self) -> Option<&String> {
        self.default_target.as_ref()
    }

    /// Get supported targets from configuration.
    ///
    /// # Returns
    /// A vector of supported target names, or None if all targets are supported
    pub fn get_supported_targets(&self) -> Option<Vec<String>> {
        match &self.supported_targets {
            Some(SupportedTargets::All(s)) if s == "*" => None, // "*" means all targets supported
            Some(SupportedTargets::List(targets)) => Some(targets.clone()),
            Some(SupportedTargets::All(_)) => Some(vec![]), // Invalid string, treat as empty list
            None => None, // No supported_targets defined means all targets supported
        }
    }

    /// Check if a target is supported by this configuration.
    ///
    /// # Arguments
    /// * `target` - The target to check
    ///
    /// # Returns
    /// True if the target is supported, false otherwise
    pub fn is_target_supported(&self, target: &str) -> bool {
        match self.get_supported_targets() {
            None => true, // All targets supported
            Some(targets) => targets.contains(&target.to_string()),
        }
    }

    /// Get merged SDK configuration for a specific target.
    ///
    /// This merges the base `[sdk]` section with the target-specific `[sdk.<target>]` section,
    /// where target-specific values override base values.
    ///
    /// # Arguments
    /// * `target` - The target to get merged configuration for
    /// * `config_path` - Path to the configuration file
    ///
    /// # Returns
    /// Merged SDK configuration or error if parsing fails
    pub fn get_merged_sdk_config(&self, target: &str, config_path: &str) -> Result<SdkConfig> {
        // Read the raw config to access target-specific sections
        let content = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;
        let parsed = Self::parse_config_value(config_path, &content)?;

        // Start with the base SDK config
        let mut merged_config = self.sdk.clone().unwrap_or_default();

        // If there's a target-specific SDK section, merge it
        // First try the nested approach: [sdk] -> [qemux86-64]
        if let Some(sdk_section) = parsed.get("sdk") {
            if let Some(target_section) = sdk_section.get(target) {
                // Merge target-specific SDK configuration
                if let Ok(target_config) =
                    serde_yaml::from_value::<SdkConfig>(target_section.clone())
                {
                    merged_config = merge_sdk_configs(merged_config, target_config);
                }
            }
        }

        // Also try the top-level approach: [sdk.qemux86-64]
        let target_section_name = format!("sdk.{target}");
        if let Some(target_section) = parsed.get(&target_section_name) {
            // Merge target-specific SDK configuration
            if let Ok(target_config) = serde_yaml::from_value::<SdkConfig>(target_section.clone()) {
                merged_config = merge_sdk_configs(merged_config, target_config);
            }
        }

        merged_config.reject_live_devices()?;
        Ok(merged_config)
    }

    /// Get merged SDK dependencies for a specific target.
    ///
    /// This merges [sdk.packages] with [sdk.<target>.packages],
    /// where target-specific dependencies override base dependencies.
    ///
    /// # Arguments
    /// * `target` - The target to get merged dependencies for
    /// * `config_path` - Path to the configuration file
    ///
    /// # Returns
    /// Merged dependencies map or None if no dependencies are defined
    #[cfg(test)]
    pub fn get_merged_sdk_dependencies(
        &self,
        target: &str,
        config_path: &str,
    ) -> Result<Option<HashMap<String, serde_yaml::Value>>> {
        // Read the raw config to access target-specific sections
        let content = std::fs::read_to_string(config_path)
            .with_context(|| format!("Failed to read config file: {config_path}"))?;
        let parsed = Self::parse_config_value(config_path, &content)?;

        let mut merged_deps = HashMap::new();

        // First, add base SDK dependencies
        if let Some(sdk_section) = parsed.get("sdk") {
            if let Some(deps) = sdk_section.get("packages") {
                if let Some(deps_table) = deps.as_mapping() {
                    for (key, value) in deps_table {
                        if let Some(key_str) = key.as_str() {
                            merged_deps.insert(key_str.to_string(), value.clone());
                        }
                    }
                }
            }

            // Then, add/override with target-specific dependencies
            if let Some(target_section) = sdk_section.get(target) {
                if let Some(target_deps) = target_section.get("packages") {
                    if let Some(target_deps_table) = target_deps.as_mapping() {
                        for (key, value) in target_deps_table {
                            if let Some(key_str) = key.as_str() {
                                merged_deps.insert(key_str.to_string(), value.clone());
                            }
                        }
                    }
                }
            }
        }

        if merged_deps.is_empty() {
            Ok(None)
        } else {
            Ok(Some(merged_deps))
        }
    }
}

/// Helper function to convert serde_yaml::Value to a displayable string
#[allow(dead_code)] // Utility function for debugging/display purposes
pub fn value_to_string(value: &serde_yaml::Value) -> String {
    match value {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Null => "null".to_string(),
        _ => format!("{value:?}"),
    }
}

/// Merge two SDK configurations, with the target config overriding the base config.
///
/// # Arguments
/// * `base` - Base SDK configuration (from [sdk] section)
/// * `target` - Target-specific SDK configuration (from [sdk.<target>] section)
///
/// # Returns
/// Merged SDK configuration with target values taking precedence
fn merge_sdk_configs(mut base: SdkConfig, target: SdkConfig) -> SdkConfig {
    // Override each field with target-specific values if they exist
    if target.image.is_some() {
        base.image = target.image;
    }
    if target.repo_url.is_some() {
        base.repo_url = target.repo_url;
    }
    if target.repo_release.is_some() {
        base.repo_release = target.repo_release;
    }
    if target.container_args.is_some() {
        base.container_args = target.container_args;
    }
    if target.container.is_some() {
        base.container = target.container;
    }
    if target.host_uid.is_some() {
        base.host_uid = target.host_uid;
    }
    if target.host_gid.is_some() {
        base.host_gid = target.host_gid;
    }

    // For packages and compile, merge the HashMaps
    if let Some(target_deps) = target.packages {
        match base.packages {
            Some(ref mut base_deps) => {
                // Merge target packages into base packages
                for (key, value) in target_deps {
                    base_deps.insert(key, value);
                }
            }
            None => {
                // No base packages, use target packages
                base.packages = Some(target_deps);
            }
        }
    }

    if let Some(target_compile) = target.compile {
        match base.compile {
            Some(ref mut base_compile) => {
                // Merge target compile configs into base compile configs
                for (key, value) in target_compile {
                    base_compile.insert(key, value);
                }
            }
            None => {
                // No base compile configs, use target compile configs
                base.compile = Some(target_compile);
            }
        }
    }

    base
}

/// Resolve host UID/GID for bindfs permission translation.
///
/// Priority (highest first):
/// 1. Environment variables: `AVOCADO_HOST_UID` / `AVOCADO_HOST_GID`
/// 2. Config file: `sdk.host_uid` / `sdk.host_gid`
/// 3. libc calls: `libc::getuid()` / `libc::getgid()` (default fallback)
///
/// # Arguments
/// * `config` - Optional SDK configuration to check for host_uid/host_gid
///
/// # Returns
/// Tuple of (uid, gid) resolved according to priority chain
pub fn resolve_host_uid_gid(config: Option<&SdkConfig>) -> (u32, u32) {
    // Get fallback values from libc
    #[cfg(unix)]
    let (fallback_uid, fallback_gid) = {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        (uid, gid)
    };

    #[cfg(not(unix))]
    let (fallback_uid, fallback_gid) = (0u32, 0u32);

    // Resolve UID: env var > config > libc
    let uid = if let Ok(env_uid) = env::var("AVOCADO_HOST_UID") {
        env_uid.parse::<u32>().unwrap_or_else(|_| {
            eprintln!("Warning: Invalid AVOCADO_HOST_UID value, using fallback");
            fallback_uid
        })
    } else if let Some(cfg) = config {
        cfg.host_uid.unwrap_or(fallback_uid)
    } else {
        fallback_uid
    };

    // Resolve GID: env var > config > libc
    let gid = if let Ok(env_gid) = env::var("AVOCADO_HOST_GID") {
        env_gid.parse::<u32>().unwrap_or_else(|_| {
            eprintln!("Warning: Invalid AVOCADO_HOST_GID '{env_gid}', using fallback");
            fallback_gid
        })
    } else if let Some(cfg) = config {
        cfg.host_gid.unwrap_or(fallback_gid)
    } else {
        fallback_gid
    };

    (uid, gid)
}

/// Convenience function to load a config file
#[allow(dead_code)]
pub fn load_config<P: AsRef<Path>>(config_path: P) -> Result<Config> {
    Config::load(config_path)
}

/// Does this runtime declare its `target:` *only* inside `target-<t>:` override
/// blocks, none of which is the current target?
///
/// `resolve_overrides_in_value` strips every non-matching `target-<t>:` block
/// before a merged runtime is handed back, so a runtime shaped like
///
/// ```yaml
/// runtimes:
///   rpi:
///     target-raspberrypi4:
///       target: raspberrypi4
/// ```
///
/// arrives with no `target` key at all when the current target is something
/// else. Read naively that looks target-agnostic, which lands it in the
/// include-for-all-targets branch and defeats the scoping: `sdk install
/// --target qemux86-64` would install this runtime's u-boot compile packages
/// into the x86-64 target sysroot.
///
/// Deliberately conservative - it reports true only when the config gives no
/// sign whatsoever that the runtime applies to `target`. A `target-<target>:`
/// block that exists but declares no `target:` of its own keeps the runtime
/// target-agnostic and included, since the author plainly wrote something for
/// this target.
///
/// The deprecated bare-target-name form (`raspberrypi4:` rather than
/// `target-raspberrypi4:`) is not covered here; using it already warns.
fn declares_target_only_for_other_targets(
    raw_runtime: Option<&serde_yaml::Value>,
    target: &str,
) -> bool {
    let Some(mapping) = raw_runtime.and_then(|v| v.as_mapping()) else {
        return false;
    };

    // An unconditional `target:` needs nothing from us: the caller read it out
    // of the merged value and already decided.
    if mapping.get("target").is_some() {
        return false;
    }

    let mut names_another_target = false;
    for (key, sub_value) in mapping {
        let Some(block_target) = key.as_str().and_then(|k| k.strip_prefix("target-")) else {
            continue;
        };
        if block_target == target {
            return false;
        }
        if sub_value.get("target").and_then(|t| t.as_str()).is_some() {
            names_another_target = true;
        }
    }

    names_another_target
}

/// Does a runtime belong on `target`?
///
/// The one scope rule: `targets:` (a list) wins, then `target:`, and a runtime
/// declaring neither is unscoped - it belongs on every target it is built for.
/// `default_target` is never consulted: it says what to build when the user
/// does not, not which targets a runtime belongs to.
///
/// Every selection site goes through here. Each used to answer this by reading
/// only the `target` key, so a `targets:`-scoped runtime looked unscoped to
/// build, install and sign selection while the encrypt guard saw the list - the
/// runtime was then never built, installed or signed on the targets it was
/// actually scoped to.
fn scope_contains(targets: Option<Vec<&str>>, target_key: Option<&str>, target: &str) -> bool {
    match (targets, target_key) {
        (Some(list), _) => list.contains(&target),
        (None, Some(t)) => t == target,
        (None, None) => true,
    }
}

/// `scope_contains` for the typed runtime config.
pub fn runtime_in_scope(runtime: &RuntimeConfig, target: &str) -> bool {
    scope_contains(
        runtime
            .targets
            .as_ref()
            .map(|l| l.iter().map(String::as_str).collect()),
        runtime.target.as_deref(),
        target,
    )
}

/// `scope_contains` for a runtime node in the composed YAML.
pub fn runtime_value_in_scope(runtime: &serde_yaml::Value, target: &str) -> bool {
    scope_contains(
        runtime
            .get("targets")
            .and_then(|t| t.as_sequence())
            .map(|s| s.iter().filter_map(|v| v.as_str()).collect()),
        runtime.get("target").and_then(|t| t.as_str()),
        target,
    )
}

/// Whether a runtime node declares any scope at all, so callers can tell
/// "scoped elsewhere" from "unscoped" without repeating the key names.
pub fn runtime_value_declares_scope(runtime: &serde_yaml::Value) -> bool {
    runtime.get("targets").is_some() || runtime.get("target").is_some()
}

/// The targets a runtime declares, or None when it is unscoped. Same
/// precedence as `scope_contains`; used for messages that name the scope.
pub fn declared_runtime_scope(runtime: &RuntimeConfig) -> Option<Vec<String>> {
    runtime
        .targets
        .clone()
        .or_else(|| runtime.target.clone().map(|t| vec![t]))
}

/// Find runtimes that are relevant for the specified target.
///
/// A runtime is relevant if:
/// - It has a `target:` field matching the given target, OR
/// - It has no `target:` field anywhere (matches all targets)
///
/// A runtime whose only `target:` sits inside a `target-<t>:` override block is
/// relevant just to the targets it names there - see
/// `declares_target_only_for_other_targets`, which exists because override
/// resolution has already stripped those blocks by the time the merged runtime
/// is read here.
///
/// If `requested_runtime` is Some, only that runtime is considered.
pub fn find_target_relevant_runtimes(
    config: &Config,
    parsed: &serde_yaml::Value,
    target: &str,
    config_path: &str,
    requested_runtime: Option<&str>,
) -> Result<Vec<String>> {
    let mut relevant_runtimes = Vec::new();

    if let Some(runtime_section) = parsed.get("runtimes").and_then(|r| r.as_mapping()) {
        for runtime_name_val in runtime_section.keys() {
            if let Some(runtime_name) = runtime_name_val.as_str() {
                // If a specific runtime is requested, only check that one
                if let Some(requested) = requested_runtime {
                    if runtime_name != requested {
                        continue;
                    }
                }

                // Check if this runtime is relevant for the target
                let merged_runtime =
                    config.get_merged_runtime_config(runtime_name, target, config_path)?;
                if let Some(merged_value) = merged_runtime {
                    if runtime_value_declares_scope(&merged_value) {
                        if runtime_value_in_scope(&merged_value, target) {
                            relevant_runtimes.push(runtime_name.to_string());
                        }
                    } else if !declares_target_only_for_other_targets(
                        runtime_section.get(runtime_name_val),
                        target,
                    ) {
                        // No target specified - include for all targets
                        relevant_runtimes.push(runtime_name.to_string());
                    }
                } else {
                    // No merged config - check the base runtime config
                    if let Some(runtime_config) = runtime_section.get(runtime_name_val) {
                        if runtime_value_in_scope(runtime_config, target) {
                            relevant_runtimes.push(runtime_name.to_string());
                        }
                    }
                }
            }
        }
    }

    Ok(relevant_runtimes)
}

/// Find extensions that are active for the given target based on runtime configuration.
///
/// Returns the set of extension names that are referenced by runtimes matching the target.
/// If no runtimes match the target, returns an empty set (nothing to install/build).
pub fn find_active_extensions(
    config: &Config,
    parsed: &serde_yaml::Value,
    target: &str,
    config_path: &str,
    requested_runtime: Option<&str>,
) -> Result<std::collections::HashSet<String>> {
    use std::collections::HashSet;

    let mut active_extensions = HashSet::new();

    let target_runtimes =
        find_target_relevant_runtimes(config, parsed, target, config_path, requested_runtime)?;

    // A requested runtime that does not build for `target` selects nothing; the
    // no-runtimes fallback below would turn that into every extension.
    if let (Some(requested), true) = (requested_runtime, target_runtimes.is_empty()) {
        anyhow::bail!("Runtime '{requested}' is not defined for target '{target}'.");
    }

    if !target_runtimes.is_empty() {
        // Collect extensions referenced by active runtimes
        if let Some(runtime_section) = parsed.get("runtimes").and_then(|r| r.as_mapping()) {
            for runtime_name in &target_runtimes {
                if let Some(_runtime_config) = runtime_section.get(runtime_name.as_str()) {
                    let merged_runtime =
                        config.get_merged_runtime_config(runtime_name, target, config_path)?;
                    if let Some(merged_value) = merged_runtime {
                        if let Some(extensions_list) =
                            merged_value.get("extensions").and_then(|e| e.as_sequence())
                        {
                            for ext_val in extensions_list {
                                if let Some(spec) =
                                    crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(ext_val)
                                {
                                    active_extensions.insert(spec.name);
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        // No runtimes defined — treat all top-level extensions as active.
        // This supports standalone extension configs that define extensions
        // without a runtime section.
        if let Some(extensions_map) = parsed.get("extensions").and_then(|e| e.as_mapping()) {
            for (key, _) in extensions_map {
                if let Some(ext_name) = key.as_str() {
                    active_extensions.insert(ext_name.to_string());
                }
            }
        }
    }

    Ok(active_extensions)
}

/// Find the set of sdk.compile section names that are referenced by active extensions
/// or by the runtimes relevant to `target`.
///
/// This examines:
/// - The `packages` section of each active extension for `compile:` references
/// - The `kernel.compile` and `packages.<pkg>.compile` fields of each runtime
///   that `target` (and `requested_runtime`, when given) selects
///
/// returning only the compile section names that are actually needed.
pub fn find_active_compile_sections(
    config: &Config,
    parsed: &serde_yaml::Value,
    active_extensions: &std::collections::HashSet<String>,
    target: &str,
    config_path: &str,
    requested_runtime: Option<&str>,
) -> Result<Vec<String>> {
    let mut active_sections = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for ext_name in active_extensions {
        let compile_refs = Config::find_compile_dependencies_in_ext(parsed, ext_name);
        for section_name in compile_refs {
            if seen.insert(section_name.clone()) {
                active_sections.push(section_name);
            }
        }
    }

    // Also include compile sections referenced by runtimes, both via
    // `kernel.compile` and via `packages.<pkg>.compile`. Missing the latter
    // meant a runtime package's compile section was never counted as active, so
    // no target sysroot was provisioned and the section's own `packages:` were
    // silently dropped -- the build then failed much later on absent target
    // headers/libraries with nothing pointing back at the cause.
    //
    // Scoped to the runtimes this target selects, the same way
    // `find_active_extensions` scopes its own scan. Reading every runtime here
    // provisions target-dev for runtimes belonging to some other target, which
    // is wasted work at best and the wrong toolchain at worst.
    let target_runtimes =
        find_target_relevant_runtimes(config, parsed, target, config_path, requested_runtime)?;

    if let Some(runtimes) = parsed.get("runtimes").and_then(|r| r.as_mapping()) {
        for runtime_name in &target_runtimes {
            let Some(raw_runtime) = runtimes.get(runtime_name.as_str()) else {
                continue;
            };

            // Read the *merged* body, not the raw one. The names above were
            // selected through `get_merged_runtime_config`, so reading the
            // un-resolved mapping here would select on resolved config and then
            // scan unresolved config: a compile ref declared inside a
            // `target-<t>:` block is invisible to the raw read, while runtime
            // build -- which reads the merged value -- still executes it. That
            // pairing is worse than either half alone. `need_target_dev` stays
            // false so no target-dev sysroot is installed, yet the compile-deps
            // stamp is still written and later accepted on existence alone, so
            // the compile script runs against a sysroot holding none of the
            // packages it declared.
            let merged_runtime =
                config.get_merged_runtime_config(runtime_name, target, config_path)?;
            let runtime_val = merged_runtime.as_ref().unwrap_or(raw_runtime);

            // A runtime's `kernel:` is either an inline mapping carrying
            // `compile:` directly, or a bare string naming a top-level `kernel:`
            // entry that carries it. The inline form reads straight off the
            // merged value; the string-ref form resolves through the top-level
            // `kernel:` map, the same lookup `resolve_runtime_kernel` and
            // `get_kernel_config_from_runtime` already use. Reading only the
            // inline shape left the documented reference form with its compile
            // section never marked active, so its `packages:` were silently
            // dropped.
            let kernel_val = runtime_val.get("kernel");
            let section_name = match kernel_val {
                Some(kernel) if kernel.is_mapping() => kernel
                    .get("compile")
                    .and_then(|c| c.as_str())
                    .map(String::from),
                Some(kernel) => kernel.as_str().and_then(|ref_name| {
                    config
                        .kernel
                        .as_ref()
                        .and_then(|kernels| kernels.get(ref_name))
                        .and_then(|kc| kc.compile.clone())
                }),
                None => None,
            };
            if let Some(section_name) = section_name {
                if seen.insert(section_name.clone()) {
                    active_sections.push(section_name);
                }
            }

            if let Some(packages) = runtime_val.get("packages").and_then(|p| p.as_mapping()) {
                for (_pkg_name, pkg_val) in packages {
                    if let Some(section_name) = pkg_val.get("compile").and_then(|c| c.as_str()) {
                        if seen.insert(section_name.to_string()) {
                            active_sections.push(section_name.to_string());
                        }
                    }
                }
            }
        }
    }

    active_sections.sort();
    Ok(active_sections)
}

/// Find the `sdk.compile` section names that `find_active_compile_sections`
/// does not select for the same arguments, and that no active extension's
/// target-merged `packages` names either, sorted.
///
/// `avocado build` only runs the active sections, so these are the ones a user
/// may have written expecting them to run.
pub fn find_unreferenced_compile_sections(
    config: &Config,
    parsed: &serde_yaml::Value,
    active_extensions: &std::collections::HashSet<String>,
    target: &str,
    config_path: &str,
    requested_runtime: Option<&str>,
) -> Result<Vec<String>> {
    let Some(declared) = parsed
        .get("sdk")
        .and_then(|s| s.get("compile"))
        .and_then(|c| c.as_mapping())
    else {
        return Ok(Vec::new());
    };

    let mut active: std::collections::HashSet<String> = find_active_compile_sections(
        config,
        parsed,
        active_extensions,
        target,
        config_path,
        requested_runtime,
    )?
    .into_iter()
    .collect();

    // `find_active_compile_sections` reads each extension's raw `packages`,
    // but ext build runs the compile sections of the target-merged extension.
    // A reference only a target override carries would be reported as unused
    // and then run, so count what the merged extension names too. A failed
    // merge adds nothing: this helper only warns.
    for ext_name in active_extensions {
        let merged = config
            .get_merged_ext_config(ext_name, target, config_path)
            .ok()
            .flatten();
        let packages = merged
            .as_ref()
            .and_then(|m| m.get("packages"))
            .and_then(|p| p.as_mapping());
        for (_name, spec) in packages.into_iter().flatten() {
            if let Some(section) = spec.get("compile").and_then(|c| c.as_str()) {
                active.insert(section.to_string());
            }
        }
    }

    let mut unreferenced: Vec<String> = declared
        .keys()
        .filter_map(|k| k.as_str())
        .filter(|name| !active.contains(*name))
        .map(String::from)
        .collect();
    unreferenced.sort();
    Ok(unreferenced)
}

#[cfg(test)]
mod tests {
    /// `ContainerConfig::with_args` for a block that owns `/dev` (`live_devices`
    /// set to false adds nothing and strips every mount onto `/dev`).
    fn dev_filter(entries: &[&str]) -> Vec<String> {
        let block = super::ContainerConfig {
            live_devices: Some(false),
            ..Default::default()
        };
        let args = entries.iter().map(|s| s.to_string()).collect();
        super::ContainerConfig::with_args(&Some(args), &Some(block)).unwrap()
    }

    /// A `/dev` bind written inside a short-flag cluster is still a bind, so
    /// `live_devices` owns it too.
    #[test]
    fn with_args_strips_a_dev_mount_inside_a_short_flag_cluster() {
        for (input, want) in [
            (&["-itv /dev:/dev"][..], &["-i -t"][..]),
            (&["-diiv", "/dev:/dev"], &["-d -i -i"]),
            (&["-itv/dev:/dev"], &["-i -t"]),
            (&["-itv /dev:/x"], &["-itv /dev:/x"]),
        ] {
            assert_eq!(dev_filter(input), want, "{input:?}");
        }
    }

    /// Pins what the `container_args` merge does to a `/dev` mount in each
    /// spelling, so the shared argv matcher keeps it.
    #[test]
    fn with_args_dev_mount_table() {
        let cases: &[(&[&str], &[&str])] = &[
            (&["-v /dev:/dev"], &[]),
            (&["-v", "/dev:/dev"], &[]),
            (&["-v=/dev:/dev"], &[]),
            (&["-v/dev:/dev"], &[]),
            (&["--volume /dev:/dev"], &[]),
            (&["--volume=/dev:/dev"], &[]),
            (&["-v /host:/dev/"], &[]),
            (&["-v /dev:/x"], &["-v /dev:/x"]),
            (&["-v /dev"], &["-v /dev"]),
            (&["--mount type=bind,source=/dev,target=/dev"], &[]),
            (&["--mount=type=bind,source=/dev,destination=/dev/"], &[]),
            (&["--mount \"type=bind,TARGET=/dev\""], &[]),
            (
                &["--mount type=bind,source=/dev,target=/x"],
                &["--mount type=bind,source=/dev,target=/x"],
            ),
            (&["-v /dev:/dev -e \"X=a b\""], &["-e \"X=a b\""]),
            (
                &["--privileged -v /dev:/dev --cap-add SYS_ADMIN"],
                &["--privileged --cap-add SYS_ADMIN"],
            ),
            (&["-v /dev:/dev", "-v /home:/home"], &["-v /home:/home"]),
            (&["-e A=1", "-v", "/dev:/dev"], &["-e A=1"]),
            (&["-v"], &["-v"]),
            (&[""], &[""]),
            (&[], &[]),
        ];
        for (input, want) in cases {
            assert_eq!(dev_filter(input), *want, "{input:?}");
        }
    }

    /// `avocado.yaml` is `--config`'s own default and carries no directory
    /// component, so `Path::parent()` answers `Some("")` rather than `None`
    /// and the `unwrap_or(".")` guard beside it never fires. The resulting
    /// empty root joins like the current directory, which is why this went
    /// unnoticed for so long — the callers that merely `.join()` onto it are
    /// genuinely unaffected. Assert walkability rather than just non-emptiness:
    /// `read_dir("")` is the operation that actually failed, via `WalkDir` in
    /// `package_files_digest`, and an equality check against `"."` would pass
    /// on a root no caller can open.
    #[test]
    fn project_root_of_a_bare_config_path_is_walkable() {
        let config = super::Config::load_from_yaml_str("extensions: {}\n").unwrap();

        // No `src_dir`, so the root comes from the config path alone.
        for bare in ["avocado.yaml", "avocado.yml", "./avocado.yaml"] {
            let root = config.project_root(bare);
            assert!(
                !root.as_os_str().is_empty(),
                "`{bare}` has no directory component, so the root must fall back \
                 to the current directory rather than the empty path"
            );
            assert!(
                std::fs::read_dir(&root).is_ok(),
                "a project root must be walkable; `{}` is not",
                root.display()
            );
        }

        // A path that already carries a directory keeps it untouched.
        assert_eq!(
            config.project_root("nested/dir/avocado.yaml"),
            std::path::PathBuf::from("nested/dir")
        );
    }

    /// A `src_dir: ..` project run from its config directory: the config and
    /// the `.avocado-state` that `get_or_create_volume` wrote sit in
    /// `<root>/project/avocado`, and `src_dir` is `<root>/project`. The state
    /// names a fake container tool whose `volume inspect` prints
    /// `<root>/mount`, which holds a fetched `remote-ext`. Returns the root,
    /// the config dir and the config path.
    #[cfg(unix)]
    fn state_in_config_dir_below_src_dir(
        target: &str,
    ) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::TempDir::new().unwrap();
        let base = root.path().canonicalize().unwrap();
        let config_dir = base.join("project").join("avocado");
        std::fs::create_dir_all(&config_dir).unwrap();
        let config_path = config_dir.join("avocado.yaml");

        let mount = base.join("mount");
        let ext_dir = mount.join(target).join("includes").join("remote-ext");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::write(
            ext_dir.join("avocado.yaml"),
            "extensions:\n  remote-ext:\n    types: [sysext]\n",
        )
        .unwrap();

        let tool = base.join("fake-docker");
        std::fs::write(&tool, format!("#!/bin/sh\necho {}\n", mount.display())).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        crate::utils::volume::VolumeState::new(
            config_dir.clone(),
            tool.to_string_lossy().to_string(),
        )
        .save_to_dir(&config_dir)
        .unwrap();

        (root, config_dir, config_path)
    }

    /// The extensions dir comes from the volume named in the working
    /// directory's state file, not the `src_dir` fallback.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn get_extensions_dir_reads_the_volume_state_from_the_working_directory() {
        let target = "qemux86-64";
        let (root, config_dir, config_path) = state_in_config_dir_below_src_dir(target);
        let config = super::Config::load_from_yaml_str("src_dir: ..\nextensions: {}\n").unwrap();

        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&config_dir).unwrap();
        let dir = config.get_extensions_dir(config_path.to_str().unwrap(), target);
        std::env::set_current_dir(prev).unwrap();

        let base = root.path().canonicalize().unwrap();
        assert_eq!(dir, base.join("mount").join(target).join("includes"));
    }

    /// A fetched remote extension is read out of the volume named in the
    /// working directory's state file, so install does not stop with "has
    /// not been merged".
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn remote_extensions_merge_from_the_volume_in_the_working_directory() {
        let target = "qemux86-64";
        let (_root, config_dir, config_path) = state_in_config_dir_below_src_dir(target);
        let mut main_config: serde_yaml::Value = serde_yaml::from_str(
            "src_dir: ..\nextensions:\n  remote-ext:\n    source: { type: package, version: \"1.0.0\" }\n",
        )
        .unwrap();

        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&config_dir).unwrap();
        let merged = super::Config::merge_installed_remote_extensions(
            &mut main_config,
            &config_path,
            Some(target),
        );
        std::env::set_current_dir(prev).unwrap();

        let merged = merged.unwrap();
        assert!(
            merged.extension_sources.contains_key("remote-ext"),
            "remote-ext was not read from the volume: {:?}",
            merged.extension_sources
        );
    }

    /// Recording the feed set must be a no-op when there is nothing to record.
    ///
    /// Two ways to get this wrong, and the first shipped: comparing the record's
    /// *presence* against `set.is_some()` never matched on the no-feeds path,
    /// because `set_feeds` always writes `Some(..)` — so every container run of
    /// a project with no named feeds re-saved the lock. And a project that never
    /// had feeds should not gain an empty `feeds` key it will never use.
    #[test]
    fn recording_no_feeds_writes_only_when_there_is_something_to_clear() {
        use crate::utils::lockfile::{LockFile, LockedFeed};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Nothing recorded, nothing to record: no lock file appears.
        super::record_feed_set_in_lock("t", None, root);
        assert!(
            !root.join("avocado.lock").exists(),
            "a project with no feeds must not gain a lock just to say so"
        );

        // A recorded set is cleared, and stays cleared across a reload.
        let mut lock = LockFile::load(root).unwrap();
        lock.set_feeds(
            "t",
            vec![LockedFeed {
                name: "vendor".into(),
                position: 10,
                url: "https://v".into(),
                digest: None,
                stages: None,
            }],
        );
        lock.save(root).unwrap();
        super::record_feed_set_in_lock("t", None, root);
        let lock = LockFile::load(root).unwrap();
        assert!(lock.get_feeds("t").is_empty(), "the removed feed must go");
        assert!(lock.has_feed_record("t"), "and be recorded as none");

        // Recording "none" again changes nothing, so the mtime does not move.
        let before = std::fs::metadata(root.join("avocado.lock"))
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        super::record_feed_set_in_lock("t", None, root);
        let after = std::fs::metadata(root.join("avocado.lock"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(before, after, "a no-op must not rewrite the lock");
    }

    /// A pin names a feed of the resolved set. One that left the set (removed,
    /// renamed, scoped to another target) has no use: it would keep the lock at
    /// a version that older CLIs refuse, and be reused if the feed came back
    /// under the same name.
    #[test]
    fn recording_the_feed_set_drops_the_pins_of_feeds_that_left_it() {
        use crate::utils::lockfile::{LockFile, RepoSnapshot};
        let pin = |id: &str| RepoSnapshot {
            release: "2026".to_string(),
            channel: "main".to_string(),
            snapshot: id.to_string(),
            repo_url: Some("https://repos.example".to_string()),
            created: None,
            org: Some("acme-org".to_string()),
        };
        let config: Config = serde_yaml::from_str(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [acme]\nrepos:\n  acme:\n    org: acme-org\n    channel: main\n",
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut lock = LockFile::load(root).unwrap();
        lock.set_feed_snapshot("t", "acme", pin("1"));
        lock.set_feed_snapshot("t", "vendor", pin("2"));
        lock.set_feed_snapshot("u", "other", pin("3"));
        lock.save(root).unwrap();

        // `vendor` is not in the set any more: its pin goes, and nothing else does.
        let set = crate::utils::feeds::ResolvedFeedSet::resolve(&config, "t", root, None)
            .unwrap()
            .unwrap();
        super::record_feed_set_in_lock("t", Some(&set), root);
        let lock = LockFile::load(root).unwrap();
        assert!(lock.get_feed_snapshot("t", "acme").is_some());
        assert!(lock.get_feed_snapshot("t", "vendor").is_none());
        assert!(lock.get_feed_snapshot("u", "other").is_some());

        // The last org feed leaves: no pin of the target remains.
        super::record_feed_set_in_lock("t", None, root);
        let lock = LockFile::load(root).unwrap();
        assert!(lock.get_feed_snapshot("t", "acme").is_none());
        assert!(lock.get_feed_snapshot("u", "other").is_some());

        // With no pin left anywhere the lock is readable by a CLI that predates
        // the map again, and the target did not gain an empty feeds record.
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::load(dir.path()).unwrap();
        lock.set_feed_snapshot("t", "acme", pin("1"));
        lock.save(dir.path()).unwrap();
        super::record_feed_set_in_lock("t", None, dir.path());
        let raw = std::fs::read_to_string(dir.path().join("avocado.lock")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["version"], 8, "{raw}");
        assert!(!raw.contains("feed-snapshots"), "{raw}");
        assert!(!LockFile::load(dir.path()).unwrap().has_feed_record("t"));
    }

    #[test]
    fn fit_signing_reads_key_and_explicit_unsigned_per_runtime() {
        let yaml = r#"
default_target: imx8mp-evk
runtimes:
  prod:
    signing:
      fit_key: product-fit
  lab:
    signing:
      fit_unsigned: true
  plain: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.get_runtime_fit_signing("prod"),
            (Some("product-fit".to_string()), false)
        );
        assert_eq!(config.get_runtime_fit_signing("lab"), (None, true));
        assert_eq!(config.get_runtime_fit_signing("plain"), (None, false));
        assert_eq!(config.get_runtime_fit_signing("missing"), (None, false));
    }

    #[test]
    fn image_verity_is_strict_bool() {
        use super::get_ext_image_verity;
        let ok: serde_yaml::Value = serde_yaml::from_str("image:\n  verity: true").unwrap();
        assert!(get_ext_image_verity(&ok).unwrap());
        let absent: serde_yaml::Value = serde_yaml::from_str("image:\n  type: raw").unwrap();
        assert!(!get_ext_image_verity(&absent).unwrap());
        for bad in [
            "image:\n  verity: \"true\"",
            "image:\n  verity: 1",
            "image:\n  verity: yes",
        ] {
            let v: serde_yaml::Value = serde_yaml::from_str(bad).unwrap();
            assert!(
                get_ext_image_verity(&v).is_err(),
                "{bad} must be rejected, not read as false"
            );
        }
    }

    use super::*;
    use serial_test::serial;
    use std::ffi::OsString;
    use std::io::Write;
    use tempfile::{NamedTempFile, TempDir};

    struct SigningKeysRegistryFixture {
        _temp_dir: TempDir,
        previous_dir: Option<OsString>,
    }

    impl SigningKeysRegistryFixture {
        fn new(registry: crate::utils::signing_keys::KeysRegistry) -> Self {
            let temp_dir = TempDir::new().unwrap();
            let previous_dir = std::env::var_os("AVOCADO_SIGNING_KEYS_DIR");
            // Construct the guard BEFORE anything that can panic, so a
            // failing `save()` still restores the env var on unwind. Set it
            // last inside the guarded window: if `save()` panicked with the
            // var set and no guard alive, every later registry read in this
            // test binary would silently see an empty registry.
            let guard = Self {
                _temp_dir: temp_dir,
                previous_dir,
            };
            std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", guard._temp_dir.path());
            registry.save().unwrap();
            guard
        }
    }

    impl Drop for SigningKeysRegistryFixture {
        fn drop(&mut self) {
            if let Some(previous_dir) = &self.previous_dir {
                std::env::set_var("AVOCADO_SIGNING_KEYS_DIR", previous_dir);
            } else {
                std::env::remove_var("AVOCADO_SIGNING_KEYS_DIR");
            }
        }
    }

    #[test]
    fn test_load_valid_config() {
        let config_content = r#"
runtimes:
  default:
    target: qemux86-64
    packages:
      example-package: "*"

sdk:
  image: docker.io/avocadolinux/sdk:apollo-edge
  packages:
    cmake: "*"
  compile:
    app:
      packages:
        gcc: "*"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();

        assert_eq!(config.get_target(), Some("qemux86-64".to_string()));
        assert_eq!(
            config.get_sdk_image(),
            Some(&"docker.io/avocadolinux/sdk:apollo-edge".to_string())
        );
        assert!(config.get_sdk_dependencies().is_some());
        assert!(!config.get_compile_dependencies().is_empty());
    }

    #[test]
    fn test_load_nonexistent_config() {
        let result = Config::load("nonexistent.toml");
        assert!(result.is_err());
    }

    #[test]
    fn test_src_dir_absolute_path() {
        let config_content = r#"
src_dir: "/absolute/path/to/source"

sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let resolved_src_dir = config.get_resolved_src_dir(temp_file.path());

        assert!(resolved_src_dir.is_some());
        assert_eq!(
            resolved_src_dir.unwrap(),
            PathBuf::from("/absolute/path/to/source")
        );
    }

    #[test]
    fn test_src_dir_relative_path() {
        let config_content = r#"
src_dir: "../../"

sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let resolved_src_dir = config.get_resolved_src_dir(temp_file.path());

        assert!(resolved_src_dir.is_some());
        let resolved_path = resolved_src_dir.unwrap();

        // Should be resolved relative to the config file directory
        let config_dir = temp_file.path().parent().unwrap();
        let expected_path = config_dir.join("../../");

        // Compare the canonical forms (or just the path if canonicalize fails)
        let resolved_canonical = resolved_path.canonicalize().unwrap_or(resolved_path);
        let expected_canonical = expected_path.canonicalize().unwrap_or(expected_path);
        assert_eq!(resolved_canonical, expected_canonical);
    }

    #[test]
    fn test_src_dir_not_configured() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let resolved_src_dir = config.get_resolved_src_dir(temp_file.path());

        assert!(resolved_src_dir.is_none());
    }

    #[test]
    fn test_extension_sdk_dependencies() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"

extensions:
  avocado-dev:
    types:
      - sysext
      - confext
    sdk:
      packages:
        nativesdk-example-tool: "*"
        nativesdk-something-else: "1.2.3"

  another-ext:
    types:
      - sysext
    sdk:
      packages:
        nativesdk-tool: "*"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let extension_deps = config
            .get_extension_sdk_dependencies(config_content)
            .unwrap();

        assert_eq!(extension_deps.len(), 2);

        // Check avocado-dev extension dependencies
        let avocado_dev_deps = extension_deps.get("avocado-dev").unwrap();
        assert_eq!(avocado_dev_deps.len(), 2);
        assert_eq!(
            avocado_dev_deps
                .get("nativesdk-example-tool")
                .unwrap()
                .as_str(),
            Some("*")
        );
        assert_eq!(
            avocado_dev_deps
                .get("nativesdk-something-else")
                .unwrap()
                .as_str(),
            Some("1.2.3")
        );

        // Check another-ext extension dependencies
        let another_ext_deps = extension_deps.get("another-ext").unwrap();
        assert_eq!(another_ext_deps.len(), 1);
        assert_eq!(
            another_ext_deps.get("nativesdk-tool").unwrap().as_str(),
            Some("*")
        );
    }

    #[test]
    fn test_extension_sdk_dependencies_with_target() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"

extensions:
  avocado-dev:
    types:
      - sysext
      - confext
    sdk:
      packages:
        nativesdk-example-tool: "*"
        nativesdk-base-tool: "1.0.0"
    qemux86-64:
      sdk:
        packages:
          nativesdk-example-tool: "2.0.0"
          nativesdk-target-specific: "*"

  another-ext:
    types:
      - sysext
    sdk:
      packages:
        nativesdk-tool: "*"
    qemuarm64:
      sdk:
        packages:
          nativesdk-arm-tool: "*"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Test without target (should get base dependencies only)
        let extension_deps_no_target = config
            .get_extension_sdk_dependencies_with_config_path_and_target(config_content, None, None)
            .unwrap();

        assert_eq!(extension_deps_no_target.len(), 2);

        let avocado_dev_base = extension_deps_no_target.get("avocado-dev").unwrap();
        assert_eq!(avocado_dev_base.len(), 2);
        assert_eq!(
            avocado_dev_base
                .get("nativesdk-example-tool")
                .unwrap()
                .as_str(),
            Some("*")
        );
        assert_eq!(
            avocado_dev_base
                .get("nativesdk-base-tool")
                .unwrap()
                .as_str(),
            Some("1.0.0")
        );
        assert!(avocado_dev_base.get("nativesdk-target-specific").is_none());

        // Test with qemux86-64 target (should merge base + target-specific)
        let extension_deps_x86 = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                config_content,
                None,
                Some("qemux86-64"),
            )
            .unwrap();

        assert_eq!(extension_deps_x86.len(), 2);

        let avocado_dev_x86 = extension_deps_x86.get("avocado-dev").unwrap();
        assert_eq!(avocado_dev_x86.len(), 3);
        // Target-specific dependency should override base
        assert_eq!(
            avocado_dev_x86
                .get("nativesdk-example-tool")
                .unwrap()
                .as_str(),
            Some("2.0.0")
        );
        // Base dependency should still be there
        assert_eq!(
            avocado_dev_x86.get("nativesdk-base-tool").unwrap().as_str(),
            Some("1.0.0")
        );
        // Target-specific new dependency should be added
        assert_eq!(
            avocado_dev_x86
                .get("nativesdk-target-specific")
                .unwrap()
                .as_str(),
            Some("*")
        );

        // another-ext should only have base dependency for x86 target
        let another_ext_x86 = extension_deps_x86.get("another-ext").unwrap();
        assert_eq!(another_ext_x86.len(), 1);
        assert_eq!(
            another_ext_x86.get("nativesdk-tool").unwrap().as_str(),
            Some("*")
        );

        // Test with qemuarm64 target
        let extension_deps_arm = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                config_content,
                None,
                Some("qemuarm64"),
            )
            .unwrap();

        assert_eq!(extension_deps_arm.len(), 2);

        // avocado-dev should only have base dependencies for arm target
        let avocado_dev_arm = extension_deps_arm.get("avocado-dev").unwrap();
        assert_eq!(avocado_dev_arm.len(), 2);
        assert_eq!(
            avocado_dev_arm
                .get("nativesdk-example-tool")
                .unwrap()
                .as_str(),
            Some("*")
        );
        assert_eq!(
            avocado_dev_arm.get("nativesdk-base-tool").unwrap().as_str(),
            Some("1.0.0")
        );

        // another-ext should have base + arm-specific dependencies
        let another_ext_arm = extension_deps_arm.get("another-ext").unwrap();
        assert_eq!(another_ext_arm.len(), 2);
        assert_eq!(
            another_ext_arm.get("nativesdk-tool").unwrap().as_str(),
            Some("*")
        );
        assert_eq!(
            another_ext_arm.get("nativesdk-arm-tool").unwrap().as_str(),
            Some("*")
        );
    }

    #[test]
    fn test_extension_sdk_dependencies_target_prefix() {
        // The preferred `target-<name>:` override key must be honored for
        // `sdk.packages`, the same as the legacy bare `<name>:` key. Regression
        // test: the SDK collectors previously matched only the bare key, so
        // `target-`-keyed sdk packages were silently dropped.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"

extensions:
  avocado-ext-imx-npu:
    types:
      - sysext
    sdk:
      packages:
        nativesdk-uv: "*"
    target-imx93-frdm:
      sdk:
        packages:
          nativesdk-ethos-u-vela: "*"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // A non-matching target gets the base sdk packages only.
        let deps_other = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                config_content,
                None,
                Some("imx8mp-evk"),
            )
            .unwrap();
        let npu_other = deps_other.get("avocado-ext-imx-npu").unwrap();
        assert_eq!(npu_other.len(), 1);
        assert!(npu_other.get("nativesdk-ethos-u-vela").is_none());

        // The matching target merges base + `target-<name>:` sdk packages.
        let deps_93 = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                config_content,
                None,
                Some("imx93-frdm"),
            )
            .unwrap();
        let npu_93 = deps_93.get("avocado-ext-imx-npu").unwrap();
        assert_eq!(npu_93.len(), 2);
        assert_eq!(npu_93.get("nativesdk-uv").unwrap().as_str(), Some("*"));
        assert_eq!(
            npu_93.get("nativesdk-ethos-u-vela").unwrap().as_str(),
            Some("*")
        );
    }

    #[test]
    fn test_extension_sdk_dependencies_from_runtime_dependencies() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"

runtimes:
  dev:
    packages:
      avocado-ext-dev:
        ext: avocado-ext-dev
        config: "extensions/dev/avocado.yaml"
    raspberrypi4:
      packages:
        avocado-bsp-raspberrypi4:
          ext: avocado-bsp-raspberrypi4
          config: "bsp/raspberrypi4/avocado.yaml"

extensions:
  config:
    types:
      - confext
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Test without config_path (should not find runtime dependencies)
        let extension_deps_no_config = config
            .get_extension_sdk_dependencies_with_config_path_and_target(config_content, None, None)
            .unwrap();

        // Should only find the local extension (config)
        assert_eq!(extension_deps_no_config.len(), 0);

        // Test with config_path - this will attempt to access external config files
        // Since the files don't exist, we expect this to return empty results or an error
        // (depends on implementation - external dependencies that can't be resolved are skipped)
        let result = config.get_extension_sdk_dependencies_with_config_path_and_target(
            config_content,
            Some("dummy_path"),
            None,
        );

        // The function should either succeed with empty/partial results, or return an error
        // Both are acceptable for non-existent external configs in a unit test context
        let _ = result; // Acknowledge the result without asserting on it
    }

    #[test]
    fn test_invalid_toml() {
        let invalid_content = "invalid toml content [[[";
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{invalid_content}").unwrap();

        let result = Config::load(temp_file.path());
        assert!(result.is_err());
    }

    /// Load `config_content` as a real Config and resolve its active compile
    /// sections for `target`, the way `sdk install` does.
    fn active_compile_sections_for(
        config_content: &str,
        active_extensions: &std::collections::HashSet<String>,
        target: &str,
    ) -> Vec<String> {
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();
        let path = temp_file.path().to_string_lossy().to_string();
        let config = Config::load(temp_file.path()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        find_active_compile_sections(&config, &parsed, active_extensions, target, &path, None)
            .unwrap()
    }

    fn unreferenced_compile_sections_for(
        config_content: &str,
        active_extensions: &[&str],
    ) -> Vec<String> {
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();
        let path = temp_file.path().to_string_lossy().to_string();
        let config = Config::load(temp_file.path()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let exts = active_extensions.iter().map(|e| e.to_string()).collect();
        find_unreferenced_compile_sections(&config, &parsed, &exts, "qemux86-64", &path, None)
            .unwrap()
    }

    #[test]
    fn unreferenced_compile_sections_section_used_by_an_active_extension_is_not_listed() {
        let config = r#"
extensions:
  app:
    version: "1.0.0"
    packages:
      app-lib:
        compile: app-lib
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    app-lib:
      compile: app-lib.sh
"#;
        assert!(unreferenced_compile_sections_for(config, &["app"]).is_empty());
    }

    #[test]
    fn unreferenced_compile_sections_section_used_by_an_extension_target_override_is_not_listed() {
        // Ext build reads the target-merged extension, so a compile reference
        // that only the target override carries still runs.
        let config = r#"
extensions:
  app:
    version: "1.0.0"
    qemux86-64:
      packages:
        app-lib:
          compile: app-lib
          install: app-lib-install.sh
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    app-lib:
      compile: app-lib.sh
    unused:
      compile: unused.sh
"#;
        assert_eq!(
            unreferenced_compile_sections_for(config, &["app"]),
            vec!["unused".to_string()]
        );
    }

    #[test]
    fn unreferenced_compile_sections_section_used_by_a_runtime_kernel_compile_is_not_listed() {
        let config = r#"
runtimes:
  dev:
    kernel:
      compile: kernel
      install: kernel-install.sh
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    kernel:
      compile: kernel-compile.sh
"#;
        assert!(unreferenced_compile_sections_for(config, &[]).is_empty());
    }

    #[test]
    fn unreferenced_compile_sections_section_used_by_a_runtime_package_compile_is_not_listed() {
        let config = r#"
runtimes:
  dev:
    packages:
      uboot:
        compile: uboot
        install: uboot-install.sh
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot:
      compile: uboot-compile.sh
"#;
        assert!(unreferenced_compile_sections_for(config, &[]).is_empty());
    }

    #[test]
    fn unreferenced_compile_sections_unused_section_is_listed() {
        let config = r#"
runtimes:
  dev:
    kernel:
      compile: kernel
      install: kernel-install.sh
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    zeta:
      compile: zeta.sh
    kernel:
      compile: kernel-compile.sh
    alpha:
      compile: alpha.sh
"#;
        assert_eq!(
            unreferenced_compile_sections_for(config, &[]),
            vec!["alpha".to_string(), "zeta".to_string()]
        );
    }

    #[test]
    fn unreferenced_compile_sections_no_sdk_compile_is_empty() {
        let config = r#"
runtimes:
  dev:
    extensions: [app]
extensions:
  app:
    version: "1.0.0"
sdk:
  image: "docker.io/avocadolinux/sdk:edge"
"#;
        assert!(unreferenced_compile_sections_for(config, &["app"]).is_empty());
    }

    /// `install -r prod -t qemux86-64`, where only `dev` builds for that
    /// target, is an error rather than every extension in the file.
    #[test]
    fn a_requested_runtime_off_the_target_is_an_error() {
        let config_content = r#"
runtimes:
  dev:
    target: qemux86-64
    extensions: [dev-tools]
  prod:
    target: qemuarm64
    extensions: [prod-app]

extensions:
  dev-tools:
    version: "1.0.0"
  prod-app:
    version: "1.0.0"

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();
        let path = temp_file.path().to_string_lossy().to_string();
        let config = Config::load(temp_file.path()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();

        let err = find_active_extensions(&config, &parsed, "qemux86-64", &path, Some("prod"))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("'prod' is not defined for target 'qemux86-64'"),
            "{err}"
        );
        let dev =
            find_active_extensions(&config, &parsed, "qemux86-64", &path, Some("dev")).unwrap();
        assert_eq!(dev, ["dev-tools".to_string()].into_iter().collect());
    }

    /// `install -r dev` scans only `dev`: its extension and that extension's
    /// compile section, not `prod`'s. Without a runtime, both.
    #[test]
    fn a_requested_runtime_scopes_extensions_and_compile_sections() {
        let config_content = r#"
runtimes:
  dev:
    extensions: [dev-tools]
  prod:
    extensions: [prod-app]

extensions:
  dev-tools:
    version: "1.0.0"
    packages:
      dev-lib:
        compile: dev-lib
  prod-app:
    version: "1.0.0"
    packages:
      prod-lib:
        compile: prod-lib

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    dev-lib:
      compile: dev-lib.sh
    prod-lib:
      compile: prod-lib.sh
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();
        let path = temp_file.path().to_string_lossy().to_string();
        let config = Config::load(temp_file.path()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let scan = |runtime: Option<&str>| {
            let exts =
                find_active_extensions(&config, &parsed, "qemux86-64", &path, runtime).unwrap();
            let mut sections =
                find_active_compile_sections(&config, &parsed, &exts, "qemux86-64", &path, runtime)
                    .unwrap();
            sections.sort();
            let mut exts: Vec<_> = exts.into_iter().collect();
            exts.sort();
            (exts, sections)
        };

        assert_eq!(
            scan(Some("dev")),
            (vec!["dev-tools".to_string()], vec!["dev-lib".to_string()])
        );
        assert_eq!(
            scan(None),
            (
                vec!["dev-tools".to_string(), "prod-app".to_string()],
                vec!["dev-lib".to_string(), "prod-lib".to_string()]
            )
        );
    }

    #[test]
    fn test_find_active_compile_sections_via_runtime_kernel() {
        let config_content = r#"
runtimes:
  dev:
    kernel:
      compile: kernel
      install: kernel-install.sh

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    kernel:
      compile: kernel-compile.sh
      packages:
        glibc-dev: '*'
        libelf1: '*'
"#;
        let no_extensions = std::collections::HashSet::new();

        let active = active_compile_sections_for(config_content, &no_extensions, "qemux86-64");

        assert_eq!(active, vec!["kernel"]);
    }

    #[test]
    fn test_find_active_compile_sections_via_runtime_kernel_string_ref() {
        // A runtime whose `kernel:` is a bare string naming a top-level
        // `kernel:` entry that carries `compile:` must mark that section active,
        // exactly as the inline `kernel.compile` form does. The schema blesses
        // this reference form, so the section's `packages:` have to be installed
        // too. Before the fix the section was skipped: `.get("kernel")` returned
        // a string, `.get("compile")` on it was `None`, and the section was
        // never collected.
        let config_content = r#"
kernel:
  yocto-ipv6:
    compile: kernel
    install: kernel-install.sh

runtimes:
  dev:
    kernel: yocto-ipv6

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    kernel:
      compile: kernel-compile.sh
      packages:
        kernel-dev: '*'
        kernel-devsrc: '*'
"#;
        let no_extensions = std::collections::HashSet::new();

        let active = active_compile_sections_for(config_content, &no_extensions, "qemux86-64");

        assert_eq!(active, vec!["kernel"]);
    }

    #[test]
    fn test_find_active_compile_sections_via_runtime_package() {
        // A compile section reached through `runtimes.<n>.packages.<pkg>.compile`
        // is just as active as one reached through `kernel.compile`. Missing it
        // meant no target sysroot was provisioned and `packages:` below were
        // silently ignored.
        let config_content = r#"
runtimes:
  dev:
    packages:
      avocado-runtime: '*'
      uboot:
        compile: uboot
        install: uboot-install.sh

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot:
      compile: uboot-compile.sh
      packages:
        libgcc-s-dev: '*'
"#;
        let no_extensions = std::collections::HashSet::new();

        let active = active_compile_sections_for(config_content, &no_extensions, "qemux86-64");

        assert_eq!(active, vec!["uboot"]);
    }

    #[test]
    fn test_find_active_compile_sections_ignores_plain_version_packages() {
        // `avocado-runtime: '*'` is a scalar, not a mapping -- must not panic or
        // be mistaken for a compile reference.
        let config_content = r#"
runtimes:
  dev:
    packages:
      avocado-runtime: '*'
      other: '1.2.3'
"#;
        let no_extensions = std::collections::HashSet::new();

        assert!(
            active_compile_sections_for(config_content, &no_extensions, "qemux86-64").is_empty()
        );
    }

    #[test]
    fn test_find_active_compile_sections_deduplicates() {
        // A section referenced both by an extension and a runtime kernel.compile should appear once
        let config_content = r#"
runtimes:
  dev:
    kernel:
      compile: kernel

extensions:
  my-ext:
    packages:
      my-dep:
        compile: kernel

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    kernel:
      compile: kernel-compile.sh
"#;
        let mut active_exts = std::collections::HashSet::new();
        active_exts.insert("my-ext".to_string());

        let active = active_compile_sections_for(config_content, &active_exts, "qemux86-64");

        assert_eq!(active.len(), 1);
        assert_eq!(active[0], "kernel");
    }

    #[test]
    fn test_find_active_compile_sections_scopes_to_the_target() {
        // Each runtime declares its own target. Scanning for one target must
        // not drag in the other's compile section: that provisions a target-dev
        // sysroot for a runtime the user did not ask to build, with the wrong
        // toolchain for the one they did.
        let config_content = r#"
runtimes:
  board-a:
    target: qemux86-64
    packages:
      uboot:
        compile: uboot-x86
  board-b:
    target: raspberrypi4
    packages:
      uboot:
        compile: uboot-rpi4

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot-x86:
      compile: uboot-compile.sh
    uboot-rpi4:
      compile: uboot-compile.sh
"#;
        let no_extensions = std::collections::HashSet::new();

        assert_eq!(
            active_compile_sections_for(config_content, &no_extensions, "qemux86-64"),
            vec!["uboot-x86"]
        );
        assert_eq!(
            active_compile_sections_for(config_content, &no_extensions, "raspberrypi4"),
            vec!["uboot-rpi4"]
        );
    }

    #[test]
    fn test_find_active_compile_sections_reads_target_override_blocks() {
        // The compile ref lives inside `target-<t>:`. Selection already resolves
        // overrides, so scanning the raw mapping here saw nothing while runtime
        // build -- reading the merged value -- still ran the compile script,
        // against a target-dev sysroot that was never installed.
        let config_content = r#"
runtimes:
  dev:
    target-qemux86-64:
      packages:
        uboot:
          compile: uboot-x86

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot-x86:
      compile: uboot-compile.sh
      packages:
        libgcc-s-dev: '*'
"#;
        let no_extensions = std::collections::HashSet::new();

        assert_eq!(
            active_compile_sections_for(config_content, &no_extensions, "qemux86-64"),
            vec!["uboot-x86"]
        );
    }

    #[test]
    fn test_find_active_compile_sections_honors_target_declared_under_override() {
        // The runtime names its target only inside `target-raspberrypi4:`.
        // Override resolution strips that block for every other target, leaving
        // a runtime that looks target-agnostic -- which would drag the rpi4
        // u-boot compile packages into an x86-64 target sysroot.
        let config_content = r#"
runtimes:
  rpi:
    target-raspberrypi4:
      target: raspberrypi4
    packages:
      uboot:
        compile: uboot-rpi4

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot-rpi4:
      compile: uboot-compile.sh
"#;
        let no_extensions = std::collections::HashSet::new();

        assert_eq!(
            active_compile_sections_for(config_content, &no_extensions, "raspberrypi4"),
            vec!["uboot-rpi4"]
        );
        assert!(
            active_compile_sections_for(config_content, &no_extensions, "qemux86-64").is_empty()
        );
    }

    #[test]
    fn test_find_active_compile_sections_keeps_runtime_with_a_block_for_this_target() {
        // Mixed shape: `target:` is declared under one target's block, and the
        // current target has a block of its own that declares none. The narrowing
        // above must not fire here -- the author wrote something for this target,
        // so the runtime stays target-agnostic and included. Pins the
        // conservative half of `declares_target_only_for_other_targets`.
        let config_content = r#"
runtimes:
  multi:
    target-raspberrypi4:
      target: raspberrypi4
    target-qemux86-64:
      packages:
        extra: '*'
    packages:
      uboot:
        compile: uboot-shared

sdk:
  image: "docker.io/avocadolinux/sdk:edge"
  compile:
    uboot-shared:
      compile: uboot-compile.sh
"#;
        let no_extensions = std::collections::HashSet::new();

        assert_eq!(
            active_compile_sections_for(config_content, &no_extensions, "qemux86-64"),
            vec!["uboot-shared"]
        );
    }

    #[test]
    fn test_sdk_container_args() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--network=$USER-avocado", "--privileged"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test getting container args
        let container_args = config.get_sdk_container_args();
        assert!(container_args.is_some());
        let args = container_args.unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], "--network=$USER-avocado");
        assert_eq!(args[1], "--privileged");
    }

    #[test]
    fn test_default_target_field() {
        let config_content = r#"
default_target: "qemux86-64"

runtimes:
  dev:
    target: "qemux86-64"
    image: "avocadolinux/runtime:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test getting default target
        assert_eq!(config.default_target, Some("qemux86-64".to_string()));
        assert_eq!(config.get_default_target(), Some(&"qemux86-64".to_string()));
    }

    #[test]
    fn test_no_default_target_field() {
        let config_content = r#"
runtimes:
  dev:
    target: "qemux86-64"
    image: "avocadolinux/runtime:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that default target is None when not specified
        assert_eq!(config.default_target, None);
        assert_eq!(config.get_default_target(), None);
    }

    #[test]
    fn test_empty_default_target_field() {
        let config_content = r#"
default_target: ""

runtimes:
  dev:
    target: "qemux86-64"
    image: "avocadolinux/runtime:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that empty string is preserved
        assert_eq!(config.default_target, Some("".to_string()));
        assert_eq!(config.get_default_target(), Some(&"".to_string()));
    }

    #[test]
    fn test_default_target_board_field() {
        let config_content = r#"
default_target: "imx8mp-evk"
default_target_board: "imx8mp-evk-rev3"

runtimes:
  dev:
    target: "imx8mp-evk"
    image: "avocadolinux/runtime:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();
        assert_eq!(
            config.default_target_board,
            Some("imx8mp-evk-rev3".to_string())
        );
    }

    #[test]
    fn test_no_default_target_board_field() {
        let config_content = r#"
default_target: "imx8mp-evk"

runtimes:
  dev:
    target: "imx8mp-evk"
    image: "avocadolinux/runtime:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();
        assert_eq!(config.default_target_board, None);
    }

    #[test]
    fn container_block_replaces_only_what_it_names_in_any_spelling() {
        let args = |yaml: &str| {
            Config::load_from_str(yaml)
                .unwrap()
                .get_sdk_container_args()
        };
        let got = args(
            r#"
sdk:
  container_args:
    - --network host
    - --pid host --ipc host
    - --group-add
    - a
    - --group-add b
    - -v /dev:/dev:ro
    - --privileged
    - --net
    - bridge
    - --network bridge --init -v/dev:/dev --shm-size 1g
  container:
    privileged: false
    network_mode: none
    volumes: ["/dev:/dev"]
    environment:
      GREETING: hello world
"#,
        );
        assert_eq!(
            got.unwrap(),
            [
                "--pid host --ipc host",
                "--group-add",
                "a",
                "--group-add b",
                "--init --shm-size 1g",
                "--privileged=false",
                "--network=none",
                "-v",
                "/dev:/dev",
                "-e",
                "\"GREETING=hello world\"",
            ]
        );
        // The quoted value survives the split the entries get on the way to
        // docker.
        assert_eq!(
            crate::utils::container::SdkContainer::parse_container_arg("\"GREETING=hello world\""),
            ["GREETING=hello world"]
        );
    }

    #[test]
    fn a_profile_block_replaces_what_the_sdk_set() {
        let config = Config::load_from_str(
            r#"
sdk:
  container_args: ["--network bridge"]
  container:
    volumes: ["/tmp:/data:ro"]
provision_profiles:
  usb:
    container:
      network_mode: host
      volumes: ["/tmp:/data:rw"]
"#,
        )
        .unwrap();
        let merged = config
            .merge_provision_container_args(Some("usb"), None)
            .unwrap();
        assert_eq!(merged, ["--network=host", "-v", "/tmp:/data:rw"]);
    }

    #[test]
    fn quotes_in_a_block_value_reach_the_container_intact() {
        let config = Config::load_from_str(
            r#"
sdk:
  container:
    environment:
      PAYLOAD: '{"name":"x y"}'
      WIN: 'C:\dir\'
"#,
        )
        .unwrap();
        // The entries as `build_container_command` splits them for docker.
        let argv: Vec<String> = config
            .get_sdk_container_args()
            .unwrap()
            .iter()
            .flat_map(|entry| crate::utils::container::SdkContainer::parse_container_arg(entry))
            .collect();
        assert_eq!(
            argv,
            ["-e", r#"PAYLOAD={"name":"x y"}"#, "-e", r"WIN=C:\dir\"]
        );
    }

    #[test]
    fn edge_whitespace_in_a_block_value_reaches_the_container() {
        let config = Config::load_from_str(
            r#"
sdk:
  container:
    environment:
      PASSWORD: 'secret '
      GREETING: "\thi\n"
"#,
        )
        .unwrap();
        // The entries as `build_container_command` splits them for docker.
        let mut argv: Vec<String> = config
            .get_sdk_container_args()
            .unwrap()
            .iter()
            .flat_map(|entry| crate::utils::container::SdkContainer::parse_container_arg(entry))
            .collect();
        argv.sort();
        assert_eq!(argv, ["-e", "-e", "GREETING=\thi\n", "PASSWORD=secret "]);
    }

    #[test]
    fn a_profile_can_turn_privileged_off() {
        let config = Config::load_from_str(
            r#"
sdk:
  container_args: ["--privileged"]
provision_profiles:
  safe:
    container:
      privileged: false
"#,
        )
        .unwrap();
        let merged = config
            .merge_provision_container_args(Some("safe"), None)
            .unwrap();
        assert_eq!(merged, ["--privileged=false"]);
    }

    fn merged_profile_args(yaml: &str) -> Option<Vec<String>> {
        Config::load_from_str(yaml)
            .unwrap()
            .merge_provision_container_args(Some("flash"), None)
    }

    #[test]
    fn a_profile_without_live_devices_gains_no_dev_mount() {
        let merged = merged_profile_args(
            r#"
provision_profiles:
  flash:
    container:
      network_mode: host
"#,
        );
        assert_eq!(merged.unwrap(), ["--network=host"]);
    }

    #[test]
    fn live_devices_true_binds_the_host_dev_directory() {
        let merged = merged_profile_args(
            r#"
provision_profiles:
  flash:
    container:
      live_devices: true
"#,
        );
        // The /dev bind alone leaves block and USB devices unopenable: docker's
        // device cgroup denies them without `--privileged`.
        assert_eq!(merged.unwrap(), ["--privileged", "-v", "/dev:/dev"]);
    }

    #[test]
    fn live_devices_true_keeps_an_explicit_privileged_setting() {
        let merged = merged_profile_args(
            r#"
provision_profiles:
  flash:
    container:
      privileged: false
      live_devices: true
"#,
        );
        assert_eq!(merged.unwrap(), ["--privileged=false", "-v", "/dev:/dev"]);
    }

    /// Every spelling docker reads as a mount onto `/dev` is one mount, so
    /// `live_devices` owns it: `true` leaves a single mount, `false` none.
    const DEV_MOUNT_SPELLINGS: [&str; 4] = [
        "-v /dev:/dev/",
        "-v //dev:/./dev",
        "--mount type=bind,source=/dev,target=/dev",
        "--mount=type=bind,source=/dev,destination=/dev/",
    ];

    #[test]
    fn live_devices_true_replaces_every_spelling_of_a_dev_mount() {
        for spelling in DEV_MOUNT_SPELLINGS {
            let yaml = format!(
                "sdk:\n  container_args: [\"{spelling}\"]\nprovision_profiles:\n  flash:\n    container:\n      live_devices: true\n"
            );
            assert_eq!(
                merged_profile_args(&yaml).unwrap(),
                ["--privileged", "-v", "/dev:/dev"],
                "{spelling}"
            );
        }
    }

    #[test]
    fn live_devices_false_strips_every_spelling_of_a_dev_mount() {
        for spelling in DEV_MOUNT_SPELLINGS {
            let yaml = format!(
                "sdk:\n  container_args: [\"--init\", \"{spelling}\"]\nprovision_profiles:\n  flash:\n    container:\n      live_devices: false\n"
            );
            assert_eq!(
                merged_profile_args(&yaml).unwrap(),
                ["--init"],
                "{spelling}"
            );
        }
    }

    #[test]
    fn live_devices_is_rejected_under_sdk_container() {
        let config = Config::load_from_str("sdk:\n  container:\n    live_devices: true\n").unwrap();
        let err = config.validate_sdk_container().unwrap_err().to_string();
        assert!(err.contains("sdk.container.live_devices"), "{err}");
        assert!(err.contains("provision_profiles"), "{err}");
    }

    #[test]
    fn live_devices_false_is_rejected_under_sdk_container_too() {
        let config =
            Config::load_from_str("sdk:\n  container:\n    live_devices: false\n").unwrap();
        assert!(config.validate_sdk_container().is_err());
    }

    #[test]
    fn an_sdk_container_without_live_devices_is_accepted() {
        let config = Config::load_from_str("sdk:\n  container:\n    privileged: true\n").unwrap();
        config.validate_sdk_container().unwrap();
    }

    #[test]
    fn a_target_override_cannot_set_live_devices_on_the_sdk_container() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("avocado.yaml");
        std::fs::write(
            &path,
            "sdk:\n  image: i\n  qemux86-64:\n    container:\n      live_devices: true\n",
        )
        .unwrap();
        let config = Config::load(path.to_str().unwrap()).unwrap();
        let err = config
            .get_merged_sdk_config("qemux86-64", path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("provision_profiles"), "{err}");
    }

    #[test]
    fn live_devices_true_beside_a_container_args_dev_mount_leaves_one_mount() {
        let merged = merged_profile_args(
            r#"
sdk:
  container_args: ["-v /dev:/dev"]
provision_profiles:
  flash:
    container_args: ["--volume", "/dev:/dev"]
    container:
      live_devices: true
"#,
        )
        .unwrap();
        assert_eq!(merged, ["--privileged", "-v", "/dev:/dev"]);
    }

    #[test]
    fn live_devices_false_strips_a_container_args_dev_mount_and_emits_nothing() {
        let merged = merged_profile_args(
            r#"
sdk:
  container_args: ["--init", "-v /dev:/dev", "-v /dev/bus/usb:/dev/bus/usb"]
provision_profiles:
  flash:
    container_args: ["--volume=/dev:/dev"]
    container:
      live_devices: false
"#,
        )
        .unwrap();
        // Only the whole-/dev mount goes; a narrower mount under it stays.
        assert_eq!(merged, ["--init", "-v /dev/bus/usb:/dev/bus/usb"]);
    }

    #[test]
    fn container_block_overrides_container_args() {
        let config = Config::load_from_str(
            r#"
sdk:
  image: "sdk"
  container_args: ["--network=bridge", "--init", "-v /dev:/dev"]
  container:
    privileged: true
    network_mode: host
    volumes: ["/dev:/dev"]
    devices: ["/dev/ttyUSB0"]
    extra_hosts: ["feed:10.0.0.1"]
    cap_add: ["NET_ADMIN"]
    environment:
      DEBUG: 1
      NAME: value
provision_profiles:
  usb:
    container:
      volumes: ["/sys:/sys:ro"]
"#,
        )
        .unwrap();

        // The block's network and its restated mount replace the ones in
        // `container_args`; docker would refuse the run with both.
        let expected = [
            "--init",
            "--privileged",
            "--network=host",
            "-v",
            "/dev:/dev",
            "--device",
            "/dev/ttyUSB0",
            "--add-host",
            "feed:10.0.0.1",
            "--cap-add",
            "NET_ADMIN",
            "-e",
            "DEBUG=1",
            "-e",
            "NAME=value",
        ];
        assert_eq!(config.get_sdk_container_args().unwrap(), expected);
        assert_eq!(
            config.get_provision_profile_container_args("usb").unwrap(),
            ["-v", "/sys:/sys:ro"]
        );
        // The profile's block reaches the merge.
        let merged = config
            .merge_provision_container_args(Some("usb"), None)
            .unwrap();
        assert!(merged.contains(&"/sys:/sys:ro".to_string()));

        // A key that is not a setting is a mistake, not something to drop.
        assert!(Config::load_from_str("sdk:\n  container:\n    priviledged: true\n").is_err());
    }

    #[test]
    fn test_merge_sdk_container_args() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--network=host", "--privileged"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test merging with CLI args
        let cli_args = vec!["--cap-add=SYS_ADMIN".to_string(), "--rm".to_string()];
        let merged = config.merge_sdk_container_args(Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 4);
        assert_eq!(merged_args[0], "--network=host");
        assert_eq!(merged_args[1], "--privileged");
        assert_eq!(merged_args[2], "--cap-add=SYS_ADMIN");
        assert_eq!(merged_args[3], "--rm");
    }

    #[test]
    fn test_merge_sdk_container_args_config_only() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--network=host"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with no CLI args
        let merged = config.merge_sdk_container_args(None);

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 1);
        assert_eq!(merged_args[0], "--network=host");
    }

    #[test]
    fn test_merge_sdk_container_args_cli_only() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with only CLI args
        let cli_args = vec!["--cap-add=SYS_ADMIN".to_string()];
        let merged = config.merge_sdk_container_args(Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 1);
        assert_eq!(merged_args[0], "--cap-add=SYS_ADMIN");
    }

    #[test]
    fn test_merge_sdk_container_args_none() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with no config args and no CLI args
        let merged = config.merge_sdk_container_args(None);

        assert!(merged.is_none());
    }

    #[test]
    #[serial]
    fn test_get_sdk_repo_url_env_override() {
        // Test environment variable override for SDK repo URL
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  repo_url: "https://config.example.com"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Clear higher-priority env var to avoid interference
        std::env::remove_var("AVOCADO_REPO_URL");
        // Test without environment variable - should return config value
        std::env::remove_var("AVOCADO_SDK_REPO_URL");
        let repo_url = config.get_sdk_repo_url();
        assert_eq!(repo_url, Some("https://config.example.com".to_string()));

        // Test with environment variable - should return env value
        std::env::set_var("AVOCADO_SDK_REPO_URL", "https://env.example.com");
        let repo_url = config.get_sdk_repo_url();
        assert_eq!(repo_url, Some("https://env.example.com".to_string()));

        // Clean up
        std::env::remove_var("AVOCADO_SDK_REPO_URL");
    }

    #[test]
    #[serial]
    fn test_get_sdk_repo_release_env_override() {
        // Test environment variable override for SDK repo release
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  repo_release: "config-release"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Clear higher-priority env var to avoid interference
        std::env::remove_var("AVOCADO_RELEASEVER");
        // Test without environment variable - should return config value
        std::env::remove_var("AVOCADO_SDK_REPO_RELEASE");
        let repo_release = config.get_sdk_repo_release();
        assert_eq!(repo_release, Some("config-release".to_string()));

        // Test with environment variable - should return env value
        std::env::set_var("AVOCADO_SDK_REPO_RELEASE", "env-release");
        let repo_release = config.get_sdk_repo_release();
        assert_eq!(repo_release, Some("env-release".to_string()));

        // Clean up
        std::env::remove_var("AVOCADO_SDK_REPO_RELEASE");
    }

    #[test]
    #[serial]
    fn test_get_sdk_repo_url_env_only() {
        // Test environment variable when no config value exists
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Clear higher-priority env var to avoid interference
        std::env::remove_var("AVOCADO_REPO_URL");
        // Test without environment variable - should return None
        std::env::remove_var("AVOCADO_SDK_REPO_URL");
        let repo_url = config.get_sdk_repo_url();
        assert_eq!(repo_url, None);

        // Test with environment variable - should return env value
        std::env::set_var("AVOCADO_SDK_REPO_URL", "https://env-only.example.com");
        let repo_url = config.get_sdk_repo_url();
        assert_eq!(repo_url, Some("https://env-only.example.com".to_string()));

        // Clean up
        std::env::remove_var("AVOCADO_SDK_REPO_URL");
    }

    #[test]
    #[serial]
    fn test_expand_env_vars() {
        // Set up test environment variables
        std::env::set_var("TEST_USER", "testuser");
        std::env::set_var("TEST_NETWORK", "mynetwork");

        // Test $VAR format
        let result = Config::expand_env_vars("--network=$TEST_USER-avocado");
        assert_eq!(result, "--network=testuser-avocado");

        // Test ${VAR} format
        let result = Config::expand_env_vars("--network=${TEST_NETWORK}");
        assert_eq!(result, "--network=mynetwork");

        // Test mixed formats
        let result = Config::expand_env_vars("--arg=$TEST_USER-${TEST_NETWORK}");
        assert_eq!(result, "--arg=testuser-mynetwork");

        // Test undefined variable (should become empty string)
        let result = Config::expand_env_vars("--network=$UNDEFINED_VAR-test");
        assert_eq!(result, "--network=-test");

        // Test no variables
        let result = Config::expand_env_vars("--privileged");
        assert_eq!(result, "--privileged");

        // Clean up
        std::env::remove_var("TEST_USER");
        std::env::remove_var("TEST_NETWORK");
    }

    #[test]
    #[serial]
    fn test_merge_sdk_container_args_with_env_expansion() {
        // Set up test environment variable
        std::env::set_var("TEST_USER", "myuser");

        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--network=$TEST_USER-avocado", "--privileged"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test merging with environment variable expansion
        let cli_args = vec!["--cap-add=$TEST_USER".to_string()];
        let merged = config.merge_sdk_container_args(Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 3);
        assert_eq!(merged_args[0], "--network=myuser-avocado");
        assert_eq!(merged_args[1], "--privileged");
        assert_eq!(merged_args[2], "--cap-add=myuser");

        // Clean up
        std::env::remove_var("TEST_USER");
    }

    #[test]
    #[serial]
    fn test_process_container_args() {
        // Set up test environment variable
        std::env::set_var("TEST_VAR", "testvalue");

        let args = vec![
            "--network=$TEST_VAR-net".to_string(),
            "--env=HOME=${HOME}".to_string(),
            "--privileged".to_string(),
        ];

        let processed = Config::process_container_args(Some(&args));

        assert!(processed.is_some());
        let processed_args = processed.unwrap();
        assert_eq!(processed_args.len(), 3);
        assert_eq!(processed_args[0], "--network=testvalue-net");
        assert!(processed_args[1].starts_with("--env=HOME="));
        assert_eq!(processed_args[2], "--privileged");

        // Test with None
        let no_args = Config::process_container_args(None);
        assert!(no_args.is_none());

        // Clean up
        std::env::remove_var("TEST_VAR");
    }

    #[test]
    fn test_provision_profile_config() {
        let config_content = r#"
provision_profiles:
  usb:
    container_args: ["-v", "/dev/usb:/dev/usb", "-v", "/sys:/sys:ro"]
  development:
    container_args: ["--privileged", "--network=host"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test getting provision profile
        let usb_profile = config.get_provision_profile("usb");
        assert!(usb_profile.is_some());
        let usb_args = config.get_provision_profile_container_args("usb");
        assert!(usb_args.is_some());
        let args = usb_args.unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-v");
        assert_eq!(args[1], "/dev/usb:/dev/usb");
        assert_eq!(args[2], "-v");
        assert_eq!(args[3], "/sys:/sys:ro");

        // Test getting non-existent profile
        assert!(config.get_provision_profile("nonexistent").is_none());
        assert!(config
            .get_provision_profile_container_args("nonexistent")
            .is_none());
    }

    #[test]
    fn test_merge_provision_container_args() {
        let config_content = r#"
provision_profiles:
  usb:
    container_args: ["-v", "/dev/usb:/dev/usb", "--privileged"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test merging with CLI args
        let cli_args = vec!["--cap-add=SYS_ADMIN".to_string(), "--rm".to_string()];
        let merged = config.merge_provision_container_args(Some("usb"), Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 5);
        assert_eq!(merged_args[0], "-v");
        assert_eq!(merged_args[1], "/dev/usb:/dev/usb");
        assert_eq!(merged_args[2], "--privileged");
        assert_eq!(merged_args[3], "--cap-add=SYS_ADMIN");
        assert_eq!(merged_args[4], "--rm");
    }

    #[test]
    fn test_merge_provision_container_args_profile_only() {
        let config_content = r#"
provision_profiles:
  test:
    container_args: ["--network=host"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with no CLI args
        let merged = config.merge_provision_container_args(Some("test"), None);

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 1);
        assert_eq!(merged_args[0], "--network=host");
    }

    #[test]
    fn test_merge_provision_container_args_cli_only() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with only CLI args (no provision profile)
        let cli_args = vec!["--cap-add=SYS_ADMIN".to_string()];
        let merged = config.merge_provision_container_args(None, Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 1);
        assert_eq!(merged_args[0], "--cap-add=SYS_ADMIN");
    }

    #[test]
    fn test_merge_provision_container_args_none() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test with no provision profile and no CLI args
        let merged = config.merge_provision_container_args(None, None);

        assert!(merged.is_none());
    }

    #[test]
    fn test_merge_provision_container_args_with_sdk_defaults() {
        // Test that SDK container_args are included as base defaults
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--privileged", "--network=host"]

provision_profiles:
  usb:
    container_args: ["-v", "/dev:/dev"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test merging SDK + provision profile + CLI args
        let cli_args = vec!["--rm".to_string()];
        let merged = config.merge_provision_container_args(Some("usb"), Some(&cli_args));

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        // Should have SDK args first, then provision profile args, then CLI args
        assert_eq!(merged_args.len(), 5);
        assert_eq!(merged_args[0], "--privileged");
        assert_eq!(merged_args[1], "--network=host");
        assert_eq!(merged_args[2], "-v");
        assert_eq!(merged_args[3], "/dev:/dev");
        assert_eq!(merged_args[4], "--rm");
    }

    #[test]
    fn test_merge_provision_container_args_sdk_defaults_only() {
        // Test that SDK container_args are used when no provision profile or CLI args
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--privileged", "-v", "/dev:/dev"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        let merged = config.merge_provision_container_args(None, None);

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        assert_eq!(merged_args.len(), 3);
        assert_eq!(merged_args[0], "--privileged");
        assert_eq!(merged_args[1], "-v");
        assert_eq!(merged_args[2], "/dev:/dev");
    }

    #[test]
    fn test_merge_provision_container_args_deduplication() {
        // Test that duplicate args are removed (keeping the last occurrence)
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
  container_args: ["--privileged", "--network=host", "-v", "/dev:/dev"]

provision_profiles:
  tegraflash:
    container_args: ["--privileged", "--network=host", "-v", "/dev:/dev", "-v", "/sys:/sys"]
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that duplicates are removed
        let merged = config.merge_provision_container_args(Some("tegraflash"), None);

        assert!(merged.is_some());
        let merged_args = merged.unwrap();
        // Should only have unique args: --privileged, --network=host, -v /dev:/dev, -v /sys:/sys
        // Note: --network=host keeps last occurrence (same value), -v /dev:/dev and -v /sys:/sys are different
        assert_eq!(merged_args.len(), 6); // --privileged, --network=host, -v, /dev:/dev, -v, /sys:/sys
        assert!(merged_args.contains(&"--privileged".to_string()));
        assert!(merged_args.contains(&"--network=host".to_string()));
        // Count occurrences of --privileged and --network=host - should be 1 each
        assert_eq!(
            merged_args.iter().filter(|a| *a == "--privileged").count(),
            1
        );
        assert_eq!(
            merged_args
                .iter()
                .filter(|a| *a == "--network=host")
                .count(),
            1
        );
    }

    #[test]
    fn test_provision_state_file_default() {
        // Test that state_file defaults to .avocado/provision-{profile}.state when not configured
        let config_content = r#"
provision_profiles:
  usb:
    container_args:
      - --privileged
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Should use default pattern when state_file is not configured
        let state_file = config.get_provision_state_file("usb");
        assert_eq!(state_file, ".avocado/provision-usb.state");

        // Should also use default for non-existent profiles
        let state_file = config.get_provision_state_file("nonexistent");
        assert_eq!(state_file, ".avocado/provision-nonexistent.state");
    }

    #[test]
    fn test_provision_state_file_custom() {
        // Test that custom state_file is used when configured
        let config_content = r#"
provision_profiles:
  production:
    container_args:
      - --privileged
    state_file: custom-state.json
  development:
    state_file: dev/state.json
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Should use custom state_file when configured
        let state_file = config.get_provision_state_file("production");
        assert_eq!(state_file, "custom-state.json");

        // Should work with nested paths
        let state_file = config.get_provision_state_file("development");
        assert_eq!(state_file, "dev/state.json");
    }

    #[test]
    fn test_merged_sdk_config() {
        // Create a temporary config file for testing merging
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64"]

sdk:
  image: "base-image"
  repo_url: "http://base-repo"
  repo_release: "base-release"
  packages:
    base-package: "*"
  qemux86-64:
    image: "target-specific-image"
    repo_url: "http://target-repo"
    packages:
      target-package: "*"
"#;

        let temp_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp_file.path(), config_content).unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let merged = config
            .get_merged_sdk_config("qemux86-64", temp_file.path().to_str().unwrap())
            .unwrap();

        // Target-specific values should override base values
        assert_eq!(merged.image, Some("target-specific-image".to_string()));
        assert_eq!(merged.repo_url, Some("http://target-repo".to_string()));

        // Base values should be preserved when not overridden
        assert_eq!(merged.repo_release, Some("base-release".to_string()));
    }

    #[test]
    fn test_merged_sdk_config_with_container_args() {
        // Test that target-specific container_args are properly merged
        let config_content = r#"
default_target: "qemux86-64"

sdk:
  image: "base-image"
  qemux86-64:
    container_args: ["--net=host", "--privileged"]
"#;

        let temp_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp_file.path(), config_content).unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let merged = config
            .get_merged_sdk_config("qemux86-64", temp_file.path().to_str().unwrap())
            .unwrap();

        // Target-specific container_args should be present
        assert_eq!(
            merged.container_args,
            Some(vec!["--net=host".to_string(), "--privileged".to_string()])
        );

        // Base image should be preserved
        assert_eq!(merged.image, Some("base-image".to_string()));
    }

    #[test]
    fn test_merged_sdk_dependencies() {
        // Create a temporary config file for testing dependency merging
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64"]

sdk:
  packages:
    base-package: "*"
    shared-package: "1.0"
  qemux86-64:
    packages:
      target-package: "*"
      shared-package: "2.0"
"#;

        let temp_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp_file.path(), config_content).unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let merged_deps = config
            .get_merged_sdk_dependencies("qemux86-64", temp_file.path().to_str().unwrap())
            .unwrap()
            .unwrap();

        // Should have both base and target dependencies
        assert!(merged_deps.contains_key("base-package"));
        assert!(merged_deps.contains_key("target-package"));

        // Target-specific dependency should override base dependency
        assert_eq!(
            merged_deps.get("shared-package").unwrap().as_str().unwrap(),
            "2.0"
        );
    }

    #[test]
    fn test_merged_sdk_config_no_target_section() {
        // Test merging when there's no target-specific section
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64"]

sdk:
  image: "base-image"
  repo_url: "http://base-repo"
"#;

        let temp_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp_file.path(), config_content).unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let merged = config
            .get_merged_sdk_config("qemux86-64", temp_file.path().to_str().unwrap())
            .unwrap();

        // Should just return the base config
        assert_eq!(merged.image, Some("base-image".to_string()));
        assert_eq!(merged.repo_url, Some("http://base-repo".to_string()));
    }

    #[test]
    fn test_hierarchical_section_merging() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

sdk:
  image: "base-image"
  repo_url: "base-repo"
  qemuarm64:
    image: "arm64-image"

provision_profiles:
  usb:
    container_args: ["--network=host"]
    qemuarm64:
      container_args: ["--privileged"]

runtimes:
  prod:
    some_setting: "base-value"
    qemuarm64:
      some_setting: "arm64-value"
      additional_setting: "arm64-only"
"#;

        // Write test config to a temp file
        let temp_file = std::env::temp_dir().join("hierarchical_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test SDK merging
        let sdk_x86 = config
            .get_merged_section("sdk", "qemux86-64", config_path)
            .unwrap();
        assert!(sdk_x86.is_some());
        let sdk_x86_value = sdk_x86.unwrap();
        let sdk_x86_table = sdk_x86_value.as_mapping().unwrap();
        assert_eq!(
            sdk_x86_table.get("image").unwrap().as_str().unwrap(),
            "base-image"
        );
        assert_eq!(
            sdk_x86_table.get("repo_url").unwrap().as_str().unwrap(),
            "base-repo"
        );

        let sdk_arm64 = config
            .get_merged_section("sdk", "qemuarm64", config_path)
            .unwrap();
        assert!(sdk_arm64.is_some());
        let sdk_arm64_value = sdk_arm64.unwrap();
        let sdk_arm64_table = sdk_arm64_value.as_mapping().unwrap();
        assert_eq!(
            sdk_arm64_table.get("image").unwrap().as_str().unwrap(),
            "arm64-image"
        );
        assert_eq!(
            sdk_arm64_table.get("repo_url").unwrap().as_str().unwrap(),
            "base-repo"
        );

        // Test provision merging
        let provision_x86 = config
            .get_merged_provision_config("usb", "qemux86-64", config_path)
            .unwrap();
        assert!(provision_x86.is_some());
        let provision_x86_value = provision_x86.unwrap();
        let provision_x86_table = provision_x86_value.as_mapping().unwrap();
        let args_x86 = provision_x86_table
            .get("container_args")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(args_x86[0].as_str().unwrap(), "--network=host");

        let provision_arm64 = config
            .get_merged_provision_config("usb", "qemuarm64", config_path)
            .unwrap();
        assert!(provision_arm64.is_some());
        let provision_arm64_value = provision_arm64.unwrap();
        let provision_arm64_table = provision_arm64_value.as_mapping().unwrap();
        let args_arm64 = provision_arm64_table
            .get("container_args")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(args_arm64[0].as_str().unwrap(), "--privileged");

        // Test runtime merging
        let runtime_x86 = config
            .get_merged_runtime_config("prod", "qemux86-64", config_path)
            .unwrap();
        assert!(runtime_x86.is_some());
        let runtime_x86_value = runtime_x86.unwrap();
        let runtime_x86_table = runtime_x86_value.as_mapping().unwrap();
        assert_eq!(
            runtime_x86_table
                .get("some_setting")
                .unwrap()
                .as_str()
                .unwrap(),
            "base-value"
        );
        assert!(runtime_x86_table.get("additional_setting").is_none());

        let runtime_arm64 = config
            .get_merged_runtime_config("prod", "qemuarm64", config_path)
            .unwrap();
        assert!(runtime_arm64.is_some());
        let runtime_arm64_value = runtime_arm64.unwrap();
        let runtime_arm64_table = runtime_arm64_value.as_mapping().unwrap();
        assert_eq!(
            runtime_arm64_table
                .get("some_setting")
                .unwrap()
                .as_str()
                .unwrap(),
            "arm64-value"
        );
        assert_eq!(
            runtime_arm64_table
                .get("additional_setting")
                .unwrap()
                .as_str()
                .unwrap(),
            "arm64-only"
        );

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_nested_section_merging() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

extensions:
  avocado-dev:
    packages:
      base-dep: "*"
      shared-dep: "1.0"
    users:
      root:
        password: ""
        shell: "/bin/bash"
    qemuarm64:
      packages:
        arm64-dep: "*"
        shared-dep: "2.0"
      users:
        root:
          password: "arm64-password"
"#;

        // Write test config to a temp file
        let temp_file = std::env::temp_dir().join("nested_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test nested dependencies merging
        let deps_x86 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "packages",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(deps_x86.is_some());
        let deps_x86_value = deps_x86.unwrap();
        let deps_x86_table = deps_x86_value.as_mapping().unwrap();
        assert_eq!(
            deps_x86_table.get("base-dep").unwrap().as_str().unwrap(),
            "*"
        );
        assert_eq!(
            deps_x86_table.get("shared-dep").unwrap().as_str().unwrap(),
            "1.0"
        );
        assert!(deps_x86_table.get("arm64-dep").is_none());

        let deps_arm64 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "packages",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(deps_arm64.is_some());
        let deps_arm64_value = deps_arm64.unwrap();
        let deps_arm64_table = deps_arm64_value.as_mapping().unwrap();
        assert_eq!(
            deps_arm64_table.get("base-dep").unwrap().as_str().unwrap(),
            "*"
        );
        assert_eq!(
            deps_arm64_table
                .get("shared-dep")
                .unwrap()
                .as_str()
                .unwrap(),
            "2.0"
        ); // Target overrides
        assert_eq!(
            deps_arm64_table.get("arm64-dep").unwrap().as_str().unwrap(),
            "*"
        );

        // Test nested users merging
        let users_x86 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "users.root",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(users_x86.is_some());
        let users_x86_value = users_x86.unwrap();
        let users_x86_table = users_x86_value.as_mapping().unwrap();
        assert_eq!(
            users_x86_table.get("password").unwrap().as_str().unwrap(),
            ""
        );
        assert_eq!(
            users_x86_table.get("shell").unwrap().as_str().unwrap(),
            "/bin/bash"
        );

        let users_arm64 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "users.root",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(users_arm64.is_some());
        let users_arm64_value = users_arm64.unwrap();
        let users_arm64_table = users_arm64_value.as_mapping().unwrap();
        assert_eq!(
            users_arm64_table.get("password").unwrap().as_str().unwrap(),
            "arm64-password"
        ); // Target overrides
        assert_eq!(
            users_arm64_table.get("shell").unwrap().as_str().unwrap(),
            "/bin/bash"
        ); // Base preserved

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_target_only_sections() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

# No base section, only target-specific
runtimes:
  special:
    qemuarm64:
      special_setting: "arm64-only"

extensions:
  arm-only:
    qemuarm64:
      types: ["sysext"]
"#;

        let temp_file = std::env::temp_dir().join("target_only_test.toml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test runtime that exists only for arm64
        let runtime_x86 = config
            .get_merged_runtime_config("special", "qemux86-64", config_path)
            .unwrap();
        assert!(runtime_x86.is_none());

        let runtime_arm64 = config
            .get_merged_runtime_config("special", "qemuarm64", config_path)
            .unwrap();
        assert!(runtime_arm64.is_some());
        let runtime_arm64_value = runtime_arm64.unwrap();
        let runtime_arm64_table = runtime_arm64_value.as_mapping().unwrap();
        assert_eq!(
            runtime_arm64_table
                .get("special_setting")
                .unwrap()
                .as_str()
                .unwrap(),
            "arm64-only"
        );

        // Test extension that exists only for arm64
        let ext_x86 = config
            .get_merged_ext_config("arm-only", "qemux86-64", config_path)
            .unwrap();
        assert!(ext_x86.is_none());

        let ext_arm64 = config
            .get_merged_ext_config("arm-only", "qemuarm64", config_path)
            .unwrap();
        assert!(ext_arm64.is_some());
        let ext_arm64_value = ext_arm64.unwrap();
        let ext_arm64_table = ext_arm64_value.as_mapping().unwrap();
        let types = ext_arm64_table.get("types").unwrap().as_sequence().unwrap();
        assert_eq!(types[0].as_str().unwrap(), "sysext");

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_supported_targets_all_format() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: "*"

sdk:
  image: "test-image"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that "*" means all targets are supported
        assert_eq!(config.get_supported_targets(), None);
        assert!(config.is_target_supported("any-target"));
        assert!(config.is_target_supported("qemux86-64"));
        assert!(config.is_target_supported("qemuarm64"));
        assert!(config.is_target_supported("raspberrypi4"));
    }

    #[test]
    fn test_supported_targets_list_format() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64", "raspberrypi4"]

sdk:
  image: "test-image"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that list format works correctly
        let targets = config.get_supported_targets().unwrap();
        assert_eq!(targets.len(), 3);
        assert!(targets.contains(&"qemux86-64".to_string()));
        assert!(targets.contains(&"qemuarm64".to_string()));
        assert!(targets.contains(&"raspberrypi4".to_string()));

        // Test target validation
        assert!(config.is_target_supported("qemux86-64"));
        assert!(config.is_target_supported("qemuarm64"));
        assert!(config.is_target_supported("raspberrypi4"));
        assert!(!config.is_target_supported("unsupported-target"));
    }

    #[test]
    fn test_supported_targets_empty_list() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: []

sdk:
  image: "test-image"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that empty list means no targets are supported
        let targets = config.get_supported_targets().unwrap();
        assert_eq!(targets.len(), 0);
        assert!(!config.is_target_supported("qemux86-64"));
        assert!(!config.is_target_supported("any-target"));
    }

    #[test]
    fn test_supported_targets_missing() {
        let config_content = r#"
default_target: "qemux86-64"

sdk:
  image: "test-image"
"#;

        let config = Config::load_from_str(config_content).unwrap();

        // Test that missing supported_targets means all targets are supported
        assert_eq!(config.get_supported_targets(), None);
        assert!(config.is_target_supported("any-target"));
    }

    #[test]
    fn test_comprehensive_sdk_section() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

sdk:
  image: "base-sdk-image"
  repo_url: "http://base-repo.com"
  repo_release: "main"
  container_args: ["--network=host", "--privileged"]
  packages:
    cmake: "*"
    gcc: ">=9.0"
    build-essential: "*"
  compile:
    app:
      compile: "make"
      packages:
        libfoo: "*"
        libbar: "1.2.3"
  qemuarm64:
    image: "arm64-sdk-image"
    repo_url: "http://arm64-repo.com"
    container_args: ["--cap-add=SYS_ADMIN"]
    packages:
      gcc-aarch64-linux-gnu: "*"
      qemu-user-static: "*"
    compile:
      app:
        compile: "cross-make"
        packages:
          libfoo-dev-arm64: "*"
"#;

        let temp_file = std::env::temp_dir().join("comprehensive_sdk_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test base SDK configuration
        let merged_x86 = config
            .get_merged_sdk_config("qemux86-64", config_path)
            .unwrap();
        assert_eq!(merged_x86.image, Some("base-sdk-image".to_string()));
        assert_eq!(
            merged_x86.repo_url,
            Some("http://base-repo.com".to_string())
        );
        assert_eq!(merged_x86.repo_release, Some("main".to_string()));
        assert_eq!(merged_x86.container_args.as_ref().unwrap().len(), 2);

        // Test packages for base
        let deps_x86 = merged_x86.packages.unwrap();
        assert!(deps_x86.contains_key("cmake"));
        assert!(deps_x86.contains_key("gcc"));
        assert!(deps_x86.contains_key("build-essential"));

        // Test target-specific SDK configuration
        let merged_arm64 = config
            .get_merged_sdk_config("qemuarm64", config_path)
            .unwrap();
        assert_eq!(merged_arm64.image, Some("arm64-sdk-image".to_string())); // Overridden
        assert_eq!(
            merged_arm64.repo_url,
            Some("http://arm64-repo.com".to_string())
        ); // Overridden
        assert_eq!(merged_arm64.repo_release, Some("main".to_string())); // Inherited
        assert_eq!(merged_arm64.container_args.as_ref().unwrap().len(), 1); // Overridden

        // Test merged packages
        let deps_arm64 = merged_arm64.packages.unwrap();
        assert!(deps_arm64.contains_key("cmake")); // From base
        assert!(deps_arm64.contains_key("gcc")); // From base
        assert!(deps_arm64.contains_key("gcc-aarch64-linux-gnu")); // Target-specific
        assert!(deps_arm64.contains_key("qemu-user-static")); // Target-specific

        // Test compile configurations
        let compile_x86 = merged_x86.compile.unwrap();
        assert!(compile_x86.contains_key("app"));
        let app_config_x86 = compile_x86.get("app").unwrap();
        assert_eq!(app_config_x86.compile, Some("make".to_string()));

        let compile_arm64 = merged_arm64.compile.unwrap();
        let app_config_arm64 = compile_arm64.get("app").unwrap();
        assert_eq!(app_config_arm64.compile, Some("cross-make".to_string())); // Overridden

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_has_compile_sections() {
        // Test with compile sections defined
        let config_with_compile = r#"
default_target: "qemux86-64"

sdk:
  compile:
    app:
      compile: "make"
      packages:
        libfoo: "*"
"#;

        let config = Config::load_from_str(config_with_compile).unwrap();
        assert!(config.has_compile_sections());

        // Test with compile sections but no dependencies
        let config_no_deps = r#"
default_target: "qemux86-64"

sdk:
  compile:
    app:
      compile: "make"
"#;

        let config = Config::load_from_str(config_no_deps).unwrap();
        assert!(config.has_compile_sections());

        // Test with no compile sections
        let config_no_compile = r#"
default_target: "qemux86-64"

sdk:
  image: "my-sdk-image"
"#;

        let config = Config::load_from_str(config_no_compile).unwrap();
        assert!(!config.has_compile_sections());

        // Test with empty config (minimal)
        let config_minimal = r#"
default_target: "qemux86-64"
"#;

        let config = Config::load_from_str(config_minimal).unwrap();
        assert!(!config.has_compile_sections());
    }

    #[test]
    fn test_comprehensive_runtime_section() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

runtimes:
  production:
    target: "qemux86-64"
    image_version: "v1.0.0"
    boot_timeout: 30
    packages:
      avocado-img-bootfiles: "*"
      avocado-img-rootfs: "*"
      base-system: ">=2.0"
    qemuarm64:
      target: "qemuarm64"
      image_version: "v1.0.0-arm64"
      memory: "2G"
      packages:
        avocado-img-bootfiles-arm64: "*"
        arm64-specific-pkg: "*"
  development:
    target: "qemux86-64"
    debug_mode: true
    packages:
      debug-tools: "*"
      gdb: "*"
    qemuarm64:
      cross_debug: true
      packages:
        gdb-multiarch: "*"
"#;

        let temp_file = std::env::temp_dir().join("comprehensive_runtime_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test production runtime for x86-64
        let prod_x86 = config
            .get_merged_runtime_config("production", "qemux86-64", config_path)
            .unwrap();
        assert!(prod_x86.is_some());
        let prod_x86_value = prod_x86.unwrap();
        let prod_x86_table = prod_x86_value.as_mapping().unwrap();
        assert_eq!(
            prod_x86_table
                .get("image_version")
                .unwrap()
                .as_str()
                .unwrap(),
            "v1.0.0"
        );
        assert_eq!(
            prod_x86_table
                .get("boot_timeout")
                .unwrap()
                .as_i64()
                .unwrap(),
            30
        );
        assert!(prod_x86_table.get("memory").is_none()); // Should not have ARM64-specific field

        // Test production runtime for ARM64
        let prod_arm64 = config
            .get_merged_runtime_config("production", "qemuarm64", config_path)
            .unwrap();
        assert!(prod_arm64.is_some());
        let prod_arm64_value = prod_arm64.unwrap();
        let prod_arm64_table = prod_arm64_value.as_mapping().unwrap();
        assert_eq!(
            prod_arm64_table
                .get("image_version")
                .unwrap()
                .as_str()
                .unwrap(),
            "v1.0.0-arm64"
        ); // Overridden
        assert_eq!(
            prod_arm64_table
                .get("boot_timeout")
                .unwrap()
                .as_i64()
                .unwrap(),
            30
        ); // Inherited
        assert_eq!(
            prod_arm64_table.get("memory").unwrap().as_str().unwrap(),
            "2G"
        ); // Target-specific

        // Test development runtime
        let dev_x86 = config
            .get_merged_runtime_config("development", "qemux86-64", config_path)
            .unwrap();
        assert!(dev_x86.is_some());
        let dev_x86_value = dev_x86.unwrap();
        let dev_x86_table = dev_x86_value.as_mapping().unwrap();
        assert!(dev_x86_table.get("debug_mode").unwrap().as_bool().unwrap());
        assert!(dev_x86_table.get("cross_debug").is_none());

        let dev_arm64 = config
            .get_merged_runtime_config("development", "qemuarm64", config_path)
            .unwrap();
        assert!(dev_arm64.is_some());
        let dev_arm64_value = dev_arm64.unwrap();
        let dev_arm64_table = dev_arm64_value.as_mapping().unwrap();
        assert!(dev_arm64_table
            .get("debug_mode")
            .unwrap()
            .as_bool()
            .unwrap()); // Inherited
        assert!(dev_arm64_table
            .get("cross_debug")
            .unwrap()
            .as_bool()
            .unwrap()); // Target-specific

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_comprehensive_provision_section() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

provision_profiles:
  usb:
    container_args: ["--privileged", "-v", "/dev:/dev"]
    timeout: 300
    retry_count: 3
    qemuarm64:
      container_args: ["--cap-add=SYS_ADMIN", "-v", "/dev:/dev:ro"]
      emulation_mode: true
  network:
    container_args: ["--network=host"]
    protocol: "ssh"
    qemuarm64:
      protocol: "serial"
      baud_rate: 115200
"#;

        let temp_file = std::env::temp_dir().join("comprehensive_provision_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test USB provision for x86-64
        let usb_x86 = config
            .get_merged_provision_config("usb", "qemux86-64", config_path)
            .unwrap();
        assert!(usb_x86.is_some());
        let usb_x86_value = usb_x86.unwrap();
        let usb_x86_table = usb_x86_value.as_mapping().unwrap();
        let args_x86 = usb_x86_table
            .get("container_args")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(args_x86.len(), 3);
        assert_eq!(args_x86[0].as_str().unwrap(), "--privileged");
        assert_eq!(usb_x86_table.get("timeout").unwrap().as_i64().unwrap(), 300);
        assert!(usb_x86_table.get("emulation_mode").is_none());

        // Test USB provision for ARM64
        let usb_arm64 = config
            .get_merged_provision_config("usb", "qemuarm64", config_path)
            .unwrap();
        assert!(usb_arm64.is_some());
        let usb_arm64_value = usb_arm64.unwrap();
        let usb_arm64_table = usb_arm64_value.as_mapping().unwrap();
        let args_arm64 = usb_arm64_table
            .get("container_args")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(args_arm64.len(), 3); // Overridden container_args
        assert_eq!(args_arm64[0].as_str().unwrap(), "--cap-add=SYS_ADMIN");
        assert_eq!(
            usb_arm64_table.get("timeout").unwrap().as_i64().unwrap(),
            300
        ); // Inherited
        assert!(usb_arm64_table
            .get("emulation_mode")
            .unwrap()
            .as_bool()
            .unwrap()); // Target-specific

        // Test network provision
        let net_x86 = config
            .get_merged_provision_config("network", "qemux86-64", config_path)
            .unwrap();
        assert!(net_x86.is_some());
        let net_x86_value = net_x86.unwrap();
        let net_x86_table = net_x86_value.as_mapping().unwrap();
        assert_eq!(
            net_x86_table.get("protocol").unwrap().as_str().unwrap(),
            "ssh"
        );
        assert!(net_x86_table.get("baud_rate").is_none());

        let net_arm64 = config
            .get_merged_provision_config("network", "qemuarm64", config_path)
            .unwrap();
        assert!(net_arm64.is_some());
        let net_arm64_value = net_arm64.unwrap();
        let net_arm64_table = net_arm64_value.as_mapping().unwrap();
        assert_eq!(
            net_arm64_table.get("protocol").unwrap().as_str().unwrap(),
            "serial"
        ); // Overridden
        assert_eq!(
            net_arm64_table.get("baud_rate").unwrap().as_i64().unwrap(),
            115200
        ); // Target-specific

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_comprehensive_ext_section() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

extensions:
  avocado-dev:
    version: "1.0.0"
    types: ["sysext", "confext"]
    scopes: ["system"]
    overlay: "overlays/avocado-dev"
    enable_services: ["sshd.socket"]
    modprobe: ["nfs", "overlay"]
    packages:
      openssh: "*"
      nfs-utils: "*"
      debug-tools: ">=1.0"
    sdk:
      packages:
        nativesdk-openssh: "*"
        nativesdk-gdb: "*"
    users:
      root:
        password: ""
        shell: "/bin/bash"
        home: "/root"
      developer:
        password: "dev123"
        groups: ["wheel", "docker"]
        home: "/home/developer"
    groups:
      docker:
        gid: 999
    qemuarm64:
      version: "1.0.0-arm64"
      overlay: "overlays/avocado-dev-arm64"
      packages:
        gdb-multiarch: "*"
        arm64-debug-tools: "*"
      sdk:
        packages:
          nativesdk-gdb-cross-aarch64: "*"
      users:
        root:
          password: "arm64-root"
  peridio:
    version: "2.0.0"
    types: ["confext"]
    enable_services: ["peridiod.service"]
    qemuarm64:
      enable_services: ["peridiod.service", "peridio-agent.service"]
"#;

        let temp_file = std::env::temp_dir().join("comprehensive_ext_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test avocado-dev extension for x86-64
        let ext_x86 = config
            .get_merged_ext_config("avocado-dev", "qemux86-64", config_path)
            .unwrap();
        assert!(ext_x86.is_some());
        let ext_x86_value = ext_x86.unwrap();
        let ext_x86_table = ext_x86_value.as_mapping().unwrap();
        assert_eq!(
            ext_x86_table.get("version").unwrap().as_str().unwrap(),
            "1.0.0"
        );
        assert_eq!(
            ext_x86_table.get("overlay").unwrap().as_str().unwrap(),
            "overlays/avocado-dev"
        );

        let types_x86 = ext_x86_table.get("types").unwrap().as_sequence().unwrap();
        assert_eq!(types_x86.len(), 2);
        assert_eq!(types_x86[0].as_str().unwrap(), "sysext");

        // Test avocado-dev extension for ARM64
        let ext_arm64 = config
            .get_merged_ext_config("avocado-dev", "qemuarm64", config_path)
            .unwrap();
        assert!(ext_arm64.is_some());
        let ext_arm64_value = ext_arm64.unwrap();
        let ext_arm64_table = ext_arm64_value.as_mapping().unwrap();
        assert_eq!(
            ext_arm64_table.get("version").unwrap().as_str().unwrap(),
            "1.0.0-arm64"
        ); // Overridden
        assert_eq!(
            ext_arm64_table.get("overlay").unwrap().as_str().unwrap(),
            "overlays/avocado-dev-arm64"
        ); // Overridden

        // Test nested dependencies merging
        let deps_x86 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "packages",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(deps_x86.is_some());
        let deps_x86_value = deps_x86.unwrap();
        let deps_x86_table = deps_x86_value.as_mapping().unwrap();
        assert!(deps_x86_table.contains_key("openssh"));
        assert!(deps_x86_table.contains_key("nfs-utils"));
        assert!(!deps_x86_table.contains_key("gdb-multiarch"));

        let deps_arm64 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "packages",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(deps_arm64.is_some());
        let deps_arm64_value = deps_arm64.unwrap();
        let deps_arm64_table = deps_arm64_value.as_mapping().unwrap();
        assert!(deps_arm64_table.contains_key("openssh")); // Inherited
        assert!(deps_arm64_table.contains_key("gdb-multiarch")); // Target-specific
        assert!(deps_arm64_table.contains_key("arm64-debug-tools")); // Target-specific

        // Test SDK dependencies merging
        let sdk_deps_x86 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "sdk.packages",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(sdk_deps_x86.is_some());
        let sdk_deps_x86_value = sdk_deps_x86.unwrap();
        let sdk_deps_x86_table = sdk_deps_x86_value.as_mapping().unwrap();
        assert!(sdk_deps_x86_table.contains_key("nativesdk-openssh"));
        assert!(sdk_deps_x86_table.contains_key("nativesdk-gdb"));
        assert!(!sdk_deps_x86_table.contains_key("nativesdk-gdb-cross-aarch64"));

        let sdk_deps_arm64 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "sdk.packages",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(sdk_deps_arm64.is_some());
        let sdk_deps_arm64_value = sdk_deps_arm64.unwrap();
        let sdk_deps_arm64_table = sdk_deps_arm64_value.as_mapping().unwrap();
        assert!(sdk_deps_arm64_table.contains_key("nativesdk-openssh")); // Inherited
        assert!(sdk_deps_arm64_table.contains_key("nativesdk-gdb-cross-aarch64")); // Target-specific

        // Test users merging
        let users_root_x86 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "users.root",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(users_root_x86.is_some());
        let users_root_x86_value = users_root_x86.unwrap();
        let users_root_x86_table = users_root_x86_value.as_mapping().unwrap();
        assert_eq!(
            users_root_x86_table
                .get("password")
                .unwrap()
                .as_str()
                .unwrap(),
            ""
        );
        assert_eq!(
            users_root_x86_table.get("shell").unwrap().as_str().unwrap(),
            "/bin/bash"
        );

        let users_root_arm64 = config
            .get_merged_nested_section(
                "extensions.avocado-dev",
                "users.root",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(users_root_arm64.is_some());
        let users_root_arm64_value = users_root_arm64.unwrap();
        let users_root_arm64_table = users_root_arm64_value.as_mapping().unwrap();
        assert_eq!(
            users_root_arm64_table
                .get("password")
                .unwrap()
                .as_str()
                .unwrap(),
            "arm64-root"
        ); // Overridden
        assert_eq!(
            users_root_arm64_table
                .get("shell")
                .unwrap()
                .as_str()
                .unwrap(),
            "/bin/bash"
        ); // Inherited

        // Test peridio extension
        let peridio_x86 = config
            .get_merged_ext_config("peridio", "qemux86-64", config_path)
            .unwrap();
        assert!(peridio_x86.is_some());
        let peridio_x86_value = peridio_x86.unwrap();
        let peridio_x86_table = peridio_x86_value.as_mapping().unwrap();
        let services_x86 = peridio_x86_table
            .get("enable_services")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(services_x86.len(), 1);

        let peridio_arm64 = config
            .get_merged_ext_config("peridio", "qemuarm64", config_path)
            .unwrap();
        assert!(peridio_arm64.is_some());
        let peridio_arm64_value = peridio_arm64.unwrap();
        let peridio_arm64_table = peridio_arm64_value.as_mapping().unwrap();
        let services_arm64 = peridio_arm64_table
            .get("enable_services")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(services_arm64.len(), 2); // Overridden with more services

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_invalid_config_handling() {
        // Test invalid supported_targets format
        let invalid_supported_targets = r#"
default_target: "qemux86-64"
supported_targets: 123  # Invalid - not string or array

sdk:
  image: "test"
"#;

        let result = Config::load_from_str(invalid_supported_targets);
        assert!(result.is_err());

        // Test missing required fields
        let missing_sdk_image = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64"]

sdk:
# Missing image field
  repo_url: "http://example.com"
"#;

        let config = Config::load_from_str(missing_sdk_image).unwrap();
        assert!(config.get_sdk_image().is_none());

        // Test empty configuration
        let empty_config = "";
        let result = Config::load_from_str(empty_config).unwrap();
        assert!(result.default_target.is_none());
        assert!(result.supported_targets.is_none());
        assert!(result.sdk.is_none());
        assert!(result.runtimes.is_none());
        assert!(result.provision_profiles.is_none());
    }

    #[test]
    fn test_complex_nested_overrides() {
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64", "raspberrypi4"]

# Complex nested structure with target-specific overrides
extensions:
  complex:
    level1:
      level2:
        level3:
          base_value: "original"
          shared_value: "base"
    qemuarm64:
      level1:
        level2:
          level3:
            override_value: "arm64-specific"
            shared_value: "arm64-override"
            nested_override: "arm64-nested"
    raspberrypi4:
      level1:
        level2:
          level3:
            rpi_specific: true
            shared_value: "rpi-override"
"#;

        let temp_file = std::env::temp_dir().join("complex_nested_test.yaml");
        std::fs::write(&temp_file, config_content).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test x86-64 (base only)
        let x86_nested = config
            .get_merged_nested_section(
                "extensions.complex",
                "level1.level2.level3",
                "qemux86-64",
                config_path,
            )
            .unwrap();
        assert!(x86_nested.is_some());
        let x86_nested_value = x86_nested.unwrap();
        let x86_table = x86_nested_value.as_mapping().unwrap();
        assert_eq!(
            x86_table.get("base_value").unwrap().as_str().unwrap(),
            "original"
        );
        assert_eq!(
            x86_table.get("shared_value").unwrap().as_str().unwrap(),
            "base"
        );
        assert!(x86_table.get("override_value").is_none());
        assert!(x86_table.get("nested_override").is_none());

        // Test ARM64 (has target-specific override)
        let arm64_nested = config
            .get_merged_nested_section(
                "extensions.complex",
                "level1.level2.level3",
                "qemuarm64",
                config_path,
            )
            .unwrap();
        assert!(arm64_nested.is_some());
        let arm64_nested_value = arm64_nested.unwrap();
        let arm64_table = arm64_nested_value.as_mapping().unwrap();
        assert_eq!(
            arm64_table.get("base_value").unwrap().as_str().unwrap(),
            "original"
        ); // Inherited
        assert_eq!(
            arm64_table.get("shared_value").unwrap().as_str().unwrap(),
            "arm64-override"
        ); // Overridden
        assert_eq!(
            arm64_table.get("override_value").unwrap().as_str().unwrap(),
            "arm64-specific"
        ); // Target-specific
        assert_eq!(
            arm64_table
                .get("nested_override")
                .unwrap()
                .as_str()
                .unwrap(),
            "arm64-nested"
        ); // Nested override

        // Test RaspberryPi4 (different target-specific override)
        let rpi_nested = config
            .get_merged_nested_section(
                "extensions.complex",
                "level1.level2.level3",
                "raspberrypi4",
                config_path,
            )
            .unwrap();
        assert!(rpi_nested.is_some());
        let rpi_nested_value = rpi_nested.unwrap();
        let rpi_table = rpi_nested_value.as_mapping().unwrap();
        assert_eq!(
            rpi_table.get("base_value").unwrap().as_str().unwrap(),
            "original"
        ); // Inherited
        assert_eq!(
            rpi_table.get("shared_value").unwrap().as_str().unwrap(),
            "rpi-override"
        ); // Overridden
        assert!(rpi_table.get("rpi_specific").unwrap().as_bool().unwrap()); // Target-specific
        assert!(rpi_table.get("override_value").is_none()); // Not present for RPI
        assert!(rpi_table.get("nested_override").is_none()); // Not present for RPI

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_nested_kernel_under_target_resolves() {
        // A shared BSP-style extension: per-board packages live under
        // target-<name>, with kernel-<spec> package blocks NESTED inside the
        // target block. The resolver must recurse into the matched target
        // block and apply the kernel block matching the resolved kernel.
        let config =
            Config::load_from_str("supported_targets: [\"raspberrypi4\", \"raspberrypi5\"]\n")
                .unwrap();

        let ext: serde_yaml::Value = serde_yaml::from_str(
            r#"
packages:
  common-pkg: '*'
target-raspberrypi5:
  packages:
    board-pkg: '*'
  kernel-6.6.*:
    packages:
      rpivid-hevc: '*'
  kernel-6.12.*:
    packages:
      rpi-hevc-dec: '*'
      drm-shmem-helper: '*'
"#,
        )
        .unwrap();

        // raspberrypi5 on a 6.12 kernel -> base + target + nested 6.12 block.
        let r = config.resolve_overrides_in_value(
            ext.clone(),
            "raspberrypi5",
            Some("6.12.25"),
            "extensions.avocado-bsp",
        );
        let pkgs = r
            .get("packages")
            .and_then(|p| p.as_mapping())
            .expect("packages");
        assert!(pkgs.contains_key("common-pkg"));
        assert!(pkgs.contains_key("board-pkg"));
        assert!(pkgs.contains_key("rpi-hevc-dec"));
        assert!(pkgs.contains_key("drm-shmem-helper"));
        assert!(!pkgs.contains_key("rpivid-hevc"));
        // No override keys leak through, at the section level or into packages.
        assert!(r.get("target-raspberrypi5").is_none());
        assert!(r.get("kernel-6.12.*").is_none());
        assert!(!pkgs.contains_key("kernel-6.12.*"));
        assert!(!pkgs.contains_key("kernel-6.6.*"));

        // raspberrypi5 on a 6.6 kernel -> nested 6.6 block instead.
        let r66 = config.resolve_overrides_in_value(
            ext.clone(),
            "raspberrypi5",
            Some("6.6.90"),
            "extensions.avocado-bsp",
        );
        let p66 = r66.get("packages").and_then(|p| p.as_mapping()).unwrap();
        assert!(p66.contains_key("rpivid-hevc"));
        assert!(!p66.contains_key("rpi-hevc-dec"));

        // Unknown kernel (build/image path, resolved_kver = None): nested
        // kernel blocks are stripped, not applied and not leaked.
        let rnone =
            config.resolve_overrides_in_value(ext, "raspberrypi5", None, "extensions.avocado-bsp");
        let pnone = rnone.get("packages").and_then(|p| p.as_mapping()).unwrap();
        assert!(pnone.contains_key("board-pkg"));
        assert!(!pnone.contains_key("rpi-hevc-dec"));
        assert!(!pnone.contains_key("rpivid-hevc"));
        assert!(!pnone.contains_key("kernel-6.12.*"));
    }

    #[test]
    fn test_nested_target_under_kernel_resolves() {
        // The mirror of test_nested_kernel_under_target_resolves: a kernel-first
        // layout, with per-board blocks NESTED inside the kernel block. Matched
        // kernel blocks must recurse just like matched target blocks, otherwise
        // the nested target- key leaks through as a literal package name and the
        // board packages it guards are dropped.
        let config =
            Config::load_from_str("supported_targets: [\"raspberrypi4\", \"raspberrypi5\"]\n")
                .unwrap();

        let ext: serde_yaml::Value = serde_yaml::from_str(
            r#"
packages:
  common-pkg: '*'
kernel-6.12.*:
  packages:
    kernel-pkg: '*'
  target-raspberrypi5:
    packages:
      rpi5-only: '*'
  target-raspberrypi4:
    packages:
      rpi4-only: '*'
"#,
        )
        .unwrap();

        // rpi5 on 6.12 -> base + kernel block + its nested rpi5 block.
        let r = config.resolve_overrides_in_value(
            ext.clone(),
            "raspberrypi5",
            Some("6.12.25"),
            "extensions.avocado-bsp",
        );
        let pkgs = r
            .get("packages")
            .and_then(|p| p.as_mapping())
            .expect("packages");
        assert!(pkgs.contains_key("common-pkg"));
        assert!(pkgs.contains_key("kernel-pkg"));
        assert!(
            pkgs.contains_key("rpi5-only"),
            "target- block nested in a matched kernel- block was dropped"
        );
        assert!(!pkgs.contains_key("rpi4-only"));
        // No override key leaks, at the section level or inside packages.
        assert!(r.get("kernel-6.12.*").is_none());
        assert!(
            r.get("target-raspberrypi5").is_none(),
            "target- key nested in a matched kernel- block leaked as content"
        );
        assert!(!pkgs.contains_key("target-raspberrypi5"));
        assert!(!pkgs.contains_key("target-raspberrypi4"));

        // Same kernel, other board -> the sibling nested block instead.
        let r4 = config.resolve_overrides_in_value(
            ext.clone(),
            "raspberrypi4",
            Some("6.12.25"),
            "extensions.avocado-bsp",
        );
        let p4 = r4.get("packages").and_then(|p| p.as_mapping()).unwrap();
        assert!(p4.contains_key("rpi4-only"));
        assert!(!p4.contains_key("rpi5-only"));

        // Kernel doesn't match -> whole subtree discarded, nothing hoisted.
        let rmiss = config.resolve_overrides_in_value(
            ext,
            "raspberrypi5",
            Some("6.6.90"),
            "extensions.avocado-bsp",
        );
        let pmiss = rmiss.get("packages").and_then(|p| p.as_mapping()).unwrap();
        assert!(pmiss.contains_key("common-pkg"));
        assert!(!pmiss.contains_key("kernel-pkg"));
        assert!(!pmiss.contains_key("rpi5-only"));
        assert!(rmiss.get("kernel-6.12.*").is_none());
    }

    #[test]
    fn test_edge_cases_and_error_conditions() {
        // Test configuration with only target-specific sections
        let target_only_config = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "qemuarm64"]

# Only target-specific sections, no base
sdk:
  qemuarm64:
    image: "arm64-only-sdk"

runtimes:
  special:
    qemuarm64:
      special_mode: true

extensions:
  arm-only:
    qemuarm64:
      types: ["sysext"]
"#;

        let temp_file = std::env::temp_dir().join("target_only_edge_test.toml");
        std::fs::write(&temp_file, target_only_config).unwrap();
        let config_path = temp_file.to_str().unwrap();

        let config = Config::load_from_str(target_only_config).unwrap();

        // SDK should return None for x86-64 (no base, no target-specific)
        let sdk_x86 = config
            .get_merged_section("sdk", "qemux86-64", config_path)
            .unwrap();
        assert!(sdk_x86.is_none());

        // SDK should return target-specific for ARM64
        let sdk_arm64 = config
            .get_merged_section("sdk", "qemuarm64", config_path)
            .unwrap();
        assert!(sdk_arm64.is_some());
        let sdk_arm64_value = sdk_arm64.unwrap();
        let sdk_arm64_table = sdk_arm64_value.as_mapping().unwrap();
        assert_eq!(
            sdk_arm64_table.get("image").unwrap().as_str().unwrap(),
            "arm64-only-sdk"
        );

        // Runtime special should be None for x86-64
        let runtime_x86 = config
            .get_merged_runtime_config("special", "qemux86-64", config_path)
            .unwrap();
        assert!(runtime_x86.is_none());

        // Runtime special should exist for ARM64
        let runtime_arm64 = config
            .get_merged_runtime_config("special", "qemuarm64", config_path)
            .unwrap();
        assert!(runtime_arm64.is_some());

        // Extension should be None for x86-64
        let ext_x86 = config
            .get_merged_ext_config("arm-only", "qemux86-64", config_path)
            .unwrap();
        assert!(ext_x86.is_none());

        // Extension should exist for ARM64
        let ext_arm64 = config
            .get_merged_ext_config("arm-only", "qemuarm64", config_path)
            .unwrap();
        assert!(ext_arm64.is_some());

        // Cleanup
        std::fs::remove_file(temp_file).ok();
    }

    #[test]
    fn test_nested_target_config_merging() {
        // Create a temporary config file with nested target-specific configuration
        let config_content = r#"
default_target: "qemux86-64"
supported_targets: ["qemux86-64", "reterminal-dm"]

sdk:
  image: "ghcr.io/avocado-framework/avocado-sdk:latest"

runtimes:
  default:
    target: "x86_64-unknown-linux-gnu"

extensions:
  avocado-ext-webkit:
    version: "1.0.0"
    release: "r0"
    vendor: "Avocado Linux <info@avocadolinux.org>"
    summary: "WPE WebKit browser and display utilities"
    description: "WPE WebKit browser and display utilities"
    license: "Apache-2.0"
    url: "https://github.com/avocadolinux/avocado-ext"
    types: ["sysext", "confext"]
    enable_services: ["cog.service"]
    on_merge: ["systemctl restart --no-block cog.service"]
    reterminal-dm:
      overlay: "extensions/webkit/overlays/reterminal-dm"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(config_content.as_bytes()).unwrap();
        let config_path = temp_file.path().to_str().unwrap();

        let config = Config::load_from_str(config_content).unwrap();

        // Test extension config for qemux86-64 target (should only get base config)
        let ext_x86 = config
            .get_merged_ext_config("avocado-ext-webkit", "qemux86-64", config_path)
            .unwrap();
        assert!(ext_x86.is_some());
        let ext_x86_value = ext_x86.unwrap();

        // Should have base config values
        assert_eq!(
            ext_x86_value.get("version").and_then(|v| v.as_str()),
            Some("1.0.0")
        );
        assert_eq!(
            ext_x86_value.get("vendor").and_then(|v| v.as_str()),
            Some("Avocado Linux <info@avocadolinux.org>")
        );

        // Should NOT have the target-specific overlay
        assert!(ext_x86_value.get("overlay").is_none());

        // Test extension config for reterminal-dm target (should get base + target-specific config)
        let ext_reterminal = config
            .get_merged_ext_config("avocado-ext-webkit", "reterminal-dm", config_path)
            .unwrap();
        assert!(ext_reterminal.is_some());
        let ext_reterminal_value = ext_reterminal.unwrap();

        // Should have base config values
        assert_eq!(
            ext_reterminal_value.get("version").and_then(|v| v.as_str()),
            Some("1.0.0")
        );
        assert_eq!(
            ext_reterminal_value.get("vendor").and_then(|v| v.as_str()),
            Some("Avocado Linux <info@avocadolinux.org>")
        );

        // Should ALSO have the target-specific overlay
        assert_eq!(
            ext_reterminal_value.get("overlay").and_then(|v| v.as_str()),
            Some("extensions/webkit/overlays/reterminal-dm")
        );

        // Test that arrays from base config are preserved for both targets
        let types = ext_x86_value
            .get("types")
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(types.len(), 2);
        assert!(types.iter().any(|v| v.as_str() == Some("sysext")));
        assert!(types.iter().any(|v| v.as_str() == Some("confext")));

        let enable_services = ext_x86_value
            .get("enable_services")
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(enable_services.len(), 1);
        assert_eq!(enable_services[0].as_str(), Some("cog.service"));

        // Test that arrays are also preserved for target-specific config
        let types_reterminal = ext_reterminal_value
            .get("types")
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(types_reterminal.len(), 2);
        assert!(types_reterminal
            .iter()
            .any(|v| v.as_str() == Some("sysext")));
        assert!(types_reterminal
            .iter()
            .any(|v| v.as_str() == Some("confext")));
    }

    #[test]
    fn test_stone_include_paths_basic() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_include_paths: ["stone-qemux86-64"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        assert!(stone_paths.is_some());
        let paths = stone_paths.unwrap();
        assert_eq!(paths, "/opt/src/stone-qemux86-64");
    }

    #[test]
    fn test_stone_include_paths_multiple() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_include_paths: ["stone-a", "stone-b", "stone-c"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        assert!(stone_paths.is_some());
        let paths = stone_paths.unwrap();
        assert_eq!(paths, "/opt/src/stone-a:/opt/src/stone-b:/opt/src/stone-c");
    }

    /// The value is read by shell that splits on `:` -- the
    /// `avocado-build-<target>` hooks do `IFS=\':\' read -ra PATHS`, and the
    /// CLI's own var-image script matches them. Joined with a space instead,
    /// a two-path value reached stone as a single `-i` argument naming a
    /// directory that does not exist, so `stone_include_paths` silently
    /// accepted only its first entry.
    #[test]
    fn stone_include_paths_round_trip_through_the_colon_splitter() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_include_paths: ["stone-a", "stone-b"]
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();
        let config = Config::load(temp_file.path()).unwrap();
        let joined = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();

        // What the hooks do with it.
        let split: Vec<&str> = joined.split(':').filter(|p| !p.is_empty()).collect();
        assert_eq!(split, vec!["/opt/src/stone-a", "/opt/src/stone-b"]);

        // A space-separated reader would have seen one path, which is the bug.
        assert_eq!(joined.split_whitespace().count(), 1);
    }

    #[test]
    fn test_stone_include_paths_not_configured() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        assert!(stone_paths.is_none());
    }

    #[test]
    fn test_stone_include_paths_target_specific_override() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_include_paths: ["stone-default"]
    aarch64:
      stone_include_paths: ["stone-aarch64"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();

        // Test x86_64 target
        let stone_paths_x86 = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();
        assert!(stone_paths_x86.is_some());
        assert_eq!(stone_paths_x86.unwrap(), "/opt/src/stone-default");

        // Test aarch64 target (should have override)
        let stone_paths_arm = config
            .get_stone_include_paths_for_runtime("test-runtime", "aarch64", temp_file.path())
            .unwrap();
        assert!(stone_paths_arm.is_some());
        assert_eq!(stone_paths_arm.unwrap(), "/opt/src/stone-aarch64");
    }

    #[test]
    fn test_stone_include_paths_user_example() {
        // Test the exact example from the user's request
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    stone_include_paths: ["stone-common"]
    qemux86-64:
      stone_include_paths: ["stone-qemux86-64"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();

        // Test qemux86-64 target - should use the override
        let stone_paths_qemu = config
            .get_stone_include_paths_for_runtime("dev", "qemux86-64", temp_file.path())
            .unwrap();
        assert!(stone_paths_qemu.is_some());
        assert_eq!(stone_paths_qemu.unwrap(), "/opt/src/stone-qemux86-64");

        // Test aarch64 target - should use the base (stone-common)
        let stone_paths_arm = config
            .get_stone_include_paths_for_runtime("dev", "aarch64", temp_file.path())
            .unwrap();
        assert!(stone_paths_arm.is_some());
        assert_eq!(stone_paths_arm.unwrap(), "/opt/src/stone-common");

        // Test x86_64 target - should also use the base (stone-common)
        let stone_paths_x86 = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap();
        assert!(stone_paths_x86.is_some());
        assert_eq!(stone_paths_x86.unwrap(), "/opt/src/stone-common");
    }

    #[test]
    fn test_stone_include_paths_empty_array() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_include_paths: []
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        // Empty array should return None
        assert!(stone_paths.is_none());
    }

    #[test]
    fn test_stone_include_paths_inline_extension_resolves_to_opt_src() {
        // Inline extension (defined in the consumer's own avocado.yaml) is
        // a Local extension. Its relative paths emit /opt/src/<path>, same
        // as the consumer's runtime-level entries.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    extensions: [my-inline-ext]

extensions:
  my-inline-ext:
    version: "1.0.0"
    stone_include_paths: ["bsp/inline/stone"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap();
        assert_eq!(stone_paths.unwrap(), "/opt/src/bsp/inline/stone");
    }

    #[test]
    fn test_stone_include_paths_remote_extension_resolves_to_includes_dir() {
        // Load-bearing scoping test. A remote extension's relative
        // stone_include_paths must emit
        // /opt/_avocado/<target>/includes/<ext>/<path>, NEVER /opt/src/<path>.
        // The consumer's project src_dir is unrelated to the extension's
        // working tree.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    extensions: [avocado-bsp-icam-540]

extensions:
  avocado-bsp-icam-540:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["stone"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap();
        assert_eq!(
            stone_paths.unwrap(),
            "/opt/_avocado/x86_64/includes/avocado-bsp-icam-540/stone"
        );
    }

    #[test]
    fn test_stone_include_paths_remote_extension_does_not_collide_with_consumer_dir() {
        // Guards the silent "wrong stone dir matched" failure mode: a
        // remote extension declaring `stone_include_paths: [stone]` must
        // resolve to its own /opt/_avocado/<target>/includes/<ext>/stone
        // even when the consumer happens to have a `stone` directory of
        // its own that the consumer's runtime also references.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    stone_include_paths: ["stone"]
    extensions: [avocado-bsp-foo]

extensions:
  avocado-bsp-foo:
    version: "1.0.0"
    source:
      type: "git"
      url: "https://example.com/foo.git"
    stone_include_paths: ["stone"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();

        // The consumer's `stone` resolves to /opt/src/stone (highest
        // priority). The extension's `stone` is distinct:
        // /opt/_avocado/x86_64/includes/avocado-bsp-foo/stone. Both
        // must appear.
        assert!(
            stone_paths.contains("/opt/src/stone"),
            "consumer runtime stone path missing: {stone_paths}"
        );
        assert!(
            stone_paths.contains("/opt/_avocado/x86_64/includes/avocado-bsp-foo/stone"),
            "remote extension stone path missing: {stone_paths}"
        );
        // /opt/src/stone must come first (runtime priority).
        let consumer_idx = stone_paths.find("/opt/src/stone").unwrap();
        let remote_idx = stone_paths
            .find("/opt/_avocado/x86_64/includes/avocado-bsp-foo/stone")
            .unwrap();
        assert!(
            consumer_idx < remote_idx,
            "runtime path must precede remote extension path: {stone_paths}"
        );
    }

    #[test]
    fn test_stone_include_paths_multiple_extensions_in_array_order() {
        // `extensions: [a, b, c]` with each contributing a distinct stone
        // path: composed list preserves array order. Earlier entries win
        // on stone's first-hit search semantics.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    extensions: [ext-a, ext-b, ext-c]

extensions:
  ext-a:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["stone-a"]
  ext-b:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["stone-b"]
  ext-c:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["stone-c"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();

        assert_eq!(
            stone_paths,
            "/opt/_avocado/x86_64/includes/ext-a/stone-a:\
/opt/_avocado/x86_64/includes/ext-b/stone-b:\
/opt/_avocado/x86_64/includes/ext-c/stone-c"
        );
    }

    #[test]
    fn test_stone_include_paths_runtime_first_then_extension() {
        // Both runtime and extension declare paths. The runtime path comes
        // first (highest priority), then the extension path.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    stone_include_paths: ["consumer-stone"]
    extensions: [avocado-bsp-foo]

extensions:
  avocado-bsp-foo:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["ext-stone"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            stone_paths,
            "/opt/src/consumer-stone:/opt/_avocado/x86_64/includes/avocado-bsp-foo/ext-stone"
        );
    }

    #[test]
    fn test_stone_include_paths_dedup_preserves_first_occurrence() {
        // Same literal path declared by both runtime and an extension: it
        // appears once at the highest-priority (runtime) position.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    stone_include_paths: ["/abs/shared"]
    extensions: [my-ext]

extensions:
  my-ext:
    version: "1.0.0"
    stone_include_paths: ["/abs/shared"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();
        assert_eq!(stone_paths, "/abs/shared");
    }

    #[test]
    fn test_stone_include_paths_absolute_path_passes_through() {
        // Absolute paths are emitted verbatim regardless of origin.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    stone_include_paths: ["/abs/runtime"]
    extensions: [my-ext]

extensions:
  my-ext:
    version: "1.0.0"
    source:
      type: "package"
      version: "*"
    stone_include_paths: ["/abs/extension"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();
        assert_eq!(stone_paths, "/abs/runtime:/abs/extension");
    }

    #[test]
    fn test_stone_include_paths_extension_only_no_runtime() {
        // Runtime declares no stone_include_paths but enables an extension
        // that does. Composed list contains just the extension path.
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    extensions: [my-ext]

extensions:
  my-ext:
    version: "1.0.0"
    stone_include_paths: ["bsp/my-ext/stone"]
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_paths = config
            .get_stone_include_paths_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap()
            .unwrap();
        // Inline (no `source:`) extension → /opt/src/<path>.
        assert_eq!(stone_paths, "/opt/src/bsp/my-ext/stone");
    }

    #[test]
    fn test_stone_manifest_basic() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
    stone_manifest: "stone-manifest.json"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_manifest = config
            .get_stone_manifest_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        assert!(stone_manifest.is_some());
        assert_eq!(stone_manifest.unwrap(), "/opt/src/stone-manifest.json");
    }

    #[test]
    fn test_stone_manifest_not_configured() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  test-runtime:
    target: "x86_64"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let stone_manifest = config
            .get_stone_manifest_for_runtime("test-runtime", "x86_64", temp_file.path())
            .unwrap();

        assert!(stone_manifest.is_none());
    }

    #[test]
    fn test_stone_manifest_target_specific_override() {
        // Test the exact example from the user's request
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    stone_manifest: "stone-common.json"
    qemux86-64:
      stone_manifest: "stone-qemux86-64.json"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();

        // Test qemux86-64 target - should use the override
        let stone_manifest_qemu = config
            .get_stone_manifest_for_runtime("dev", "qemux86-64", temp_file.path())
            .unwrap();
        assert!(stone_manifest_qemu.is_some());
        assert_eq!(
            stone_manifest_qemu.unwrap(),
            "/opt/src/stone-qemux86-64.json"
        );

        // Test aarch64 target - should use the base
        let stone_manifest_arm = config
            .get_stone_manifest_for_runtime("dev", "aarch64", temp_file.path())
            .unwrap();
        assert!(stone_manifest_arm.is_some());
        assert_eq!(stone_manifest_arm.unwrap(), "/opt/src/stone-common.json");

        // Test x86_64 target - should also use the base
        let stone_manifest_x86 = config
            .get_stone_manifest_for_runtime("dev", "x86_64", temp_file.path())
            .unwrap();
        assert!(stone_manifest_x86.is_some());
        assert_eq!(stone_manifest_x86.unwrap(), "/opt/src/stone-common.json");
    }

    #[test]
    fn test_stone_manifest_only_target_specific() {
        // Test when stone_manifest is only defined in target-specific section
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:latest"

runtimes:
  dev:
    target: "x86_64"
    qemux86-64:
      stone_manifest: "stone-qemux86-64.json"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();

        // Test qemux86-64 target - should have the manifest
        let stone_manifest_qemu = config
            .get_stone_manifest_for_runtime("dev", "qemux86-64", temp_file.path())
            .unwrap();
        assert!(stone_manifest_qemu.is_some());
        assert_eq!(
            stone_manifest_qemu.unwrap(),
            "/opt/src/stone-qemux86-64.json"
        );

        // Test other targets - should not have a manifest
        let stone_manifest_arm = config
            .get_stone_manifest_for_runtime("dev", "aarch64", temp_file.path())
            .unwrap();
        assert!(stone_manifest_arm.is_none());
    }

    #[test]
    fn test_container_args_as_string() {
        // Test that container_args can be provided as a string and is split on unescaped spaces
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: "-v /dev:/dev --privileged --network=host"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-v");
        assert_eq!(args[1], "/dev:/dev");
        assert_eq!(args[2], "--privileged");
        assert_eq!(args[3], "--network=host");
    }

    #[test]
    fn test_container_args_as_array() {
        // Test that container_args still works as an array
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args:
    - "-v"
    - "/dev:/dev"
    - "--privileged"
    - "--network=host"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-v");
        assert_eq!(args[1], "/dev:/dev");
        assert_eq!(args[2], "--privileged");
        assert_eq!(args[3], "--network=host");
    }

    #[test]
    fn test_container_args_string_with_escaped_spaces() {
        // Test that escaped spaces are preserved in the string
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: "-v /path\\ with\\ spaces:/dev --name my\\ container"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-v");
        assert_eq!(args[1], "/path with spaces:/dev");
        assert_eq!(args[2], "--name");
        assert_eq!(args[3], "my container");
    }

    #[test]
    fn test_container_args_string_with_quotes() {
        // Test that quoted strings with spaces are preserved
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: "-e \"VAR=value with spaces\" -e 'OTHER=also has spaces'"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-e");
        assert_eq!(args[1], "VAR=value with spaces");
        assert_eq!(args[2], "-e");
        assert_eq!(args[3], "OTHER=also has spaces");
    }

    #[test]
    fn test_container_args_provision_as_string() {
        // Test that provision profile container_args also supports string format
        let config_content = r#"
provision_profiles:
  usb:
    container_args: "-v /dev:/dev -v /sys:/sys:ro --privileged"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_provision_profile_container_args("usb");

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 5);
        assert_eq!(args[0], "-v");
        assert_eq!(args[1], "/dev:/dev");
        assert_eq!(args[2], "-v");
        assert_eq!(args[3], "/sys:/sys:ro");
        assert_eq!(args[4], "--privileged");
    }

    #[test]
    fn test_container_args_empty_string() {
        // Test that empty string results in empty array
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: ""
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_merge_container_args_string_and_array() {
        // Test merging when config uses string and CLI uses array
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: "--network=host --privileged"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let cli_args = vec!["-v".to_string(), "/dev:/dev".to_string()];
        let merged = config.merge_sdk_container_args(Some(&cli_args));

        assert!(merged.is_some());
        let merged = merged.unwrap();
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0], "--network=host");
        assert_eq!(merged[1], "--privileged");
        assert_eq!(merged[2], "-v");
        assert_eq!(merged[3], "/dev:/dev");
    }

    #[test]
    fn test_container_args_complex_string() {
        // Test a complex real-world example with multiple types of arguments
        let config_content = r#"
sdk:
  image: docker.io/avocadolinux/sdk:latest
  container_args: "--network=host --privileged -v /dev:/dev -v /sys:/sys:ro -e \"BUILD_ENV=production\" --name my-container"
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();
        let args = config.get_sdk_container_args();

        assert!(args.is_some());
        let args = args.unwrap();
        assert_eq!(args.len(), 10);
        assert_eq!(args[0], "--network=host");
        assert_eq!(args[1], "--privileged");
        assert_eq!(args[2], "-v");
        assert_eq!(args[3], "/dev:/dev");
        assert_eq!(args[4], "-v");
        assert_eq!(args[5], "/sys:/sys:ro");
        assert_eq!(args[6], "-e");
        assert_eq!(args[7], "BUILD_ENV=production");
        assert_eq!(args[8], "--name");
        assert_eq!(args[9], "my-container");
    }

    #[test]
    #[serial]
    fn test_signing_keys_parsing() {
        // Key IDs are now full 64-char hex-encoded SHA-256 hashes
        let production_keyid = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";
        let backup_keyid = "789012fedcba789012fedcba789012fedcba789012fedcba789012fedcba7890";

        let config_content = format!(
            r#"
default_target: qemux86-64

sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest

signing_keys:
  - my-production-key: {production_keyid}
  - backup-key: {backup_keyid}

runtimes:
  dev:
    signing:
      key: my-production-key
      checksum_algorithm: sha256
  production:
    signing:
      key: backup-key
      checksum_algorithm: blake3
  staging:
    signing:
      key: my-production-key
      # checksum_algorithm defaults to sha256
"#
        );

        let config = Config::load_from_yaml_str(&config_content).unwrap();

        // Test that signing_keys is parsed correctly
        let signing_keys = config.get_signing_keys();
        assert!(signing_keys.is_some());
        let signing_keys = signing_keys.unwrap();
        assert_eq!(signing_keys.len(), 2);
        assert_eq!(
            signing_keys.get("my-production-key"),
            Some(&production_keyid.to_string())
        );
        assert_eq!(
            signing_keys.get("backup-key"),
            Some(&backup_keyid.to_string())
        );

        // Test get_signing_key_names helper
        let key_names = config.get_signing_key_names();
        assert_eq!(key_names.len(), 2);
        assert!(key_names.contains(&"my-production-key".to_string()));
        assert!(key_names.contains(&"backup-key".to_string()));

        // Test get_signing_key_id helper
        assert_eq!(
            config.get_signing_key_id("my-production-key"),
            Some(&production_keyid.to_string())
        );
        assert_eq!(
            config.get_signing_key_id("backup-key"),
            Some(&backup_keyid.to_string())
        );
        assert_eq!(config.get_signing_key_id("nonexistent"), None);

        // Test runtime signing key reference - returns the keyid from the mapping
        // (without global registry, resolve_signing_key_reference returns None so we get the raw value)
        let runtime_key = config.get_runtime_signing_key("dev");
        assert_eq!(runtime_key, Some(production_keyid.to_string()));

        // Test runtime signing config
        let runtime = config.runtimes.as_ref().unwrap().get("dev").unwrap();
        assert!(runtime.signing.is_some());
        let signing = runtime.signing.as_ref().unwrap();
        assert_eq!(signing.key.as_deref(), Some("my-production-key"));
        assert_eq!(signing.checksum_algorithm, "sha256");

        // Test production runtime with blake3
        let production = config.runtimes.as_ref().unwrap().get("production").unwrap();
        assert!(production.signing.is_some());
        let prod_signing = production.signing.as_ref().unwrap();
        assert_eq!(prod_signing.key.as_deref(), Some("backup-key"));
        assert_eq!(prod_signing.checksum_algorithm, "blake3");

        // Test staging runtime with default checksum_algorithm
        let staging = config.runtimes.as_ref().unwrap().get("staging").unwrap();
        assert!(staging.signing.is_some());
        let staging_signing = staging.signing.as_ref().unwrap();
        assert_eq!(staging_signing.key.as_deref(), Some("my-production-key"));
        assert_eq!(staging_signing.checksum_algorithm, "sha256"); // Default
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_uses_the_declared_alias() {
        // The name this returns lands in `.sig` files, so picking the wrong
        // alias silently disagrees with what build/deploy record.
        //
        // The registry has to hold the key: two aliases naming the same key ID
        // are only distinguishable once that ID resolves, and an unresolvable
        // one is now rejected outright.
        use crate::utils::signing_keys::{KeyEntry, KeysRegistry};

        let keyid = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut registry = KeysRegistry::default();
        registry.keys.insert(
            "registry-name".to_string(),
            KeyEntry {
                keyid: keyid.to_string(),
                algorithm: "ed25519".to_string(),
                created_at: chrono::Utc::now(),
                uri: "file:///tmp/registry-name".to_string(),
            },
        );
        let _registry = SigningKeysRegistryFixture::new(registry);

        let config = Config::load_from_yaml_str(&format!(
            r#"
signing_keys:
  - alpha-alias: "{keyid}"
  - zeta-alias: "{keyid}"
runtimes:
  prod:
    signing:
      key: zeta-alias
"#
        ))
        .unwrap();

        assert_eq!(
            config.resolve_runtime_signing_key("prod").unwrap(),
            Some(("zeta-alias".to_string(), keyid.to_string()))
        );
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_resolves_registry_name_alongside_a_mapping() {
        // The headline shape: a `signing_keys` mapping exists but the runtime's
        // own key is resolvable only through the global registry. Gating the
        // registry path on "no mapping at all" would regress exactly this.
        use crate::utils::signing_keys::{KeyEntry, KeysRegistry};

        let keyid = "2222222222222222222222222222222222222222222222222222222222222222";
        let mut registry = KeysRegistry::default();
        registry.keys.insert(
            "prod-key".to_string(),
            KeyEntry {
                keyid: keyid.to_string(),
                algorithm: "ed25519".to_string(),
                created_at: chrono::Utc::now(),
                uri: "file:///tmp/prod-key".to_string(),
            },
        );
        let _registry = SigningKeysRegistryFixture::new(registry);

        let config = Config::load_from_yaml_str(
            r#"
signing_keys:
  - unrelated: "9999999999999999999999999999999999999999999999999999999999999999"
runtimes:
  dev:
    signing:
      key: prod-key
"#,
        )
        .unwrap();

        assert_eq!(
            config.resolve_runtime_signing_key("dev").unwrap(),
            Some((
                "prod-key".to_string(),
                "2222222222222222222222222222222222222222222222222222222222222222".to_string()
            ))
        );
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_errors_on_unresolvable_mapping_value() {
        // Bridge form where the mapping value is a registry name this host
        // does not have. `get_runtime_signing_key` hands the raw value back as
        // if it were a key ID, so without the resolvability check this would
        // look configured and every in-container sign request would fail
        // instead.
        use crate::utils::signing_keys::KeysRegistry;

        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config = Config::load_from_yaml_str(
            r#"
signing_keys:
  - release: machine-prod
runtimes:
  prod:
    signing:
      key: release
"#,
        )
        .unwrap();

        let err = config
            .resolve_runtime_signing_key("prod")
            .expect_err("an unresolvable mapping value must not read as configured");
        let msg = err.to_string();
        assert!(msg.contains("release"), "message was {msg:?}");
        assert!(msg.contains("for runtime 'prod'"), "message was {msg:?}");
        assert!(msg.contains("signing-keys list"), "message was {msg:?}");
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_rejects_an_absent_key_id_via_alias() {
        // A key ID absent from this host's registry, reached through a
        // `signing_keys` alias. Accepting the aliased form made the outcome
        // depend on spelling and deferred the real failure to sign time.
        use crate::utils::signing_keys::KeysRegistry;

        let keyid = "3333333333333333333333333333333333333333333333333333333333333333";
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config = Config::load_from_yaml_str(&format!(
            r#"
signing_keys:
  - legacy-key: "{keyid}"
runtimes:
  dev:
    signing:
      key: legacy-key
"#
        ))
        .unwrap();
        let err = config
            .resolve_runtime_signing_key("dev")
            .expect_err("a key ID absent from the registry is not usable");
        let msg = err.to_string();
        assert!(msg.contains("legacy-key"), "message was {msg:?}");
        assert!(
            msg.contains(keyid),
            "the alias resolves to the key ID, so the error must name it: {msg:?}"
        );
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_rejects_an_absent_key_id_written_directly() {
        // The same key ID written straight into `signing.key` must fail
        // identically to the aliased spelling above.
        use crate::utils::signing_keys::KeysRegistry;

        let keyid = "3333333333333333333333333333333333333333333333333333333333333333";
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config = Config::load_from_yaml_str(&format!(
            r#"
runtimes:
  dev:
    signing:
      key: "{keyid}"
"#
        ))
        .unwrap();
        config
            .resolve_runtime_signing_key("dev")
            .expect_err("a key ID absent from the registry is not usable");
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_rejects_alias_registry_disagreement() {
        // Bridge form where the declared name is also a registry name for a
        // *different* key: `signing_keys` maps `prod` to `machine-a`'s key,
        // while the registry resolves `prod` to its own key. build/deploy use
        // the registry, so accepting the mapping's answer would sign with a
        // different key than they do — this must be an error, not a choice.
        use crate::utils::signing_keys::{KeyEntry, KeysRegistry};

        let keyid_a = "4444444444444444444444444444444444444444444444444444444444444444";
        let keyid_p = "5555555555555555555555555555555555555555555555555555555555555555";
        let mut registry = KeysRegistry::default();
        registry.keys.insert(
            "machine-a".to_string(),
            KeyEntry {
                keyid: keyid_a.to_string(),
                algorithm: "ed25519".to_string(),
                created_at: chrono::Utc::now(),
                uri: "file:///tmp/machine-a".to_string(),
            },
        );
        registry.keys.insert(
            "prod".to_string(),
            KeyEntry {
                keyid: keyid_p.to_string(),
                algorithm: "ed25519".to_string(),
                created_at: chrono::Utc::now(),
                uri: "file:///tmp/prod".to_string(),
            },
        );
        let _registry = SigningKeysRegistryFixture::new(registry);

        let config = Config::load_from_yaml_str(
            r#"
signing_keys:
  - prod: machine-a
runtimes:
  dev:
    signing:
      key: prod
"#,
        )
        .unwrap();

        let err = config
            .resolve_runtime_signing_key("dev")
            .expect_err("mapping and registry disagreeing on 'prod' must not resolve");
        let msg = err.to_string();
        assert!(msg.contains("ambiguous"), "message was {msg:?}");
        assert!(msg.contains(keyid_a), "message was {msg:?}");
        assert!(msg.contains(keyid_p), "message was {msg:?}");
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_treats_an_empty_key_as_undeclared() {
        // `key: ""` — e.g. an env interpolation that expanded to nothing —
        // reads as "no signing declared", matching pre-registry behaviour,
        // rather than an unresolvable key named '' in the error.
        use crate::utils::signing_keys::KeysRegistry;
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config = Config::load_from_yaml_str(
            r#"
runtimes:
  dev:
    signing:
      key: ""
"#,
        )
        .unwrap();

        assert_eq!(config.resolve_runtime_signing_key("dev").unwrap(), None);
        assert_eq!(config.get_runtime_signing_key_name("dev"), None);
    }

    #[test]
    #[serial]
    fn test_resolve_runtime_signing_key_is_none_without_a_signing_section() {
        use crate::utils::signing_keys::KeysRegistry;
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config = Config::load_from_yaml_str(
            r#"
runtimes:
  dev:
    version: "1.0.0"
"#,
        )
        .unwrap();

        assert_eq!(config.resolve_runtime_signing_key("dev").unwrap(), None);
        assert_eq!(config.resolve_runtime_signing_key("missing").unwrap(), None);
    }

    #[test]
    fn test_signing_keys_empty() {
        let config_content = r#"
default_target: qemux86-64

sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Test that signing_keys is None when not specified
        assert!(config.get_signing_keys().is_none());

        // Test get_signing_key_names returns empty vec when no keys
        let key_names = config.get_signing_key_names();
        assert!(key_names.is_empty());
    }

    #[test]
    #[serial]
    fn test_get_runtime_signing_key_name() {
        // Test that get_runtime_signing_key_name returns the declared key name
        // even when the key cannot be resolved (e.g., signing_keys section missing).
        // Empty registry: these key names must resolve nowhere on any host.
        use crate::utils::signing_keys::KeysRegistry;
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let config_content = r#"
default_target: qemux86-64

sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest

runtimes:
  dev:
    signing:
      key: my-key
  prod:
    signing:
      key: production-key
  no-signing:
    packages:
      some-package: '*'
"#;

        let config = Config::load_from_yaml_str(config_content).unwrap();

        // Test that we can get the declared key name for runtimes with signing config
        assert_eq!(
            config.get_runtime_signing_key_name("dev"),
            Some("my-key".to_string())
        );
        assert_eq!(
            config.get_runtime_signing_key_name("prod"),
            Some("production-key".to_string())
        );

        // Test that runtimes without signing config return None
        assert_eq!(config.get_runtime_signing_key_name("no-signing"), None);

        // Test that non-existent runtimes return None
        assert_eq!(config.get_runtime_signing_key_name("nonexistent"), None);

        // Since signing_keys section is missing, get_runtime_signing_key should return None
        // while get_runtime_signing_key_name still returns the declared key name
        assert!(config.get_runtime_signing_key("dev").is_none());
        assert!(config.get_runtime_signing_key("prod").is_none());
    }

    #[test]
    #[serial]
    fn test_runtime_signing_key_declared_but_not_in_signing_keys() {
        // Test scenario where runtime references a key that exists in signing_keys
        // but uses a different name.
        // Empty registry: `missing-key` must resolve nowhere on any host.
        use crate::utils::signing_keys::KeysRegistry;
        let _registry = SigningKeysRegistryFixture::new(KeysRegistry::default());

        let keyid = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";

        let config_content = format!(
            r#"
default_target: qemux86-64

sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest

signing_keys:
  - existing-key: {keyid}

runtimes:
  dev:
    signing:
      key: missing-key
  prod:
    signing:
      key: existing-key
"#
        );

        let config = Config::load_from_yaml_str(&config_content).unwrap();

        // dev references 'missing-key' which is not in signing_keys
        assert_eq!(
            config.get_runtime_signing_key_name("dev"),
            Some("missing-key".to_string())
        );
        // get_runtime_signing_key returns None because 'missing-key' is not resolvable
        assert!(config.get_runtime_signing_key("dev").is_none());

        // prod references 'existing-key' which is in signing_keys
        assert_eq!(
            config.get_runtime_signing_key_name("prod"),
            Some("existing-key".to_string())
        );
        // get_runtime_signing_key returns the keyid because 'existing-key' is resolvable
        assert_eq!(
            config.get_runtime_signing_key("prod"),
            Some(keyid.to_string())
        );
    }

    #[test]
    fn test_discover_external_config_refs_from_runtime() {
        // New format: external config refs are defined in extensions section with source: path
        let config_content = r#"
runtimes:
  prod:
    target: qemux86-64
    extensions:
      - avocado-ext-peridio
      - local-extension
extensions:
  avocado-ext-peridio:
    source:
      type: path
      path: avocado-ext-peridio
  local-extension:
    version: "1.0.0"
"#;

        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let refs = Config::discover_external_config_refs(&parsed);

        // In the new format, source: path extensions are handled differently
        // so this test verifies no deprecated refs are found
        assert_eq!(refs.len(), 0);
    }

    #[test]
    fn test_discover_external_config_refs_from_ext() {
        // New format: external config refs are no longer in packages, they use source: path
        let config_content = r#"
extensions:
  main-ext:
    types:
      - sysext
    packages:
      some-package: "*"
  external-extension:
    source:
      type: path
      path: external
"#;

        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let refs = Config::discover_external_config_refs(&parsed);

        // In the new format, source: path extensions are handled differently
        assert_eq!(refs.len(), 0);
    }

    #[test]
    fn test_merge_external_config_ext_section() {
        let main_config_content = r#"
distro:
  version: "1.0.0"
extensions:
  local-ext:
    types:
      - sysext
"#;
        let external_config_content = r#"
extensions:
  external-ext:
    types:
      - sysext
    version: "{{ config.distro.version }}"
"#;

        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main_config_content).unwrap();
        let external_config: serde_yaml::Value =
            serde_yaml::from_str(external_config_content).unwrap();

        // Use empty include patterns - ext.<ext-name> is always merged
        Config::merge_external_config(&mut main_config, &external_config, "external-ext", &[], &[]);

        // Check that both extensions are present
        let ext_section = main_config.get("extensions").unwrap().as_mapping().unwrap();
        assert!(ext_section.contains_key(serde_yaml::Value::String("local-ext".to_string())));
        assert!(ext_section.contains_key(serde_yaml::Value::String("external-ext".to_string())));
    }

    #[test]
    fn an_empty_rubicon_section_still_takes_an_extensions_run_profiles() {
        // `rubicon:` with nothing under it is null in YAML.
        let mut main: serde_yaml::Value =
            serde_yaml::from_str("rubicon:\nextensions:\n  bsp: {}\n").unwrap();
        let bsp: serde_yaml::Value =
            serde_yaml::from_str("rubicon:\n  run:\n    enter:\n      - out: {power: on}\n")
                .unwrap();
        Config::merge_external_config(&mut main, &bsp, "bsp", &[], &[]);
        assert!(main["rubicon"]["run"]["enter"].is_sequence(), "{main:?}");
    }

    /// Helper: run `merge_external_config` and return the resulting
    /// `extensions:` mapping.
    fn merge_and_get_ext_section(
        main: &str,
        external: &str,
        ext_name: &str,
    ) -> serde_yaml::Mapping {
        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main).unwrap();
        let external_config: serde_yaml::Value = serde_yaml::from_str(external).unwrap();
        Config::merge_external_config(&mut main_config, &external_config, ext_name, &[], &[]);
        main_config
            .get("extensions")
            .unwrap()
            .as_mapping()
            .unwrap()
            .clone()
    }

    fn ext_entry<'a>(
        section: &'a serde_yaml::Mapping,
        name: &str,
    ) -> Option<&'a serde_yaml::Value> {
        section.get(serde_yaml::Value::String(name.to_string()))
    }

    #[test]
    fn test_depends_on_target_declared_alongside_is_pulled_in() {
        // A remote extension normally declares both itself and the platform
        // base it binds to. Without pulling the base in, it never appears in
        // the composed config, is never discovered as a remote extension, and
        // is never fetched — the dependency stays unresolvable forever.
        let external = r#"
extensions:
  app-a:
    types: [sysext]
    depends_on: [weston-base]
  weston-base:
    class: platform
    source: { type: package, version: "1.2.0" }
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "app-a").is_some());
        let base = ext_entry(&section, "weston-base").expect("dependency should be pulled in");
        assert_eq!(
            base.get("source")
                .and_then(|s| s.get("type"))
                .and_then(|v| v.as_str()),
            Some("package")
        );
    }

    #[test]
    fn test_depends_on_pull_in_is_transitive_within_one_config() {
        let external = r#"
extensions:
  app-a:
    depends_on: [mid]
  mid:
    class: platform
    depends_on: [base]
    source: { type: package, version: "2.0.0" }
  base:
    class: platform
    source: { type: package, version: "3.0.0" }
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "mid").is_some());
        assert!(
            ext_entry(&section, "base").is_some(),
            "transitive dep missing"
        );
    }

    #[test]
    fn test_unrelated_siblings_are_not_pulled_in() {
        // A remote repo may define a whole catalog. Depending on one extension
        // must not drag the rest into the consumer's namespace.
        let external = r#"
extensions:
  app-a:
    depends_on: [weston-base]
  weston-base:
    class: platform
  unrelated-thing:
    types: [sysext]
  another-unrelated:
    types: [confext]
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "weston-base").is_some());
        assert!(ext_entry(&section, "unrelated-thing").is_none());
        assert!(ext_entry(&section, "another-unrelated").is_none());
    }

    #[test]
    fn test_consumer_declaration_of_a_dependency_wins() {
        // The author pinned their own version/source for the base. Pulling in
        // the remote's declaration on top would silently override their pin.
        let main = r#"
extensions:
  weston-base:
    source: { type: package, version: "9.9.9" }
"#;
        let external = r#"
extensions:
  app-a:
    depends_on: [weston-base]
  weston-base:
    source: { type: package, version: "1.2.0" }
"#;
        let section = merge_and_get_ext_section(main, external, "app-a");

        let base = ext_entry(&section, "weston-base").unwrap();
        assert_eq!(
            base.get("source")
                .and_then(|s| s.get("version"))
                .and_then(|v| v.as_str()),
            Some("9.9.9"),
            "consumer's pin must survive"
        );
    }

    #[test]
    fn test_depends_on_pull_in_handles_all_entry_shapes() {
        let external = r#"
extensions:
  app-a:
    depends_on:
      - plain-base
      - { name: explicit-base, version: ">=1.0.0" }
      - { shorthand-base: "^2" }
  plain-base: { class: platform }
  explicit-base: { class: platform }
  shorthand-base: { class: platform }
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "plain-base").is_some());
        assert!(ext_entry(&section, "explicit-base").is_some());
        assert!(ext_entry(&section, "shorthand-base").is_some());
    }

    #[test]
    fn test_depends_on_naming_an_absent_sibling_is_not_an_error_here() {
        // The dependency may legitimately live in the consumer's config or a
        // different feed. Composition stays silent; the resolver produces the
        // "not defined" diagnostic, where it can name the whole chain.
        let external = r#"
extensions:
  app-a:
    depends_on: [elsewhere-base]
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "app-a").is_some());
        assert!(ext_entry(&section, "elsewhere-base").is_none());
    }

    #[test]
    fn test_depends_on_cycle_between_siblings_terminates() {
        // Cycles are the resolver's diagnostic to produce, but composition
        // must not hang or blow the stack on the way there.
        let external = r#"
extensions:
  app-a:
    depends_on: [b]
  b:
    depends_on: [c]
  c:
    depends_on: [b]
"#;
        let section = merge_and_get_ext_section("extensions: {}\n", external, "app-a");

        assert!(ext_entry(&section, "b").is_some());
        assert!(ext_entry(&section, "c").is_some());
    }

    #[test]
    fn test_merge_external_config_sdk_dependencies() {
        let main_config_content = r#"
sdk:
  image: test-image
  packages:
    main-package: "*"
"#;
        let external_config_content = r#"
sdk:
  packages:
    external-package: "1.0.0"
    main-package: "2.0.0"  # Should not override main config
"#;

        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main_config_content).unwrap();
        let external_config: serde_yaml::Value =
            serde_yaml::from_str(external_config_content).unwrap();

        // Include sdk.packages.* to merge SDK packages
        let include_patterns = vec!["sdk.packages.*".to_string()];
        Config::merge_external_config(
            &mut main_config,
            &external_config,
            "test-ext",
            &include_patterns,
            &[],
        );

        let sdk_deps = main_config
            .get("sdk")
            .unwrap()
            .get("packages")
            .unwrap()
            .as_mapping()
            .unwrap();

        // External package should be added
        assert!(sdk_deps.contains_key(serde_yaml::Value::String("external-package".to_string())));
        assert_eq!(
            sdk_deps
                .get(serde_yaml::Value::String("external-package".to_string()))
                .unwrap()
                .as_str(),
            Some("1.0.0")
        );

        // Main package should NOT be overridden
        assert_eq!(
            sdk_deps
                .get(serde_yaml::Value::String("main-package".to_string()))
                .unwrap()
                .as_str(),
            Some("*")
        );
    }

    #[test]
    fn test_merge_does_not_override_distro() {
        let main_config_content = r#"
distro:
  version: "1.0.0"
  channel: "stable"
"#;
        let external_config_content = r#"
distro:
  version: "2.0.0"
  channel: "edge"
"#;

        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main_config_content).unwrap();
        let external_config: serde_yaml::Value =
            serde_yaml::from_str(external_config_content).unwrap();

        // Distro is never merged regardless of include patterns
        let include_patterns = vec!["distro.*".to_string()]; // Even with this, distro won't be merged
        Config::merge_external_config(
            &mut main_config,
            &external_config,
            "test-ext",
            &include_patterns,
            &[],
        );

        // Distro should remain unchanged from main config
        let distro = main_config.get("distro").unwrap();
        assert_eq!(distro.get("version").unwrap().as_str(), Some("1.0.0"));
        assert_eq!(distro.get("channel").unwrap().as_str(), Some("stable"));
    }

    // NOTE: test_load_composed_with_interpolation was removed as it tested the deprecated
    // config: path syntax for external extension loading. The new format uses source: path
    // in the extensions section and this functionality is handled by ext fetch.

    #[test]
    fn test_matches_include_pattern_exact() {
        let patterns = vec![
            "provision_profiles.tegraflash".to_string(),
            "sdk.compile.nvidia-l4t".to_string(),
        ];

        // Exact matches should return true
        assert!(ExtensionSource::matches_include_pattern(
            "provision_profiles.tegraflash",
            &patterns
        ));
        assert!(ExtensionSource::matches_include_pattern(
            "sdk.compile.nvidia-l4t",
            &patterns
        ));

        // Non-matches should return false
        assert!(!ExtensionSource::matches_include_pattern(
            "provision_profiles.usb",
            &patterns
        ));
        assert!(!ExtensionSource::matches_include_pattern(
            "sdk.compile.other",
            &patterns
        ));
        assert!(!ExtensionSource::matches_include_pattern(
            "provision",
            &patterns
        ));
    }

    #[test]
    fn test_matches_include_pattern_wildcard() {
        let patterns = vec![
            "provision_profiles.*".to_string(),
            "sdk.compile.*".to_string(),
        ];

        // Wildcard matches should work
        assert!(ExtensionSource::matches_include_pattern(
            "provision_profiles.tegraflash",
            &patterns
        ));
        assert!(ExtensionSource::matches_include_pattern(
            "provision_profiles.usb",
            &patterns
        ));
        assert!(ExtensionSource::matches_include_pattern(
            "sdk.compile.nvidia-l4t",
            &patterns
        ));
        assert!(ExtensionSource::matches_include_pattern(
            "sdk.compile.custom-lib",
            &patterns
        ));

        // Non-matches should return false
        assert!(!ExtensionSource::matches_include_pattern(
            "sdk.packages.package1",
            &patterns
        ));
        assert!(!ExtensionSource::matches_include_pattern(
            "runtimes.prod",
            &patterns
        ));

        // Partial prefix matches without proper dot separator should not match
        assert!(!ExtensionSource::matches_include_pattern(
            "provisionExtra",
            &patterns
        ));
    }

    #[test]
    fn test_matches_include_pattern_empty() {
        let empty_patterns: Vec<String> = vec![];

        // Empty patterns should never match
        assert!(!ExtensionSource::matches_include_pattern(
            "provision_profiles.tegraflash",
            &empty_patterns
        ));
        assert!(!ExtensionSource::matches_include_pattern(
            "anything",
            &empty_patterns
        ));
    }

    #[test]
    fn test_merge_external_config_with_include_patterns() {
        let main_config_content = r#"
extensions:
  local-ext:
    types:
      - sysext
provision_profiles:
  existing-profile:
    script: provision.sh
"#;
        let external_config_content = r#"
extensions:
  remote-ext:
    types:
      - sysext
    packages:
      some-dep: "*"
provision_profiles:
  tegraflash:
    script: flash.sh
  usb:
    script: usb-provision.sh
sdk:
  packages:
    external-dep: "*"
  compile:
    nvidia-l4t:
      compile: build.sh
"#;

        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main_config_content).unwrap();
        let external_config: serde_yaml::Value =
            serde_yaml::from_str(external_config_content).unwrap();

        // Only include provision_profiles.tegraflash (not provision_profiles.usb)
        let include_patterns = vec!["provision_profiles.tegraflash".to_string()];
        Config::merge_external_config(
            &mut main_config,
            &external_config,
            "remote-ext",
            &include_patterns,
            &[],
        );

        // Check that ext.remote-ext was merged (always happens)
        let ext_section = main_config.get("extensions").unwrap().as_mapping().unwrap();
        assert!(ext_section.contains_key(serde_yaml::Value::String("remote-ext".to_string())));

        // Check that provision_profiles.tegraflash was included
        let provision = main_config
            .get("provision_profiles")
            .unwrap()
            .as_mapping()
            .unwrap();
        assert!(provision.contains_key(serde_yaml::Value::String("tegraflash".to_string())));
        assert!(provision.contains_key(serde_yaml::Value::String("existing-profile".to_string())));

        // Check that provision.usb was NOT included (not in patterns)
        assert!(!provision.contains_key(serde_yaml::Value::String("usb".to_string())));

        // Check that sdk.packages was NOT merged (not in patterns)
        assert!(main_config.get("sdk").is_none());
    }

    #[test]
    fn test_merge_external_config_auto_include_compile() {
        let main_config_content = r#"
extensions:
  local-ext:
    types:
      - sysext
"#;
        let external_config_content = r#"
extensions:
  remote-ext:
    types:
      - sysext
    packages:
      nvidia-l4t:
        compile: nvidia-l4t
sdk:
  compile:
    nvidia-l4t:
      compile: build-nvidia.sh
    other-lib:
      compile: build-other.sh
"#;

        let mut main_config: serde_yaml::Value = serde_yaml::from_str(main_config_content).unwrap();
        let external_config: serde_yaml::Value =
            serde_yaml::from_str(external_config_content).unwrap();

        // Use auto_include_compile to include nvidia-l4t
        let auto_include = vec!["nvidia-l4t".to_string()];
        Config::merge_external_config(
            &mut main_config,
            &external_config,
            "remote-ext",
            &[],           // No explicit include patterns
            &auto_include, // Auto-include nvidia-l4t compile section
        );

        // Check that sdk.compile.nvidia-l4t was included
        let sdk_compile = main_config
            .get("sdk")
            .unwrap()
            .get("compile")
            .unwrap()
            .as_mapping()
            .unwrap();
        assert!(sdk_compile.contains_key(serde_yaml::Value::String("nvidia-l4t".to_string())));

        // Check that sdk.compile.other-lib was NOT included
        assert!(!sdk_compile.contains_key(serde_yaml::Value::String("other-lib".to_string())));
    }

    #[test]
    fn test_find_compile_dependencies_in_ext() {
        let ext_config_content = r#"
extensions:
  my-extension:
    packages:
      nvidia-l4t:
        compile: nvidia-l4t
      some-package:
        version: "1.0"
      custom-lib:
        compile: custom-compile-section
"#;
        let ext_config: serde_yaml::Value = serde_yaml::from_str(ext_config_content).unwrap();

        let compile_deps = Config::find_compile_dependencies_in_ext(&ext_config, "my-extension");

        assert_eq!(compile_deps.len(), 2);
        assert!(compile_deps.contains(&"nvidia-l4t".to_string()));
        assert!(compile_deps.contains(&"custom-compile-section".to_string()));
    }

    #[test]
    fn test_extension_source_include_serialization() {
        let source = ExtensionSource::Package {
            version: "*".to_string(),
            package: None,
            repo_name: None,
            include: Some(vec![
                "provision_profiles.tegraflash".to_string(),
                "sdk.compile.*".to_string(),
            ]),
        };

        let serialized = serde_yaml::to_string(&source).unwrap();
        assert!(serialized.contains("include:"));
        assert!(serialized.contains("provision_profiles.tegraflash"));
        assert!(serialized.contains("sdk.compile.*"));

        // Test deserialization
        let yaml_content = r#"
type: repo
version: "*"
include:
  - provision_profiles.tegraflash
  - sdk.compile.*
"#;
        let deserialized: ExtensionSource = serde_yaml::from_str(yaml_content).unwrap();
        match deserialized {
            ExtensionSource::Package { include, .. } => {
                assert!(include.is_some());
                let patterns = include.unwrap();
                assert_eq!(patterns.len(), 2);
                assert_eq!(patterns[0], "provision_profiles.tegraflash");
            }
            _ => panic!("Expected Repo variant"),
        }
    }

    /// Verify that all extension source types produce the same default include patterns
    /// when no explicit `include` is specified. This ensures switching between package/path/git
    /// doesn't change the composed config hash and trigger false SDK staleness.
    #[test]
    fn test_default_include_patterns_consistent_across_source_types() {
        let ext_config_content = r#"
extensions:
  my-ext:
    types:
      - sysext
    packages:
      ext-pkg: "*"
sdk:
  packages:
    ext-sdk-dep: "*"
  compile:
    ext-compile:
      compile: build.sh
"#;
        let main_config_content = r#"
extensions:
  local-ext:
    types:
      - sysext
"#;
        let ext_config: serde_yaml::Value = serde_yaml::from_str(ext_config_content).unwrap();

        // Simulate merge with each source type using no explicit include (default behavior)
        let sources: Vec<ExtensionSource> = vec![
            ExtensionSource::Package {
                version: "*".to_string(),
                package: None,
                repo_name: None,
                include: None,
            },
            ExtensionSource::Git {
                url: "https://example.com/repo.git".to_string(),
                git_ref: Some("main".to_string()),
                sparse_checkout: None,
                include: None,
            },
            ExtensionSource::Path {
                path: "./external".to_string(),
                include: None,
            },
        ];

        let mut merged_results: Vec<String> = Vec::new();
        for source in &sources {
            let mut main_config: serde_yaml::Value =
                serde_yaml::from_str(main_config_content).unwrap();

            let include_patterns = source.include_patterns();

            Config::merge_external_config(
                &mut main_config,
                &ext_config,
                "my-ext",
                &include_patterns,
                &[],
            );

            merged_results.push(serde_yaml::to_string(&main_config).unwrap());
        }

        // All source types should produce identical merged configs
        assert_eq!(
            merged_results[0], merged_results[1],
            "Package vs Git mismatch"
        );
        assert_eq!(merged_results[1], merged_results[2], "Git vs Path mismatch");

        // Verify that sdk.packages was actually merged (not empty)
        let merged: serde_yaml::Value = serde_yaml::from_str(&merged_results[0]).unwrap();
        assert!(
            merged.get("sdk").is_some(),
            "sdk section should be merged with default patterns"
        );
        let sdk_packages = merged
            .get("sdk")
            .unwrap()
            .get("packages")
            .unwrap()
            .as_mapping()
            .unwrap();
        assert!(sdk_packages.contains_key(serde_yaml::Value::String("ext-sdk-dep".to_string())));
    }

    #[test]
    fn test_get_runtime_names() {
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  production:
    target: "aarch64"
  development:
    target: "x86_64"
  staging:
    target: "aarch64"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let runtimes = Config::get_runtime_names(temp_file.path().to_str().unwrap()).unwrap();

        assert_eq!(runtimes.len(), 3);
        // Should be sorted alphabetically
        assert_eq!(runtimes[0], "development");
        assert_eq!(runtimes[1], "production");
        assert_eq!(runtimes[2], "staging");
    }

    #[test]
    fn test_get_runtime_names_empty() {
        let config_content = r#"
sdk:
  image: "test-image"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let runtimes = Config::get_runtime_names(temp_file.path().to_str().unwrap()).unwrap();

        assert!(runtimes.is_empty());
    }

    #[test]
    fn test_validate_runtime_exists_success() {
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  production:
    target: "aarch64"
  development:
    target: "x86_64"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        // Valid runtime should succeed
        let result =
            Config::validate_runtime_exists(temp_file.path().to_str().unwrap(), "production");
        assert!(result.is_ok());

        let result =
            Config::validate_runtime_exists(temp_file.path().to_str().unwrap(), "development");
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_runtime_exists_failure() {
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  production:
    target: "aarch64"
  development:
    target: "x86_64"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        // Non-existent runtime should fail with helpful error message
        let result =
            Config::validate_runtime_exists(temp_file.path().to_str().unwrap(), "nonexistent");
        assert!(result.is_err());

        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("nonexistent"));
        assert!(error_msg.contains("not found"));
        assert!(error_msg.contains("development"));
        assert!(error_msg.contains("production"));
    }

    #[test]
    fn test_validate_runtime_exists_no_runtimes() {
        let config_content = r#"
sdk:
  image: "test-image"
"#;
        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        // Should fail with message about no runtimes defined
        let result = Config::validate_runtime_exists(temp_file.path().to_str().unwrap(), "any");
        assert!(result.is_err());

        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("No runtimes are defined"));
    }

    #[test]
    fn test_source_date_epoch_set() {
        let config_content = r#"
source_date_epoch: 1700000000

sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        assert_eq!(config.source_date_epoch, Some(1700000000));
    }

    #[test]
    fn test_source_date_epoch_zero() {
        let config_content = r#"
source_date_epoch: 0

sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        assert_eq!(config.source_date_epoch, Some(0));
    }

    #[test]
    fn test_source_date_epoch_unset_defaults_to_none() {
        let config_content = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        assert_eq!(config.source_date_epoch, None);
        // When consumed, unwrap_or(0) should yield 0
        assert_eq!(config.source_date_epoch.unwrap_or(0), 0);
    }

    #[test]
    fn invalid_source_date_epoch_is_rejected_naming_the_key() {
        for bad in ["soon", "-1"] {
            let config_content = format!(
                "source_date_epoch: {bad}\n\nsdk:\n  image: \"docker.io/avocadolinux/sdk:apollo-edge\"\n"
            );

            let mut temp_file = NamedTempFile::new().unwrap();
            write!(temp_file, "{config_content}").unwrap();

            let err = Config::load(temp_file.path())
                .expect_err(&format!("source_date_epoch: {bad} must be rejected"));
            let msg = format!("{err:#}");
            assert!(
                msg.contains("source_date_epoch"),
                "error for {bad:?} must name source_date_epoch, got: {msg}"
            );

            let err = Config::load_composed(temp_file.path(), None).expect_err(&format!(
                "composed source_date_epoch: {bad} must be rejected"
            ));
            let msg = format!("{err:#}");
            assert!(
                msg.contains("Invalid source_date_epoch"),
                "composed error for {bad:?} must name source_date_epoch, got: {msg}"
            );
        }
    }

    #[test]
    fn test_kernel_config_validate_package_mode() {
        let kc = KernelConfig {
            package: Some("kernel-image".to_string()),
            version: Some("*".to_string()),
            compile: None,
            install: None,
            image: None,
            cmdline: None,
            cmdline_extra: None,
        };
        assert!(kc.validate().is_ok());
    }

    #[test]
    fn test_kernel_config_validate_compile_mode() {
        let kc = KernelConfig {
            package: None,
            version: None,
            compile: Some("kernel-build".to_string()),
            install: Some("kernel-install.sh".to_string()),
            image: None,
            cmdline: None,
            cmdline_extra: None,
        };
        assert!(kc.validate().is_ok());
    }

    #[test]
    fn test_kernel_config_validate_mutually_exclusive() {
        let kc = KernelConfig {
            package: Some("kernel-image".to_string()),
            version: Some("*".to_string()),
            compile: Some("kernel-build".to_string()),
            install: Some("kernel-install.sh".to_string()),
            image: None,
            cmdline: None,
            cmdline_extra: None,
        };
        assert!(kc.validate().is_err());
    }

    #[test]
    fn test_kernel_config_validate_compile_requires_install() {
        let kc = KernelConfig {
            package: None,
            version: None,
            compile: Some("kernel-build".to_string()),
            install: None,
            image: None,
            cmdline: None,
            cmdline_extra: None,
        };
        let err = kc.validate().unwrap_err();
        assert!(err.to_string().contains("'compile' requires 'install'"));
    }

    #[test]
    fn test_kernel_config_validate_neither_set() {
        let kc = KernelConfig {
            package: None,
            version: None,
            compile: None,
            install: None,
            image: None,
            cmdline: None,
            cmdline_extra: None,
        };
        let err = kc.validate().unwrap_err();
        assert!(err.to_string().contains("either 'package' or 'compile'"));
    }

    #[test]
    fn test_get_kernel_config_from_runtime_package() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
kernel:
  package: kernel-image
  version: "*"
packages:
  avocado-img-rootfs: "*"
"#,
        )
        .unwrap();

        let result = Config::get_kernel_config_from_runtime(&yaml, None).unwrap();
        assert!(result.is_some());
        let kc = result.unwrap();
        assert_eq!(kc.package.as_deref(), Some("kernel-image"));
        assert_eq!(kc.version.as_deref(), Some("*"));
        assert!(kc.compile.is_none());
    }

    #[test]
    fn test_get_kernel_config_from_runtime_compile() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
kernel:
  compile: kernel-build
  install: kernel-install.sh
"#,
        )
        .unwrap();

        let result = Config::get_kernel_config_from_runtime(&yaml, None).unwrap();
        assert!(result.is_some());
        let kc = result.unwrap();
        assert!(kc.package.is_none());
        assert_eq!(kc.compile.as_deref(), Some("kernel-build"));
        assert_eq!(kc.install.as_deref(), Some("kernel-install.sh"));
    }

    #[test]
    fn test_get_kernel_config_from_runtime_absent() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
packages:
  avocado-img-rootfs: "*"
"#,
        )
        .unwrap();

        let result = Config::get_kernel_config_from_runtime(&yaml, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn characterize_kernel_version_only_block_fails_validation() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
kernel:
  version: '6.8.*'
"#,
        )
        .unwrap();

        let err = Config::get_kernel_config_from_runtime(&yaml, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("either 'package' or 'compile' must be set"),
            "unexpected error: {err}"
        );
    }

    fn runtime_with_kernel(kernel_yaml: &str) -> serde_yaml::Value {
        serde_yaml::from_str(&format!("kernel:\n{kernel_yaml}")).unwrap()
    }

    fn config_with_top_level_kernel(extra: &str) -> Config {
        Config::load_from_yaml_str(&format!(
            "kernel:\n  package: kernel-image\n  version: '6.8.*'\n{extra}"
        ))
        .unwrap()
    }

    #[test]
    fn ignored_top_level_kernel_package_runtime_without_kernel_returns_the_package() {
        let config = config_with_top_level_kernel("runtimes:\n  dev: {}\n");
        let merged: serde_yaml::Value = serde_yaml::from_str("packages: {}").unwrap();
        assert_eq!(
            config.ignored_top_level_kernel_package(&merged).as_deref(),
            Some("kernel-image")
        );
    }

    #[test]
    fn ignored_top_level_kernel_package_null_kernel_returns_the_package() {
        let config = config_with_top_level_kernel("runtimes:\n  dev: {}\n");
        let merged: serde_yaml::Value = serde_yaml::from_str("kernel: null").unwrap();
        assert_eq!(
            config.ignored_top_level_kernel_package(&merged).as_deref(),
            Some("kernel-image")
        );
    }

    #[test]
    fn ignored_top_level_kernel_package_named_reference_returns_none() {
        let config = config_with_top_level_kernel("runtimes:\n  dev:\n    kernel: default\n");
        let merged: serde_yaml::Value = serde_yaml::from_str("kernel: default").unwrap();
        assert_eq!(config.ignored_top_level_kernel_package(&merged), None);
    }

    #[test]
    fn ignored_top_level_kernel_package_inline_block_returns_none() {
        let config = config_with_top_level_kernel("runtimes:\n  dev: {}\n");
        let merged = runtime_with_kernel("  package: other-kernel\n");
        assert_eq!(config.ignored_top_level_kernel_package(&merged), None);
    }

    #[test]
    fn ignored_top_level_kernel_package_kernel_in_a_target_block_returns_none() {
        let yaml = "kernel:\n  package: kernel-image\nruntimes:\n  dev:\n    packages:\n      avocado-runtime: '*'\n    target-qemux86-64:\n      kernel:\n        package: other-kernel\n";
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
        std::fs::write(file.path(), yaml).unwrap();
        let path = file.path().to_str().unwrap();

        let on_target = config
            .get_merged_runtime_config("dev", "qemux86-64", path)
            .unwrap()
            .unwrap();
        assert_eq!(config.ignored_top_level_kernel_package(&on_target), None);

        // Another target has no kernel entry, so the package is ignored there.
        let off_target = config
            .get_merged_runtime_config("dev", "qemuarm64", path)
            .unwrap()
            .unwrap();
        assert_eq!(
            config
                .ignored_top_level_kernel_package(&off_target)
                .as_deref(),
            Some("kernel-image")
        );
    }

    #[test]
    fn ignored_top_level_kernel_package_no_top_level_package_returns_none() {
        let config =
            Config::load_from_yaml_str("kernel:\n  version: '6.8.*'\nruntimes:\n  dev: {}\n")
                .unwrap();
        let merged: serde_yaml::Value = serde_yaml::from_str("packages: {}").unwrap();
        assert_eq!(config.ignored_top_level_kernel_package(&merged), None);

        let no_kernel = Config::load_from_yaml_str("runtimes:\n  dev: {}\n").unwrap();
        assert_eq!(no_kernel.ignored_top_level_kernel_package(&merged), None);
    }

    #[test]
    fn ignored_top_level_kernel_package_implicit_default_runtime_returns_none() {
        let config = config_with_top_level_kernel("default_target: qemux86-64\n");
        let synthesized = config
            .runtimes
            .as_ref()
            .and_then(|m| m.get("default"))
            .expect("implicit default runtime");
        let merged = serde_yaml::to_value(synthesized).unwrap();
        assert_eq!(config.ignored_top_level_kernel_package(&merged), None);
    }

    #[test]
    fn runtime_kernel_selection_package_and_compile_is_an_error_naming_the_runtime() {
        let rt = runtime_with_kernel("  package: kernel-image\n  compile: k\n  install: i.sh\n");
        let err = Config::runtime_kernel_selection("dev", &rt, None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "runtime 'dev': Validation error: kernel config: 'package' and 'compile' are mutually exclusive"
        );
    }

    #[test]
    fn runtime_kernel_selection_compile_without_install_is_an_error() {
        let rt = runtime_with_kernel("  compile: k\n");
        let err = Config::runtime_kernel_selection("dev", &rt, None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "runtime 'dev': Validation error: kernel config: 'compile' requires 'install' to be set"
        );
    }

    #[test]
    fn runtime_kernel_selection_package_block_is_selected() {
        let rt = runtime_with_kernel("  package: kernel-image\n  version: '6.8.*'\n");
        let sel = Config::runtime_kernel_selection("dev", &rt, None).unwrap();
        let kc = sel.config.unwrap();
        assert_eq!(kc.package.as_deref(), Some("kernel-image"));
        assert_eq!(kc.version.as_deref(), Some("6.8.*"));
    }

    #[test]
    fn runtime_kernel_selection_absent_block_is_none() {
        let rt: serde_yaml::Value = serde_yaml::from_str("packages: {}").unwrap();
        let sel = Config::runtime_kernel_selection("dev", &rt, None).unwrap();
        assert!(sel.config.is_none());
    }

    #[test]
    fn runtime_kernel_selection_version_only_block_is_an_error_naming_package() {
        let rt = runtime_with_kernel("  version: '6.8.*'\n");
        let err = Config::runtime_kernel_selection("dev", &rt, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.starts_with("runtime 'dev': "),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("either 'package' or 'compile' must be set"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("add `package:` (for example `package: kernel-image`) or `compile:`"),
            "unexpected error: {msg}"
        );
    }
    #[test]
    fn runtime_kernel_selection_parse_error_keeps_the_serde_reason() {
        let rt = runtime_with_kernel("  package: [kernel-image, other]\n");
        let err = Config::runtime_kernel_selection("dev", &rt, None).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.starts_with("runtime 'dev': "),
            "unexpected error: {msg}"
        );
        let cause = msg
            .split_once("Failed to parse kernel configuration: ")
            .map(|(_, cause)| cause)
            .unwrap_or_default();
        assert!(!cause.is_empty(), "the parse cause is missing: {msg}");
    }

    #[test]
    fn characterize_kernel_version_only_block_still_pins() {
        let yaml = r#"
runtimes:
  dev:
    kernel:
      version: '6.8.*'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let spec = config.effective_kernel_spec(Some("dev")).unwrap().unwrap();
        assert!(spec.matches("6.8.12"));
        assert!(!spec.matches("6.18.35"));
    }

    #[test]
    fn characterize_kernel_top_level_package_ignored_by_explicit_runtime() {
        let yaml = r#"
kernel:
  package: kernel-image
  version: '6.8.*'
runtimes:
  dev: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.resolve_runtime_kernel("dev").is_none());
        assert!(config.effective_kernel_spec(Some("dev")).unwrap().is_some());
    }

    #[test]
    fn test_kernel_config_deserialization_in_runtime() {
        let config_content = r#"
runtimes:
  dev:
    target: qemux86-64
    kernel:
      package: kernel-image
      version: "*"
    packages:
      avocado-img-rootfs: "*"

sdk:
  image: docker.io/avocadolinux/sdk:apollo-edge
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let runtimes = config.runtimes.as_ref().unwrap();
        let dev = runtimes.get("dev").unwrap();
        assert!(dev.kernel.is_some());
        // Inline grammar still parses as `KernelRef::Inline`.
        let kc = match dev.kernel.as_ref().unwrap() {
            KernelRef::Inline(c) => c,
            KernelRef::Named(n) => panic!("expected inline kernel, got named ref '{n}'"),
        };
        assert_eq!(kc.package.as_deref(), Some("kernel-image"));
        assert_eq!(kc.version.as_deref(), Some("*"));
    }

    #[test]
    fn test_kernel_config_absent_in_runtime_deserialization() {
        let config_content = r#"
runtimes:
  dev:
    target: qemux86-64
    packages:
      avocado-img-rootfs: "*"

sdk:
  image: docker.io/avocadolinux/sdk:apollo-edge
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{config_content}").unwrap();

        let config = Config::load(temp_file.path()).unwrap();
        let runtimes = config.runtimes.unwrap();
        let dev = runtimes.get("dev").unwrap();
        assert!(dev.kernel.is_none());
    }

    #[test]
    fn test_cli_requirement_field_optional() {
        let config = Config::load_from_str("sdk:\n  image: test").unwrap();
        assert!(config.cli_requirement.is_none());
    }

    #[test]
    fn test_cli_requirement_field_parses() {
        let config =
            Config::load_from_str("cli_requirement: \">=0.1.0\"\nsdk:\n  image: test").unwrap();
        assert_eq!(config.cli_requirement, Some(">=0.1.0".to_string()));
    }

    #[test]
    fn test_validate_cli_requirement_none() {
        let config = Config::load_from_str("sdk:\n  image: test").unwrap();
        assert!(config.validate_cli_requirement().is_ok());
    }

    #[test]
    fn test_validate_cli_requirement_satisfied() {
        let config =
            Config::load_from_str("cli_requirement: \">=0.0.1\"\nsdk:\n  image: test").unwrap();
        assert!(config.validate_cli_requirement().is_ok());
    }

    #[test]
    fn test_validate_cli_requirement_not_satisfied() {
        let config =
            Config::load_from_str("cli_requirement: \">=999.0.0\"\nsdk:\n  image: test").unwrap();
        let result = config.validate_cli_requirement();
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains(">=999.0.0"));
        assert!(msg.contains("update"));
    }

    #[test]
    fn test_validate_cli_requirement_invalid_syntax() {
        let config =
            Config::load_from_str("cli_requirement: \"not-valid\"\nsdk:\n  image: test").unwrap();
        let result = config.validate_cli_requirement();
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("Invalid cli_requirement"));
    }

    #[test]
    fn test_get_ext_var_files_returns_patterns() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
version: "1.0.0"
types: [sysext]
var_files:
  - "var/lib/docker/**"
  - "var/lib/myapp/data/"
"#,
        )
        .unwrap();

        let result = get_ext_var_files(&yaml);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "var/lib/docker/**");
        assert_eq!(result[1], "var/lib/myapp/data/");
    }

    #[test]
    fn test_get_ext_var_files_returns_empty_when_missing() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
version: "1.0.0"
types: [sysext]
"#,
        )
        .unwrap();

        let result = get_ext_var_files(&yaml);
        assert!(result.is_empty());
    }

    #[test]
    fn test_get_docker_images_returns_refs() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [base]
docker_images:
  - image: "docker.io/library/redis"
    tag: "7-alpine"
  - image: "docker.io/library/nginx"
    tag: "1.25"
"#,
        )
        .unwrap();

        let result = get_docker_images(&yaml);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].image, "docker.io/library/redis");
        assert_eq!(result[0].tag, "7-alpine");
        assert_eq!(result[1].image, "docker.io/library/nginx");
        assert_eq!(result[1].tag, "1.25");
    }

    #[test]
    fn test_get_docker_images_returns_empty_when_missing() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [base]
"#,
        )
        .unwrap();

        let result = get_docker_images(&yaml);
        assert!(result.is_empty());
    }

    #[test]
    fn test_get_docker_images_skips_incomplete_entries() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
docker_images:
  - image: "docker.io/library/redis"
  - image: "docker.io/library/nginx"
    tag: "1.25"
"#,
        )
        .unwrap();

        // First entry missing tag should be skipped
        let result = get_docker_images(&yaml);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].image, "docker.io/library/nginx");
    }

    #[test]
    fn test_get_runtime_var_files_returns_mappings() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
var_files:
  - source: "files/var-data/"
    dest: "lib/myapp/"
"#,
        )
        .unwrap();

        let result = get_runtime_var_files(&yaml);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].source, "files/var-data/");
        assert_eq!(result[0].dest, "lib/myapp/");
    }

    #[test]
    fn test_get_runtime_var_files_returns_empty_when_missing() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("extensions: [base]").unwrap();
        let result = get_runtime_var_files(&yaml);
        assert!(result.is_empty());
    }

    // --- Subvolume tests ---

    #[test]
    fn test_subvolume_entry_bool_true() {
        let entry: SubvolumeEntry = serde_yaml::from_str("true").unwrap();
        let config = entry.to_config();
        assert_eq!(config.writable, Some(true));
        assert!(config.is_enabled());
    }

    #[test]
    fn test_subvolume_entry_bool_false() {
        let entry: SubvolumeEntry = serde_yaml::from_str("false").unwrap();
        let config = entry.to_config();
        assert_eq!(config.enabled, Some(false));
        assert!(!config.is_enabled());
    }

    #[test]
    fn test_subvolume_entry_string_ro() {
        let entry: SubvolumeEntry = serde_yaml::from_str("ro").unwrap();
        let config = entry.to_config();
        assert_eq!(config.writable, Some(false));
        assert!(!config.is_writable());
        assert!(config.is_enabled());
    }

    #[test]
    fn test_subvolume_entry_full_form() {
        let yaml = r#"
writable: true
compression: "zstd:3"
nodatacow: true
quota: "5G"
"#;
        let entry: SubvolumeEntry = serde_yaml::from_str(yaml).unwrap();
        let config = entry.to_config();
        assert_eq!(config.writable, Some(true));
        assert_eq!(config.compression, Some("zstd:3".to_string()));
        assert_eq!(config.nodatacow, Some(true));
        assert_eq!(config.quota, Some("5G".to_string()));
        assert!(config.is_enabled());
    }

    #[test]
    fn test_subvolume_config_merge_over() {
        let base = SubvolumeConfig {
            writable: Some(true),
            compression: Some("zstd".to_string()),
            quota: Some("1G".to_string()),
            ..Default::default()
        };
        let override_config = SubvolumeConfig {
            quota: Some("5G".to_string()),
            nodatacow: Some(true),
            ..Default::default()
        };
        let merged = base.merge_over(&override_config);
        assert_eq!(merged.writable, Some(true)); // kept from base
        assert_eq!(merged.compression, Some("zstd".to_string())); // kept from base
        assert_eq!(merged.quota, Some("5G".to_string())); // overridden
        assert_eq!(merged.nodatacow, Some(true)); // new from override
    }

    #[test]
    fn test_get_ext_subvolumes_parses_map() {
        let yaml: serde_yaml::Value = serde_yaml::from_str(
            r#"
subvolumes:
  lib/docker:
    writable: true
    nodatacow: true
    quota: "10G"
  lib/myapp/cache: true
"#,
        )
        .unwrap();
        let result = get_ext_subvolumes(&yaml);
        assert_eq!(result.len(), 2);
        let docker = result.get("lib/docker").unwrap();
        assert_eq!(docker.writable, Some(true));
        assert_eq!(docker.nodatacow, Some(true));
        assert_eq!(docker.quota, Some("10G".to_string()));
        let cache = result.get("lib/myapp/cache").unwrap();
        assert_eq!(cache.writable, Some(true));
    }

    #[test]
    fn test_get_ext_subvolumes_returns_empty_when_missing() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("packages: {}").unwrap();
        let result = get_ext_subvolumes(&yaml);
        assert!(result.is_empty());
    }

    #[test]
    fn test_resolve_subvolumes_defaults_only() {
        // No extensions, no runtime var config -> just lib/avocado
        let parsed: serde_yaml::Value = serde_yaml::from_str("extensions: {}").unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str("extensions: []").unwrap();
        let ext_list: Vec<&str> = vec![];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].path, "lib/avocado");
        assert!(resolved[0].writable);
        assert!(resolved[0].compression.is_none());
        assert!(!resolved[0].nodatacow);
        assert!(resolved[0].quota.is_none());
    }

    #[test]
    fn test_resolve_subvolumes_extension_adds_subvolume() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  my-ext:
    subvolumes:
      lib/docker:
        nodatacow: true
        quota: "10G"
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str("extensions: [my-ext]").unwrap();
        let ext_list = vec!["my-ext"];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(resolved.len(), 2);
        // Sorted by path: lib/avocado, lib/docker
        assert_eq!(resolved[0].path, "lib/avocado");
        assert_eq!(resolved[1].path, "lib/docker");
        assert!(resolved[1].nodatacow);
        assert_eq!(resolved[1].quota, Some("10G".to_string()));
    }

    #[test]
    fn test_resolve_subvolumes_runtime_overrides_extension() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  my-ext:
    subvolumes:
      lib/docker:
        quota: "10G"
        nodatacow: true
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [my-ext]
var:
  subvolumes:
    lib/docker:
      quota: "20G"
"#,
        )
        .unwrap();
        let ext_list = vec!["my-ext"];
        let (resolved, _) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        let docker = resolved.iter().find(|s| s.path == "lib/docker").unwrap();
        assert_eq!(docker.quota, Some("20G".to_string()));
        assert!(docker.nodatacow); // preserved from extension
    }

    #[test]
    fn test_resolve_subvolumes_runtime_overrides_builtin() {
        let parsed: serde_yaml::Value = serde_yaml::from_str("extensions: {}").unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: []
var:
  subvolumes:
    lib/avocado:
      compression: "zstd:3"
      quota: "500M"
"#,
        )
        .unwrap();
        let ext_list: Vec<&str> = vec![];
        let (resolved, _) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        let avocado = resolved.iter().find(|s| s.path == "lib/avocado").unwrap();
        assert_eq!(avocado.compression, Some("zstd:3".to_string()));
        assert_eq!(avocado.quota, Some("500M".to_string()));
        assert!(avocado.writable);
    }

    #[test]
    fn test_resolve_subvolumes_default_compression() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  my-ext:
    subvolumes:
      lib/data:
        writable: true
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [my-ext]
var:
  compression: zstd
"#,
        )
        .unwrap();
        let ext_list = vec!["my-ext"];
        let (resolved, _) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        // Both subvolumes should inherit the default compression
        for s in &resolved {
            assert_eq!(s.compression, Some("zstd".to_string()));
        }
    }

    #[test]
    fn test_resolve_subvolumes_enabled_false_removes() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  my-ext:
    subvolumes:
      lib/cache: true
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [my-ext]
var:
  subvolumes:
    lib/cache:
      enabled: false
"#,
        )
        .unwrap();
        let ext_list = vec!["my-ext"];
        let (resolved, _) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        assert!(!resolved.iter().any(|s| s.path == "lib/cache"));
    }

    #[test]
    fn test_resolve_subvolumes_lib_avocado_can_be_disabled() {
        let parsed: serde_yaml::Value = serde_yaml::from_str("extensions: {}").unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: []
var:
  subvolumes:
    lib/avocado:
      enabled: false
"#,
        )
        .unwrap();
        let ext_list: Vec<&str> = vec![];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        // Disabling lib/avocado is allowed: the subvolume is dropped (flat /var) ...
        assert!(!resolved.iter().any(|s| s.path == "lib/avocado"));
        // ... and a warning is emitted instead of a hard error.
        assert!(warnings.iter().any(|w| w.contains("lib/avocado")));
    }

    #[test]
    fn test_resolve_subvolumes_exact_path_conflict_warns() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  ext-a:
    subvolumes:
      lib/docker:
        quota: "10G"
  ext-b:
    subvolumes:
      lib/docker:
        quota: "5G"
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value =
            serde_yaml::from_str("extensions: [ext-a, ext-b]").unwrap();
        let ext_list = vec!["ext-a", "ext-b"];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        // ext-a wins (first listed)
        let docker = resolved.iter().find(|s| s.path == "lib/docker").unwrap();
        assert_eq!(docker.quota, Some("10G".to_string()));
        // Warning emitted for conflict
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("ext-b"));
        assert!(warnings[0].contains("ext-a"));
        assert!(warnings[0].contains("lib/docker"));
    }

    #[test]
    fn test_resolve_subvolumes_exact_path_conflict_suppressed_by_runtime() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  ext-a:
    subvolumes:
      lib/docker:
        quota: "10G"
  ext-b:
    subvolumes:
      lib/docker:
        quota: "5G"
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [ext-a, ext-b]
var:
  subvolumes:
    lib/docker:
      quota: "20G"
"#,
        )
        .unwrap();
        let ext_list = vec!["ext-a", "ext-b"];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        // No warning since runtime resolves it
        assert!(warnings.is_empty());
        let docker = resolved.iter().find(|s| s.path == "lib/docker").unwrap();
        assert_eq!(docker.quota, Some("20G".to_string()));
    }

    #[test]
    fn test_resolve_subvolumes_nested_path_warns() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  ext-a:
    subvolumes:
      lib/myapp: true
  ext-b:
    subvolumes:
      lib/myapp/data:
        quota: "2G"
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value =
            serde_yaml::from_str("extensions: [ext-a, ext-b]").unwrap();
        let ext_list = vec!["ext-a", "ext-b"];
        let (_, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("nested"));
        assert!(warnings[0].contains("lib/myapp/data"));
        assert!(warnings[0].contains("lib/myapp"));
    }

    #[test]
    fn test_resolve_subvolumes_nested_suppressed_when_child_disabled() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  ext-a:
    subvolumes:
      lib/myapp: true
  ext-b:
    subvolumes:
      lib/myapp/data:
        quota: "2G"
"#,
        )
        .unwrap();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions: [ext-a, ext-b]
var:
  subvolumes:
    lib/myapp/data:
      enabled: false
"#,
        )
        .unwrap();
        let ext_list = vec!["ext-a", "ext-b"];
        let (resolved, warnings) = resolve_subvolumes(&ext_list, &parsed, &runtime).unwrap();
        // No nested warning since child is disabled (filtered before nesting check)
        assert!(warnings.is_empty());
        assert!(!resolved.iter().any(|s| s.path == "lib/myapp/data"));
    }

    #[test]
    fn var_hardware_and_recovery_are_validated_at_load() {
        let base = r#"
distro: { release: 2026, channel: edge }
default_target: qemux86-64
runtimes:
  dev:
    var:
      encrypt: true
"#;
        let with = |extra: &str| -> Result<()> {
            let yaml = format!("{base}      {extra}\n");
            let cfg: Config = serde_yaml::from_str(&yaml).unwrap();
            cfg.validate_runtime_refs()
        };
        assert!(with("hardware: auto").is_ok());
        assert!(with("hardware: caam").is_ok());
        let err = with("hardware: tpm").unwrap_err().to_string();
        assert!(err.contains("is not one of"), "{err}");
        let err = with("hardware: none").unwrap_err().to_string();
        assert!(err.contains("needs var.recovery"), "{err}");
        assert!(with("hardware: none\n      recovery: product-var-master").is_ok());

        let cfg: Config = serde_yaml::from_str(
            "distro: { release: 2026, channel: edge }\nruntimes:\n  dev:\n    var:\n      recovery: k\n",
        )
        .unwrap();
        let err = cfg.validate_runtime_refs().unwrap_err().to_string();
        assert!(err.contains("var.encrypt is not true"), "{err}");
        assert_eq!(cfg.get_runtime_var_recovery("dev").as_deref(), Some("k"));
        assert_eq!(cfg.get_runtime_var_hardware("dev"), "auto");
    }

    #[test]
    fn test_var_config_deserialization() {
        let yaml = r#"
compression: zstd
subvolumes:
  lib/avocado:
    compression: "zstd:3"
    quota: "500M"
  lib/logs:
    compression: "zlib:6"
    quota: "1G"
  lib/cache: true
"#;
        let config: VarConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.compression, Some("zstd".to_string()));
        let subvolumes = config.subvolumes.unwrap();
        assert_eq!(subvolumes.len(), 3);
        let avocado = subvolumes.get("lib/avocado").unwrap().to_config();
        assert_eq!(avocado.compression, Some("zstd:3".to_string()));
        assert_eq!(avocado.quota, Some("500M".to_string()));
    }

    #[test]
    fn test_var_encrypt_defaults_off_and_adds_nothing() {
        let config: Config = serde_yaml::from_str(
            r#"
runtimes:
  dev:
    target: jetson-orin-nx
"#,
        )
        .unwrap();
        assert!(config
            .var_encrypt_runtimes(None, "jetson-orin-nx")
            .is_empty());
        assert!(!config
            .get_initramfs_packages(None, "jetson-orin-nx")
            .contains_key("cryptsetup-var"));
        assert!(!config
            .get_rootfs_packages(None, "jetson-orin-nx")
            .unwrap()
            .contains_key("cryptsetup-var-udev"));
    }

    #[test]
    fn test_var_encrypt_opt_in_adds_cryptsetup_var_packages() {
        let config: Config = serde_yaml::from_str(
            r#"
initramfs:
  default:
    packages:
      avocado-pkg-initramfs: "*"
runtimes:
  plain:
    target: jetson-orin-nx
  secure:
    target: jetson-orin-nx
    var:
      encrypt: true
"#,
        )
        .unwrap();
        assert_eq!(
            config.var_encrypt_runtimes(None, "jetson-orin-nx"),
            vec!["secure".to_string()]
        );
        let initramfs = config.get_initramfs_packages(None, "jetson-orin-nx");
        // User-declared packages are kept, cryptsetup-var is added alongside.
        assert!(initramfs.contains_key("avocado-pkg-initramfs"));
        assert_eq!(
            initramfs.get("cryptsetup-var"),
            Some(&serde_yaml::Value::String("*".to_string()))
        );
        assert_eq!(
            config
                .get_rootfs_packages(None, "jetson-orin-nx")
                .unwrap()
                .get("cryptsetup-var-udev"),
            Some(&serde_yaml::Value::String("*".to_string()))
        );
    }

    /// Sysroots are installed per target. An opt-in on a Jetson runtime must
    /// not ask a qemu feed (which does not publish cryptsetup-var) for the
    /// packages, or the qemu sysroot install fails on an unrelated runtime.
    /// `targets: []` scopes a runtime to nothing, so every target-scoped opt-in
    /// on it silently does nothing - var_encrypt_runtimes returns empty for every
    /// target and the build guard cannot trip either, because no target in scope
    /// opted in. For var.encrypt that is a plaintext /var from config that reads
    /// as asking for an encrypted one, so it must fail at load.
    #[test]
    fn empty_targets_list_is_rejected() {
        let yaml = r#"
default_target: jetson-agx-thor
runtimes:
  dev:
    targets: []
    var:
      encrypt: true
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        let err = cfg
            .validate_runtime_refs()
            .expect_err("an empty targets list must not load");
        let msg = format!("{err:#}");
        assert!(msg.contains("runtimes.dev.targets is empty"), "{msg}");

        // Omitting the key entirely is the way to say "every target".
        let ok: Config = serde_yaml::from_str(
            r#"
default_target: jetson-agx-thor
runtimes:
  dev:
    var:
      encrypt: true
"#,
        )
        .unwrap();
        assert!(ok.validate_runtime_refs().is_ok());
        assert_eq!(
            ok.var_encrypt_runtimes(None, "jetson-agx-orin"),
            vec!["dev".to_string()]
        );
    }

    #[test]
    fn test_var_encrypt_union_is_scoped_to_the_sysroot_target() {
        let config: Config = serde_yaml::from_str(
            r#"
default_target: qemux86-64
runtimes:
  prod:
    target: jetson-orin-nx
    var:
      encrypt: true
  dev:
    target: qemux86-64
"#,
        )
        .unwrap();
        assert_eq!(
            config.var_encrypt_runtimes(None, "jetson-orin-nx"),
            vec!["prod".to_string()]
        );
        assert!(config.var_encrypt_runtimes(None, "qemux86-64").is_empty());
        assert!(!config
            .get_initramfs_packages(None, "qemux86-64")
            .contains_key("cryptsetup-var"));
        assert!(!config
            .get_rootfs_packages(None, "qemux86-64")
            .unwrap()
            .contains_key("cryptsetup-var-udev"));
        assert!(config
            .get_initramfs_packages(None, "jetson-orin-nx")
            .contains_key("cryptsetup-var"));

        // `default_target` does NOT scope the opt-in: it says what to build when
        // the user does not, and has no bearing on which targets a runtime
        // belongs to. An unscoped runtime counts for every target it is built
        // for, so a multi-target project can encrypt on all of them.
        let untargeted: Config = serde_yaml::from_str(
            r#"
default_target: jetson-orin-nx
runtimes:
  prod:
    var:
      encrypt: true
"#,
        )
        .unwrap();
        assert_eq!(
            untargeted.var_encrypt_runtimes(None, "jetson-orin-nx"),
            vec!["prod".to_string()]
        );
        assert_eq!(
            untargeted.var_encrypt_runtimes(None, "jetson-agx-thor"),
            vec!["prod".to_string()],
            "default_target must not narrow an unscoped opt-in"
        );

        // `targets:` is how a runtime that spans several targets declares them,
        // and it still excludes everything outside the list.
        let listed: Config = serde_yaml::from_str(
            r#"
default_target: jetson-agx-thor
runtimes:
  prod:
    targets: [jetson-agx-thor, jetson-agx-orin]
    var:
      encrypt: true
"#,
        )
        .unwrap();
        for t in ["jetson-agx-thor", "jetson-agx-orin"] {
            assert_eq!(
                listed.var_encrypt_runtimes(None, t),
                vec!["prod".to_string()],
                "targets: must cover every target it lists ({t})"
            );
        }
        assert!(
            listed.var_encrypt_runtimes(None, "qemux86-64").is_empty(),
            "targets: must still exclude a target outside the list"
        );
        assert!(!listed
            .get_initramfs_packages(None, "qemux86-64")
            .contains_key("cryptsetup-var"));

        // With neither `target:` nor `default_target`, the runtime is built for
        // whatever --target says, so it counts for any.
        let anytarget: Config = serde_yaml::from_str(
            r#"
runtimes:
  prod:
    var:
      encrypt: true
"#,
        )
        .unwrap();
        assert_eq!(
            anytarget.var_encrypt_runtimes(None, "qemux86-64"),
            vec!["prod".to_string()]
        );
    }

    /// `encrypt:` under a `target-<x>:` override is honored like every other
    /// `var:` key (compression, subvolumes, var_files all read the merged
    /// runtime), and both halves — package union and marker — see it, because
    /// both read `var_encrypt_runtimes` from the composed YAML.
    #[test]
    fn test_var_encrypt_under_target_override_is_honored_by_both_halves() {
        let yaml = r#"
runtimes:
  prod:
    target: jetson-orin-nx
    var:
      compression: zstd
    target-jetson-orin-nx:
      var:
        encrypt: true
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.var_encrypt_runtimes(Some(&parsed), "jetson-orin-nx"),
            vec!["prod".to_string()]
        );
        assert!(config
            .get_initramfs_packages(Some(&parsed), "jetson-orin-nx")
            .contains_key("cryptsetup-var"));
        assert!(config
            .get_rootfs_packages(Some(&parsed), "jetson-orin-nx")
            .unwrap()
            .contains_key("cryptsetup-var-udev"));

        // An override for another target does not leak in, and the typed
        // fallback (no composed YAML) cannot see overrides at all.
        assert!(config
            .var_encrypt_runtimes(Some(&parsed), "qemux86-64")
            .is_empty());
        assert!(config
            .var_encrypt_runtimes(None, "jetson-orin-nx")
            .is_empty());

        // The override can also switch it off.
        let off = r#"
runtimes:
  prod:
    target: jetson-orin-nx
    var:
      encrypt: true
    target-jetson-orin-nx:
      var:
        encrypt: false
"#;
        let config: Config = serde_yaml::from_str(off).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(off).unwrap();
        assert!(config
            .var_encrypt_runtimes(Some(&parsed), "jetson-orin-nx")
            .is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn feed_container_args_merge_the_target_section_and_expand_variables() {
        let prior = std::env::var_os("FEED_ARGS_TEST_NET");
        std::env::set_var("FEED_ARGS_TEST_NET", "host");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(
            &path,
            "default_target: qemux86-64\nsdk:\n  image: test\n  container_args:\n    - --network=${FEED_ARGS_TEST_NET}\n  other-target:\n    container_args:\n      - --net=bridge\n  qemux86-64:\n    container_args:\n      - --cap-add=NET_ADMIN\n",
        )
        .unwrap();
        let path_str = path.to_string_lossy().into_owned();
        let config = Config::load(&path).unwrap();
        let base = config.feed_container_args("unlisted-target", &path_str);
        let targeted = config.feed_container_args("qemux86-64", &path_str);
        match prior {
            Some(v) => std::env::set_var("FEED_ARGS_TEST_NET", v),
            None => std::env::remove_var("FEED_ARGS_TEST_NET"),
        }
        assert_eq!(base, vec!["--network=host".to_string()]);
        assert_eq!(targeted, vec!["--cap-add=NET_ADMIN".to_string()]);
    }

    /// The `container:` block reaches the feed's view of the arguments, so
    /// `network_mode: host` keeps a loopback feed URL as written.
    #[test]
    fn feed_container_args_include_the_container_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(
            &path,
            "default_target: qemux86-64\nsdk:\n  image: test\n  container:\n    network_mode: host\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let args = config.feed_container_args("qemux86-64", &path.to_string_lossy());
        assert_eq!(args, vec!["--network=host".to_string()]);
    }

    /// `avocado build` and `avocado install` load exclusively through
    /// `load_composed*`, which validated only the CLI requirement. An empty
    /// `targets:` therefore reached the build: the empty scope filtered the
    /// runtime out of the package union, the encrypt guard could not trip
    /// because no in-scope target had opted in, and no marker was written -
    /// a plaintext /var from config asking for encryption.
    ///
    /// Asserted through the composed path on purpose: calling
    /// `validate_runtime_refs` directly passes either way, which is exactly why
    /// this gap survived the first round of tests.
    #[test]
    fn the_composed_path_rejects_an_empty_targets_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(
            &path,
            r#"
default_target: qemux86-64
runtimes:
  dev:
    targets: []
    var:
      encrypt: true
"#,
        )
        .unwrap();

        let err = Config::load_composed(&path, Some("qemux86-64"))
            .expect_err("an empty targets: must not reach the build");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("targets is empty"),
            "expected the empty-scope refusal, got: {msg}"
        );

        // Omitting the key entirely is the documented way to mean every target,
        // and must still load.
        std::fs::write(
            &path,
            r#"
default_target: qemux86-64
runtimes:
  dev:
    var:
      encrypt: true
"#,
        )
        .unwrap();
        Config::load_composed(&path, Some("qemux86-64"))
            .expect("an unscoped runtime means every target and must load");
    }

    /// Every runtime-selection site must answer scope with the same rule.
    /// Build, install and sign each used to read only the `target` key, so a
    /// `targets:`-scoped runtime looked unscoped to all three: it was selected
    /// for targets it is not scoped to, and a stale `target:` alongside a new
    /// `targets:` meant it was never built on the targets it was scoped to.
    #[test]
    fn every_selection_site_uses_the_same_scope_rule() {
        let scoped: RuntimeConfig = serde_yaml::from_str(
            "targets: [jetson-agx-thor, jetson-agx-orin]\nvar: {encrypt: true}\n",
        )
        .unwrap();
        assert!(runtime_in_scope(&scoped, "jetson-agx-thor"));
        assert!(runtime_in_scope(&scoped, "jetson-agx-orin"));
        assert!(!runtime_in_scope(&scoped, "qemux86-64"));

        // `targets:` wins over a stale `target:` left beside it, so scoping and
        // selection cannot disagree about which targets the runtime is for.
        let stale: RuntimeConfig =
            serde_yaml::from_str("target: qemux86-64\ntargets: [jetson-agx-thor]\n").unwrap();
        assert!(runtime_in_scope(&stale, "jetson-agx-thor"));
        assert!(!runtime_in_scope(&stale, "qemux86-64"));

        // Unscoped means every target, not the default one.
        let unscoped: RuntimeConfig = serde_yaml::from_str("version: \"1.0\"\n").unwrap();
        assert!(runtime_in_scope(&unscoped, "anything"));

        // The YAML-node form must agree with the typed form everywhere.
        for (yaml, target, want) in [
            ("targets: [a, b]", "b", true),
            ("targets: [a, b]", "c", false),
            ("target: a", "a", true),
            ("target: a", "b", false),
            ("target: b\ntargets: [a]", "a", true),
            ("target: b\ntargets: [a]", "b", false),
            ("version: \"1\"", "anything", true),
        ] {
            let node: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            let typed: RuntimeConfig = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(runtime_value_in_scope(&node, target), want, "node: {yaml}");
            assert_eq!(runtime_in_scope(&typed, target), want, "typed: {yaml}");
        }
    }

    /// Migrating `target: x` to `targets: [x]` must not turn an out-of-scope
    /// build from a skip into a hard failure: selection has to drop the runtime
    /// before the encrypt guard can ever see it.
    #[test]
    fn a_targets_scoped_runtime_is_skipped_outside_its_scope_not_failed() {
        let yaml = r#"
runtimes:
  dev:
    targets: [jetson-agx-thor]
    var:
      encrypt: true
  qemu:
    target: qemux86-64
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        // Building qemu selects only the qemu runtime; `dev` is out of scope and
        // is simply not built, exactly as the old `target:` form behaved.
        assert!(config
            .var_encrypt_runtimes(Some(&parsed), "qemux86-64")
            .is_empty());
        let dev = config.runtimes.as_ref().unwrap().get("dev").unwrap();
        assert!(!runtime_in_scope(dev, "qemux86-64"));
        assert!(runtime_in_scope(dev, "jetson-agx-thor"));
    }

    /// The scope filter in `var_encrypt_runtimes` drops an out-of-scope runtime
    /// before resolving its overrides, so a `target-<x>:` opt-in for a target
    /// outside the declared scope is invisible there. The build guard reads the
    /// flag for the built target directly, which is the only way to see it.
    #[test]
    fn var_encrypt_for_target_sees_an_out_of_scope_override() {
        let yaml = r#"
runtimes:
  dev:
    targets: [jetson-agx-thor]
    target-qemux86-64:
      var:
        encrypt: true
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        // Scope-filtered view cannot see it - that is the bug being guarded.
        assert!(config
            .var_encrypt_runtimes(Some(&parsed), "qemux86-64")
            .is_empty());
        // Unfiltered view does, so the guard can refuse instead of building
        // plaintext from config that reads as an explicit qemu opt-in.
        assert!(config.var_encrypt_for_target(Some(&parsed), "dev", "qemux86-64"));
        assert!(!config.var_encrypt_for_target(Some(&parsed), "dev", "jetson-agx-thor"));
    }

    // --- kernel.version tests ---

    #[test]
    fn test_effective_kernel_spec_none_when_neither_set() {
        let yaml = r#"
runtimes:
  dev: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let spec = config.effective_kernel_spec(Some("dev")).unwrap();
        assert!(spec.is_none());
    }

    #[test]
    fn test_effective_kernel_spec_top_level_applies() {
        let yaml = r#"
kernel:
  version: "5.15.*"
runtimes:
  dev: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let spec = config.effective_kernel_spec(Some("dev")).unwrap().unwrap();
        assert!(spec.matches("5.15.185-l4t-r36.5-1033.33"));
        assert!(!spec.matches("6.6.123"));
    }

    #[test]
    fn test_effective_kernel_spec_runtime_overrides_top_level() {
        let yaml = r#"
kernel:
  version: "5.15.*"
runtimes:
  dev:
    kernel:
      package: kernel
      version: ">= 6.6"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let spec = config.effective_kernel_spec(Some("dev")).unwrap().unwrap();
        assert!(spec.matches("6.6.123"));
        assert!(!spec.matches("5.15.185"));
    }

    #[test]
    fn test_effective_kernel_spec_no_runtime_name_uses_top_level_only() {
        let yaml = r#"
kernel:
  version: "6.6.*"
runtimes:
  dev:
    kernel:
      package: kernel
      version: "5.15.*"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        // None runtime → top-level applies even though runtime has an override.
        let spec = config.effective_kernel_spec(None).unwrap().unwrap();
        assert!(spec.matches("6.6.123"));
        assert!(!spec.matches("5.15.185"));
    }

    #[test]
    fn test_runtime_kernel_is_compiled() {
        let yaml = r#"
runtimes:
  custom:
    kernel:
      compile: mykernel
      install: scripts/install.sh
  normal:
    kernel:
      package: kernel
      version: "*"
  nokernel: {}
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.runtime_kernel_is_compiled("custom"));
        assert!(!config.runtime_kernel_is_compiled("normal"));
        assert!(!config.runtime_kernel_is_compiled("nokernel"));
        assert!(!config.runtime_kernel_is_compiled("missing"));
    }

    // --- named-or-singleton schema tests for kernel/rootfs/initramfs ---

    #[test]
    fn test_kernel_singleton_form_synthesizes_default_entry() {
        let yaml = r#"
kernel:
  version: "6.6.*"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let kernels = config.kernel.as_ref().unwrap();
        assert_eq!(kernels.len(), 1);
        assert!(kernels.contains_key("default"));
        assert_eq!(
            kernels.get("default").unwrap().version.as_deref(),
            Some("6.6.*")
        );
        assert_eq!(
            config.kernel_default().unwrap().version.as_deref(),
            Some("6.6.*")
        );
    }

    #[test]
    fn test_kernel_named_map_form() {
        let yaml = r#"
kernel:
  yocto-6-6:
    version: "6.6.*"
  l4t-5-15:
    version: "5.15.*"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let kernels = config.kernel.as_ref().unwrap();
        assert_eq!(kernels.len(), 2);
        assert!(kernels.contains_key("yocto-6-6"));
        assert!(kernels.contains_key("l4t-5-15"));
        assert_eq!(
            kernels.get("yocto-6-6").unwrap().version.as_deref(),
            Some("6.6.*")
        );
        // No `default` entry — `kernel_default` returns `None` for true multi-entry map.
        assert!(config.kernel_default().is_none());
    }

    #[test]
    fn test_kernel_named_map_form_with_full_definition() {
        let yaml = r#"
kernel:
  custom:
    compile: my-kernel-src
    install: scripts/kernel-install.sh
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let kernels = config.kernel.as_ref().unwrap();
        let custom = kernels.get("custom").unwrap();
        assert_eq!(custom.compile.as_deref(), Some("my-kernel-src"));
        assert_eq!(custom.install.as_deref(), Some("scripts/kernel-install.sh"));
        // Single-entry map with non-`default` key falls back via `kernel_default`.
        assert_eq!(
            config.kernel_default().unwrap().compile.as_deref(),
            Some("my-kernel-src")
        );
    }

    #[test]
    fn test_kernel_mixed_form_errors() {
        let yaml = r#"
kernel:
  version: "6.6.*"
  l4t-5-15:
    version: "5.15.*"
"#;
        let err = serde_yaml::from_str::<Config>(yaml)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot mix singleton form")
                && err.contains("named-map form")
                && err.contains("kernel"),
            "expected mixed-form error message; got: {err}"
        );
    }

    #[test]
    fn test_rootfs_singleton_and_named_forms() {
        // Singleton form (today's grammar)
        let yaml_single = r#"
rootfs:
  packages:
    avocado-pkg-rootfs: "*"
  filesystem: erofs-lz4
"#;
        let config: Config = serde_yaml::from_str(yaml_single).unwrap();
        assert!(config.rootfs.as_ref().unwrap().contains_key("default"));
        let rfs = config.rootfs_default().unwrap();
        assert_eq!(rfs.filesystem.as_deref(), Some("erofs-lz4"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml_single).unwrap();
        let resolved = config.resolve_rootfs(&parsed, "qemux86-64", None).unwrap();
        assert_eq!(rootfs_filesystem(resolved.as_ref()), "erofs-lz4");

        // Named-map form
        let yaml_named = r#"
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
    filesystem: erofs-lz4
  minimal:
    packages: { avocado-pkg-rootfs-minimal: "*" }
    filesystem: erofs-zst
"#;
        let config: Config = serde_yaml::from_str(yaml_named).unwrap();
        let rootfs_map = config.rootfs.as_ref().unwrap();
        assert_eq!(rootfs_map.len(), 2);
        assert_eq!(
            rootfs_map.get("minimal").unwrap().filesystem.as_deref(),
            Some("erofs-zst")
        );
        // `default` entry resolves via the accessor.
        assert_eq!(
            config.rootfs_default().unwrap().filesystem.as_deref(),
            Some("erofs-lz4")
        );
    }

    #[test]
    fn test_initramfs_singleton_and_named_forms() {
        // Singleton form
        let yaml_single = r#"
initramfs:
  packages: { avocado-pkg-initramfs: "*" }
  filesystem: cpio.zst
"#;
        let config: Config = serde_yaml::from_str(yaml_single).unwrap();
        assert!(config.initramfs.as_ref().unwrap().contains_key("default"));
        assert_eq!(config.get_initramfs_filesystem(), "cpio.zst");

        // Named-map form
        let yaml_named = r#"
initramfs:
  default:
    packages: { avocado-pkg-initramfs: "*" }
"#;
        let config: Config = serde_yaml::from_str(yaml_named).unwrap();
        assert!(config.initramfs.as_ref().unwrap().contains_key("default"));
    }

    #[test]
    fn test_rootfs_mixed_form_errors() {
        let yaml = r#"
rootfs:
  filesystem: erofs-lz4
  minimal:
    packages: { x: "*" }
"#;
        let err = serde_yaml::from_str::<Config>(yaml)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot mix") && err.contains("rootfs"),
            "got: {err}"
        );
    }

    #[test]
    fn test_rootfs_target_override_keys_do_not_trip_mixed_form() {
        // Per-target override sub-keys inside a singleton rootfs must not trip
        // the mix-of-forms guard; they are stripped from the typed struct
        // (the image command resolves them on the raw composed value for the tag).
        let yaml = r#"
rootfs:
  image:
    type: kab
    args: '-b -t kos.layer.rootfs --tag base'
  target-qemux86-64:
    image:
      args: '-b -t kos.layer.rootfs --tag qemu-x64'
  target-qemuarm64:
    image:
      args: '-b -t kos.layer.rootfs --tag qemu-arm64'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let rootfs = config.rootfs.as_ref().unwrap();
        // Only the synthesized `default` singleton entry; override keys are
        // neither singleton fields nor named-map entries in the typed struct.
        assert!(rootfs.contains_key("default"));
        assert_eq!(rootfs.len(), 1);
    }

    #[test]
    fn test_initramfs_target_override_keys_do_not_trip_mixed_form() {
        // Same as the rootfs case, but for the `initramfs:` section.
        let yaml = r#"
initramfs:
  image:
    type: kab
    args: '-b -t kos.layer.initramfs --tag base'
  target-qemux86-64:
    image:
      args: '-b -t kos.layer.initramfs --tag qemu-x64'
  target-qemuarm64:
    image:
      args: '-b -t kos.layer.initramfs --tag qemu-arm64'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let initramfs = config.initramfs.as_ref().unwrap();
        assert!(initramfs.contains_key("default"));
        assert_eq!(initramfs.len(), 1);
    }

    #[test]
    fn test_kernel_target_override_keys_do_not_trip_mixed_form() {
        // The `kernel:` section honors both `target-<name>:` and `kernel-<spec>:`
        // override sub-keys; neither must trip the mix-of-forms guard.
        let yaml = r#"
kernel:
  image:
    type: kab
    args: '-b -t kos.layer.kernel --tag base'
  target-qemux86-64:
    image:
      args: '-b -t kos.layer.kernel --tag qemu-x64'
  kernel-6.6:
    image:
      args: '-b -t kos.layer.kernel --tag kernel-6-6'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let kernel = config.kernel.as_ref().unwrap();
        assert!(kernel.contains_key("default"));
        assert_eq!(kernel.len(), 1);
    }

    #[test]
    fn test_named_map_entries_with_reserved_prefixes_are_not_stripped() {
        // Reserved-prefix stripping only applies inside singleton form. A
        // named-map section whose *entry names* start with `kernel-`/`target-`
        // (e.g. a `kernel:` map referenced elsewhere by name) must round-trip as
        // named entries, not be mistaken for overrides and dropped/rejected.
        let yaml = r#"
kernel:
  kernel-lts:
    version: '6.6'
  kernel-mainline:
    version: '6.12'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let kernel = config.kernel.as_ref().unwrap();
        assert_eq!(kernel.len(), 2);
        assert!(kernel.contains_key("kernel-lts"));
        assert!(kernel.contains_key("kernel-mainline"));
    }

    /// Beside named rootfs entries, `target-*` / `kernel-*` keys are override
    /// blocks to the typed config as to the resolver: never entries, never a
    /// runtime's `rootfs:` ref.
    #[test]
    fn regression_rootfs_override_keys_are_not_entries() {
        let yaml = "rootfs:\n  custom: {filesystem: erofs-zst}\n  target-qemux86-64: {packages: {extra: '*'}}\n  kernel-6.6: {packages: {k: '*'}}\nruntimes:\n  dev:\n    rootfs: target-qemux86-64\n";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let entries: Vec<&String> = config.rootfs.as_ref().unwrap().keys().collect();
        assert_eq!(entries, vec!["custom"]);
        let err = config.validate_runtime_refs().unwrap_err().to_string();
        assert!(err.contains("per-target override block"), "{err}");
        assert!(err.contains("Available: custom"), "{err}");
    }

    #[test]
    fn rootfs_kernel_overrides_are_reported() {
        let raw: serde_yaml::Value = serde_yaml::from_str(
            "default: {kernel-6.6: {}, target-x: {}}\nother: {kernel-6.1: {}}\nkernel-6.6: {}\n",
        )
        .unwrap();
        assert_eq!(
            rootfs_kernel_override_paths(&raw, Some("default")),
            vec!["rootfs.kernel-6.6", "rootfs.default.kernel-6.6"]
        );
        let flat: serde_yaml::Value = serde_yaml::from_str("packages: {}\ntarget-x: {}\n").unwrap();
        assert!(rootfs_kernel_override_paths(&flat, Some("default")).is_empty());
    }

    /// The selected entry, its overrides, and the inline runtime block's
    /// permissions all come from `resolve_rootfs`.
    #[test]
    fn resolve_rootfs_selects_per_runtime() {
        let yaml = "rootfs:\n  default:\n    filesystem: erofs-lz4\n    post_install: a.sh\n  minimal:\n    filesystem: erofs-zst\n    target-qemux86-64: {post_install: m.sh}\n  target-qemux86-64: {post_install: beside.sh, packages: {extra: '*'}}\nruntimes:\n  dev: {rootfs: minimal}\n  inline:\n    rootfs: {permissions: ops}\n  plain: {}\n";
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let config: Config = serde_yaml::from_value(parsed.clone()).unwrap();
        let resolve = |rt: Option<&str>, target: &str| {
            config.resolve_rootfs(&parsed, target, rt).unwrap().unwrap()
        };
        let dev = resolve(Some("dev"), "qemux86-64");
        assert_eq!(get_post_install(Some(&dev.node)).as_deref(), Some("m.sh"));
        assert_eq!(rootfs_filesystem(Some(&dev)), "erofs-zst");
        assert!(dev.config.packages.unwrap().contains_key("extra"));
        let arm = resolve(Some("dev"), "qemuarm64");
        assert_eq!(get_post_install(Some(&arm.node)), None);
        for rt in [None, Some("plain"), Some("inline")] {
            let r = resolve(rt, "qemux86-64");
            assert_eq!(
                get_post_install(Some(&r.node)).as_deref(),
                Some("beside.sh")
            );
        }
        assert!(matches!(
            resolve(Some("inline"), "qemux86-64").config.permissions,
            Some(PermissionsRef::Named(ref p)) if p == "ops"
        ));
        assert!(resolve(None, "qemux86-64").config.permissions.is_none());
    }

    /// `dependencies` is folded into `packages` only when the section spells
    /// it both ways; a consistent flat section is hashed as written.
    #[test]
    fn resolve_rootfs_keeps_a_consistent_alias_as_written() {
        let parsed: serde_yaml::Value =
            serde_yaml::from_str("rootfs:\n  dependencies: {base: '*'}\n").unwrap();
        let config: Config = serde_yaml::from_value(parsed.clone()).unwrap();
        let r = config.resolve_rootfs(&parsed, "x", None).unwrap().unwrap();
        assert_eq!(r.node, parsed["rootfs"]);
        assert!(r.config.packages.unwrap().contains_key("base"));
    }

    #[test]
    fn test_per_target_only_section_parses() {
        // A rootfs section with only `target-<name>:` sub-keys is one block
        // with no base fields: the override keys are never entries.
        let yaml = r#"
rootfs:
  target-qemux86-64:
    image:
      args: '-b -t kos.layer.rootfs --tag qemu-x64'
  target-qemuarm64:
    image:
      args: '-b -t kos.layer.rootfs --tag qemu-arm64'
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let rootfs = config.rootfs.as_ref().unwrap();
        assert_eq!(rootfs.len(), 1);
        assert!(rootfs.contains_key("default"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let node = config
            .resolve_rootfs(&parsed, "qemuarm64", None)
            .unwrap()
            .unwrap()
            .node;
        assert_eq!(
            get_ext_image_args(&node).as_deref(),
            Some("-b -t kos.layer.rootfs --tag qemu-arm64")
        );
    }

    #[test]
    fn test_rootfs_singleton_with_overlay_only() {
        // `overlay` alone must be recognized as a singleton field, not a named entry.
        let yaml = r#"
rootfs:
  overlay: "overlays/dev"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.rootfs.as_ref().unwrap().contains_key("default"));
        let rfs = config.rootfs_default().unwrap();
        assert_eq!(
            rfs.overlay.as_ref().and_then(|v| v.as_str()),
            Some("overlays/dev")
        );
    }

    #[test]
    fn test_rootfs_singleton_with_overlay_and_packages() {
        // Mixing `overlay` with other singleton fields must not trigger the
        // "cannot mix singleton form and named-map form" error.
        let yaml = r#"
rootfs:
  packages:
    avocado-pkg-rootfs: "*"
  filesystem: erofs-lz4
  overlay:
    dir: "overlays/dev"
    mode: opaque
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let rfs = config.rootfs_default().unwrap();
        assert_eq!(rfs.filesystem.as_deref(), Some("erofs-lz4"));
        let overlay = rfs.overlay.as_ref().unwrap();
        assert_eq!(
            overlay.get("dir").and_then(|v| v.as_str()),
            Some("overlays/dev")
        );
        assert_eq!(overlay.get("mode").and_then(|v| v.as_str()), Some("opaque"));
    }

    #[test]
    fn test_initramfs_singleton_with_overlay_only() {
        let yaml = r#"
initramfs:
  overlay: "overlays/initramfs"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.initramfs.as_ref().unwrap().contains_key("default"));
        let ifs = config.initramfs_default().unwrap();
        assert_eq!(
            ifs.overlay.as_ref().and_then(|v| v.as_str()),
            Some("overlays/initramfs")
        );
    }

    #[test]
    fn test_initramfs_singleton_with_overlay_and_packages() {
        let yaml = r#"
initramfs:
  packages: { avocado-pkg-initramfs: "*" }
  filesystem: cpio.zst
  overlay: "overlays/initramfs"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let ifs = config.initramfs_default().unwrap();
        assert_eq!(ifs.filesystem.as_deref(), Some("cpio.zst"));
        assert_eq!(
            ifs.overlay.as_ref().and_then(|v| v.as_str()),
            Some("overlays/initramfs")
        );
    }

    #[test]
    fn test_kernel_absent_yields_none() {
        let yaml = "runtimes: {}\n";
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.kernel.is_none());
        assert!(config.kernel_default().is_none());
    }

    // --- runtime-level kernel/rootfs/initramfs reference enum tests ---

    #[test]
    fn test_runtime_kernel_named_ref_resolves_to_top_level_entry() {
        let yaml = r#"
kernel:
  yocto-6-6:
    package: kernel-image
    version: "6.6.*"
runtimes:
  prod:
    kernel: yocto-6-6
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        // Resolve to the named entry's full KernelConfig.
        let resolved = config.resolve_runtime_kernel("prod").unwrap();
        assert_eq!(resolved.package.as_deref(), Some("kernel-image"));
        assert_eq!(resolved.version.as_deref(), Some("6.6.*"));
        // effective_kernel_spec follows the ref.
        let spec = config.effective_kernel_spec(Some("prod")).unwrap().unwrap();
        assert!(spec.matches("6.6.123"));
    }

    #[test]
    fn test_runtime_kernel_inline_override_still_works() {
        // Today's inline grammar continues to parse as KernelRef::Inline.
        let yaml = r#"
runtimes:
  dev:
    kernel:
      package: kernel-image
      version: "5.15.*"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let resolved = config.resolve_runtime_kernel("dev").unwrap();
        assert_eq!(resolved.version.as_deref(), Some("5.15.*"));
    }

    #[test]
    fn test_runtime_named_ref_to_missing_entry_returns_none() {
        // Phase 0e adds load-time validation. For now, unresolved refs read as None.
        let yaml = r#"
kernel:
  yocto-6-6:
    package: kernel-image
    version: "6.6.*"
runtimes:
  prod:
    kernel: nonexistent
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.resolve_runtime_kernel("prod").is_none());
    }

    #[test]
    fn test_runtime_rootfs_and_initramfs_named_refs() {
        let yaml = r#"
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
    filesystem: erofs-lz4
  minimal:
    packages: { avocado-pkg-rootfs-minimal: "*" }
    filesystem: erofs-zst
initramfs:
  default:
    packages: { avocado-pkg-initramfs: "*" }
runtimes:
  prod:
    rootfs: default
    initramfs: default
  dev:
    rootfs: minimal
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let prod_rfs = config.resolve_runtime_rootfs("prod").unwrap();
        assert_eq!(prod_rfs.filesystem.as_deref(), Some("erofs-lz4"));
        let dev_rfs = config.resolve_runtime_rootfs("dev").unwrap();
        assert_eq!(dev_rfs.filesystem.as_deref(), Some("erofs-zst"));
        let prod_initramfs = config.resolve_runtime_initramfs("prod").unwrap();
        assert!(prod_initramfs.packages.is_some());
        // Runtime without an initramfs ref returns None.
        assert!(config.resolve_runtime_initramfs("dev").is_none());
    }

    #[test]
    fn test_runtime_kernel_inline_with_compile_resolves() {
        // SDK-compiled kernel via inline override still resolves correctly.
        let yaml = r#"
runtimes:
  custom:
    kernel:
      compile: my-kernel-src
      install: scripts/kernel-install.sh
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.runtime_kernel_is_compiled("custom"));
        let resolved = config.resolve_runtime_kernel("custom").unwrap();
        assert_eq!(resolved.compile.as_deref(), Some("my-kernel-src"));
    }

    #[test]
    fn test_runtime_kernel_compile_via_named_ref() {
        // SDK-compiled kernel via named top-level entry — the runtime references
        // by name and inherits compile/install.
        let yaml = r#"
kernel:
  custom-tegra:
    compile: my-kernel-src
    install: scripts/kernel-install.sh
runtimes:
  dev:
    kernel: custom-tegra
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(config.runtime_kernel_is_compiled("dev"));
        let resolved = config.resolve_runtime_kernel("dev").unwrap();
        assert_eq!(resolved.compile.as_deref(), Some("my-kernel-src"));
    }

    #[test]
    fn test_get_kernel_config_from_runtime_named_ref() {
        // String ref in merged runtime YAML resolves against passed-in kernels map.
        let yaml: serde_yaml::Value = serde_yaml::from_str("kernel: yocto-6-6\n").unwrap();
        let mut kernels = HashMap::new();
        kernels.insert(
            "yocto-6-6".to_string(),
            KernelConfig {
                package: Some("kernel-image".to_string()),
                version: Some("6.6.*".to_string()),
                compile: None,
                install: None,
                image: None,
                cmdline: None,
                cmdline_extra: None,
            },
        );
        let kc = Config::get_kernel_config_from_runtime(&yaml, Some(&kernels))
            .unwrap()
            .unwrap();
        assert_eq!(kc.package.as_deref(), Some("kernel-image"));
        assert_eq!(kc.version.as_deref(), Some("6.6.*"));
    }

    #[test]
    fn test_get_kernel_config_from_runtime_named_ref_unresolved_errors() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("kernel: nonexistent\n").unwrap();
        let kernels: HashMap<String, KernelConfig> = HashMap::new();
        let err = Config::get_kernel_config_from_runtime(&yaml, Some(&kernels))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("nonexistent") && err.contains("not defined"),
            "got: {err}"
        );
    }

    // --- validate_runtime_refs (Phase 0d) ---

    #[test]
    fn test_validate_runtime_refs_passes_for_resolved_named_refs() {
        let yaml = r#"
kernel:
  yocto-6-6:
    package: kernel-image
    version: "6.6.*"
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
initramfs:
  default:
    packages: { avocado-pkg-initramfs: "*" }
runtimes:
  prod:
    kernel: yocto-6-6
    rootfs: default
    initramfs: default
"#;
        Config::load_from_yaml_str(yaml).expect("validation should pass");
    }

    #[test]
    fn test_validate_runtime_refs_passes_for_inline_overrides() {
        // Inline overrides aren't validated — only Named refs.
        let yaml = r#"
runtimes:
  dev:
    kernel:
      package: kernel-image
      version: "5.15.*"
"#;
        Config::load_from_yaml_str(yaml).expect("inline override must pass validation");
    }

    #[test]
    fn test_validate_runtime_refs_rejects_unresolved_kernel_ref() {
        let yaml = r#"
kernel:
  yocto-6-6:
    package: kernel-image
    version: "6.6.*"
runtimes:
  prod:
    kernel: yocoto-6-6
"#;
        let err = Config::load_from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("'prod'")
                && err.contains("kernel")
                && err.contains("'yocoto-6-6'")
                && err.contains("Available: yocto-6-6"),
            "expected detailed unresolved-ref error; got: {err}"
        );
    }

    #[test]
    fn test_validate_runtime_refs_rejects_named_ref_with_no_top_level_map() {
        let yaml = r#"
runtimes:
  prod:
    rootfs: default
"#;
        let err = Config::load_from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("'prod'")
                && err.contains("rootfs")
                && err.contains("'default'")
                && err.contains("no top-level"),
            "got: {err}"
        );
    }

    // --- Implicit default-runtime synthesis tests (Phase 1d) ---

    #[test]
    #[serial_test::serial] // resolve_runtime reads AVOCADO_RUNTIME, which other tests set
    fn test_synthesize_implicit_default_runtime_when_zero_runtimes_and_singletons_present() {
        let yaml = r#"
default_target: qemux86-64
kernel:
  version: "6.6.*"
rootfs:
  packages: { avocado-pkg-rootfs: "*" }
initramfs:
  packages: { avocado-pkg-initramfs: "*" }
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let runtimes = config
            .runtimes
            .as_ref()
            .expect("default runtime synthesized");
        let default = runtimes.get("default").expect("default runtime present");
        assert_eq!(default.target.as_deref(), Some("qemux86-64"));
        assert!(matches!(
            default.kernel.as_ref().unwrap(),
            KernelRef::Named(name) if name == "default"
        ));
        assert!(matches!(
            default.rootfs.as_ref().unwrap(),
            ImageRef::Named(name) if name == "default"
        ));
        assert!(matches!(
            default.initramfs.as_ref().unwrap(),
            ImageRef::Named(name) if name == "default"
        ));
        // Resolver auto-resolves to the synthesized default.
        let resolved = crate::utils::runtime::resolve_runtime(None, &config);
        assert_eq!(resolved.as_deref(), Some("default"));
    }

    #[test]
    fn test_no_synthesis_when_runtimes_block_present() {
        let yaml = r#"
default_target: qemux86-64
kernel:
  version: "6.6.*"
runtimes:
  prod:
    target: qemux86-64
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let runtimes = config.runtimes.as_ref().unwrap();
        assert_eq!(runtimes.len(), 1);
        assert!(runtimes.contains_key("prod"));
        assert!(!runtimes.contains_key("default"));
    }

    #[test]
    fn test_no_synthesis_when_no_default_target() {
        let yaml = r#"
kernel:
  version: "6.6.*"
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        // Without default_target, we can't synthesize a target field — skip.
        assert!(config.runtimes.is_none());
    }

    #[test]
    fn test_no_synthesis_when_no_top_level_singletons() {
        let yaml = r#"
default_target: qemux86-64
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        // No top-level config to reference — synthesis is pointless.
        assert!(config.runtimes.is_none());
    }

    // --- permissions: top-level + per-image ref tests ---

    #[test]
    fn test_permissions_singleton_form_synthesizes_default() {
        let yaml = r#"
permissions:
  users:
    root:
      password: ""
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let perms = config.permissions.as_ref().expect("permissions parsed");
        assert_eq!(perms.len(), 1);
        assert!(perms.contains_key("default"));
        let entry = perms.get("default").unwrap();
        let users = entry.users.as_ref().expect("users present");
        assert!(users.contains_key("root"));
    }

    #[test]
    fn test_permissions_named_map_form_with_multiple_entries() {
        let yaml = r#"
permissions:
  main:
    users:
      root:
        password: ""
  service:
    users:
      avocado:
        uid: 1000
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let perms = config.permissions.as_ref().unwrap();
        assert_eq!(perms.len(), 2);
        assert!(perms.contains_key("main"));
        assert!(perms.contains_key("service"));
    }

    #[test]
    fn test_image_permissions_named_ref_resolves() {
        let yaml = r#"
permissions:
  main:
    users:
      root:
        password: ""
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
    permissions: main
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let rootfs = config.rootfs_default().expect("rootfs default present");
        let resolved = config
            .resolve_image_permissions(rootfs)
            .expect("permissions resolved");
        assert!(resolved.users.as_ref().unwrap().contains_key("root"));
    }

    #[test]
    fn test_image_permissions_inline_form() {
        let yaml = r#"
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
    permissions:
      users:
        root:
          password: ""
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let rootfs = config.rootfs_default().expect("rootfs default present");
        let resolved = config
            .resolve_image_permissions(rootfs)
            .expect("inline permissions resolved");
        assert!(resolved.users.as_ref().unwrap().contains_key("root"));
    }

    /// Regression: when a runtime has no explicit `rootfs:` / `initramfs:`
    /// ref, runtime build must still pick up the top-level default entry's
    /// `permissions:`. Previously `resolve_runtime_rootfs` returned None
    /// here, the permissions section came out empty, and root login was
    /// silently broken on the resulting image.
    #[test]
    fn test_rootfs_default_fallback_carries_permissions() {
        let yaml = r#"
default_target: qemuarm64
permissions:
  dev:
    users:
      root:
        password: ""
rootfs:
  permissions: dev
initramfs:
  permissions: dev
runtimes:
  dev:
    target: aarch64-unknown-linux-gnu
    packages: { avocado-runtime: "*" }
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        // Runtime has no explicit rootfs/initramfs ref — must fall back
        // to the top-level default entry to pick up permissions.
        assert!(config.resolve_runtime_rootfs("dev").is_none());
        assert!(config.resolve_runtime_initramfs("dev").is_none());
        let default_rootfs = config
            .rootfs_default()
            .expect("rootfs default present from singleton form");
        let perms = config
            .resolve_image_permissions(default_rootfs)
            .expect("permissions resolve via default rootfs");
        assert!(perms.users.as_ref().unwrap().contains_key("root"));
        let default_initramfs = config
            .initramfs_default()
            .expect("initramfs default present from singleton form");
        let perms = config
            .resolve_image_permissions(default_initramfs)
            .expect("permissions resolve via default initramfs");
        assert!(perms.users.as_ref().unwrap().contains_key("root"));
    }

    #[test]
    fn test_validate_runtime_refs_rejects_unresolved_rootfs_permissions() {
        let yaml = r#"
permissions:
  main:
    users:
      root:
        password: ""
rootfs:
  base:
    packages: { avocado-pkg-rootfs: "*" }
    permissions: nope
runtimes:
  prod:
    rootfs: base
"#;
        let err = Config::load_from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("rootfs 'base'")
                && err.contains("'nope'")
                && err.contains("Available: main"),
            "expected unresolved-permissions-ref error mentioning the rootfs entry; got: {err}"
        );
    }

    #[test]
    fn test_validate_runtime_refs_rejects_unresolved_initramfs_permissions() {
        let yaml = r#"
initramfs:
  base:
    packages: { avocado-pkg-initramfs: "*" }
    permissions: ghost
runtimes:
  prod:
    initramfs: base
"#;
        let err = Config::load_from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("initramfs 'base'")
                && err.contains("'ghost'")
                && err.contains("no top-level"),
            "got: {err}"
        );
    }

    #[test]
    fn var_hardware_follows_a_target_override() {
        // var.encrypt beside it is read through the resolved value, so reading
        // var.hardware off the base document dropped a per-target `caam` and
        // built an initramfs on `auto` - losing the fail-closed policy the
        // override asked for.
        let yaml = r#"
default_target: qemux86-64

runtimes:
  dev:
    var:
      encrypt: true
      hardware: auto
    target-imx8mp-evk:
      var:
        hardware: caam
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.get_runtime_var_hardware_for_target(Some(&parsed), "dev", "imx8mp-evk"),
            "caam",
            "the target override must win"
        );
        assert_eq!(
            config.get_runtime_var_hardware_for_target(Some(&parsed), "dev", "qemux86-64"),
            "auto",
            "other targets keep the base value"
        );
        // No parsed document (callers that only hold the typed config) still
        // gets the base value rather than nothing.
        assert_eq!(
            config.get_runtime_var_hardware_for_target(None, "dev", "imx8mp-evk"),
            "auto"
        );
    }

    #[test]
    fn test_image_permissions_absent_is_none() {
        let yaml = r#"
rootfs:
  default:
    packages: { avocado-pkg-rootfs: "*" }
"#;
        let config = Config::load_from_yaml_str(yaml).unwrap();
        let rootfs = config.rootfs_default().unwrap();
        assert!(rootfs.permissions.is_none());
        assert!(config.resolve_image_permissions(rootfs).is_none());
    }

    #[test]
    fn test_validate_runtime_refs_rejects_unresolved_initramfs_ref() {
        let yaml = r#"
initramfs:
  base:
    packages: { avocado-pkg-initramfs: "*" }
runtimes:
  prod:
    initramfs: nonexistent
"#;
        let err = Config::load_from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("initramfs")
                && err.contains("nonexistent")
                && err.contains("Available: base"),
            "got: {err}"
        );
    }

    /// `rootfs: { source: { type: path, path: <dir> } }` pulls the
    /// fragment's `rootfs:` section in over the source declaration.
    /// After load_composed the typed Config sees the fragment content
    /// directly — same shape as if it had been declared inline.
    #[test]
    fn test_image_section_path_source_loads_fragment() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        let main_yaml = r#"
default_target: raspberrypi4

sdk:
  image: test-image

runtimes:
  kos-bootloader:
    type: kos

rootfs:
  source:
    type: path
    path: os-kabs/avocado-os-rootfs
"#;
        let main_path = root.join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        let fragment_dir = root.join("os-kabs").join("avocado-os-rootfs");
        std::fs::create_dir_all(&fragment_dir).unwrap();
        let fragment_yaml = r#"
rootfs:
  filesystem: erofs-lz4
  packages:
    avocado-pkg-rootfs: '*'
    packagegroup-kos-rootfs: '*'
  image:
    type: kab
    args: '-b -t kos.layer.basefs -v 2024.1.0 --tag raspberrypi4'
"#;
        std::fs::write(fragment_dir.join("avocado.yaml"), fragment_yaml).unwrap();

        let composed = Config::load_composed(&main_path, Some("raspberrypi4")).unwrap();
        let pkgs = composed
            .config
            .get_rootfs_packages(Some(&composed.merged_value), "raspberrypi4")
            .unwrap();
        assert!(
            pkgs.contains_key("avocado-pkg-rootfs"),
            "fragment's rootfs.packages must merge in"
        );
        assert!(
            pkgs.contains_key("packagegroup-kos-rootfs"),
            "fragment's rootfs.packages must merge in"
        );
        let resolved = composed
            .config
            .resolve_rootfs(&composed.merged_value, "raspberrypi4", None)
            .unwrap();
        assert_eq!(
            rootfs_filesystem(resolved.as_ref()),
            "erofs-lz4",
            "fragment's filesystem must merge in"
        );
    }

    #[test]
    fn test_image_section_path_source_resolves_relative_to_src_dir() {
        // Main config in a subdir (runtimes/<board>/) with `src_dir: ../..`
        // pointing at the repo root, where os-kabs/ lives. The rootfs
        // source.path must resolve against src_dir (root), NOT the config dir
        // — matching how extension `source: { type: path }` paths resolve.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        let board_dir = root.join("runtimes").join("flex");
        std::fs::create_dir_all(&board_dir).unwrap();
        let main_yaml = r#"
src_dir: ../..
default_target: raspberrypi4

sdk:
  image: test-image

runtimes:
  kos-bootloader-flex:
    type: kos

rootfs:
  source:
    type: path
    path: os-kabs/avocado-os-rootfs
"#;
        let main_path = board_dir.join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        // Fragment at the repo root (== src_dir), NOT under the board dir.
        let fragment_dir = root.join("os-kabs").join("avocado-os-rootfs");
        std::fs::create_dir_all(&fragment_dir).unwrap();
        let fragment_yaml = r#"
rootfs:
  filesystem: erofs-lz4
  packages:
    avocado-pkg-rootfs: '*'
  image:
    type: kab
    args: '-b -t kos.layer.basefs -v 2024.1.0 --tag raspberrypi4'
"#;
        std::fs::write(fragment_dir.join("avocado.yaml"), fragment_yaml).unwrap();

        let composed = Config::load_composed(&main_path, Some("raspberrypi4")).unwrap();
        assert!(
            composed
                .config
                .get_rootfs_packages(Some(&composed.merged_value), "raspberrypi4")
                .unwrap()
                .contains_key("avocado-pkg-rootfs"),
            "rootfs source.path must resolve relative to src_dir (repo root), not the config dir"
        );
        let resolved = composed
            .config
            .resolve_rootfs(&composed.merged_value, "raspberrypi4", None)
            .unwrap();
        assert_eq!(rootfs_filesystem(resolved.as_ref()), "erofs-lz4");
    }

    #[test]
    fn test_image_section_path_source_missing_dir_errors() {
        let tmp = tempfile::TempDir::new().unwrap();
        let main_yaml = r#"
default_target: raspberrypi4
sdk:
  image: test-image

rootfs:
  source:
    type: path
    path: os-kabs/does-not-exist
"#;
        let main_path = tmp.path().join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        let err = Config::load_composed(&main_path, Some("raspberrypi4"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does-not-exist") && err.contains("avocado.yaml"),
            "got: {err}"
        );
    }

    #[test]
    fn test_image_section_path_source_fragment_missing_section_errors() {
        // Fragment exists but has no top-level `rootfs:` block.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let fragment_dir = root.join("os-kabs").join("empty");
        std::fs::create_dir_all(&fragment_dir).unwrap();
        std::fs::write(
            fragment_dir.join("avocado.yaml"),
            "# fragment without a rootfs: block\n",
        )
        .unwrap();

        let main_yaml = r#"
default_target: raspberrypi4
sdk:
  image: test-image

rootfs:
  source:
    type: path
    path: os-kabs/empty
"#;
        let main_path = root.join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        let err = Config::load_composed(&main_path, Some("raspberrypi4"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no top-level 'rootfs:' block"), "got: {err}");
    }

    #[test]
    fn test_image_section_path_source_chained_errors() {
        // Fragment ITSELF declares source:{type:path} — chained sources
        // are explicitly rejected to keep the resolver predictable.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let fragment_dir = root.join("os-kabs").join("chained");
        std::fs::create_dir_all(&fragment_dir).unwrap();
        std::fs::write(
            fragment_dir.join("avocado.yaml"),
            r#"
rootfs:
  source:
    type: path
    path: somewhere/else
"#,
        )
        .unwrap();

        let main_yaml = r#"
default_target: raspberrypi4
sdk:
  image: test-image

rootfs:
  source:
    type: path
    path: os-kabs/chained
"#;
        let main_path = root.join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        let err = Config::load_composed(&main_path, Some("raspberrypi4"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("chained path sources are not supported"),
            "got: {err}"
        );
    }

    #[test]
    fn test_image_section_path_source_works_for_initramfs_and_kernel() {
        // Same mechanism applies symmetrically to initramfs and kernel.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        let initramfs_dir = root.join("os-kabs").join("initramfs");
        std::fs::create_dir_all(&initramfs_dir).unwrap();
        std::fs::write(
            initramfs_dir.join("avocado.yaml"),
            r#"
initramfs:
  filesystem: cpio.zst
  packages:
    avocado-pkg-initramfs: '*'
"#,
        )
        .unwrap();

        let kernel_dir = root.join("os-kabs").join("kernel");
        std::fs::create_dir_all(&kernel_dir).unwrap();
        std::fs::write(
            kernel_dir.join("avocado.yaml"),
            r#"
kernel:
  image:
    type: kab
    args: '-b -t kos.layer.kernel -v 2024.1.0 --tag raspberrypi4'
"#,
        )
        .unwrap();

        let main_yaml = r#"
default_target: raspberrypi4
sdk:
  image: test-image

initramfs:
  source: { type: path, path: os-kabs/initramfs }
kernel:
  source: { type: path, path: os-kabs/kernel }
"#;
        let main_path = root.join("avocado.yaml");
        std::fs::write(&main_path, main_yaml).unwrap();

        let composed = Config::load_composed(&main_path, Some("raspberrypi4")).unwrap();
        assert!(
            composed
                .config
                .get_initramfs_packages(Some(&composed.merged_value), "raspberrypi4")
                .contains_key("avocado-pkg-initramfs"),
            "initramfs fragment must merge"
        );
        assert_eq!(
            composed.config.get_initramfs_filesystem(),
            "cpio.zst",
            "initramfs filesystem from fragment"
        );
        // Kernel fragment merge is harder to assert via typed API
        // because KernelConfig doesn't surface `image:`. Re-load the
        // raw YAML and check it landed.
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&main_path).unwrap()).unwrap();
        // Sanity: main config still has `source:`. The composed view
        // is what's been merged.
        assert!(parsed.get("kernel").and_then(|v| v.get("source")).is_some());
    }

    #[test]
    fn test_discover_remote_extensions_interpolates_source_block() {
        // Regression: templates inside `source` (url, ref, sparse_checkout)
        // were previously left literal because `discover_remote_extensions`
        // only interpolated the extension name.
        let yaml = r#"
default_target: imx8mp-evk
distro:
  channel: apollo-edge
extensions:
  avocado-bsp-{{ avocado.target }}:
    source:
      type: git
      url: https://example.com/{{ avocado.distro.channel }}/avocado-os
      ref: "branch-{{ avocado.target }}"
      sparse_checkout:
        - bsp/{{ avocado.target }}
        - shared/{{ avocado.distro.channel }}
"#;

        let mut temp_file = NamedTempFile::new().unwrap();
        write!(temp_file, "{yaml}").unwrap();
        let path = temp_file.path().to_str().unwrap();

        let remote = Config::discover_remote_extensions(path, Some("imx8mp-evk")).unwrap();
        assert_eq!(remote.len(), 1);
        let (name, source) = &remote[0];
        assert_eq!(name, "avocado-bsp-imx8mp-evk");
        match source {
            ExtensionSource::Git {
                url,
                git_ref,
                sparse_checkout,
                ..
            } => {
                assert_eq!(url, "https://example.com/apollo-edge/avocado-os");
                assert_eq!(git_ref.as_deref(), Some("branch-imx8mp-evk"));
                assert_eq!(
                    sparse_checkout.as_deref(),
                    Some(
                        &[
                            "bsp/imx8mp-evk".to_string(),
                            "shared/apollo-edge".to_string()
                        ][..]
                    )
                );
            }
            other => panic!("expected Git source, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod kernel_cmdline_tests {
    use super::*;

    fn cfg(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("config parses")
    }

    /// A `kernel:` block that only amends the command line is valid. Requiring
    /// `package`/`compile` here would force every project that wants one extra
    /// kernel argument to also restate where its kernel comes from.
    #[test]
    fn cmdline_only_block_is_valid() {
        let k = KernelConfig {
            package: None,
            version: None,
            compile: None,
            install: None,
            image: None,
            cmdline: None,
            cmdline_extra: Some("isolcpus=4-6".to_string()),
        };
        assert!(k.validate().is_ok());
    }

    /// Replacing and appending are different operations; asking for both is a
    /// mistake the platform hook cannot resolve.
    #[test]
    fn cmdline_and_cmdline_extra_conflict() {
        let k = KernelConfig {
            package: Some("kernel-image".to_string()),
            version: None,
            compile: None,
            install: None,
            image: None,
            cmdline: Some("root=/dev/x".to_string()),
            cmdline_extra: Some("earlycon".to_string()),
        };
        assert!(k.validate().is_err());
    }

    #[test]
    fn top_level_cmdline_extra_is_used_when_no_runtime_override() {
        let c = cfg("kernel:\n  cmdline_extra: \"earlycon\"\n");
        let (replace, extra) = c.effective_kernel_cmdline(Some("prod"));
        assert_eq!(replace, None);
        assert_eq!(extra.as_deref(), Some("earlycon"));
    }

    /// Two runtimes off one kernel can boot with different arguments -- the
    /// reason this resolves per-runtime rather than once per project.
    #[test]
    fn runtime_level_cmdline_overrides_top_level() {
        let c = cfg(concat!(
            "kernel:\n  cmdline_extra: \"earlycon\"\n",
            "runtimes:\n  rt:\n    kernel:\n      cmdline_extra: \"isolcpus=4-6 nohz_full=4-6\"\n",
        ));
        let (_, extra) = c.effective_kernel_cmdline(Some("rt"));
        assert_eq!(extra.as_deref(), Some("isolcpus=4-6 nohz_full=4-6"));
        // a runtime with no kernel block of its own still sees the top level
        let (_, other) = c.effective_kernel_cmdline(Some("nonexistent"));
        assert_eq!(other.as_deref(), Some("earlycon"));
    }

    #[test]
    fn absent_kernel_block_yields_nothing() {
        let c = cfg("default_target: qemuarm64\n");
        assert_eq!(c.effective_kernel_cmdline(Some("rt")), (None, None));
    }
}

#[cfg(test)]
mod invocation_feeds_tests {
    use super::*;
    use crate::utils::feeds::FeedStage;

    /// The feeds dir is a docker bind source, so under the avocado-vm it must sit
    /// in the VM workspace, outside the project. Elsewhere it stays in `$TMPDIR`.
    #[test]
    fn feeds_dir_parent_is_vm_workspace_only_under_vm() {
        assert_eq!(
            feeds_dir_parent(Some(Path::new("/Users/me"))),
            Path::new("/Users/me/.avocado/tmp")
        );
        assert_eq!(feeds_dir_parent(None), std::env::temp_dir());
    }

    /// Only dirs of a dead process go. Ours, a live one's, and old unnamed ones stay.
    /// Unix only: elsewhere `pid_is_alive` always says alive, so nothing is swept.
    #[cfg(unix)]
    #[test]
    fn sweep_removes_only_dead_process_feed_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead = child.id();
        child.wait().unwrap();
        let ours = std::process::id();
        // A concurrent run: another process that is still alive.
        let mut live = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let other = live.id();
        for n in [
            format!("avocado-feeds-{dead}-abc"),
            format!("avocado-feeds-{ours}-abc"),
            format!("avocado-feeds-{other}-abc"),
            "avocado-feeds-Xy12Zq".to_string(),
        ] {
            std::fs::create_dir(dir.path().join(n)).unwrap();
        }
        sweep_abandoned_feed_dirs(dir.path());
        assert!(!dir
            .path()
            .join(format!("avocado-feeds-{dead}-abc"))
            .exists());
        assert!(dir
            .path()
            .join(format!("avocado-feeds-{ours}-abc"))
            .exists());
        assert!(dir
            .path()
            .join(format!("avocado-feeds-{other}-abc"))
            .exists());
        assert!(dir.path().join("avocado-feeds-Xy12Zq").exists());
        let _ = live.kill();
        let _ = live.wait();
    }

    /// The exit handler removes every recorded dir.
    #[test]
    fn remove_feed_dirs_removes_recorded_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let feeds = dir.path().join("avocado-feeds-1-x");
        std::fs::create_dir_all(feeds.join("rootfs")).unwrap();
        std::fs::write(feeds.join("rootfs/a.repo"), "password=x").unwrap();
        FEED_DIRS.lock().unwrap().push(feeds.clone());
        remove_feed_dirs();
        assert!(!feeds.exists());
    }

    /// The dir is named with our pid, and recorded for removal at exit.
    #[tokio::test]
    async fn feeds_dir_is_named_with_pid_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let c: Config = serde_yaml::from_str(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [web]\nrepos:\n  web:\n    url: https://example.com/r\n",
        )
        .unwrap();
        let set =
            crate::utils::feeds::ResolvedFeedSet::resolve(&c, "feeds-dir-test", dir.path(), None)
                .unwrap()
                .unwrap();
        let feeds = invocation_feeds(
            "feeds-dir-test",
            set,
            dir.path(),
            &reqwest::Client::new(),
            false,
        )
        .await
        .unwrap();
        let path = feeds.root.path();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&format!("avocado-feeds-{}-", std::process::id())));
        assert!(FEED_DIRS.lock().unwrap().iter().any(|d| d == path));
    }

    /// `install` and `sdk install` both call the hook on the way to the first
    /// download; the feeds must be asked about once between them.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn probe_runs_once_per_invocation() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("avocado.yaml");
        let c: Config = serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [local]\nrepos:\n  local:\n    url: http://{addr}/feed\n"
        ))
        .unwrap();
        let cfg = cfg.to_str().unwrap();
        c.preflight_feeds_once("probe-once-test", cfg, FeedStage::ALL, false, false)
            .await
            .unwrap();
        c.preflight_feeds_once("probe-once-test", cfg, FeedStage::ALL, false, false)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// A loopback server answering every request with `status`, counting requests.
    async fn serve_counting(
        status: &'static str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::{atomic::AtomicUsize, Arc};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    fn repo_config(url: &str) -> Config {
        serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: next\n  repo:\n    url: {url}\n"
        ))
        .unwrap()
    }

    const MINIMAL: &str = "extensions:\n  app:\n    version: '1.0.0'\n";
    const SOURCED: &str = "extensions:\n  app:\n    version: '1.0.0'\n  avocado-ext-dev:\n    version: '*'\n    source:\n      type: package\n      version: '*'\n  git-ext:\n    version: '*'\n    source:\n      type: git\n      url: https://example.com/x.git\n";

    fn needs(yaml: &str, active: &[&str]) -> bool {
        let v: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        Config::extensions_need_extension_repo(&v, active.iter().copied()).unwrap()
    }

    #[test]
    fn only_an_active_package_sourced_extension_needs_the_extension_repo() {
        assert!(
            !needs(MINIMAL, &["app"]),
            "a local extension is not fetched"
        );
        assert!(needs(SOURCED, &["app", "avocado-ext-dev"]));
        assert!(!needs(SOURCED, &["app"]), "an inactive sourced extension");
        assert!(!needs(SOURCED, &["git-ext"]), "a git source skips the repo");
        assert!(!needs(SOURCED, &[]));
    }

    #[test]
    fn a_package_source_with_repo_name_does_not_need_the_extension_repo() {
        let yaml = "extensions:\n  vendor-ext:\n    version: '*'\n    source:\n      type: package\n      version: '*'\n      repo_name: vendor\n";
        assert!(!needs(yaml, &["vendor-ext"]));
    }

    #[test]
    fn enabled_false_does_not_exempt_a_sourced_extension() {
        let yaml = "runtimes:\n  r:\n    extensions:\n      - avocado-ext-dev:\n          enabled: false\nextensions:\n  avocado-ext-dev:\n    version: '*'\n    source:\n      type: package\n      version: '*'\n";
        // Activity ignores `enabled`; the helper only sees the active names.
        assert!(needs(yaml, &["avocado-ext-dev"]));
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn minimal_project_against_a_feed_without_an_extension_repo_passes() {
        let (base, hits) = serve_counting("404 Not Found").await;
        let c = repo_config(&base);
        let need = needs(MINIMAL, &["app"]);
        c.preflight_feeds_once(
            "minimal-no-ext-repo",
            "/nonexistent/avocado.yaml",
            FeedStage::ALL,
            need,
            false,
        )
        .await
        .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn sourced_extension_against_a_feed_without_an_extension_repo_fails_naming_it() {
        let (base, _) = serve_counting("404 Not Found").await;
        let c = repo_config(&base);
        let need = needs(SOURCED, &["avocado-ext-dev"]);
        let e = c
            .preflight_feeds_once(
                "sourced-no-ext-repo",
                "/nonexistent/avocado.yaml",
                FeedStage::ALL,
                need,
                false,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'avocado' extension repository"), "{e}");
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn a_later_call_needing_the_extension_repo_still_probes_it() {
        let (base, hits) = serve_counting("404 Not Found").await;
        let c = repo_config(&base);
        let cfg = "/nonexistent/avocado.yaml";
        c.preflight_feeds_once("ext-key-test", cfg, FeedStage::ALL, false, false)
            .await
            .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        let e = c
            .preflight_feeds_once("ext-key-test", cfg, FeedStage::ALL, true, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("extension repository"), "{e}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn a_later_call_for_another_stage_still_probes_its_feeds() {
        let (base, hits) = serve_counting("404 Not Found").await;
        let c: Config = serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [sdkonly]\nrepos:\n  sdkonly:\n    url: {base}/feed\n    stages: [sdk]\n"
        ))
        .unwrap();
        let cfg = "/nonexistent/avocado.yaml";
        c.preflight_feeds_once("stage-key-test", cfg, &[FeedStage::Rootfs], false, false)
            .await
            .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        let e = c
            .preflight_feeds_once("stage-key-test", cfg, &[FeedStage::Sdk], false, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'sdkonly'"), "{e}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn runs_on_skips_the_local_probes() {
        let (base, hits) = serve_counting("404 Not Found").await;
        let c = repo_config(&base);
        c.preflight_feeds_once(
            "runs-on-test",
            "/nonexistent/avocado.yaml",
            FeedStage::ALL,
            true,
            true,
        )
        .await
        .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn offline_skips_feed_preflight() {
        use std::sync::atomic::Ordering;
        let (base, hits) = serve_counting("404 Not Found").await;
        let c = repo_config(&base);
        let cfg = "/nonexistent/avocado.yaml";

        crate::utils::offline::set_offline(true);
        let skipped = c
            .preflight_feeds_once("offline-skip-test", cfg, FeedStage::ALL, true, false)
            .await;
        crate::utils::offline::set_offline(false);
        skipped.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "offline must make no request"
        );

        // Control: the same call online does probe, so the zero above is the
        // skip, and the skip recorded nothing that lets this call pass.
        let online = c
            .preflight_feeds_once("offline-skip-test", cfg, FeedStage::ALL, true, false)
            .await;
        assert!(online.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn preflight_skip_message_prints_once() {
        let flag = std::sync::atomic::AtomicBool::new(false);
        assert!(Config::preflight_skip_with(&flag, "skip"));
        assert!(!Config::preflight_skip_with(&flag, "skip"));
    }

    /// `materialize_feeds` and the pin step, against one loopback server that
    /// answers the Connect mint and the snapshot pointer. Each test names its own
    /// target, because the invocation maps are process-wide and keyed by it.
    mod org_pins {
        use super::*;
        use crate::utils::lockfile::{LockFile, RepoSnapshot};
        use crate::utils::snapshot::mock_feed::{
            serve_feed, with_connect, MintUrl, MockFeed, MINTED_TOKEN, ORG, OTHER_ORG,
        };

        /// `acme` is an org feed on `main`. The loopback URL the mint returns is
        /// kept as it is, so the materialization can name it.
        fn acme(extra: &str) -> String {
            format!(
                "  acme:\n    org: {ORG}\n    channel: main\n    rewrite_loopback: false\n{extra}"
            )
        }

        /// A project in a tempdir whose `distro.feeds` is `feeds`.
        fn project(feeds: &str, repos: &str) -> (tempfile::TempDir, Config, String) {
            let dir = tempfile::tempdir().unwrap();
            let yaml = format!(
                "distro:\n  release: 2026\n  channel: next\n  feeds: [{feeds}]\nrepos:\n{repos}"
            );
            let path = dir.path().join("avocado.yaml");
            std::fs::write(&path, &yaml).unwrap();
            let config = serde_yaml::from_str(&yaml).unwrap();
            (dir, config, path.display().to_string())
        }

        fn pointer(org: &str, target: &str) -> String {
            format!("/2026/orgs/{org}/main/target/{target}/snapshots-latest.json")
        }

        /// A feed whose pointer for `org` at `target` names snapshot `id`.
        async fn feed_for(org: &'static str, target: &'static str, id: &'static str) -> MockFeed {
            serve_feed(MintUrl::Own, move |m, p| {
                if m == "GET" && p == pointer(org, target) {
                    (200, format!(r#"{{"id":"{id}"}}"#))
                } else {
                    (404, String::new())
                }
            })
            .await
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_feed_scoped_to_another_target_is_neither_minted_nor_pinned() {
            let feed = feed_for(ORG, "pin-scope", "42").await;
            let other = format!(
                "  other:\n    org: {OTHER_ORG}\n    channel: main\n    rewrite_loopback: false\n    targets: [elsewhere]\n"
            );
            let (dir, config, path) = project("acme, other", &(acme("") + &other));

            let m = with_connect(
                &feed.url,
                config.materialize_feeds("pin-scope", FeedStage::Ext, &path),
            )
            .await
            .unwrap()
            .unwrap();

            // The run that wrote the pin reads from it, and describes it.
            let base = format!(
                "{}/2026/orgs/{ORG}/main/snapshots/42/target/pin-scope",
                feed.url
            );
            assert_eq!(
                m.host_feeds.get("acme").map(|f| f.url.as_str()),
                Some(base.as_str())
            );
            let doc =
                std::fs::read_to_string(dir.path().join(".avocado/feeds/pin-scope.json")).unwrap();
            assert!(doc.contains("/snapshots/42/target/pin-scope"), "{doc}");
            assert_eq!(feed.count(&format!("POST /api/orgs/{ORG}/")), 1);
            assert_eq!(
                feed.count(&format!("POST /api/orgs/{OTHER_ORG}/")),
                0,
                "the scoped-out feed was minted: {:?}",
                feed.seen
            );
            assert_eq!(feed.count("GET "), 1, "one pointer read: {:?}", feed.seen);
            let lock = LockFile::load(dir.path()).unwrap();
            assert!(lock.get_feed_snapshot("pin-scope", "acme").is_some());
            assert!(lock.get_feed_snapshot("pin-scope", "other").is_none());
        }

        /// `sdk install` runs the rootfs and initramfs installs at once, and
        /// each materializes its own stage.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn concurrent_materializations_pin_once() {
            let feed = feed_for(ORG, "pin-once", "42").await;
            let (dir, config, path) = project("acme", &acme(""));

            let results = with_connect(
                &feed.url,
                futures_util::future::join_all(
                    FeedStage::ALL
                        .iter()
                        .cycle()
                        .take(8)
                        .map(|&stage| config.materialize_feeds("pin-once", stage, &path)),
                ),
            )
            .await;

            for r in results {
                r.unwrap();
            }
            assert_eq!(feed.count("POST /api/orgs/"), 1, "{:?}", feed.seen);
            assert_eq!(feed.count("GET "), 1, "{:?}", feed.seen);
            let lock = LockFile::load(dir.path()).unwrap();
            assert_eq!(lock.targets["pin-once"].feed_snapshots.len(), 1);
        }

        /// A feed is pinned by the first command that reads it. A feed scoped to
        /// `stages: [rootfs]` is not read by `ext fetch`, so that command neither
        /// mints for it nor reads its pointer, and with `--locked` it does not
        /// fail on a pin the feed does not have.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_feed_the_stage_does_not_read_is_neither_pinned_nor_minted() {
            for locked in [false, true] {
                let target = if locked { "pin-stage-l" } else { "pin-stage-u" };
                let feed = feed_for(ORG, target, "42").await;
                let (dir, config, path) = project("acme", &acme("    stages: [rootfs]\n"));

                with_connect(
                    &feed.url,
                    config.materialize_feeds_for(target, FeedStage::Ext, &path, locked),
                )
                .await
                .unwrap_or_else(|e| panic!("locked={locked}: {e:#}"));

                assert_eq!(feed.total(), 0, "locked={locked}: {:?}", feed.seen);
                let lock = LockFile::load(dir.path()).unwrap();
                assert!(
                    lock.get_feed_snapshot(target, "acme").is_none(),
                    "locked={locked}"
                );
            }
        }

        /// The feed is still pinned when a command that reads it runs, and a
        /// later stage of the same invocation reads that pin even though an
        /// earlier stage (which did not read the feed) adopted the feed set
        /// first: the adopted set takes the pin, and the document describes it.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_feed_is_pinned_when_a_stage_that_reads_it_runs() {
            let feed = feed_for(ORG, "pin-stage-late", "42").await;
            let (dir, config, path) = project("acme", &acme("    stages: [rootfs]\n"));

            with_connect(
                &feed.url,
                config.materialize_feeds("pin-stage-late", FeedStage::Ext, &path),
            )
            .await
            .unwrap();
            assert_eq!(feed.total(), 0, "{:?}", feed.seen);

            let m = with_connect(
                &feed.url,
                config.materialize_feeds("pin-stage-late", FeedStage::Rootfs, &path),
            )
            .await
            .unwrap()
            .unwrap();

            let base = format!(
                "{}/2026/orgs/{ORG}/main/snapshots/42/target/pin-stage-late",
                feed.url
            );
            assert_eq!(
                m.host_feeds.get("acme").map(|f| f.url.as_str()),
                Some(base.as_str()),
                "the rootfs stage reads the live head"
            );
            assert_eq!(feed.count("GET "), 1, "{:?}", feed.seen);
            assert_eq!(feed.count("POST /api/orgs/"), 1, "{:?}", feed.seen);
            let lock = LockFile::load(dir.path()).unwrap();
            assert!(lock.get_feed_snapshot("pin-stage-late", "acme").is_some());
            let doc =
                std::fs::read_to_string(dir.path().join(".avocado/feeds/pin-stage-late.json"))
                    .unwrap();
            assert!(doc.contains("/snapshots/42/target/pin-stage-late"), "{doc}");
        }

        /// A stage that does not read a feed never needed a login for it, and a
        /// pin that is already recorded does not change that.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_recorded_pin_for_a_feed_scoped_out_of_the_stage_costs_no_login() {
            let feed = feed_for(ORG, "pin-nologin", "99").await;
            let (dir, config, path) = project("acme", &acme("    stages: [rootfs]\n"));
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_feed_snapshot(
                "pin-nologin",
                "acme",
                RepoSnapshot {
                    release: "2026".to_string(),
                    channel: "main".to_string(),
                    snapshot: "42".to_string(),
                    repo_url: Some(feed.url.clone()),
                    created: None,
                    org: Some(ORG.to_string()),
                },
            );
            lock.save(dir.path()).unwrap();

            with_connect(
                &feed.url,
                config.materialize_feeds("pin-nologin", FeedStage::Ext, &path),
            )
            .await
            .unwrap();

            assert_eq!(feed.total(), 0, "a request was made: {:?}", feed.seen);
        }

        /// `ext fetch --locked` must not write the lock. A feed with no pin is an
        /// error that asks nothing of the feed and leaves the lock as it was.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_locked_materialization_with_no_pin_fails_and_touches_nothing() {
            let feed = feed_for(ORG, "pin-locked-none", "42").await;
            let (dir, config, path) = project("acme", &acme(""));
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_locked_version(
                "pin-locked-none",
                &crate::utils::lockfile::SysrootType::Rootfs,
                "curl",
                "8.0.0-r0",
            );
            lock.save(dir.path()).unwrap();
            let before = std::fs::read(dir.path().join("avocado.lock")).unwrap();

            let err = with_connect(
                &feed.url,
                config.materialize_feeds_for("pin-locked-none", FeedStage::Ext, &path, true),
            )
            .await
            .expect_err("a locked run does not record a first pin");

            let msg = format!("{err:#}");
            assert!(msg.contains("repos.acme"), "{msg}");
            assert!(msg.contains("no snapshot pin"), "{msg}");
            assert_eq!(feed.total(), 0, "a request was made: {:?}", feed.seen);
            assert_eq!(
                std::fs::read(dir.path().join("avocado.lock")).unwrap(),
                before,
                "the lock was written"
            );
            assert!(!dir
                .path()
                .join(".avocado/feeds/pin-locked-none.json")
                .exists());
        }

        /// With the pin recorded and the feed set already on record, a locked run
        /// has nothing to write, and that includes the pin of a feed that left the
        /// set, which an unlocked run drops.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_locked_materialization_writes_nothing_not_even_a_stale_pin_drop() {
            let feed = feed_for(ORG, "pin-locked-ok", "99").await;
            let (dir, config, path) = project("acme", &acme(""));
            let pin = |id: &str| RepoSnapshot {
                release: "2026".to_string(),
                channel: "main".to_string(),
                snapshot: id.to_string(),
                repo_url: Some(feed.url.clone()),
                created: None,
                org: Some(ORG.to_string()),
            };
            let set = crate::utils::feeds::ResolvedFeedSet::resolve(
                &config,
                "pin-locked-ok",
                dir.path(),
                None,
            )
            .unwrap()
            .unwrap();
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_feed_snapshot("pin-locked-ok", "acme", pin("42"));
            lock.set_feed_snapshot("pin-locked-ok", "vendor", pin("7"));
            lock.set_feeds("pin-locked-ok", set.locked_feeds());
            lock.save(dir.path()).unwrap();
            let before = std::fs::read(dir.path().join("avocado.lock")).unwrap();

            with_connect(
                &feed.url,
                config.materialize_feeds_for("pin-locked-ok", FeedStage::Ext, &path, true),
            )
            .await
            .unwrap();

            assert_eq!(
                std::fs::read(dir.path().join("avocado.lock")).unwrap(),
                before,
                "the lock was written"
            );
            assert_eq!(feed.count("GET "), 0, "{:?}", feed.seen);
        }

        fn matching_pin(url: &str) -> RepoSnapshot {
            RepoSnapshot {
                release: "2026".to_string(),
                channel: "main".to_string(),
                snapshot: "42".to_string(),
                repo_url: Some(url.to_string()),
                created: None,
                org: Some(ORG.to_string()),
            }
        }

        /// A locked run writes nothing: not the pin, and not the feed record a
        /// run records for provenance either, which a v9 lock written by an
        /// install that predates it, or by hand, does not have.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_locked_run_does_not_record_a_missing_feeds_record() {
            let feed = feed_for(ORG, "lock-norec", "99").await;
            let (dir, config, path) = project("acme", &acme(""));
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_feed_snapshot("lock-norec", "acme", matching_pin(&feed.url));
            lock.save(dir.path()).unwrap();
            assert!(!LockFile::load(dir.path())
                .unwrap()
                .has_feed_record("lock-norec"));
            let before = std::fs::read(dir.path().join("avocado.lock")).unwrap();

            with_connect(
                &feed.url,
                config.materialize_feeds_for("lock-norec", FeedStage::Ext, &path, true),
            )
            .await
            .unwrap();

            assert_eq!(
                std::fs::read(dir.path().join("avocado.lock")).unwrap(),
                before,
                "the lock was written"
            );
        }

        /// The same with a plain `url:` feed and no lock at all: a locked run
        /// that goes on to fail later must not leave a new lock behind. An
        /// unlocked run records the set, as before.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_locked_run_with_a_url_feed_creates_no_lock() {
            let repos = "  vendor:\n    url: https://v.example/$releasever/$target\n";
            let (dir, config, path) = project("vendor", repos);
            config
                .materialize_feeds_for("lock-url", FeedStage::Ext, &path, true)
                .await
                .unwrap();
            assert!(
                !dir.path().join("avocado.lock").exists(),
                "a locked run created a lock"
            );

            let (dir, config, path) = project("vendor", repos);
            config
                .materialize_feeds_for("lock-url-unlocked", FeedStage::Ext, &path, false)
                .await
                .unwrap();
            assert!(
                LockFile::load(dir.path())
                    .unwrap()
                    .has_feed_record("lock-url-unlocked"),
                "an unlocked run records the feed set"
            );
        }

        /// The no-feeds path clears a stale record, which a locked run must not.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_locked_run_with_no_feeds_does_not_clear_the_record() {
            let dir = tempfile::tempdir().unwrap();
            let yaml = "distro:\n  release: 2026\n  channel: next\n";
            let path = dir.path().join("avocado.yaml");
            std::fs::write(&path, yaml).unwrap();
            let config: Config = serde_yaml::from_str(yaml).unwrap();
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_feeds(
                "lock-nofeeds",
                vec![crate::utils::lockfile::LockedFeed {
                    name: "vendor".into(),
                    position: 10,
                    url: "https://v.example".into(),
                    digest: None,
                    stages: None,
                }],
            );
            lock.save(dir.path()).unwrap();
            let before = std::fs::read(dir.path().join("avocado.lock")).unwrap();

            let got = config
                .materialize_feeds_for(
                    "lock-nofeeds",
                    FeedStage::Ext,
                    &path.display().to_string(),
                    true,
                )
                .await
                .unwrap();

            assert!(got.is_none());
            assert_eq!(
                std::fs::read(dir.path().join("avocado.lock")).unwrap(),
                before,
                "the lock was written"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_later_materialization_reads_the_recorded_snapshot() {
            let feed = feed_for(ORG, "pin-later", "99").await;
            let (dir, config, path) = project("acme", &acme(""));
            let mut lock = LockFile::load(dir.path()).unwrap();
            lock.set_feed_snapshot(
                "pin-later",
                "acme",
                RepoSnapshot {
                    release: "2026".to_string(),
                    channel: "main".to_string(),
                    snapshot: "42".to_string(),
                    repo_url: Some(feed.url.clone()),
                    created: None,
                    org: Some(ORG.to_string()),
                },
            );
            lock.save(dir.path()).unwrap();

            let m = with_connect(
                &feed.url,
                config.materialize_feeds("pin-later", FeedStage::Ext, &path),
            )
            .await
            .unwrap()
            .unwrap();

            assert_eq!(feed.count("GET "), 0, "a pointer was read: {:?}", feed.seen);
            let base = format!(
                "{}/2026/orgs/{ORG}/main/snapshots/42/target/pin-later",
                feed.url
            );
            assert_eq!(
                m.host_feeds.get("acme").map(|f| f.url.as_str()),
                Some(base.as_str())
            );
            assert_eq!(
                m.host_feeds.get("acme-ext").map(|f| f.url.clone()),
                Some(format!("{base}-ext"))
            );
            let doc =
                std::fs::read_to_string(dir.path().join(".avocado/feeds/pin-later.json")).unwrap();
            assert!(
                doc.contains(&format!(
                    "connect://{ORG}/2026/orgs/{ORG}/main/snapshots/42/target/pin-later"
                )),
                "{doc}"
            );
            assert!(!doc.contains(MINTED_TOKEN), "the document carries a token");
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_channel_without_a_pointer_fails_materialization_before_any_repo_is_written() {
            let feed = serve_feed(MintUrl::Own, |_, _| (404, String::new())).await;
            let (dir, config, path) = project("acme", &acme(""));

            let err = with_connect(
                &feed.url,
                config.materialize_feeds("pin-nopointer", FeedStage::Ext, &path),
            )
            .await
            .expect_err("an unpinnable feed stops the run");

            let msg = format!("{err:#}");
            assert!(msg.contains("serves no snapshot pointer"), "{msg}");
            assert!(msg.contains("repos.acme"), "{msg}");
            assert!(
                !dir.path()
                    .join(".avocado/feeds/pin-nopointer.json")
                    .exists(),
                "the canonical document describes a set that was never used"
            );
        }
    }
}

#[cfg(test)]
mod locked_releasever_tests {
    use super::*;
    use crate::utils::lockfile::{LockFile, RepoSnapshot};
    use serial_test::serial;

    const PROJECT: &str = r#"
default_target: qemux86-64
supported_targets:
  - qemux86-64
  - qemuarm64
distro:
  release: 2026
  channel: next
sdk:
  image: docker.io/avocadolinux/sdk:2026
"#;

    /// Clear every env var that takes part in releasever or target resolution,
    /// so the result depends only on the config and the lock.
    fn clear_env() {
        for var in [
            "AVOCADO_RELEASEVER",
            "AVOCADO_SDK_REPO_RELEASE",
            "AVOCADO_DISTRO_RELEASE",
            "AVOCADO_DISTRO_CHANNEL",
            "AVOCADO_TARGET",
        ] {
            std::env::remove_var(var);
        }
    }

    /// Write `yaml` as avocado.yaml and, when given, a lock that pins
    /// `channel` to snapshot 320 for `target`.
    fn project(yaml: &str, pin: Option<(&str, &str)>) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("avocado.yaml");
        fs::write(&config_path, yaml).unwrap();
        if let Some((target, channel)) = pin {
            let mut lock = LockFile::new();
            lock.set_repo_snapshot(
                target,
                RepoSnapshot {
                    release: "2026".to_string(),
                    channel: channel.to_string(),
                    snapshot: "320".to_string(),
                    repo_url: None,
                    created: None,
                    org: None,
                },
            );
            lock.save(dir.path()).unwrap();
        }
        (dir, config_path.to_string_lossy().to_string())
    }

    /// `sdk dnf`, `sdk run`, `sdk compile`, `ext build` and `build` read the
    /// releasever from a config loaded with `load_composed`. With a pin in
    /// avocado.lock it has to be the pinned snapshot, the value `avocado
    /// install` used, and not the live head of the channel.
    #[test]
    #[serial]
    fn a_locked_snapshot_is_the_releasever_after_load() {
        clear_env();
        let (_dir, path) = project(PROJECT, Some(("qemux86-64", "next")));

        let explicit = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        assert_eq!(
            explicit.config.get_sdk_repo_release().as_deref(),
            Some("2026/next/snapshots/320")
        );

        // No --target: the default target selects the pin, as it does for
        // resolve_target_required in the commands.
        let default = Config::load_composed(&path, None).unwrap();
        assert_eq!(
            default.config.get_releasever().as_deref(),
            Some("2026/next/snapshots/320")
        );
    }

    /// A `distro.target-<name>:` block keeps one board on another release:
    /// that target's distro, SDK image tag and feed follow it, every other
    /// target (and no target) keeps the base, and no `target-*` key is left.
    #[test]
    #[serial]
    fn a_target_block_overrides_the_distro_for_that_target_only() {
        clear_env();
        let yaml = "\
distro:
  release: 2026
  channel: edge
  target-raspberrypi0-2w:
    release: 2024
supported_targets: [raspberrypi0-2w, raspberrypi4]
sdk:
  image: \"docker.io/avocadolinux/sdk:{{ config.distro.release }}\"
";
        let (_dir, path) = project(yaml, None);
        let feed = |target: Option<&str>| {
            let c = Config::load_composed(&path, target).unwrap();
            let distro = c.merged_value.get("distro").unwrap().as_mapping().unwrap();
            assert!(
                distro
                    .keys()
                    .all(|k| !k.as_str().unwrap().starts_with("target-")),
                "{distro:?}"
            );
            (
                c.config.get_sdk_image().cloned().unwrap(),
                c.config.get_releasever().unwrap(),
            )
        };

        assert_eq!(
            feed(Some("raspberrypi0-2w")),
            ("docker.io/avocadolinux/sdk:2024".into(), "2024/edge".into())
        );
        for target in [Some("raspberrypi4"), None] {
            assert_eq!(
                feed(target),
                ("docker.io/avocadolinux/sdk:2026".into(), "2026/edge".into())
            );
        }
    }

    /// `version` is an alias of `release`, so an override in one spelling
    /// replaces a base in the other instead of leaving both to collide.
    #[test]
    #[serial]
    fn a_target_block_release_replaces_either_spelling() {
        clear_env();
        for (base, over) in [("version", "release"), ("release", "version")] {
            let yaml = format!(
                "distro:\n  {base}: 2026\n  channel: edge\n  target-raspberrypi0-2w:\n    {over}: 2024\n\
                 supported_targets: [raspberrypi0-2w]\n"
            );
            let (_dir, path) = project(&yaml, None);
            let c = Config::load_composed(&path, Some("raspberrypi0-2w")).unwrap();
            assert_eq!(
                c.config.get_releasever().unwrap(),
                "2024/edge",
                "{base} -> {over}"
            );
        }
    }

    /// A templated `default_target` picks its override once resolved.
    #[test]
    #[serial]
    fn a_templated_default_target_picks_its_override() {
        clear_env();
        std::env::set_var("PROJECT_TARGET", "raspberrypi0-2w");
        let yaml = "\
default_target: \"{{ env.PROJECT_TARGET }}\"
distro:
  release: 2026
  channel: edge
  target-raspberrypi0-2w:
    release: 2024
supported_targets: [raspberrypi0-2w, raspberrypi4]
";
        let (_dir, path) = project(yaml, None);
        let releasever = Config::load_composed(&path, None)
            .unwrap()
            .config
            .get_releasever();
        std::env::remove_var("PROJECT_TARGET");
        assert_eq!(releasever.unwrap(), "2024/edge");
    }

    /// The distro feed's baseurl in a named feed set takes the same value, so
    /// `sdk dnf` and `sdk run` fetch custom feeds from the pinned snapshot too.
    #[test]
    #[serial]
    fn the_distro_feed_uses_the_locked_snapshot() {
        clear_env();
        let yaml = PROJECT.replace("  channel: next\n", "  channel: next\n  feeds: [extra]\n")
            + "repos:\n  extra:\n    url: https://extra.example/repo\n";
        let (dir, path) = project(&yaml, Some(("qemux86-64", "next")));
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        let set = crate::utils::feeds::ResolvedFeedSet::resolve(
            &composed.config,
            "qemux86-64",
            dir.path(),
            None,
        )
        .unwrap()
        .expect("feeds declared");
        let doc = format!("{set:?}");
        assert!(
            doc.contains("https://repo.avocadolinux.org/2026/next/snapshots/320"),
            "distro feed must use the pinned snapshot: {doc}"
        );
    }

    /// A project with no lock, or a lock with no snapshot, tracks the channel
    /// head exactly as before.
    #[test]
    #[serial]
    fn no_pin_tracks_the_channel_head() {
        clear_env();
        let (_dir, path) = project(PROJECT, None);
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        assert_eq!(
            composed.config.get_sdk_repo_release().as_deref(),
            Some("2026/next")
        );
    }

    /// Snapshot pins are per target. A pin for one target does not apply to
    /// a command that runs for another.
    #[test]
    #[serial]
    fn a_pin_for_another_target_is_not_used() {
        clear_env();
        let (_dir, path) = project(PROJECT, Some(("qemux86-64", "next")));
        let composed = Config::load_composed(&path, Some("qemuarm64")).unwrap();
        assert_eq!(
            composed.config.get_sdk_repo_release().as_deref(),
            Some("2026/next")
        );
    }

    /// When the config moves to another channel, install warns and tracks the
    /// new head. The other commands must do the same.
    #[test]
    #[serial]
    fn a_pin_for_another_channel_is_not_used() {
        clear_env();
        let (_dir, path) = project(PROJECT, Some(("qemux86-64", "edge")));
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        assert_eq!(
            composed.config.get_sdk_repo_release().as_deref(),
            Some("2026/next")
        );
    }

    /// An explicit releasever (config or env) turns snapshot pinning off for
    /// install, so it must win here too. This includes the legacy
    /// `sdk.repo_release`.
    #[test]
    #[serial]
    fn an_explicit_releasever_wins_over_the_lock() {
        clear_env();
        let yaml = PROJECT.replace(
            "sdk:\n  image: docker.io/avocadolinux/sdk:2026\n",
            "sdk:\n  image: docker.io/avocadolinux/sdk:2026\n  repo_release: custom/rv\n",
        );
        let (_dir, path) = project(&yaml, Some(("qemux86-64", "next")));
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        assert_eq!(
            composed.config.get_sdk_repo_release().as_deref(),
            Some("custom/rv")
        );

        let (_dir, path) = project(PROJECT, Some(("qemux86-64", "next")));
        std::env::set_var("AVOCADO_RELEASEVER", "env/rv");
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        let got = composed.config.get_sdk_repo_release();
        std::env::remove_var("AVOCADO_RELEASEVER");
        assert_eq!(got.as_deref(), Some("env/rv"));
    }
}

#[cfg(test)]
mod enabled_flag_ruling_tests {
    use super::*;

    const YAML: &str = r#"
default_target: qemux86-64
supported_targets:
  - qemux86-64
runtimes:
  only:
    target-qemux86-64:
      extensions:
        - on-ext
        - shipped-off:
            enabled: false
extensions:
  on-ext:
    version: "1.0.0"
  shipped-off:
    version: "1.0.0"
"#;

    /// Ruling 1.4: `enabled: false` keeps current semantics. The flag only
    /// controls whether an extension ships in the runtime image; the extension
    /// is still fetched at SDK install, so the active set includes it.
    #[test]
    fn test_find_active_extensions_follows_ruling() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, YAML).unwrap();
        let config_path = path.to_str().unwrap();
        let composed = Config::load_composed(config_path, Some("qemux86-64")).expect("composes");

        let active = find_active_extensions(
            &composed.config,
            &composed.merged_value,
            "qemux86-64",
            config_path,
            None,
        )
        .expect("active extensions");

        let mut names: Vec<_> = active.into_iter().collect();
        names.sort();
        assert_eq!(names, vec!["on-ext", "shipped-off"]);
    }
}

#[cfg(test)]
mod rubicon_config_tests {
    use super::*;

    const BSP: &str = r#"
extensions:
  bsp: {}
rubicon:
  run:
    enter-recovery:
      - out: { power: "off" }
      - out: { ssr1: "on" }
      - wait_ms: 500
      - out: { power: "on" }
      - hold_usb: ["0955:*", "1d6b:0104"]
      - wait_usb: { id: "0955:7523", timeout_s: 30 }
    boot-check:
      - console_expect: { markers: ["login:"], timeout_s: 300 }
provision:
  tegraflash:
    rubicon: { before: enter-recovery, after: boot-check }
"#;

    fn merge(main: &str, ext: &str) -> Config {
        let mut main: serde_yaml::Value = serde_yaml::from_str(main).unwrap();
        let ext: serde_yaml::Value = serde_yaml::from_str(ext).unwrap();
        let source = ExtensionSource::Path {
            path: ".".into(),
            include: None,
        };
        Config::merge_external_config(&mut main, &ext, "bsp", &source.include_patterns(), &[]);
        let config: Config = serde_yaml::from_value(main).expect("composed config deserializes");
        config.validate_rubicon().expect("valid");
        config
    }

    fn out(o: &[(&str, RubiconSwitch)]) -> RubiconStep {
        RubiconStep::Out(o.iter().map(|(k, v)| (k.to_string(), *v)).collect())
    }

    #[test]
    fn with_usb_steps_parse_check_and_reach_the_hub_as_it_reads_them() {
        let c: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    rec:\n      - with_usb: { id: \"0955:7045\", run: [boardctl, --target, thor-jetson-devkit, recovery] }\n",
        )
        .unwrap();
        c.validate_rubicon().unwrap();
        assert_eq!(
            serde_json::to_value(c.rubicon_steps("rec").unwrap()).unwrap(),
            serde_json::json!([{"with_usb": {"id": "0955:7045",
                "run": ["boardctl", "--target", "thor-jetson-devkit", "recovery"]}}])
        );
        for (yaml, why) in [
            ("{ id: \"0955:*\", run: [boardctl] }", "bad USB id"),
            ("{ id: \"0955:7045\", run: [] }", "needs a command"),
        ] {
            let c: Config = serde_yaml::from_str(&format!(
                "rubicon:\n  run:\n    rec:\n      - with_usb: {yaml}\n"
            ))
            .unwrap();
            let e = c.validate_rubicon().unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn sd_mux_steps_parse_and_reach_the_hub_as_it_reads_them() {
        let c: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    write:\n      - sd_mux: host\n      - sd_mux: dut\n",
        )
        .unwrap();
        c.validate_rubicon().unwrap();
        let steps = c.rubicon_steps("write").unwrap();
        assert_eq!(
            steps,
            vec![
                RubiconStep::SdMux(RubiconSdMux::Host),
                RubiconStep::SdMux(RubiconSdMux::Dut)
            ]
        );
        // The bundle carries them as the agent parses them.
        assert_eq!(
            serde_json::to_value(&steps).unwrap(),
            serde_json::json!([{"sd_mux": "host"}, {"sd_mux": "dut"}])
        );
        assert!(serde_yaml::from_str::<Config>(
            "rubicon:\n  run:\n    w:\n      - sd_mux: sideways\n"
        )
        .is_err());
    }

    #[test]
    fn console_send_and_wiring_parse_and_bad_pins_fail() {
        let c: Config = serde_yaml::from_str(
            "rubicon:\n  wiring: { ssr1: REC button, i2c1: carrier EEPROM }\n  run:\n    \
             stop:\n      - console_send: \"\\e[B boot\\r\"\n",
        )
        .unwrap();
        c.validate_rubicon().unwrap();
        assert_eq!(
            serde_json::to_value(c.rubicon_steps("stop").unwrap()).unwrap(),
            serde_json::json!([{"console_send": "\u{1b}[B boot\r"}])
        );
        assert_eq!(c.rubicon.as_ref().unwrap().wiring["ssr1"], "REC button");
        let c: Config =
            serde_yaml::from_str("rubicon:\n  run:\n    w: [ { mode: monitor } ]\n").unwrap();
        assert_eq!(
            serde_json::to_value(c.rubicon_steps("w").unwrap()).unwrap(),
            serde_json::json!([{"mode": "monitor"}])
        );
        assert!(
            serde_yaml::from_str::<Config>("rubicon:\n  run:\n    w: [ { mode: idle } ]\n")
                .is_err()
        );
        // Servo widths reach the hub as numbers; out of range fails early.
        let c: Config =
            serde_yaml::from_str("rubicon:\n  run:\n    p: [ { servo: { sv1: 1800, sv2: 0 } } ]\n")
                .unwrap();
        c.validate_rubicon().unwrap();
        assert_eq!(
            serde_json::to_value(c.rubicon_steps("p").unwrap()).unwrap(),
            serde_json::json!([{"servo": {"sv1": 1800, "sv2": 0}}])
        );
        let far: Config =
            serde_yaml::from_str("rubicon:\n  run:\n    p: [ { servo: { sv1: 3000 } } ]\n")
                .unwrap();
        assert!(far
            .validate_rubicon()
            .unwrap_err()
            .to_string()
            .contains("400-2600"));
        // The console settings reach the hub as it reads them (consoles.rs).
        let c: Config =
            serde_yaml::from_str("rubicon:\n  console: { baud: 1500000, port: 2 }\n").unwrap();
        assert_eq!(
            serde_json::to_value(c.rubicon.unwrap().console).unwrap(),
            serde_json::json!({"baud": 1500000, "port": 2})
        );
        let bad: Config = serde_yaml::from_str("rubicon:\n  wiring: { SSR 1: x }\n").unwrap();
        assert!(bad
            .validate_rubicon()
            .unwrap_err()
            .to_string()
            .contains("bad pin name"));
    }

    #[test]
    fn hold_usb_takes_a_wildcard_for_the_whole_port_and_wait_usb_does_not() {
        let any: Config =
            serde_yaml::from_str("rubicon:\n  run:\n    p: [ { hold_usb: [\"*\"] } ]\n").unwrap();
        any.validate_rubicon()
            .expect("* holds every device on the port");
        let wait: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    p: [ { wait_usb: { id: \"*\", timeout_s: 5 } } ]\n",
        )
        .unwrap();
        assert!(wait
            .validate_rubicon()
            .unwrap_err()
            .to_string()
            .contains("bad USB id"));
    }

    #[test]
    fn run_steps_expand_in_place_and_loops_and_typos_fail() {
        let c: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    off:\n      - out: { power: \"off\" }\n\
             \x20   cycle:\n      - run: off\n      - wait_ms: 3000\n      - out: { power: \"on\" }\n",
        )
        .unwrap();
        c.validate_rubicon().unwrap();
        assert_eq!(
            c.rubicon_steps("cycle").unwrap(),
            vec![
                out(&[("power", RubiconSwitch::Off)]),
                RubiconStep::WaitMs(3000),
                out(&[("power", RubiconSwitch::On)]),
            ]
        );
        let looped: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    a: [ { run: b } ]\n    b: [ { run: a } ]\n",
        )
        .unwrap();
        assert!(looped
            .validate_rubicon()
            .unwrap_err()
            .to_string()
            .contains("loops"));
        let missing: Config =
            serde_yaml::from_str("rubicon:\n  run:\n    a: [ { run: nope } ]\n").unwrap();
        // Maybe an extension's, not installed yet: caught at pack time.
        missing.validate_rubicon().unwrap();
        let e = missing.check_rubicon_refs().unwrap_err().to_string();
        assert!(
            e.contains("\"nope\"") && e.contains("from rubicon.run.a"),
            "{e}"
        );
        for bad in ["Power", "2", "ssr-1", "ssr1x"] {
            let c: Config = serde_yaml::from_str(&format!(
                "rubicon:\n  run:\n    a: [ {{ out: {{ {bad:?}: \"on\" }} }} ]\n"
            ))
            .unwrap();
            assert!(c.validate_rubicon().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_project_wins_over_an_extension_run_profile_named_by_template() {
        // As `load_composed` does it: the project is interpolated, the
        // extension raw, and the composition interpolated once merged.
        let mut main: serde_yaml::Value = serde_yaml::from_str(
            "default_target: jetson
rubicon:
  run:
    enter-jetson: [ { wait_ms: 1 } ]
",
        )
        .unwrap();
        let mut ext: serde_yaml::Value = serde_yaml::from_str(
            "rubicon:
  run:
    \"enter-{{ avocado.target }}\": [ { out: { power: \"on\" } } ]
",
        )
        .unwrap();
        Config::resolve_extension_profile_names(&mut ext, &main, "bsp", None);
        Config::merge_external_config(&mut main, &ext, "bsp", &[], &[]);
        crate::utils::interpolation::interpolate_config(&mut main, None, None).unwrap();
        let c: Config = serde_yaml::from_value(main).unwrap();
        assert_eq!(steps(&c, "enter-jetson"), vec![RubiconStep::WaitMs(1)]);
    }

    #[test]
    fn the_project_wins_over_an_extension_provision_profile_named_by_template() {
        let mut main: serde_yaml::Value = serde_yaml::from_str(
            "default_target: jetson
provision:
  flash-jetson:
    container_args: [\"--project\"]
",
        )
        .unwrap();
        let mut ext: serde_yaml::Value = serde_yaml::from_str(
            "provision:
  \"flash-{{ avocado.target }}\":
    container_args: [\"--bsp\"]
",
        )
        .unwrap();
        let include = ["provision.*".to_string()];
        Config::resolve_extension_profile_names(&mut ext, &main, "bsp", None);
        Config::merge_external_config(&mut main, &ext, "bsp", &include, &[]);
        let p = main["provision"].as_mapping().unwrap();
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!(
            main["provision"]["flash-jetson"]["container_args"][0],
            "--project"
        );
    }

    #[test]
    fn an_empty_provision_section_still_takes_an_extensions_profiles() {
        // `provision:` with nothing under it is null in YAML.
        let mut main: serde_yaml::Value = serde_yaml::from_str("provision:\n").unwrap();
        let ext: serde_yaml::Value =
            serde_yaml::from_str("provision:\n  flash:\n    container_args: []\n").unwrap();
        let include = ["provision.*".to_string()];
        Config::merge_external_config(&mut main, &ext, "bsp", &include, &[]);
        assert!(main["provision"]["flash"].is_mapping(), "{main:?}");
    }

    #[test]
    fn an_extension_run_profile_name_sees_the_extensions_own_values() {
        let main: serde_yaml::Value = serde_yaml::from_str("default_target: jetson\n").unwrap();
        let mut ext: serde_yaml::Value = serde_yaml::from_str(
            "extensions:
  bsp:
    version: \"1.2\"
rubicon:
  run:
    \"boot-{{ config.extensions.bsp.version }}\": [ { wait_ms: 1 } ]
    \"late-{{ config.extensions.other.version }}\": [ { wait_ms: 1 } ]
",
        )
        .unwrap();
        Config::resolve_extension_profile_names(&mut ext, &main, "bsp", None);
        let run = ext["rubicon"]["run"].as_mapping().unwrap();
        assert!(run.contains_key("boot-1.2"));
        // Not available until composition: left for the final pass.
        assert!(run.contains_key("late-{{ config.extensions.other.version }}"));
    }

    #[test]
    fn validation_walks_run_profiles_without_expanding_them() {
        // p63 expands to 2^63 steps: validating by expansion never returns.
        let mut yaml = "rubicon:\n  run:\n    p0: [ { wait_ms: 1 } ]\n".to_string();
        for i in 1..64 {
            let prev = i - 1;
            yaml += &format!("    p{i}: [ {{ run: p{prev} }}, {{ run: p{prev} }} ]\n");
        }
        let c: Config = serde_yaml::from_str(&yaml).unwrap();
        c.validate_rubicon().unwrap();
        c.check_rubicon_refs().unwrap();
        assert_eq!(c.rubicon_steps("p3").unwrap().len(), 8);
    }

    #[test]
    fn a_step_newer_than_this_cli_fails_only_the_profile_that_uses_it() {
        let mut main: serde_yaml::Value = serde_yaml::from_str("default_target: x\n").unwrap();
        let ext: serde_yaml::Value = serde_yaml::from_str(
            r#"
rubicon:
  run:
    ok: [ { wait_ms: 1 } ]
    newer: [ { wait_ms: 1 }, { warp_drive: { factor: 9 } } ]
    via: [ { run: newer } ]
provision:
  p:
    rubicon: { before: ok, after: ok, during: newer }
"#,
        )
        .unwrap();
        let source = ExtensionSource::Path {
            path: ".".into(),
            include: None,
        };
        Config::merge_external_config(&mut main, &ext, "bsp", &source.include_patterns(), &[]);
        let unsupported = set_aside_unknown_rubicon(&mut main);
        let mut c: Config = serde_yaml::from_value(main).expect("loads despite the unknown step");
        c.rubicon.get_or_insert_with(Default::default).unsupported = unsupported;
        c.validate_rubicon().unwrap();
        c.check_rubicon_refs().unwrap();
        assert_eq!(c.rubicon_steps("ok").unwrap().len(), 1);
        for name in ["newer", "via"] {
            let e = format!("{:#}", c.rubicon_steps(name).unwrap_err());
            assert!(
                e.contains("rubicon.run.newer uses step `warp_drive`"),
                "{e}"
            );
        }
        let e = format!(
            "{:#}",
            c.check_rubicon_supported("provision.p.rubicon")
                .unwrap_err()
        );
        assert!(e.contains("key `during`"), "{e}");
    }

    fn steps(c: &Config, name: &str) -> Vec<RubiconStep> {
        c.rubicon.as_ref().unwrap().run[name].clone()
    }

    #[test]
    fn bsp_run_profiles_and_their_provision_profile_reach_the_project() {
        let c = merge("default_target: x\n", BSP);
        assert_eq!(
            steps(&c, "enter-recovery")[0],
            out(&[("power", RubiconSwitch::Off)])
        );
        assert_eq!(
            steps(&c, "enter-recovery")[5],
            RubiconStep::WaitUsb(RubiconWaitUsb {
                id: "0955:7523".into(),
                timeout_s: 30
            })
        );
        let tf = c.get_provision_profile("tegraflash").unwrap();
        assert_eq!(
            tf.rubicon.as_ref().unwrap().before.as_deref(),
            Some("enter-recovery")
        );
    }

    #[test]
    fn the_project_replaces_a_run_profile_whole_and_keeps_its_own_provision_key() {
        // The project writes `provision:` too; merging must not add a second,
        // `provision_profiles:` key (a duplicate field for serde).
        let c = merge(
            "rubicon:\n  run:\n    enter-recovery:\n      - pulse: { power: 3000 }\nprovision:\n  usb: {}\n",
            BSP,
        );
        assert_eq!(
            steps(&c, "enter-recovery"),
            vec![RubiconStep::Pulse(BTreeMap::from([("power".into(), 3000)]))]
        );
        assert_eq!(
            steps(&c, "boot-check").len(),
            1,
            "other BSP run profiles still merge"
        );
        let profiles = c.provision_profiles.as_ref().unwrap();
        assert!(profiles.contains_key("usb") && profiles.contains_key("tegraflash"));
    }

    #[test]
    fn analyzer_buses_merge_per_bus_and_channels_are_checked() {
        let c = merge(
            "rubicon:\n  analyzer:\n    i2c-gp: { protocol: i2c, sda: la2, scl: la3 }\n",
            "rubicon:\n  analyzer:\n    i2c-gp: { protocol: i2c, sda: la12, scl: la13 }\n    \
             pm: { protocol: i2c, sda: la14, scl: la15 }\n",
        );
        let a = &c.rubicon.as_ref().unwrap().analyzer;
        assert_eq!(
            a["i2c-gp"].signals["sda"], "la2",
            "the project wins per bus"
        );
        assert_eq!(
            (a["pm"].protocol.as_str(), a["pm"].signals["scl"].as_str()),
            ("i2c", "la15")
        );
        c.validate_rubicon().unwrap();
        for (yaml, want) in [
            ("{ b: { protocol: i2c, sda: la16 } }", "not a channel"),
            ("{ b: { protocol: i2c, sda: la01 } }", "not a channel"),
            (
                "{ b: { protocol: i2c, sda: la1, scl: la1 } }",
                "la1 is both",
            ),
        ] {
            let bad: Config =
                serde_yaml::from_str(&format!("rubicon:\n  analyzer: {yaml}\n")).unwrap();
            let e = format!("{:#}", bad.validate_rubicon().unwrap_err());
            assert!(e.contains(want), "{yaml}: {e}");
        }
    }

    #[test]
    fn wiring_merges_per_pin_with_the_project_winning() {
        let c = merge(
            "rubicon:\n  wiring: { ssr1: my REC lead }\n",
            "rubicon:\n  wiring: { ssr1: REC button, power: DC jack }\n",
        );
        let w = &c.rubicon.as_ref().unwrap().wiring;
        assert_eq!(
            (w["ssr1"].as_str(), w["power"].as_str()),
            ("my REC lead", "DC jack")
        );
    }

    #[test]
    fn an_extension_profile_under_either_key_merges() {
        let ext = BSP.replace("\nprovision:\n", "\nprovision_profiles:\n");
        let c = merge("provision:\n  usb: {}\n", &ext);
        assert!(c.get_provision_profile("tegraflash").is_some());
        // An explicit include list naming the alias works too.
        let mut main: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
        let ext: serde_yaml::Value = serde_yaml::from_str(BSP).unwrap();
        Config::merge_external_config(
            &mut main,
            &ext,
            "bsp",
            &["provision.tegraflash".into()],
            &[],
        );
        assert!(main["provision_profiles"]["tegraflash"].is_mapping());
    }

    #[test]
    fn typos_and_bad_values_are_rejected() {
        for bad in [
            "rubicon:\n  run:\n    x:\n      - outt: { power: \"on\" }\n",
            "rubicon:\n  run:\n    x:\n      - out: { power: \"of\" }\n",
            "rubicon:\n  run:\n    x:\n      - power: \"off\"\n",
            "rubicon:\n  run:\n    x:\n      - pulse: { ssr1: soon }\n",
            "rubicon:\n  run:\n    x:\n      - wait_usb: { id: \"0955:7523\", timeout: 3 }\n",
            "rubicon:\n  sequences: {}\n",
            "provision:\n  p:\n    rubicon: { befor: x }\n",
        ] {
            assert!(serde_yaml::from_str::<Config>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn undefined_references_and_bad_usb_ids_fail_validation() {
        let c: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    a: []\nprovision:\n  p:\n    rubicon: { before: a, after: b }\n",
        )
        .unwrap();
        c.validate_rubicon().unwrap();
        let e = c.check_rubicon_refs().unwrap_err().to_string();
        assert!(
            e.contains("provision.p.rubicon.after") && e.contains("\"b\"") && e.contains("a"),
            "{e}"
        );

        for id in ["0955", "955:7523", "0955:*"] {
            let c: Config = serde_yaml::from_str(&format!(
                "rubicon:\n  run:\n    a:\n      - wait_usb: {{ id: \"{id}\", timeout_s: 1 }}\n"
            ))
            .unwrap();
            assert!(c.validate_rubicon().is_err(), "{id}");
        }
    }
}

#[cfg(test)]
mod package_section_metadata_tests {
    use super::*;

    const BASE: &str = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:dev"
  compile:
    my-app:
      compile: build.sh
      package:
        install: install.sh
        version: "1.0.0"
"#;

    fn yaml_with(extra: &str) -> String {
        format!("{BASE}{extra}")
    }

    #[test]
    fn package_section_accepts_provides_epoch_scriptlets() {
        let yaml = yaml_with(
            r#"        provides:
          - "foo = 1.0"
          - "bar"
        epoch: 2
        pre_install: "echo pre"
        post_install: "echo post"
        pre_uninstall: "echo preun"
        post_uninstall: "echo postun"
"#,
        );
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(
            crate::utils::config_lint::ignored_keys(&doc),
            Vec::<String>::new()
        );

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, &yaml).unwrap();
        let config = Config::load(&path).unwrap();
        let compile = config.sdk.unwrap().compile.unwrap();
        let pkg = compile.get("my-app").unwrap().package.as_ref().unwrap();
        assert_eq!(
            pkg.provides.as_deref(),
            Some(&["foo = 1.0".to_string(), "bar".to_string()][..])
        );
        assert_eq!(pkg.epoch, Some(2));
        assert_eq!(pkg.pre_install.as_deref(), Some("echo pre"));
        assert_eq!(pkg.post_install.as_deref(), Some("echo post"));
        assert_eq!(pkg.pre_uninstall.as_deref(), Some("echo preun"));
        assert_eq!(pkg.post_uninstall.as_deref(), Some("echo postun"));
    }

    #[test]
    fn package_section_rejects_unknown_key() {
        let yaml = yaml_with("        post_instal: \"echo typo\"\n");
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        let warnings = crate::utils::config_lint::ignored_keys(&doc);
        assert_eq!(
            warnings,
            vec![
                "unknown key 'sdk.compile.my-app.package.post_instal' is ignored; did you mean 'post_install'?"
            ]
        );
    }

    fn load_runtime_health(health: Option<&str>) -> Result<Config> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        let block = health
            .map(|h| {
                let body: String = h.lines().map(|l| format!("      {l}\n")).collect();
                format!("    health:\n{body}")
            })
            .unwrap_or_default();
        std::fs::write(
            &path,
            format!(
                "default_target: qemux86-64\nruntimes:\n  dev:\n    target: qemux86-64\n{block}"
            ),
        )
        .unwrap();
        Config::load_composed(&path, Some("qemux86-64")).map(|c| c.config)
    }

    fn runtime_health_err(health: &str) -> String {
        format!(
            "{:#}",
            load_runtime_health(Some(health)).expect_err("must be refused")
        )
    }

    #[test]
    fn runtime_health_valid_block_loads_with_defaults_unset() {
        let cfg = load_runtime_health(Some("units: [a.service]")).unwrap();
        let h = cfg.runtimes.unwrap()["dev"].health.clone().unwrap();
        assert_eq!(h.units, Some(vec!["a.service".to_string()]));
        assert_eq!(h.network, None);
        assert_eq!(h.settle_seconds, None);
        assert_eq!(h.deadline_seconds, None);
    }

    #[test]
    fn runtime_health_unknown_key_names_runtime_and_key() {
        let msg = runtime_health_err("units: [a.service]\nunitz: [b.service]");
        assert!(msg.contains("dev") && msg.contains("unitz"), "{msg}");
    }

    #[test]
    fn runtime_health_deadline_29_is_refused() {
        let msg = runtime_health_err("units: [a.service]\nsettle_seconds: 0\ndeadline_seconds: 29");
        assert!(
            msg.contains("dev") && msg.contains("deadline_seconds"),
            "{msg}"
        );
    }

    #[test]
    fn runtime_health_deadline_3601_is_refused() {
        let msg = runtime_health_err("units: [a.service]\ndeadline_seconds: 3601");
        assert!(
            msg.contains("dev") && msg.contains("deadline_seconds"),
            "{msg}"
        );
    }

    #[test]
    fn runtime_health_deadline_30_and_3600_load() {
        load_runtime_health(Some(
            "units: [a.service]\nsettle_seconds: 0\ndeadline_seconds: 30",
        ))
        .unwrap();
        load_runtime_health(Some("units: [a.service]\ndeadline_seconds: 3600")).unwrap();
    }

    #[test]
    fn runtime_health_settle_20_with_deadline_40_is_refused() {
        let msg =
            runtime_health_err("units: [a.service]\nsettle_seconds: 20\ndeadline_seconds: 40");
        assert!(
            msg.contains("dev") && msg.contains("settle_seconds"),
            "{msg}"
        );
    }

    #[test]
    fn runtime_health_no_condition_is_refused() {
        let msg = runtime_health_err("settle_seconds: 5");
        assert!(msg.contains("dev") && msg.contains("no condition"), "{msg}");
    }

    #[test]
    fn runtime_health_network_default_route_alone_is_a_condition() {
        load_runtime_health(Some("network: default-route")).unwrap();
    }

    #[test]
    fn runtime_health_17_commands_is_refused() {
        let cmds = "[\"true\"],".repeat(17);
        let msg = runtime_health_err(&format!("commands: [{cmds}]"));
        assert!(msg.contains("dev") && msg.contains("commands"), "{msg}");
    }

    #[test]
    fn runtime_health_17_units_is_refused() {
        let units = (0..17)
            .map(|i| format!("u{i}.service"))
            .collect::<Vec<_>>()
            .join(", ");
        let msg = runtime_health_err(&format!("units: [{units}]"));
        assert!(msg.contains("dev") && msg.contains("units"), "{msg}");
    }

    #[test]
    fn runtime_health_unit_with_space_is_refused() {
        let msg = runtime_health_err("units: [\"a b.service\"]");
        assert!(msg.contains("dev") && msg.contains("units[0]"), "{msg}");
    }

    #[test]
    fn runtime_health_template_without_instance_is_refused() {
        let msg = runtime_health_err("units: [\"getty@.service\"]");
        assert!(msg.contains("dev") && msg.contains("template"), "{msg}");
    }

    #[test]
    fn runtime_health_unit_starting_with_at_is_refused() {
        let msg = runtime_health_err("units: [\"@x.service\"]");
        assert!(msg.contains("dev") && msg.contains("units[0]"), "{msg}");
    }

    #[test]
    fn runtime_health_overlong_unit_is_refused() {
        let unit = format!("{}.service", "a".repeat(250));
        let msg = runtime_health_err(&format!("units: [{unit}]"));
        assert!(msg.contains("dev") && msg.contains("255"), "{msg}");
    }

    #[test]
    fn runtime_health_empty_command_or_program_is_refused() {
        let msg = runtime_health_err("commands: [[]]");
        assert!(msg.contains("dev") && msg.contains("commands[0]"), "{msg}");
        let msg = runtime_health_err("commands: [[\"\", \"x\"]]");
        assert!(msg.contains("dev") && msg.contains("commands[0]"), "{msg}");
    }

    #[test]
    fn runtime_health_escaped_device_unit_passes() {
        load_runtime_health(Some("units: ['dev-disk-by\\x2dlabel-var.device']")).unwrap();
    }

    #[test]
    fn runtime_health_absent_block_is_unchanged() {
        let cfg = load_runtime_health(None).unwrap();
        assert!(cfg.runtimes.unwrap()["dev"].health.is_none());
    }
}
