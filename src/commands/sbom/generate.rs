//! `avocado sbom` — emit an SPDX 3.0.1 SBOM of what this project installed.
//!
//! Asks RPM what is in every sysroot (the walk lives in `utils::sysroot_scan`)
//! and writes a device-wide `software_Sbom` of type `deployed`, plus one more
//! `software_Sbom` per runtime, per extension, and (with `--include-sdk`) one
//! for the build host — see `groups` (ENG-2219).
//!
//! One document rather than one per scope, for correctness rather than
//! tidiness: a package in both `rootfs` and `initramfs` is one package in two
//! places. Split across files it becomes two elements, and a scanner counting
//! packages or matching CVEs counts the same exposure twice. Here it is one
//! element every `software_Sbom` references by id.

use anyhow::{Context, Result};
use base64::prelude::*;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::component_files;
use super::empty_scopes;
use crate::utils::config::{ComposedConfig, Config};
use crate::utils::container::{RunConfig, SdkContainer};
use crate::utils::ext_deps::DependencyGraph;
use crate::utils::interpolation::interpolate_name;
use crate::utils::lockfile::{LockFile, RepoSnapshot, RPM_SBOM_FIELDS, RPM_SBOM_FORMAT};
use crate::utils::output::{print_info, print_success, OutputLevel};
use crate::utils::output_format::{emit_json_object, JsonOutputGuard, OutputFormat};
use crate::utils::sysroot_scan::{self, ScanRequest};
use crate::utils::target::resolve_target_required;

/// Version of the SPDX specification the emitted document declares.
const SPEC_VERSION: &str = "3.0.1";

/// JSON-LD context for that version.
const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";

/// Scopes that exist on the build host and ship nothing to a device. Auditing
/// them is a legitimate thing to want — hence `--include-sdk` — but a document
/// answering "what is on this device" must not list the cross toolchain by
/// default: it is 290 `nativesdk-*` packages against the ~400 that ship.
const BUILD_HOST_SCOPES: &[&str] = &["sdk", "target-sysroot"];

/// One installed package, with the provenance SPDX asks for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Package {
    name: String,
    version: String,
    release: String,
    arch: String,
    epoch: String,
    license: String,
    url: String,
    packager: String,
    sourcerpm: String,
    sha256: String,
    buildtime: String,
    installtid: String,
    summary: String,
}

fn package_key(pkg: &Package) -> (String, String, String, String, String, String) {
    let (name, epoch, version, release, arch) = pkg.key();
    (
        name.to_string(),
        epoch.to_string(),
        version.to_string(),
        release.to_string(),
        arch.to_string(),
        present(&pkg.sha256).unwrap_or_default().to_string(),
    )
}

impl Package {
    /// Identity for de-duplication across scopes. Deliberately excludes the
    /// scope: the same package in two sysroots is one package. Includes the
    /// epoch, without which `1:2.39-r0.2` and `2.39-r0.2` — different packages
    /// by rpm's own ordering — would collapse into one element.
    fn key(&self) -> (&str, &str, &str, &str, &str) {
        (
            &self.name,
            self.epoch(),
            &self.version,
            &self.release,
            &self.arch,
        )
    }

    fn seed_key(&self) -> (&str, &str, &str, &str, &str) {
        let (name, epoch, version, release, arch) = self.key();
        (
            name,
            if epoch == "0" { "" } else { epoch },
            version,
            release,
            arch,
        )
    }

    /// The explicit epoch, or `""` when rpm reports none.
    fn epoch(&self) -> &str {
        present(&self.epoch).unwrap_or("")
    }

    /// `2.39-r0.2`, or `1:2.39-r0.2` when the package carries an epoch. This is
    /// the version a human reads and the one rpm compares on.
    fn evr(&self) -> String {
        match self.epoch() {
            "" => format!("{}-{}", self.version, self.release),
            e => format!("{}:{}-{}", e, self.version, self.release),
        }
    }

    /// The package URL a consumer matches on.
    ///
    /// Nothing in the SPDX shapes validates this field — a malformed one passes
    /// validation and fails silently downstream — so the components are encoded
    /// here rather than interpolated raw.
    ///
    /// The epoch travels as the `epoch` qualifier rather than inside the
    /// version, which is what the purl spec reserves for it; qualifiers are
    /// emitted in the sorted order the spec requires, so `arch` precedes it.
    /// The `arch` qualifier is dropped when rpm has none to report rather than
    /// carrying `(none)`. A qualifier is a claim a scanner matches on, and
    /// `?arch=(none)` matches no purl anything else derives from the same rpm —
    /// it is worse than the absent qualifier, which at least degrades to a
    /// name/version match. `gpg-pubkey`, which dnf installs into an installroot
    /// whenever it imports a repo signing key, is the row that has neither an
    /// arch nor a source rpm.
    fn purl(&self) -> String {
        let mut purl = format!(
            "pkg:rpm/avocado/{}@{}-{}",
            purl_encode(&self.name),
            purl_encode(&self.version),
            purl_encode(&self.release),
        );
        let mut sep = '?';
        if let Some(arch) = present(&self.arch) {
            purl.push_str(&format!("{sep}arch={}", purl_encode(arch)));
            sep = '&';
        }
        if !self.epoch().is_empty() {
            purl.push_str(&format!("{sep}epoch={}", purl_encode(self.epoch())));
        }
        purl
    }

    /// `glibc-2.39+git0+ce65d944e3-r0.2.src.rpm` -> `glibc`.
    ///
    /// The last two dash-separated fields are VERSION and RELEASE, so the
    /// recipe is everything before them. Split from the right rather than
    /// matched, because the version carries dashes of its own in the
    /// `2.39+git0+...` form Yocto writes for a git recipe.
    ///
    /// Worth having: it means a device SBOM can name the recipe behind a
    /// package without being joined against the build's pkgdata.
    /// `None` when rpm reports no source rpm: the fallback is the stem, and for
    /// an unset tag the stem is the literal `(none)`.
    fn recipe(&self) -> Option<&str> {
        let stem = present(&self.sourcerpm)?
            .strip_suffix(".src.rpm")
            .unwrap_or_else(|| self.sourcerpm.trim());
        match stem.rsplitn(3, '-').nth(2) {
            Some(recipe) if !recipe.is_empty() => Some(recipe),
            _ => present(stem),
        }
    }
}

type BuildsByName = BTreeMap<String, Vec<Package>>;

fn contains_build(builds: &BuildsByName, package: &Package) -> bool {
    builds.get(&package.name).is_some_and(|candidates| {
        candidates.iter().any(|candidate| {
            // If either header digest is missing, fall back to NEVRA.
            package.seed_key() == candidate.seed_key()
                && present(&package.sha256)
                    .zip(present(&candidate.sha256))
                    .is_none_or(|(digest, other)| digest == other)
        })
    })
}

/// A sysroot and the packages it holds that are its own.
#[derive(Debug)]
pub(crate) struct Scope {
    pub(crate) name: String,
    root: String,
    packages: Vec<Package>,
    failed: bool,
    /// Rows rpm printed that could not be mapped onto fields. Carried so the
    /// command can say a package is missing: this command refuses a scope it
    /// could not read at all, and a row it could not read is the same claim in
    /// miniature.
    unreadable: usize,
    /// The dependency this scope's rpm database was seeded from, when that is
    /// not the rootfs. Carried so `seeding_warnings` can say which dependency a
    /// failed subtraction was measured against.
    seed: Option<Seed>,
    /// Components the extension declares in its component files. Never
    /// subject to seed subtraction and never counted by `seeding_warnings`.
    components: Vec<component_files::Component>,
    /// Component files that parsed.
    fragment_files: usize,
    /// Warnings for component files that were refused or ignored, each
    /// starting with the scope name.
    fragment_warnings: Vec<String>,
}

impl Scope {
    /// RPM packages the scope reports, after seed subtraction.
    pub(crate) fn rpm_package_count(&self) -> usize {
        self.packages.len()
    }

    /// Whether the scope reports anything the documents carry: an rpm
    /// package or a component.
    fn has_content(&self) -> bool {
        !self.packages.is_empty() || !self.components.is_empty()
    }

    pub(crate) fn component_count(&self) -> usize {
        self.components.len()
    }

    pub(crate) fn fragment_file_count(&self) -> usize {
        self.fragment_files
    }

    pub(crate) fn fragment_warnings(&self) -> &[String] {
        &self.fragment_warnings
    }

    /// The extension of an `ext:<runtime>/<name>` or `ext:<name>` scope.
    pub(crate) fn extension_name(&self) -> Option<&str> {
        let rest = self.name.strip_prefix("ext:")?;
        Some(rest.rsplit_once('/').map_or(rest, |(_, name)| name))
    }
}

/// Packages an image SBOM can hold before an indexer may refuse the whole
/// image, rpm packages and fragment components alike.
const MAX_IMAGE_PACKAGES: usize = 10_000;

/// Warning for an image document holding more than `MAX_IMAGE_PACKAGES`.
fn oversized_image_warning(artifact_name: &str, image_id: &str, count: usize) -> Option<String> {
    (count > MAX_IMAGE_PACKAGES).then(|| {
        format!(
            "The SBOM of image {artifact_name} ({image_id}) lists {count} packages. An image \
             with more than {MAX_IMAGE_PACKAGES} packages may be rejected when indexed."
        )
    })
}

/// Readable cause for a skip reason from the scan.
fn fragment_skip_cause(reason: &str) -> &str {
    match reason {
        "symlink" => "is or is below a symbolic link",
        "too_large" => "is larger than 512 KiB",
        "bad_name" => {
            "has a name with characters other than letters, digits, dot, dash and underscore"
        }
        "over_limit" => "is beyond the limit of 16 files",
        "undecodable" => "could not be decoded",
        other => other,
    }
}

/// What an extension's declared `depends_on` resolved to in the scan.
#[derive(Debug, PartialEq)]
enum Seed {
    /// The dependency's scope and its non-rootfs (name, arch) pairs, used
    /// to measure overlap in the reported SBOM.
    Scope {
        name: String,
        inherited: BTreeSet<(String, String)>,
    },
    /// The dependency's name, which has no scope in the scan, so only the
    /// rootfs transactions were subtracted.
    Missing(String),
}

/// A scope's join key onto the runtime build manifest, so a consumer that
/// already stores that manifest can match a device-reported image to the
/// scope that describes it. Not folded into `namespace_digest` or any
/// `spdxId`, which must stay stable across a rebuild that only moves image
/// bytes.
#[derive(Debug, Clone)]
pub(crate) struct ImageEntry {
    pub(crate) image_id: String,
    /// Tells a consumer which kind of id `image_id` is.
    pub(crate) authority: &'static str,
    /// Absent when the manifest has none, or when `image_id` isn't a hash
    /// of the scope's own bytes (see `rootfs`/`initramfs` below).
    pub(crate) sha256: Option<String>,
}

/// Uuid5 of an uploaded image file's sha256.
const IMAGE_ID_AUTHORITY: &str = "https://avocadolinux.org/image-id";
/// Build id baked into `os-release`; never equals any uploaded image's id.
const OS_BUILD_ID_AUTHORITY: &str = "https://avocadolinux.org/os-build-id";

/// Image ids keyed by scope name (`ext:<runtime>/<name>`, `rootfs`,
/// `initramfs`), matching the names `build_document` uses.
#[derive(Debug, Default, Clone)]
pub(crate) struct ImageIds {
    entries: BTreeMap<String, ImageEntry>,
    /// Shared scopes whose runtimes' manifests disagreed; kept so a later
    /// runtime can't re-add them.
    conflicts: BTreeSet<String>,
}

impl ImageIds {
    /// `rootfs`/`initramfs` use `os_bundle.os_build_id`/`initramfs_build_id`,
    /// not the manifest's top-level `image_id` fields: `os_build_id` is
    /// written into the shipped rootfs's own `os-release`, so it's the only
    /// id a device can echo back. `os_bundle` only exists once `runtime
    /// var-image` has run, so a manifest without it leaves these unmapped.
    pub(crate) fn from_manifest(manifest: &serde_json::Value, runtime: &str) -> Self {
        let mut map = BTreeMap::new();

        if let Some(extensions) = manifest.get("extensions").and_then(|v| v.as_array()) {
            for ext in extensions {
                let (Some(name), Some(image_id)) = (
                    ext.get("name").and_then(|v| v.as_str()),
                    ext.get("image_id").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                let sha256 = ext
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                map.insert(
                    format!("ext:{runtime}/{name}"),
                    ImageEntry {
                        image_id: image_id.to_string(),
                        authority: IMAGE_ID_AUTHORITY,
                        sha256,
                    },
                );
            }
        }

        if let Some(os_bundle) = manifest.get("os_bundle") {
            if let Some(id) = os_bundle.get("os_build_id").and_then(|v| v.as_str()) {
                map.insert(
                    "rootfs".to_string(),
                    ImageEntry {
                        image_id: id.to_string(),
                        authority: OS_BUILD_ID_AUTHORITY,
                        sha256: None,
                    },
                );
            }
            if let Some(id) = os_bundle.get("initramfs_build_id").and_then(|v| v.as_str()) {
                map.insert(
                    "initramfs".to_string(),
                    ImageEntry {
                        image_id: id.to_string(),
                        authority: OS_BUILD_ID_AUTHORITY,
                        sha256: None,
                    },
                );
            }
        }

        Self {
            entries: map,
            conflicts: BTreeSet::new(),
        }
    }

    /// Fold another runtime's mapping in, for a document covering several
    /// runtimes. A shared scope (`rootfs`/`initramfs`) whose ids disagree is
    /// dropped, since no single id describes the scanned sysroot; returns the
    /// scopes newly dropped.
    pub(crate) fn merge(&mut self, other: ImageIds) -> Vec<String> {
        let mut dropped = Vec::new();
        self.conflicts.extend(other.conflicts);
        for (scope, entry) in other.entries {
            if self.conflicts.contains(&scope) {
                continue;
            }
            match self.entries.get(&scope) {
                Some(existing) if existing.image_id != entry.image_id => {
                    self.entries.remove(&scope);
                    self.conflicts.insert(scope.clone());
                    dropped.push(scope);
                }
                Some(_) => {}
                None => {
                    self.entries.insert(scope, entry);
                }
            }
        }
        dropped
    }

    fn get(&self, scope: &str) -> Option<&ImageEntry> {
        self.entries.get(scope)
    }
}

/// Whether a scope's installroot was seeded with a copy of the rootfs RPM
/// database, and so needs the seed subtracted before its packages can be read
/// as its own content. See `parse_scopes` for what the seed is and why.
fn is_seeded_scope(name: &str) -> bool {
    name.starts_with("ext:") || name.starts_with("runtime:")
}

/// One unit that gets a `software_Sbom` of its own (ENG-2219).
#[derive(Clone, Copy)]
enum Group<'a> {
    Runtime(&'a str),
    Extension(&'a str),
    BuildHost,
}

/// Group the scan's scopes, keyed on the names `sysroot_scan.rs` produces.
///
/// `rootfs`/`initramfs` repeat into every runtime's group so each group's
/// `element` list stands alone; they are id references, so the file holds one
/// copy. An extension also gets a group of its own — criterion 2 says *each*
/// extension.
///
/// A group is skipped when its own defining scope is empty, not when every
/// member is: `build_document` emits no element for an empty scope, so such a
/// group would be named for something the graph never names.
fn groups<'a>(scopes: &[&'a Scope]) -> Vec<(Group<'a>, Vec<&'a Scope>)> {
    let mut out: Vec<(Group<'a>, Vec<&'a Scope>)> = Vec::new();

    for scope in scopes {
        let Some(runtime) = scope.name.strip_prefix("runtime:") else {
            continue;
        };
        if !scope.has_content() {
            continue;
        }
        // Same predicate `connect upload` filters with, so the attached
        // document and this element cannot disagree.
        let members: Vec<&Scope> = scopes
            .iter()
            .copied()
            .filter(|s| in_runtime(&s.name, runtime))
            .collect();
        out.push((Group::Runtime(runtime), members));
    }

    for scope in scopes {
        // `includes:<n>` is a remote extension, not a project include.
        if (scope.name.starts_with("ext:") || scope.name.starts_with("includes:"))
            && scope.has_content()
        {
            out.push((Group::Extension(&scope.name), vec![scope]));
        }
    }

    let build_host: Vec<&Scope> = scopes
        .iter()
        .copied()
        .filter(|s| BUILD_HOST_SCOPES.contains(&s.name.as_str()) && !s.packages.is_empty())
        .collect();
    if !build_host.is_empty() {
        out.push((Group::BuildHost, build_host));
    }

    // ponytail: `includes:<n>` and legacy `ext:<n>` name no runtime, so they
    // get a group of their own and no runtime group claims them, while the
    // shared `includes` root is claimed by all of them. Upgrade path is
    // `with_composed_config`, which carries the declared composition to
    // attribute both by.

    out
}

/// Whether `scope` belongs to `runtime`: itself, `rootfs`, `initramfs`, the
/// shared `includes` root, and its own extensions. `connect upload` filters a
/// scan with this — `RuntimeParams` carries no runtime name, so an unfiltered
/// document would give the server nothing to scope by.
///
/// A nested-layout remote extension installs into the shared `includes` root
/// and keeps no database of its own (`utils/ext_fetch.rs`), so its packages
/// exist under that one name or nowhere. Counted into every runtime, like
/// `rootfs`: which runtimes actually carry it needs the declared composition,
/// and naming it in one too many is recoverable where dropping it from all of
/// them is not.
pub(crate) fn in_runtime(scope: &str, runtime: &str) -> bool {
    scope == "rootfs"
        || scope == "initramfs"
        || scope == "includes"
        || scope == format!("runtime:{runtime}")
        || scope.starts_with(&format!("ext:{runtime}/"))
}

/// One image's SBOM, serialized once: `digest` is the sha256 of `bytes` as
/// they will be PUT, and Connect checks the two against each other.
#[derive(Debug)]
pub(crate) struct Fragment {
    pub(crate) image_id: String,
    pub(crate) artifact_name: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) digest: String,
    pub(crate) package_count: usize,
}

/// The images a build manifest says get uploaded, in manifest order.
struct ManifestImages {
    os_bundle: Option<String>,
    extensions: Vec<(String, String)>,
}

impl ManifestImages {
    fn from_manifest(manifest: &serde_json::Value) -> Self {
        let os_bundle = manifest
            .pointer("/os_bundle/image_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let extensions = manifest
            .get("extensions")
            .and_then(|v| v.as_array())
            .map(|exts| {
                exts.iter()
                    .filter_map(|e| {
                        Some((
                            e.get("name")?.as_str()?.to_string(),
                            e.get("image_id")?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            os_bundle,
            extensions,
        }
    }

    fn extension(&self, name: &str) -> Option<&str> {
        self.extensions
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| id.as_str())
    }

    /// The uploaded image whose bytes carry `scope`'s packages, or `None`.
    ///
    /// `rootfs`, `initramfs` and the runtime's own sysroot are all packed into
    /// the OS bundle; the manifest lists the first two with image ids of their
    /// own, but those are never uploaded. A bare `includes` scope is a
    /// nested-layout remote extension's content with no database saying which
    /// extension, so it maps to nothing.
    fn image_for(&self, scope: &str, runtime: &str) -> Option<&str> {
        if scope == "rootfs" || scope == "initramfs" || scope == format!("runtime:{runtime}") {
            return self.os_bundle.as_deref();
        }
        if let Some(name) = scope.strip_prefix(&format!("ext:{runtime}/")) {
            return self.extension(name);
        }
        if let Some(name) = scope.strip_prefix("includes:") {
            return self.extension(name);
        }
        None
    }
}

/// What a document's root `software_Sbom` claims to cover, which decides its
/// namespace, its name and whether the per-runtime and per-extension
/// collections are emitted alongside it.
#[derive(Clone, Copy)]
enum Coverage<'a> {
    Device,
    Runtime(&'a str),
    Image {
        image_id: &'a str,
        artifact_name: &'a str,
    },
}

/// Finds each runtime's active manifest.json and prints it as
/// `##MANIFEST\t<runtime>\t<base64>`. Base64 because the manifest is
/// pretty-printed, and raw newlines would break the line-oriented output.
const MANIFEST_SCRIPT: &str = r#"
set -u
for runtime_dir in "$AVOCADO_PREFIX"/runtimes/*/; do
    [ -d "$runtime_dir" ] || continue
    name=$(basename "$runtime_dir")
    staging="${runtime_dir}var-staging/lib/avocado"
    manifest=""
    if [ -f "$staging/active/manifest.json" ]; then
        manifest="$staging/active/manifest.json"
    else
        for d in "$staging"/runtimes/*/; do
            [ -f "${d}manifest.json" ] || continue
            manifest="${d}manifest.json"
            break
        done
    fi
    [ -n "$manifest" ] || continue
    printf '##MANIFEST\t%s\t' "$name"
    base64 "$manifest" | tr -d '\n'
    printf '\n'
done
"#;

/// Parse `MANIFEST_SCRIPT`'s output into runtime name -> manifest JSON.
/// Unparseable lines are dropped rather than failing the whole read.
fn parse_manifests(output: &str) -> BTreeMap<String, serde_json::Value> {
    let mut manifests = BTreeMap::new();
    for line in output.lines() {
        let Some(rest) = line.strip_prefix("##MANIFEST\t") else {
            continue;
        };
        let Some((name, b64)) = rest.split_once('\t') else {
            continue;
        };
        let Ok(bytes) = BASE64_STANDARD.decode(b64) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        manifests.insert(name.to_string(), value);
    }
    manifests
}

/// Tripwires on the seeded-scope subtraction, which is a heuristic and has been
/// wrong before. An installroot seeded from the rootfs holds the whole base, so
/// the last time the subtraction failed it did so silently, on every seeded
/// scope at once, and still produced a plausible-looking SBOM.
///
/// Returns the lines to print rather than printing them, so the conditions can
/// be asserted against a scope list — the caller sits past a container round
/// trip, and a guard that cannot be reached by a test is a guard that can be
/// inverted without anything noticing.
fn seeding_warnings(scopes: &[Scope]) -> Vec<String> {
    let base_count = scopes
        .iter()
        .find(|s| s.name == "rootfs")
        .map_or(0, |s| s.packages.len());
    let seeded: Vec<&str> = scopes
        .iter()
        .filter(|s| is_seeded_scope(&s.name) && !s.packages.is_empty())
        .map(|s| s.name.as_str())
        .collect();

    let mut warnings = Vec::new();

    // The subtraction runs only against rows the rootfs contributed, so a
    // rootfs that contributed none — absent from the dump, or every row of it
    // unreadable — means nothing was subtracted and every seeded scope still
    // carries its whole copy of the base. That is the harmful direction, and
    // the count tripwire below cannot catch it: it needs the rootfs count it no
    // longer has. Said separately for that reason.
    if base_count == 0 && !seeded.is_empty() {
        warnings.push(format!(
            "The rootfs contributed no packages, so nothing was subtracted from the {} \
             seeded scope(s): {}. Their installroots are seeded with a copy of the rootfs RPM \
             database, so what they report is the base system plus their own content, not what \
             the extension ships.",
            seeded.len(),
            seeded.join(", ")
        ));
    }

    // A seeded scope reporting as many packages as the rootfs itself is the
    // shape the subtraction failing takes.
    if base_count > 1 {
        let suspect: Vec<&str> = scopes
            .iter()
            .filter(|s| is_seeded_scope(&s.name) && s.packages.len() >= base_count)
            .map(|s| s.name.as_str())
            .collect();
        if !suspect.is_empty() {
            warnings.push(format!(
                "{} scope(s) report at least as many packages as the rootfs ({}): {}. \
                 Either they really do install that much, or the rootfs database they were seeded \
                 from could not be told apart from what they installed themselves — check before \
                 treating their contents as shipped by the extension.",
                suspect.len(),
                base_count,
                suspect.join(", ")
            ));
        }
    }

    // A healthy dependent's raw database already contains the seed's rows.
    // Measure overlap in the reported packages to flag possible leakage.
    for scope in scopes {
        match &scope.seed {
            Some(Seed::Missing(dep)) => warnings.push(format!(
                "{} declares dependency {dep}, but {dep} has no scope in the scan, so only the \
                 rootfs transactions were subtracted from it. Its installroot was seeded from \
                 {dep}, so what it reports may still include packages inherited from {dep}.",
                scope.name
            )),
            Some(Seed::Scope {
                name: dep,
                inherited,
            }) if !inherited.is_empty() => {
                let shared = scope
                    .packages
                    .iter()
                    .filter(|p| inherited.contains(&(p.name.clone(), p.arch.clone())))
                    .map(|p| (p.name.as_str(), p.arch.as_str()))
                    .collect::<BTreeSet<_>>()
                    .len();
                if shared * 2 >= inherited.len() {
                    warnings.push(format!(
                        "{} still reports {shared} of the {} packages in {dep}, the scope its \
                         installroot was seeded from. Either it re-installs most of them, or \
                         the inherited packages could not be told apart from its own.",
                        scope.name,
                        inherited.len()
                    ));
                }
            }
            Some(Seed::Scope { .. }) | None => {}
        }
    }

    warnings
}

/// Rewrite a Yocto license string as an SPDX license expression.
///
/// Yocto writes `&` and `|` where SPDX wants `AND` and `OR`, and uses a handful
/// of identifiers the SPDX list either never carried or has since deprecated.
/// Those become `LicenseRef-`, which is the escape hatch the spec provides for
/// exactly this — emitting them verbatim would produce an expression no
/// consumer can resolve.
///
/// An unset tag is `NOASSERTION`. rpm prints `(none)` for one, and without the
/// [`present`] guard the parentheses below are read as structure: `(none)`
/// tokenises to the expression `( none )`, which looks resolvable and is not.
fn spdx_license(raw: &str) -> String {
    let raw = match present(raw) {
        Some(raw) => raw,
        None => return "NOASSERTION".to_string(),
    };

    let mut out: Vec<String> = Vec::new();
    let mut token = String::new();

    let flush = |token: &mut String, out: &mut Vec<String>| {
        let t = token.trim();
        if !t.is_empty() {
            out.push(non_spdx_id(t).to_string());
        }
        token.clear();
    };

    for c in raw.chars() {
        match c {
            '&' => {
                flush(&mut token, &mut out);
                out.push("AND".to_string());
            }
            '|' => {
                flush(&mut token, &mut out);
                out.push("OR".to_string());
            }
            '(' | ')' => {
                flush(&mut token, &mut out);
                out.push(c.to_string());
            }
            _ => token.push(c),
        }
    }
    flush(&mut token, &mut out);

    if out.is_empty() {
        return "NOASSERTION".to_string();
    }
    out.join(" ")
}

/// Identifiers Yocto emits that the SPDX license list does not carry.
///
/// Kept as a table rather than a heuristic: guessing at a license identifier is
/// worse than declaring it unresolvable, since a wrong one is indistinguishable
/// from a right one downstream. Anything not listed is passed through, because
/// deciding "not a real SPDX identifier" needs the license list itself and this
/// command does not carry one — an unrecognised identifier is far more often a
/// listed one this table has no opinion about than a Yocto-ism.
///
/// The entries are the Yocto-isms that reach a device image. `Proprietary` and
/// the `Firmware-*` family matter most: they are what vendor blobs and BSP
/// firmware declare, so they are exactly the packages whose licensing a reader
/// came to the document to check, and emitting them bare produces an expression
/// no consumer can resolve.
fn non_spdx_id(id: &str) -> Cow<'_, str> {
    // Yocto writes one of these per firmware blob — `Firmware-qcom`,
    // `Firmware-amd-ucode`, and so on down the BSP. Listing them individually
    // would be a table that goes stale with every new SoC, and the prefix is
    // unambiguous: no SPDX-listed identifier begins with it.
    if let Some(rest) = id.strip_prefix("Firmware-") {
        return Cow::Owned(format!("LicenseRef-Firmware-{rest}"));
    }

    let mapped = match id {
        "bzip2-1.0.4" => "LicenseRef-bzip2-1.0.4",
        "PD" => "LicenseRef-PD",
        // Yocto's marker for a recipe with no redistributable license. Common
        // enough on a device build to matter, and emitting it bare would read
        // as a listed SPDX identifier that no consumer can resolve.
        "CLOSED" => "LicenseRef-CLOSED",
        // What a vendor blob declares. Not on the SPDX list in any casing.
        "Proprietary" => "LicenseRef-Proprietary",
        "GPL-2.0-with-OpenSSL-exception" => "LicenseRef-GPL-2.0-with-OpenSSL-exception",
        "GPL-3.0-with-GCC-exception" => "LicenseRef-GPL-3.0-with-GCC-exception",
        other => other,
    };
    Cow::Borrowed(mapped)
}

/// Percent-encode the characters that carry structural meaning in a purl.
///
/// Only those: `:` `/` `@` `?` `#` and `%` itself separate a purl's type,
/// namespace, name, version and qualifiers, so leaving one literal moves a
/// component boundary and a parser reads a different package. Everything else
/// stays as written — in particular `+`, which appears in 29 of the 273
/// packages on a real qemuarm64 device (`libstdc++6`, and the `2.39+git0+...`
/// form Yocto gives a git recipe). It is not a purl separator, and it sits
/// ahead of the `?` where a query-string parser could not read it as a space.
///
/// Anything outside printable ASCII is encoded too, since a purl is a URI.
fn purl_encode(component: &str) -> String {
    let mut out = String::with_capacity(component.len());
    for byte in component.bytes() {
        match byte {
            b':' | b'/' | b'@' | b'?' | b'#' | b'%' | b'&' | b'=' => {
                out.push_str(&format!("%{byte:02X}"))
            }
            0x21..=0x7E => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// An id component that is safe to embed in an IRI *and* distinct for distinct
/// inputs.
///
/// [`slug`] alone is not injective: it collapses every run of non-alphanumerics
/// to one `-` and trims the ends, so `GPL-2.0` and `GPL-2.0+` both come out as
/// `GPL-2.0`. Two graph nodes would then share an `spdxId` while carrying
/// different content, and a consumer resolving that id gets whichever it
/// happened to read last — a package reported under the wrong license.
///
/// A string the slug preserves exactly is used as-is, which keeps the common
/// case readable (`busybox-1.36.1-r0.2.cortexa57`). Anything the slug altered
/// gets a digest of the *original* appended, so the mapping is injective again
/// without making every id unreadable.
fn slug_id(s: &str) -> String {
    let base = slug(s);
    if base == s && !base.is_empty() {
        return base;
    }
    let digest = Sha256::digest(s.as_bytes());
    let suffix: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    if base.is_empty() {
        suffix
    } else {
        format!("{base}-{suffix}")
    }
}

/// The document's `created` timestamp.
///
/// `SOURCE_DATE_EPOCH` wins when it is set and parses, so the same installed
/// set produces the same bytes twice running. `namespace_digest` already holds
/// every element id still for that case; a wall-clock `created` would undo it
/// one field later, and a consumer diffing two SBOMs would see churn that is
/// not there. It also lets anything that pins or signs the document reference
/// it by content hash.
///
/// Unset or unparseable falls back to now, which is the honest answer when the
/// caller has not named a reproducible one. Seconds since the epoch, UTC, as
/// the reproducible-builds convention defines it.
fn created_timestamp(source_date_epoch: Option<&str>) -> String {
    const FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";
    source_date_epoch
        .and_then(|s| s.trim().parse::<i64>().ok())
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|t| t.format(FORMAT).to_string())
        .unwrap_or_else(|| chrono::Utc::now().format(FORMAT).to_string())
}

/// Make a string safe to embed in an SPDX id, which must be an IRI.
///
/// Not injective — see [`slug_id`], which is what id construction must use.
fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_dash = true;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

/// rpm writes `(none)` rather than an empty string for an unset tag, and an
/// SPDX property carrying the literal `(none)` is worse than an absent one.
fn present(value: &str) -> Option<&str> {
    match value.trim() {
        "" | "(none)" => None,
        v => Some(v),
    }
}

/// Epoch seconds -> the timestamp format SPDX pins: no fractional part, no
/// offset, `Z` only. Anything else is rejected by the spec's own pattern.
fn spdx_time(epoch: &str) -> Option<String> {
    let secs: i64 = epoch.trim().parse().ok()?;
    let dt = chrono::DateTime::from_timestamp(secs, 0)?;
    Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Each extension's declared `depends_on` names, in order, keyed by the
/// interpolated extension name the scan's scopes carry. An unreadable graph
/// degrades to the rootfs rule with a warning: the SBOM then over-reports
/// dependency packages, which is the old behaviour, rather than failing.
fn extension_dependencies_of(
    composed: &ComposedConfig,
    target: &str,
    warn: fn(&str),
) -> BTreeMap<String, Vec<String>> {
    let graph = match DependencyGraph::from_composed(composed, target) {
        Ok(g) => g,
        Err(e) => {
            warn(&format!(
                "Could not read extension dependencies ({e}); extensions seeded from a \
                 dependency will list that dependency's packages as their own."
            ));
            return BTreeMap::new();
        }
    };
    let Some(mapping) = composed
        .merged_value
        .get("extensions")
        .and_then(|e| e.as_mapping())
    else {
        return BTreeMap::new();
    };
    mapping
        .keys()
        .filter_map(|k| k.as_str())
        .map(|raw| interpolate_name(raw, target))
        .filter_map(|name| {
            let deps: Vec<String> = graph
                .get(&name)?
                .depends_on
                .iter()
                .map(|d| d.name.clone())
                .collect();
            (!deps.is_empty()).then_some((name, deps))
        })
        .collect()
}

pub struct SbomCommand {
    config_path: String,
    /// The global `--runs-on`, carried only so the command can refuse it.
    /// `run_in_container_capture` has no remote branch — unlike
    /// `run_in_container`, which routes on `config.runs_on` — so honouring it
    /// would take work in `utils::container`, not a field here.
    runs_on: Option<String>,
    target: Option<String>,
    output_path: Option<String>,
    include_sdk: bool,
    verbose: bool,
    container_args: Option<Vec<String>>,
    output: OutputFormat,
    sdk_arch: Option<String>,
    composed_config: Option<Arc<ComposedConfig>>,
}

impl SbomCommand {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config_path: String,
        target: Option<String>,
        output_path: Option<String>,
        include_sdk: bool,
        verbose: bool,
        container_args: Option<Vec<String>>,
        output: OutputFormat,
    ) -> Self {
        Self {
            config_path,
            target,
            output_path,
            include_sdk,
            verbose,
            container_args,
            output,
            runs_on: None,
            sdk_arch: None,
            composed_config: None,
        }
    }

    /// Record the global `--runs-on` so `execute` can refuse it rather than
    /// silently describing the local machine.
    pub fn with_runs_on(mut self, runs_on: Option<String>) -> Self {
        self.runs_on = runs_on;
        self
    }

    pub fn with_sdk_arch(mut self, sdk_arch: Option<String>) -> Self {
        self.sdk_arch = sdk_arch;
        self
    }

    #[allow(dead_code)]
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub async fn execute(&self) -> Result<()> {
        // Refused rather than ignored. The container helper this command uses
        // reads the local volume with no remote branch, so
        // accepting it would describe this machine's sysroots in a document
        // named for another host — and an SBOM is a claim about what is on a
        // particular device.
        if let Some(host) = &self.runs_on {
            anyhow::bail!(
                "--runs-on {host} is not supported by `sbom`: it would describe this machine's \
                 sysroots as {host}'s. Run the command on that host."
            );
        }

        let _json_guard = self.output.is_json().then(JsonOutputGuard::enable);

        let warn: fn(&str) = |m| eprintln!("[WARN] {m}");
        let (scopes, target, snapshot) = self.scan(warn).await?;
        let images = self.read_images(&scopes, &target, warn).await;
        let doc = self.build_document(&scopes, &target, snapshot.as_ref(), None, images.as_ref());

        match &self.output_path {
            Some(path) => {
                std::fs::write(path, serde_json::to_string_pretty(&doc)?)
                    .with_context(|| format!("Failed to write SBOM to '{path}'"))?;
                self.print_summary(&scopes, Some(path));
            }
            None if self.output.is_json() => emit_json_object(&doc),
            None => {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            }
        }

        Ok(())
    }

    /// The project's composed config, reused if `with_composed_config`
    /// already set one. Shared by `scan` and `read_images`.
    fn composed_config(&self) -> Result<Arc<ComposedConfig>> {
        match &self.composed_config {
            Some(cc) => Ok(Arc::clone(cc)),
            None => Ok(Arc::new(
                Config::load_composed(&self.config_path, self.target.as_deref())
                    .context("Failed to load composed config")?,
            )),
        }
    }

    /// Scan every sysroot and return the parsed scopes, the resolved target,
    /// and the feed snapshot they were resolved from.
    ///
    /// Split out of `execute` so `connect upload` can build a
    /// runtime-scoped document of its own without going through `execute`'s
    /// stdout — it writes the document itself and owns stdout for its
    /// `--output json` stream (`tests/no_stdout_on_the_vm_path.rs` guards this
    /// class of bug).
    ///
    /// Carries the failed-scope bail, the unreadable-row warning and
    /// `seeding_warnings` — a caller that skips those ships a complete-looking,
    /// incomplete SBOM. Those warnings go through `warn` rather than a fixed
    /// `eprintln!`: `execute` owns stdout for the document, while `connect
    /// upload` owns it for its NDJSON stream and needs a `warning` event on it
    /// or a consumer reading only that stream sees an unqualified green run.
    pub(crate) async fn scan(
        &self,
        warn: fn(&str),
    ) -> Result<(Vec<Scope>, String, Option<RepoSnapshot>)> {
        let composed = self.composed_config()?;
        let config = &composed.config;
        let target = resolve_target_required(self.target.as_deref(), config)?;

        // Progress goes to stdout (`utils::output::print_info` is a `println!`),
        // and so does the document when no `-o` was given. Left on, `avocado
        // sbom --verbose > sbom.json` writes `[INFO] Querying installed
        // packages...` ahead of the JSON and the file will not parse. The
        // document is the output that matters, so the commentary yields —
        // announced on stderr, which is where a note about stdout belongs.
        let scan_verbose = self.verbose && self.output_path.is_some();
        if self.verbose && !scan_verbose {
            eprintln!(
                "[INFO] --verbose is suppressed while the document goes to stdout; it would be \
                 written into the JSON. Pass -o <path> to see it."
            );
        }

        // Which extension seeded from which is a property of the config, so it
        // is read here, before the container round trip that dumps the
        // databases it is applied to.
        let dependencies = extension_dependencies_of(&composed, &target, warn);
        // Likewise a property of the config: which extensions build content.
        let built_content = empty_scopes::built_content_of(&composed, &target);

        let output = sysroot_scan::run_discovery(
            config,
            ScanRequest {
                config_path: &self.config_path,
                target: &target,
                verbose: scan_verbose,
                container_args: self.container_args.as_ref(),
                sdk_arch: self.sdk_arch.clone(),
                query_format: RPM_SBOM_FORMAT,
            },
        )
        .await?;

        let scopes = self.parse_scopes_with(&output.stdout, &dependencies);

        // A scope whose database could not be read contributes no packages. An
        // SBOM silently missing a sysroot is worse than no SBOM: it is a
        // complete-looking inventory of an incomplete scan.
        let failed: Vec<&str> = scopes
            .iter()
            .filter(|s| s.failed)
            .map(|s| s.name.as_str())
            .collect();
        if !failed.is_empty() {
            anyhow::bail!(
                "Could not read the RPM database of {} scope(s): {}. Their packages would be \
                 missing from the SBOM.{}",
                failed.len(),
                failed.join(", "),
                sysroot_scan::stderr_tail(&output.stderr)
            );
        }

        // Not fatal — one unreadable row out of four hundred is a worse reason
        // to produce no SBOM than to produce one short a package. But it is
        // said out loud, on stderr so it survives the document owning stdout,
        // because the alternative is a document that looks complete and is
        // not.
        let unreadable: usize = scopes.iter().map(|s| s.unreadable).sum();
        if unreadable > 0 {
            let where_ = scopes
                .iter()
                .filter(|s| s.unreadable > 0)
                .map(|s| format!("{} ({})", s.name, s.unreadable))
                .collect::<Vec<_>>()
                .join(", ");
            warn(&format!(
                "{unreadable} package row(s) could not be read and are missing from the SBOM: \
                 {where_}. A tab inside an rpm tag shifts every field after it, so the row is \
                 dropped rather than mapped onto the wrong columns."
            ));
        }

        for warning in seeding_warnings(&scopes) {
            warn(&warning);
        }

        // Component files that were refused or ignored, and extensions that
        // build content but report none. Never fatal: they cost the reader a
        // component, not the inventory.
        for warning in scopes.iter().flat_map(|s| s.fragment_warnings()) {
            warn(warning);
        }
        for warning in empty_scopes::empty_scope_warnings(&scopes, &built_content) {
            warn(&warning);
        }

        // Components count: an extension that reports only components is a
        // scan with content, not an empty project.
        if !scopes.iter().any(|s| s.has_content()) {
            anyhow::bail!(
                "No installed package was found in any sysroot for target '{target}'. Run \
                 `avocado install` first, and note that this command reads the state volume of \
                 the current directory, not of --config's directory."
            );
        }

        // Provenance, and never a reason to fail: the document is built from
        // the RPM databases, and the lockfile only says which feed filled them.
        // A missing or unreadable lockfile costs the reader that pointer, which
        // is worth strictly less than the inventory itself.
        let src_dir = config
            .get_resolved_src_dir(&self.config_path)
            .unwrap_or_else(|| {
                std::path::Path::new(&self.config_path)
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .to_path_buf()
            });
        let snapshot = LockFile::load(&src_dir)
            .ok()
            .and_then(|lock| lock.get_repo_snapshot(&target).cloned());

        Ok((scopes, target, snapshot))
    }

    /// Image ids for this document's scopes, read from each runtime's build
    /// manifest in the container volume. `connect upload` skips this and
    /// calls `ImageIds::from_manifest` directly, since it already has the
    /// one manifest it needs; this covers `avocado sbom`'s document, which
    /// may span several runtimes.
    ///
    /// Never fails `avocado sbom`: a project with no build yet just gets a
    /// document without image ids, reported through `warn`.
    async fn read_images(
        &self,
        scopes: &[Scope],
        target: &str,
        warn: fn(&str),
    ) -> Option<ImageIds> {
        let runtimes: Vec<&str> = scopes
            .iter()
            .filter_map(|s| s.name.strip_prefix("runtime:"))
            .collect();
        if runtimes.is_empty() {
            return None;
        }

        let manifests = match self.fetch_manifests(target).await {
            Ok(m) => m,
            Err(e) => {
                warn(&format!(
                    "no build manifest: extension scopes carry no image id ({e:#})"
                ));
                return None;
            }
        };

        let missing: Vec<&str> = runtimes
            .iter()
            .filter(|r| !manifests.contains_key(**r))
            .copied()
            .collect();
        if !missing.is_empty() {
            warn(&format!(
                "no build manifest for runtime(s) {}: extension scopes carry no image id",
                missing.join(", ")
            ));
        }

        let mut images = ImageIds::default();
        for (name, manifest) in &manifests {
            for scope in images.merge(ImageIds::from_manifest(manifest, name)) {
                warn(&format!(
                    "runtimes' build manifests disagree on {scope}: it carries no build id (rebuild the stale runtime)"
                ));
            }
        }
        Some(images)
    }

    /// Run `MANIFEST_SCRIPT` in the SDK container and parse its output.
    async fn fetch_manifests(&self, target: &str) -> Result<BTreeMap<String, serde_json::Value>> {
        let composed = self.composed_config()?;
        let config = &composed.config;
        let container_image = config.get_sdk_image().cloned().ok_or_else(|| {
            anyhow::anyhow!("No container image specified in config under 'sdk.image'.")
        })?;

        let container = SdkContainer::from_config(&self.config_path, config)?;
        let run_config = RunConfig {
            container_image,
            target: target.to_string(),
            command: MANIFEST_SCRIPT.to_string(),
            source_environment: false,
            use_entrypoint: true,
            interactive: false,
            repo_url: config.get_sdk_repo_url(),
            repo_release: config.get_sdk_repo_release(),
            container_args: config.merge_sdk_container_args(self.container_args.as_ref()),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };

        let out = container.run_in_container_capture(run_config).await?;
        if !out.success {
            anyhow::bail!(
                "the manifest discovery script exited non-zero inside the SDK container.{}",
                sysroot_scan::stderr_tail(&out.stderr)
            );
        }
        Ok(parse_manifests(&out.stdout))
    }

    /// The scope `scope`'s rpm database was seeded from when that is a
    /// dependency rather than the rootfs, with the dependency's name:
    /// `ext:<runtime>/<first dependency>` for a runtime's extension, and
    /// `ext:<first dependency>` for the runtime-less install-tree scope, which
    /// `ext/install.rs` seeds from the same first dependency.
    fn seed_scope_of(
        dependencies: &BTreeMap<String, Vec<String>>,
        scope: &str,
    ) -> Option<(String, String)> {
        let rest = scope.strip_prefix("ext:")?;
        let (runtime, name) = match rest.split_once('/') {
            Some((runtime, name)) => (Some(runtime), name),
            None => (None, rest),
        };
        let first = dependencies.get(name)?.first()?;
        let seed = match runtime {
            Some(runtime) => format!("ext:{runtime}/{first}"),
            None => format!("ext:{first}"),
        };
        Some((seed, first.clone()))
    }

    /// Map the raw dump onto packages, dropping what a scope only sees because
    /// its installroot was seeded from the rootfs.
    #[cfg(test)]
    fn parse_scopes(&self, output: &str) -> Vec<Scope> {
        self.parse_scopes_with(output, &BTreeMap::new())
    }

    /// Map the raw dump onto packages, given each extension's declared
    /// `depends_on` (from the composed config, see `extension_dependencies_of`).
    fn parse_scopes_with(
        &self,
        output: &str,
        dependencies: &BTreeMap<String, Vec<String>>,
    ) -> Vec<Scope> {
        let dumps = sysroot_scan::parse_scopes(output);

        let to_packages = |rows: &[Vec<String>]| -> Vec<Package> {
            rows.iter()
                // A row with any other field count holds a tab inside one of
                // the fields, or is a truncated read. Either way the offsets
                // below have shifted, and mapping it anyway would put a
                // description where a checksum belongs — so it is dropped and
                // counted. Rejoining the tail into SUMMARY would be right only
                // if SUMMARY were the field that held the tab; when it was
                // LICENSE or PACKAGER instead, that recovers a package with a
                // plausible and wrong checksum, which is worse than losing it.
                .filter(|r| r.len() == RPM_SBOM_FIELDS)
                .map(|r| Package {
                    name: r[0].clone(),
                    version: r[1].clone(),
                    release: r[2].clone(),
                    arch: r[3].clone(),
                    epoch: r[4].clone(),
                    license: r[5].clone(),
                    url: r[6].clone(),
                    packager: r[7].clone(),
                    sourcerpm: r[8].clone(),
                    sha256: r[9].clone(),
                    buildtime: r[10].clone(),
                    installtid: r[11].clone(),
                    summary: r[12].clone(),
                })
                .collect()
        };

        // Index each seed's raw rows so a chain also covers packages the
        // first dependency inherited from its own seed.
        let builds_of = |scope: &str| -> Option<BuildsByName> {
            dumps.iter().find(|d| d.scope == scope).map(|d| {
                let mut builds = BuildsByName::new();
                for package in to_packages(&d.rows) {
                    builds
                        .entry(package.name.clone())
                        .or_default()
                        .push(package);
                }
                builds
            })
        };
        let rootfs_packages = dumps
            .iter()
            .find(|d| d.scope == "rootfs")
            .map_or_else(Vec::new, |d| to_packages(&d.rows));
        let rootfs_names: BTreeSet<_> = rootfs_packages
            .iter()
            .map(|p| (p.name.as_str(), p.arch.as_str()))
            .collect();
        let seed_scopes: BTreeSet<_> = dumps
            .iter()
            .filter_map(|d| Self::seed_scope_of(dependencies, &d.scope).map(|(scope, _)| scope))
            .collect();
        let seed_builds: BTreeMap<_, _> = seed_scopes
            .into_iter()
            .filter_map(|scope| {
                let builds = builds_of(&scope)?;
                Some((scope, builds))
            })
            .collect();

        dumps
            .into_iter()
            .filter(|d| self.include_sdk || !BUILD_HOST_SCOPES.contains(&d.scope.as_str()))
            .map(|d| {
                let seeded = is_seeded_scope(&d.scope);
                let mut packages = to_packages(&d.rows);
                // Counted before the seeded filter, which drops rows on
                // purpose. This counts only the ones the mapping could not
                // read.
                let unreadable = d.rows.len().saturating_sub(packages.len());
                let dependency = Self::seed_scope_of(dependencies, &d.scope);
                let dependency_builds = dependency
                    .as_ref()
                    .and_then(|(scope, _)| seed_builds.get(scope));
                let seed = dependency.map(|(scope, dep)| match dependency_builds {
                    Some(builds) => Seed::Scope {
                        name: scope,
                        inherited: builds
                            .values()
                            .flatten()
                            .filter(|p| !rootfs_names.contains(&(p.name.as_str(), p.arch.as_str())))
                            .map(|p| (p.name.clone(), p.arch.clone()))
                            .collect(),
                    },
                    None => Seed::Missing(dep),
                });
                if seeded {
                    // Transaction IDs group rows within this scope. The seed copy
                    // keeps the dependency's IDs, but is made only once: a later
                    // upgrade in the dependency leaves a stale build here, so a
                    // shared ID marks seed rows. Reinstalling the dependency
                    // changes every ID, so other rows match on the full build.
                    let dependency_tids: BTreeSet<&str> = dependency_builds
                        .into_iter()
                        .flat_map(|builds| builds.values().flatten())
                        .map(|p| p.installtid.trim())
                        .collect();
                    let own_tids: BTreeSet<String> = packages
                        .iter()
                        .filter(|p| match dependency_builds {
                            Some(builds) => {
                                !dependency_tids.contains(p.installtid.trim())
                                    && !contains_build(builds, p)
                            }
                            // Rootfs copies can outlive in-place upgrades. A
                            // version change would keep the entire stale transaction.
                            None => !rootfs_names.contains(&(p.name.as_str(), p.arch.as_str())),
                        })
                        .map(|p| p.installtid.trim().to_string())
                        .collect();

                    packages.retain(|p| own_tids.contains(p.installtid.trim()));
                }
                let (components, merge_warnings, fragment_files) =
                    component_files::merge_scope_component_files(&d.fragments);
                let fragment_warnings = d
                    .fragment_skips
                    .iter()
                    .map(|(file, reason)| {
                        format!("{}: {file} {}", d.scope, fragment_skip_cause(reason))
                    })
                    .chain(
                        merge_warnings
                            .into_iter()
                            .map(|w| format!("{}: {w}", d.scope)),
                    )
                    .collect();
                Scope {
                    name: d.scope,
                    root: d.root,
                    packages,
                    failed: d.failed,
                    unreadable,
                    seed,
                    components,
                    fragment_files,
                    fragment_warnings,
                }
            })
            .collect()
    }

    /// A digest of what the document describes, used to make its element IRIs
    /// unique to this device rather than shared by every device on the target.
    ///
    /// Without it the namespace is a pure function of the target, so two
    /// devices both running `qemuarm64` with different package sets emit
    /// documents whose `SpdxDocument`, `software_Sbom` and scope elements all
    /// carry the same `spdxId`. Ingested into one graph they merge, and one
    /// element ends up with both devices' `contains` sets — device A's packages
    /// attributed to device B. Yocto's own `create-spdx-3.0` puts a unique
    /// value in the namespace for the same reason.
    ///
    /// Derived from the content rather than randomly so the document stays
    /// byte-stable: the same installed set must produce the same bytes twice
    /// running, or a consumer diffing two SBOMs sees churn that is not there.
    /// Two devices holding genuinely identical software share a namespace,
    /// which is correct — the documents are then identical too.
    ///
    /// `runtime` is folded in for the same reason: a runtime-scoped document
    /// and the device-wide one differ only by scopes the digest skips when
    /// they are empty, so on a single-runtime project both would otherwise
    /// land on the same `{ns}/sbom` and `{ns}/document` IRIs while asserting
    /// different coverage.
    ///
    /// Each package's rpm header digest is folded in too: two builds of one
    /// NEVRA are different software and become different package elements.
    fn namespace_digest(scopes: &[&Scope], runtime: Option<&str>) -> String {
        let mut hasher = Sha256::new();
        if let Some(r) = runtime {
            hasher.update(format!("runtime\t{r}\n").as_bytes());
        }
        // Sorted, so the digest does not depend on the order the sysroots were
        // discovered in.
        let mut lines: Vec<String> = Vec::new();
        for scope in scopes.iter().filter(|s| !s.packages.is_empty()) {
            for pkg in &scope.packages {
                let (name, epoch, version, release, arch) = pkg.key();
                let header = present(&pkg.sha256).unwrap_or_default();
                lines.push(format!(
                    "{}\t{name}\t{epoch}\t{version}\t{release}\t{arch}\t{header}",
                    scope.name
                ));
            }
        }
        // Only a scan that has components gains lines, so every other scan
        // keeps the namespace it always had.
        for scope in scopes {
            for c in &scope.components {
                let (purl, name, version, license, supplier, homepage, file) = component_key(c);
                lines.push(format!(
                    "{}\tcomponent\t{purl}\t{name}\t{version}\t{license}\t{supplier}\t{homepage}\t{file}",
                    scope.name
                ));
            }
        }
        lines.sort();
        lines.dedup();
        for line in lines {
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        digest[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// `runtime` names the runtime `scopes` was filtered to, if any. The
    /// top-level element is the document's `rootElement`, so a consumer reads
    /// its name as the document's coverage — calling a one-runtime slice the
    /// device SBOM would under-report every package the other runtimes install.
    pub(crate) fn build_document(
        &self,
        scopes: &[Scope],
        target: &str,
        snapshot: Option<&RepoSnapshot>,
        runtime: Option<&str>,
        images: Option<&ImageIds>,
    ) -> serde_json::Value {
        let coverage = match runtime {
            Some(r) => Coverage::Runtime(r),
            None => Coverage::Device,
        };
        let scopes: Vec<&Scope> = scopes.iter().collect();
        self.build_graph(&scopes, target, snapshot, coverage, images)
    }

    /// One SBOM per uploaded image, from the manifest's image ids and the
    /// scan's scope names. An image none of `scopes` maps onto gets no
    /// fragment; a scope of this runtime that maps onto no image is named to
    /// `warn` once and left out.
    pub(crate) fn build_fragments(
        &self,
        scopes: &[Scope],
        manifest: &serde_json::Value,
        target: &str,
        snapshot: Option<&RepoSnapshot>,
        runtime: &str,
        warn: &mut dyn FnMut(&str),
    ) -> Vec<Fragment> {
        let images = ManifestImages::from_manifest(manifest);

        let mut by_image: BTreeMap<&str, Vec<&Scope>> = BTreeMap::new();
        let mut unmapped: Vec<&str> = Vec::new();
        for scope in scopes.iter().filter(|s| s.has_content()) {
            if !in_runtime(&scope.name, runtime) && !scope.name.starts_with("includes:") {
                continue;
            }
            match images.image_for(&scope.name, runtime) {
                Some(image_id) => by_image.entry(image_id).or_default().push(scope),
                None => unmapped.push(&scope.name),
            }
        }
        if !unmapped.is_empty() {
            warn(&format!(
                "{} scope(s) belong to no uploaded image and are left out of the SBOM: {}.",
                unmapped.len(),
                unmapped.join(", ")
            ));
        }

        // Stamps for the scope elements; `images` above only groups scopes.
        let ids = ImageIds::from_manifest(manifest, runtime);
        let mut fragments = Vec::new();
        let mut images_in_order: Vec<(&str, &str)> = Vec::new();
        if let Some(id) = images.os_bundle.as_deref() {
            images_in_order.push((id, "os-bundle"));
        }
        for (name, id) in &images.extensions {
            images_in_order.push((id, name));
        }
        // Content-addressed: two manifest entries can name one image, which
        // gets one fragment, under the first name.
        let mut seen_images = BTreeSet::new();
        for (image_id, artifact_name) in images_in_order {
            if !seen_images.insert(image_id) {
                continue;
            }
            let Some(members) = by_image.get(image_id) else {
                continue;
            };
            let doc = self.build_graph(
                members,
                target,
                snapshot,
                Coverage::Image {
                    image_id,
                    artifact_name,
                },
                Some(&ids),
            );
            let bytes = serde_json::to_vec(&doc).expect("a json! value serializes");
            let digest = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let package_count = doc["@graph"]
                .as_array()
                .map(|g| {
                    g.iter()
                        .filter(|e| {
                            e["type"] == "software_Package"
                                && e.get("software_packageUrl").is_some()
                        })
                        .count()
                })
                .unwrap_or(0);
            if let Some(warning) = oversized_image_warning(artifact_name, image_id, package_count) {
                warn(&warning);
            }
            fragments.push(Fragment {
                image_id: image_id.to_string(),
                artifact_name: artifact_name.to_string(),
                bytes,
                digest,
                package_count,
            });
        }
        fragments
    }

    fn build_graph(
        &self,
        scopes: &[&Scope],
        target: &str,
        snapshot: Option<&RepoSnapshot>,
        coverage: Coverage<'_>,
        images: Option<&ImageIds>,
    ) -> serde_json::Value {
        let runtime = match coverage {
            Coverage::Runtime(r) => Some(r),
            _ => None,
        };
        // An image's namespace is its id: the same image uploaded from two
        // runtimes must produce the same element ids.
        let ns = match coverage {
            Coverage::Image { image_id, .. } => format!(
                "https://avocadolinux.org/spdx/{}/image/{}",
                slug_id(target),
                slug_id(image_id)
            ),
            _ => format!(
                "https://avocadolinux.org/spdx/{}/{}",
                slug_id(target),
                Self::namespace_digest(scopes, runtime)
            ),
        };
        let created = created_timestamp(std::env::var("SOURCE_DATE_EPOCH").ok().as_deref());

        let creation_id = format!("{ns}/creationinfo/1");
        let agent_id = format!("{ns}/agent/avocado");
        let tool_id = format!("{ns}/tool/avocado-cli");

        let mut graph: Vec<serde_json::Value> = vec![
            // Given an id and referenced rather than inlined into every
            // element. CreationInfo never varies within a document, and
            // inlining it costs a quarter of the file.
            serde_json::json!({
                "@id": creation_id,
                "type": "CreationInfo",
                "specVersion": SPEC_VERSION,
                "created": created,
                "createdBy": [agent_id],
                "createdUsing": [tool_id],
            }),
            serde_json::json!({
                "type": "Agent", "spdxId": agent_id,
                "name": "Avocado Linux", "creationInfo": creation_id,
            }),
            serde_json::json!({
                "type": "Tool", "spdxId": tool_id,
                "name": concat!("avocado-cli ", env!("CARGO_PKG_VERSION")),
                "creationInfo": creation_id,
            }),
        ];

        // BTreeMap for de-duplication, and so the `element`, `license` and
        // `supplier` arrays below come out sorted rather than in encounter
        // order.
        //
        // It does not order `@graph` itself: package nodes are pushed as the
        // scopes are walked, so their order is rpm's. Two runs over an
        // unchanged project still produce the same bytes — `rpm -qa` walks an
        // unchanged database the same way each time — but that is rpm's
        // property, not this map's, and the stability test replays a fixed
        // dump so it cannot see the difference.
        let mut emitted: BTreeMap<(String, String, String, String, String, String), String> =
            BTreeMap::new();
        // Ids come from the sorted keys, not rpm's walk order, so two builds
        // of one NEVRA keep the same ids whichever the scan lists first.
        let mut first_seen: BTreeMap<(String, String, String, String, String, String), &Package> =
            BTreeMap::new();
        for pkg in scopes.iter().flat_map(|s| &s.packages) {
            first_seen.entry(package_key(pkg)).or_insert(pkg);
        }
        let mut package_ids = BTreeSet::new();
        let mut id_of: BTreeMap<(String, String, String, String, String, String), String> =
            BTreeMap::new();
        for (key, pkg) in &first_seen {
            // Slugged as one string rather than per component: slugging
            // the parts and joining them lets a dash inside a name
            // trade places with the separator, so `a-b` at version `c`
            // and `a` at version `b-c` would land on the same id.
            let base_id = format!(
                "{ns}/package/{}",
                slug_id(&format!("{}-{}.{}", pkg.name, pkg.evr(), pkg.arch))
            );
            // A different header for the same NEVRA is another package
            // element, even when both live in one image's scopes.
            let id = if package_ids.insert(base_id.clone()) {
                base_id
            } else {
                let header = present(&pkg.sha256).unwrap_or("unknown");
                let suffix: String = header.chars().take(12).collect();
                let candidate = format!("{base_id}-header-{}", slug_id(&suffix));
                let mut id = candidate.clone();
                let mut ordinal = 2;
                // The short suffix is only an element label. Never
                // let two full digests sharing that prefix alias.
                while !package_ids.insert(id.clone()) {
                    id = format!("{candidate}-{ordinal}");
                    ordinal += 1;
                }
                id
            };
            id_of.insert(key.clone(), id);
        }
        // Components get ids of their own under `/component/`, so one that
        // shares a name or package URL with an rpm package is a separate
        // element. Keyed on everything that is emitted, so the same component
        // in two scopes is one element and two different ones never merge.
        let mut first_component: BTreeMap<ComponentKey, &component_files::Component> =
            BTreeMap::new();
        for c in scopes.iter().flat_map(|s| &s.components) {
            first_component.entry(component_key(c)).or_insert(c);
        }
        let mut component_ids: BTreeMap<ComponentKey, String> = BTreeMap::new();
        let mut component_id_set = BTreeSet::new();
        for (key, c) in &first_component {
            let base_id = format!("{ns}/component/{}", slug_id(&c.purl));
            let mut id = base_id.clone();
            let mut ordinal = 2;
            while !component_id_set.insert(id.clone()) {
                id = format!("{base_id}-{ordinal}");
                ordinal += 1;
            }
            component_ids.insert(key.clone(), id);
        }
        let mut emitted_components: BTreeSet<ComponentKey> = BTreeSet::new();
        let mut licenses: BTreeMap<String, String> = BTreeMap::new();
        let mut suppliers: BTreeMap<String, String> = BTreeMap::new();
        let mut scope_ids: Vec<(String, String)> = Vec::new();

        // The licence of the document, which is nothing to do with the licences
        // of what it describes. SPDX 3.0 gives `dataLicense` a range of
        // `AnyLicenseInfo`, so it takes an element reference rather than a
        // string: pointing it straight at `https://spdx.org/licenses/CC0-1.0`
        // would name a node this graph never defines, and the shapes check the
        // class of whatever it resolves to. Seeded into the shared license map
        // so a CC0-licensed package reuses this element instead of minting a
        // second one carrying the same expression.
        let data_license_id = format!("{ns}/license/{}", slug_id("CC0-1.0"));
        licenses.insert("CC0-1.0".to_string(), data_license_id.clone());
        graph.push(serde_json::json!({
            "type": "simplelicensing_LicenseExpression",
            "spdxId": data_license_id,
            "creationInfo": creation_id,
            "simplelicensing_licenseExpression": "CC0-1.0",
        }));

        // A scope holding no package is left out of the document entirely, root
        // and all. The discovery walk globs `includes/*/`, which matches plain
        // directories (`includes/etc`, `includes/var`) as readily as a
        // legacy-layout extension's installroot, and a root asserting that
        // `includes:etc` exists and contains nothing describes a directory as
        // if it were a shipped artifact. The human summary still lists them, so
        // "scanned and empty" stays visible where it belongs.
        for scope in scopes.iter().filter(|s| s.has_content()) {
            let scope_id = format!("{ns}/scope/{}", slug_id(&scope.name));
            let mut scope_element = serde_json::json!({
                "type": "software_Package",
                "spdxId": scope_id,
                "creationInfo": creation_id,
                "name": scope.name,
                "software_primaryPurpose": "archive",
                "comment": format!("avocado sysroot at {}", scope.root),
            });

            // Not folded into scope_id/ns: those feed namespace_digest, which
            // must stay stable across a rebuild that only moves image bytes.
            if let Some(entry) = images.and_then(|images| images.get(&scope.name)) {
                let obj = scope_element
                    .as_object_mut()
                    .expect("json! built an object");
                obj.insert(
                    "externalIdentifier".into(),
                    serde_json::json!([{
                        "type": "ExternalIdentifier",
                        "externalIdentifierType": "other",
                        "identifier": entry.image_id,
                        "issuingAuthority": entry.authority,
                    }]),
                );
                if let Some(sha256) = &entry.sha256 {
                    obj.insert(
                        "verifiedUsing".into(),
                        serde_json::json!([{
                            "type": "Hash",
                            "algorithm": "sha256",
                            "hashValue": sha256,
                        }]),
                    );
                }
            }

            graph.push(scope_element);
            scope_ids.push((scope.name.clone(), scope_id.clone()));

            let mut members: Vec<String> = Vec::new();
            for pkg in &scope.packages {
                let key = package_key(pkg);
                let id = emitted.entry(key.clone()).or_insert_with(|| {
                    let id = id_of[&key].clone();
                    emit_package(
                        &mut graph,
                        &ns,
                        &creation_id,
                        &id,
                        pkg,
                        &mut licenses,
                        &mut suppliers,
                    );
                    id
                });
                members.push(id.clone());
            }
            for c in &scope.components {
                let key = component_key(c);
                let id = &component_ids[&key];
                if emitted_components.insert(key) {
                    emit_component(
                        &mut graph,
                        &ns,
                        &creation_id,
                        id,
                        c,
                        &mut licenses,
                        &mut suppliers,
                    );
                }
                members.push(id.clone());
            }
            members.sort();
            members.dedup();

            // Non-empty by construction — the loop skips empty scopes — which
            // matters because `Relationship.to` is min_count=1 and the SPDX
            // SHACL shapes reject an empty one.
            graph.push(serde_json::json!({
                "type": "Relationship",
                "spdxId": format!("{ns}/rel/contains/{}", slug_id(&scope.name)),
                "creationInfo": creation_id,
                "from": scope_id,
                "relationshipType": "contains",
                "to": members,
            }));
        }

        // An extension is not a peer of the runtime carrying it. The project
        // declares it under that runtime and the runtime is what ships, so a
        // flat list of roots throws away the composition the user wrote — from
        // the document alone there is no way back to which runtime a given
        // extension belongs to.
        //
        // Two scopes keep their root: a legacy `ext:<name>`, whose name carries
        // no runtime to attach to, and an extension whose runtime installed no
        // packages of its own, since that runtime has no element here to hang
        // from. Both are described rather than dropped.
        let by_name: BTreeMap<&str, &str> = scope_ids
            .iter()
            .map(|(n, id)| (n.as_str(), id.as_str()))
            .collect();
        let parent_of = |name: &str| -> Option<&str> {
            // Only `ext:<runtime>/<name>` names a runtime; a legacy `ext:<name>`
            // has no separator and falls out here.
            let (runtime, _) = name.strip_prefix("ext:")?.split_once('/')?;
            by_name.get(format!("runtime:{runtime}").as_str()).copied()
        };

        let mut children: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut roots: Vec<String> = Vec::new();
        for (name, id) in &scope_ids {
            match parent_of(name) {
                Some(parent) => children.entry(parent).or_default().push(id.clone()),
                None => roots.push(id.clone()),
            }
        }
        for (parent, mut kids) in children {
            kids.sort();
            graph.push(serde_json::json!({
                "type": "Relationship",
                "spdxId": format!(
                    "{ns}/rel/contains-extensions/{}",
                    parent.rsplit('/').next().unwrap_or(parent)
                ),
                "creationInfo": creation_id,
                "from": parent,
                "relationshipType": "contains",
                "to": kids,
            }));
        }

        let sbom_id = format!("{ns}/sbom");
        let (sbom_name, sbom_comment) = match coverage {
            Coverage::Runtime(r) => (
                format!("avocado {target} runtime {r} SBOM"),
                format!(
                    "Describes what runtime {r} installs, and so what runs on the device \
                     under it: the transitive closure read from each of its sysroots' RPM \
                     databases, not what avocado.yaml declares. Other runtimes in this \
                     project are not covered."
                ),
            ),
            Coverage::Device => (
                format!("avocado {target} device SBOM"),
                "Describes what this project installs, and so what runs on the device: the \
                 transitive closure read from each sysroot's RPM database, not what \
                 avocado.yaml declares."
                    .to_string(),
            ),
            Coverage::Image {
                image_id,
                artifact_name,
            } => (
                format!("avocado {target} image {artifact_name} SBOM"),
                format!(
                    "Describes what image {image_id} ({artifact_name}) carries: the packages \
                     read from the RPM database of each sysroot packed into it. Other images \
                     of the same runtime are not covered."
                ),
            ),
        };
        let mut sbom_element = serde_json::json!({
            "type": "software_Sbom",
            "spdxId": sbom_id,
            "creationInfo": creation_id,
            "name": sbom_name,
            // "deployed", not "build". A Yocto build emits SPDX for the same
            // packages under `build`; this describes what was installed, which
            // is the whole reason the document exists.
            "software_sbomType": ["deployed"],
            // `software_sbomType` says this to a machine; this says it to a
            // person (criterion 4).
            "comment": sbom_comment,
            "rootElement": roots,
            // Every scope belongs in `element`, roots and extensions alike. A
            // consumer that enumerates the collection through `element` — the
            // one property that says what the collection holds — would
            // otherwise never reach the per-scope packages, and so never reach
            // the `contains` relationships that carry which sysroot holds
            // what. That placement is the entire reason this is one document
            // rather than five. An extension is no longer a root once its
            // runtime carries it, so listing only the roots here would leave
            // the runtime's `contains` pointing outside the collection. Fragment
            // components belong here for the same reason: an image document has
            // no other collection to reach them through.
            "element": emitted
                .values()
                .cloned()
                .chain(emitted_components.iter().map(|k| component_ids[k].clone()))
                .chain(scope_ids.iter().map(|(_, id)| id.clone()))
                .collect::<Vec<_>>(),
        });

        // Where the packages came from. Without it the document is unjoinable:
        // nothing in it says which feed, channel, or immutable snapshot
        // produced these RPMs, so it cannot be tied back to the build's own
        // SPDX documents, matched against an advisory feed, or re-resolved.
        //
        // Only the lockfile's pinned snapshot is used. The config's declared
        // release and channel say what was asked for rather than what was
        // resolved, and a channel head moves — recording those as provenance
        // would be a claim this document cannot support.
        if let Some(snap) = snapshot {
            let el = sbom_element
                .as_object_mut()
                .expect("a json! object literal is an object");
            let minted = snap
                .created
                .as_deref()
                .map(|c| format!(", minted {c}"))
                .unwrap_or_default();
            // An org's private feed is not "the Avocado feed", and its subtree
            // sits under `orgs/<org>/`; `feed_channel` carries that.
            let feed = match &snap.org {
                Some(org) => format!(
                    "organization {org}'s private {}/{} feed",
                    snap.release, snap.channel
                ),
                None => format!("Avocado {}/{} feed", snap.release, snap.channel),
            };
            el.insert(
                "description".into(),
                serde_json::json!(format!(
                    "Packages resolved from the {feed}, snapshot {}{}.",
                    snap.snapshot, minted
                )),
            );
            if let Some(repo) = &snap.repo_url {
                el.insert(
                    "externalRef".into(),
                    serde_json::json!([{
                        "type": "ExternalRef",
                        "externalRefType": "buildMeta",
                        "locator": [format!(
                            "{}/{}/{}/snapshots/{}/target/{target}/",
                            repo.trim_end_matches('/'),
                            snap.release,
                            snap.feed_channel(),
                            snap.snapshot
                        )],
                        "comment": "Immutable feed subtree these packages were resolved from.",
                    }]),
                );
            }
        }
        graph.push(sbom_element);

        // Mints no new element — only id lists drawn from the loops above, so
        // one of these can be handed over as "just this runtime".
        //
        // After the device SBOM and before `SpdxDocument`: existing tests take
        // the first `software_Sbom` in `@graph` as the device one. An image
        // fragment is one collection by contract, so it gets none of these.
        let group_list = match coverage {
            Coverage::Image { .. } => Vec::new(),
            _ => groups(scopes),
        };
        for (group, members) in group_list {
            if let (Group::Runtime(r), Some(scoped)) = (group, runtime) {
                if r == scoped {
                    continue;
                }
            }
            let (key, name, sbom_type, comment, ext_prefix) = match group {
                Group::Runtime(r) => (
                    format!("runtime:{r}"),
                    format!("avocado {target} runtime {r} SBOM"),
                    "deployed",
                    "Describes what this runtime installs, and so what runs on the device: the \
                     transitive closure read from each sysroot's RPM database, not what \
                     avocado.yaml declares.",
                    // Its extensions are members but not roots, as `parent_of`
                    // has it for the device SBOM.
                    Some(format!("ext:{r}/")),
                ),
                Group::Extension(full) => (
                    full.to_string(),
                    format!("avocado {target} extension {full} SBOM"),
                    "deployed",
                    "Describes what this extension adds on top of the rootfs it was seeded \
                     from, and so what it contributes to whatever runs on the device.",
                    None,
                ),
                Group::BuildHost => (
                    "build-host".to_string(),
                    format!("avocado {target} build host SBOM"),
                    "build",
                    "Describes the build host's own sysroots — what produced the image, not \
                     what runs on the device.",
                    None,
                ),
            };

            let mut element_ids: BTreeSet<String> = BTreeSet::new();
            for scope in &members {
                if let Some(id) = by_name.get(scope.name.as_str()) {
                    element_ids.insert((*id).to_string());
                }
                for pkg in &scope.packages {
                    let (pn, epoch, version, release, arch) = pkg.key();
                    let pkg_key = (
                        pn.to_string(),
                        epoch.to_string(),
                        version.to_string(),
                        release.to_string(),
                        arch.to_string(),
                        present(&pkg.sha256).unwrap_or_default().to_string(),
                    );
                    if let Some(id) = emitted.get(&pkg_key) {
                        element_ids.insert(id.clone());
                    }
                }
                for c in &scope.components {
                    element_ids.insert(component_ids[&component_key(c)].clone());
                }
            }

            let mut root_ids: Vec<String> = members
                .iter()
                .filter(|s| !ext_prefix.as_deref().is_some_and(|p| s.name.starts_with(p)))
                .filter_map(|s| by_name.get(s.name.as_str()).map(|id| (*id).to_string()))
                .collect();
            root_ids.sort();

            graph.push(serde_json::json!({
                "type": "software_Sbom",
                "spdxId": format!("{ns}/sbom/{}", slug_id(&key)),
                "creationInfo": creation_id,
                "name": name,
                "software_sbomType": [sbom_type],
                // Not `description`: the snapshot provenance block above uses
                // that key.
                "comment": comment,
                "rootElement": root_ids,
                "element": element_ids.into_iter().collect::<Vec<_>>(),
            }));
        }

        let document_name = match coverage {
            Coverage::Image { image_id, .. } => {
                format!("avocado-{}-image-{}-sbom", slug(target), slug(image_id))
            }
            _ => format!("avocado-{}-sbom", slug(target)),
        };
        graph.push(serde_json::json!({
            "type": "SpdxDocument",
            "spdxId": format!("{ns}/document"),
            "creationInfo": creation_id,
            "name": document_name,
            "rootElement": [sbom_id],
            "profileConformance": ["core", "software", "simpleLicensing"],
            "dataLicense": data_license_id,
        }));

        serde_json::json!({ "@context": CONTEXT, "@graph": graph })
    }

    /// The summary a `--output json` caller gets on stdout once the document
    /// itself has gone to a file. Same numbers as the human table, in the one
    /// shape that stream promised to carry.
    fn summary_json(
        &self,
        scopes: &[Scope],
        path: Option<&str>,
        packages: usize,
        occurrences: usize,
    ) -> serde_json::Value {
        serde_json::json!({
            "output_path": path,
            "packages": packages,
            "occurrences": occurrences,
            "include_sdk": self.include_sdk,
            "scopes": scopes
                .iter()
                .map(|s| {
                    let mut entry =
                        serde_json::json!({ "name": s.name, "packages": s.packages.len() });
                    // Only a scope that has components gains the key, so a
                    // scan without them summarises as it always did.
                    if !s.components.is_empty() {
                        entry["components"] = s.components.len().into();
                    }
                    entry
                })
                .collect::<Vec<_>>(),
        })
    }

    /// Package elements the document carries: one per NEVRA and rpm header.
    fn distinct_packages(scopes: &[Scope]) -> usize {
        scopes
            .iter()
            .flat_map(|s| &s.packages)
            .map(|p| (p.key(), present(&p.sha256).unwrap_or_default()))
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn print_summary(&self, scopes: &[Scope], path: Option<&str>) {
        let distinct = Self::distinct_packages(scopes);
        let occurrences: usize = scopes.iter().map(|s| s.packages.len()).sum();

        // With `--output json` the document itself has gone to a file, so what
        // stdout owes a caller is the same summary in the one shape it agreed
        // to parse. Printing the human table here would put unparseable lines
        // on a stream a consumer reads as JSON.
        if self.output.is_json() {
            emit_json_object(&self.summary_json(scopes, path, distinct, occurrences));
            return;
        }

        for scope in scopes {
            if scope.components.is_empty() {
                println!("{:<40} {:>6}", scope.name, scope.packages.len());
            } else {
                println!(
                    "{:<40} {:>6}  (+{} component(s))",
                    scope.name,
                    scope.packages.len(),
                    scope.components.len()
                );
            }
        }
        if occurrences > distinct {
            print_info(
                &format!(
                    "{} package occurrence(s) across scopes resolve to {} distinct package(s); \
                     one shared by two sysroots is one SPDX element with two containments.",
                    occurrences, distinct
                ),
                OutputLevel::Normal,
            );
        }
        if !self.include_sdk {
            print_info(
                "The SDK and target sysroot are excluded: they run on the build host and ship \
                 nothing. Pass --include-sdk to audit them too.",
                OutputLevel::Normal,
            );
        }
        if let Some(path) = path {
            print_success(
                &format!("{} package(s) written to {path}.", distinct),
                OutputLevel::Normal,
            );
            // Pointed at rather than done for you, and the offline route
            // named first.
            //
            // The reference SPDX Java Tools are the authority on conformance
            // and the easiest way to reach them is a web service that keeps
            // every upload for about ten days and serves it back without
            // authentication. This document names every package and version on
            // the target, so whether it can be published is the operator's
            // call, made on a document they can read first. Naming only the
            // upload would push every user toward the answer that cannot be
            // taken back.
            print_info(
                &format!(
                    "To check {path} against the SPDX 3.0.1 shapes without it leaving this \
                     machine: `pyshacl -s spdx-model.ttl -e spdx-model.ttl -f human {path}` \
                     (shapes: https://spdx.org/rdf/3.0.1/spdx-model.ttl; the -e is required, or \
                     class constraints pass vacuously). For the reference SPDX tools' verdict, \
                     upload it to https://tools.spdx.org/app/validate/ as JSONLD — but that site \
                     keeps uploads for about ten days and serves them without authentication, so \
                     do not upload a package list that is confidential."
                ),
                OutputLevel::Normal,
            );
        }
    }
}

type ComponentKey = (String, String, String, String, String, String, String);

fn component_key(c: &component_files::Component) -> ComponentKey {
    (
        c.purl.clone(),
        c.name.clone(),
        c.version.clone(),
        c.license.clone().unwrap_or_default(),
        c.supplier.clone().unwrap_or_default(),
        c.homepage.clone().unwrap_or_default(),
        c.source_file.clone(),
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_package(
    graph: &mut Vec<serde_json::Value>,
    ns: &str,
    creation_id: &str,
    id: &str,
    pkg: &Package,
    licenses: &mut BTreeMap<String, String>,
    suppliers: &mut BTreeMap<String, String>,
) {
    let mut element = serde_json::json!({
        "type": "software_Package",
        "spdxId": id,
        "creationInfo": creation_id,
        "name": pkg.name,
        "software_packageVersion": pkg.evr(),
        "software_primaryPurpose": "install",
        "software_packageUrl": pkg.purl(),
    });
    let obj = element.as_object_mut().expect("json! built an object");

    // A recipe name is a claim about where the package came from, and rpm
    // writes `(none)` for a row that has no source rpm at all — `gpg-pubkey`,
    // the pseudo-package dnf installs when it imports a repo signing key.
    // "recipe: (none)" reads as a recipe called `(none)`, so the line is left
    // out rather than filled with rpm's placeholder.
    if let Some(recipe) = pkg.recipe() {
        obj.insert(
            "software_attributionText".into(),
            serde_json::json!([format!("recipe: {recipe}")]),
        );
    }

    if let Some(summary) = present(&pkg.summary) {
        obj.insert("summary".into(), summary.into());
    }
    if let Some(url) = present(&pkg.url) {
        obj.insert("software_homePage".into(), url.into());
    }
    if let Some(built) = spdx_time(&pkg.buildtime) {
        obj.insert("builtTime".into(), built.into());
    }
    if let Some(sha) = present(&pkg.sha256) {
        obj.insert(
            "verifiedUsing".into(),
            serde_json::json!([{
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": sha,
                // The digest of the rpm header, which survives installation.
                // The .rpm file is gone by then, so this is not a checksum of
                // the artifact that was delivered, and a consumer must not
                // treat it as one.
                "comment": "rpm SHA256HEADER, not a digest of the .rpm file",
            }]),
        );
    }
    if let Some(packager) = present(&pkg.packager) {
        let sup_id = supplier_agent(graph, ns, creation_id, packager, suppliers);
        obj.insert("suppliedBy".into(), sup_id.into());
    }
    graph.push(element);

    declared_license(graph, ns, creation_id, id, &pkg.license, licenses);
}

/// The Agent element for `packager`, pushed on first use.
fn supplier_agent(
    graph: &mut Vec<serde_json::Value>,
    ns: &str,
    creation_id: &str,
    packager: &str,
    suppliers: &mut BTreeMap<String, String>,
) -> String {
    // The map is the record of what has been emitted; a miss is the only
    // signal needed. Scanning the graph for the id instead would be a
    // second source of truth, and quadratic in the package count.
    match suppliers.get(packager) {
        Some(id) => id.clone(),
        None => {
            // `/supplier/`, not `/agent/`: the tool's own agent is at
            // `{ns}/agent/avocado`, and `slug_id("avocado")` is `avocado`
            // unchanged, so a package whose PACKAGER is that bare string
            // would land two different Agents on one spdxId.
            let id = format!("{ns}/supplier/{}", slug_id(packager));
            suppliers.insert(packager.to_string(), id.clone());
            graph.push(serde_json::json!({
                "type": "Agent", "spdxId": id,
                "name": packager, "creationInfo": creation_id,
            }));
            id
        }
    }
}

/// A component an extension declares in a component file, as a package of
/// its scope. It carries no verification value and no rpm package URL:
/// Connect reads a sha256 in a package's verification list as an rpm header
/// digest and keys on it, and an rpm purl as an rpm database row.
fn emit_component(
    graph: &mut Vec<serde_json::Value>,
    ns: &str,
    creation_id: &str,
    id: &str,
    component: &component_files::Component,
    licenses: &mut BTreeMap<String, String>,
    suppliers: &mut BTreeMap<String, String>,
) {
    let mut element = serde_json::json!({
        "type": "software_Package",
        "spdxId": id,
        "creationInfo": creation_id,
        "name": component.name,
        "software_packageVersion": component.version,
        "software_primaryPurpose": "install",
        "software_packageUrl": component.purl,
        "comment": format!("declared by SBOM fragment {}", component.source_file),
    });
    let obj = element.as_object_mut().expect("json! built an object");
    if let Some(url) = component.homepage.as_deref().and_then(present) {
        obj.insert("software_homePage".into(), url.into());
    }
    if let Some(supplier) = component.supplier.as_deref().and_then(present) {
        let sup_id = supplier_agent(graph, ns, creation_id, supplier, suppliers);
        obj.insert("suppliedBy".into(), sup_id.into());
    }
    graph.push(element);

    // An absent license is no claim at all, where an rpm row with an unset
    // tag asserts NOASSERTION.
    if let Some(license) = component.license.as_deref().and_then(present) {
        declared_license(graph, ns, creation_id, id, license, licenses);
    }
}

/// The `hasDeclaredLicense` relationship from `id`, with the shared license
/// element for `raw` pushed on first use.
fn declared_license(
    graph: &mut Vec<serde_json::Value>,
    ns: &str,
    creation_id: &str,
    id: &str,
    raw: &str,
    licenses: &mut BTreeMap<String, String>,
) {
    // Licenses are shared elements referenced by id rather than repeated: 273
    // packages draw on 31 distinct expressions on a real project.
    let expr = spdx_license(raw);
    let lic_id = match licenses.get(&expr) {
        Some(id) => id.clone(),
        None => {
            let id = format!("{ns}/license/{}", slug_id(&expr));
            licenses.insert(expr.clone(), id.clone());
            graph.push(serde_json::json!({
                "type": "simplelicensing_LicenseExpression",
                "spdxId": id,
                "creationInfo": creation_id,
                "simplelicensing_licenseExpression": expr,
            }));
            id
        }
    };
    graph.push(serde_json::json!({
        "type": "Relationship",
        "spdxId": format!("{ns}/rel/declared-license/{}", id.rsplit('/').next().unwrap_or(id)),
        "creationInfo": creation_id,
        "from": id,
        "relationshipType": "hasDeclaredLicense",
        "to": [lic_id],
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_HEADER: &str = "b6042ed7a9d91889953b11b0456135d5b1bff1bee22a4ff197076e041dff6c85";

    fn cmd(include_sdk: bool) -> SbomCommand {
        SbomCommand::new(
            "avocado.yaml".to_string(),
            None,
            None,
            include_sdk,
            false,
            None,
            OutputFormat::Json,
        )
    }

    /// One row in the shape `RPM_SBOM_FORMAT` produces, with no epoch and a
    /// fixed install transaction — the shape a plain rootfs row has.
    fn row(name: &str, version: &str, release: &str, arch: &str, license: &str) -> String {
        row_full(name, version, release, arch, license, "(none)", 1000)
    }

    /// The same row with the two fields that carry identity beyond the NVRA:
    /// the epoch, and the transaction that installed it.
    fn row_full(
        name: &str,
        version: &str,
        release: &str,
        arch: &str,
        license: &str,
        epoch: &str,
        installtid: u64,
    ) -> String {
        format!(
            "{name}\t{version}\t{release}\t{arch}\t{epoch}\t{license}\thttps://example.invalid\t\
             Avocado Developers <info@avocadolinux.org>\t{name}-{version}-{release}.src.rpm\t\
             {TEST_HEADER}\t1684449060\t{installtid}\tA package\n",
        )
    }

    /// Split a purl back into its parts, the way a consumer would.
    ///
    /// Written here rather than asserted against a fixed string: the point is
    /// that the components survive the round trip, and a literal expectation
    /// would pass just as happily on a purl whose boundaries had moved.
    fn parse_purl(purl: &str) -> (String, String, String, String, Vec<(String, String)>) {
        let rest = purl.strip_prefix("pkg:").expect("purl scheme");
        let (before_qual, qual) = match rest.split_once('?') {
            Some((a, b)) => (a, b),
            None => (rest, ""),
        };
        let (path, version) = match before_qual.rsplit_once('@') {
            Some((a, b)) => (a, b),
            None => (before_qual, ""),
        };
        let mut segments = path.splitn(3, '/');
        let typ = segments.next().unwrap_or_default().to_string();
        let namespace = segments.next().unwrap_or_default().to_string();
        let name = segments.next().unwrap_or_default().to_string();
        let qualifiers = qual
            .split('&')
            .filter(|q| !q.is_empty())
            .map(|q| {
                let (k, v) = q.split_once('=').unwrap_or((q, ""));
                (k.to_string(), v.to_string())
            })
            .collect();
        (typ, namespace, name, version.to_string(), qualifiers)
    }

    fn decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// A Package with only the purl-relevant fields worth setting.
    fn blank() -> Package {
        Package {
            name: String::new(),
            version: String::new(),
            release: String::new(),
            arch: String::new(),
            epoch: "(none)".into(),
            license: "MIT".into(),
            url: "(none)".into(),
            packager: "(none)".into(),
            sourcerpm: "x-1.0-r0.src.rpm".into(),
            sha256: "(none)".into(),
            buildtime: "1684449060".into(),
            installtid: "1700000000".into(),
            summary: "(none)".into(),
        }
    }

    #[test]
    fn a_purl_round_trips_for_the_shapes_a_real_device_holds() {
        // Nothing in the SPDX shapes validates this field, so it needs its own
        // test: a malformed purl passes SHACL and fails silently downstream.
        // These are the awkward shapes on a real qemuarm64 rootfs.
        for (name, version, release, arch) in [
            ("libssl3", "3.5.7", "r0.2", "cortexa57"),
            // `+` in the name: 29 of 273 packages carry one.
            ("libstdc++6", "13.2.0", "r0.2", "cortexa57"),
            // The form Yocto gives a git recipe, and the `-` -> `+` rewrite
            // package_rpm.bbclass applies to a hyphenated PKGV.
            ("ldconfig", "2.39+git0+ce65d944e3", "r0.2", "cortexa57"),
            ("libedit", "20230828+3.1", "r1.2", "cortexa57"),
        ] {
            let p = Package {
                name: name.into(),
                version: version.into(),
                release: release.into(),
                arch: arch.into(),
                ..blank()
            };
            let purl = p.purl();
            let (typ, ns, got_name, got_version, quals) = parse_purl(&purl);
            assert_eq!(typ, "rpm", "{purl}");
            assert_eq!(ns, "avocado", "{purl}");
            assert_eq!(decode(&got_name), name, "{purl}");
            assert_eq!(
                decode(&got_version),
                format!("{version}-{release}"),
                "{purl}"
            );
            assert_eq!(
                quals,
                vec![("arch".to_string(), arch.to_string())],
                "{purl}"
            );
            // `+` is not a purl separator and must survive literally: encoding
            // it would make this purl stop matching the one a scanner builds
            // from the same rpm.
            assert!(!purl.contains("%2B"), "{purl}");
        }
    }

    #[test]
    fn a_component_holding_a_purl_separator_is_encoded() {
        // None of these can come out of rpm today. They are pinned because the
        // failure is silent: a literal `@` in a name moves the version boundary
        // and a parser reads a different package, with nothing to say so.
        for (raw, encoded) in [
            ("a@b", "a%40b"),
            ("a/b", "a%2Fb"),
            ("a?b", "a%3Fb"),
            ("a#b", "a%23b"),
            ("a:b", "a%3Ab"),
            ("a%b", "a%25b"),
            ("a&b", "a%26b"),
            ("a=b", "a%3Db"),
            ("a b", "a%20b"),
        ] {
            assert_eq!(purl_encode(raw), encoded);
        }
        // And the ones that must not move.
        for raw in ["libstdc++6", "2.39+git0+ce65d944e3", "a.b-c_d", "cortexa57"] {
            assert_eq!(purl_encode(raw), raw);
        }
    }

    #[test]
    fn an_encoded_component_still_round_trips() {
        let p = Package {
            name: "weird@name".into(),
            version: "1.0?x".into(),
            release: "r0".into(),
            arch: "noarch".into(),
            ..blank()
        };
        let purl = p.purl();
        let (_, _, name, version, quals) = parse_purl(&purl);
        assert_eq!(decode(&name), "weird@name");
        assert_eq!(decode(&version), "1.0?x-r0");
        assert_eq!(quals, vec![("arch".to_string(), "noarch".to_string())]);
    }

    #[test]
    fn yocto_license_strings_become_spdx_expressions() {
        assert_eq!(spdx_license("LGPL-2.1-or-later"), "LGPL-2.1-or-later");
        assert_eq!(
            spdx_license("GPL-2.0-only & LGPL-2.1-or-later"),
            "GPL-2.0-only AND LGPL-2.1-or-later"
        );
        assert_eq!(spdx_license("MIT | Apache-2.0"), "MIT OR Apache-2.0");
        // Not on the SPDX list, so it has to be declared unresolvable rather
        // than emitted as if a consumer could look it up.
        assert_eq!(
            spdx_license("GPL-2.0-only & bzip2-1.0.4"),
            "GPL-2.0-only AND LicenseRef-bzip2-1.0.4"
        );
        assert_eq!(spdx_license("PD"), "LicenseRef-PD");
        assert_eq!(spdx_license("   "), "NOASSERTION");
        assert_eq!(
            spdx_license("(MIT | ISC) & Zlib"),
            "( MIT OR ISC ) AND Zlib"
        );
    }

    #[test]
    fn the_recipe_survives_a_version_that_holds_dashes() {
        let mut p = pkg("glibc-bin", "2.39+git0+ce65d944e3", "r0.2");
        p.sourcerpm = "glibc-2.39+git0+ce65d944e3-r0.2.src.rpm".to_string();
        assert_eq!(p.recipe(), Some("glibc"));

        // A recipe name with dashes of its own.
        p.sourcerpm = "util-linux-2.39.3-r0.2.src.rpm".to_string();
        assert_eq!(p.recipe(), Some("util-linux"));
    }

    #[test]
    fn a_package_with_no_source_rpm_claims_no_recipe() {
        // rpm writes `(none)` for an unset tag, and `gpg-pubkey` — installed by
        // dnf when it imports a repo signing key — has neither a source rpm nor
        // an arch. Emitted verbatim, the document states a recipe named
        // `(none)` and a purl no scanner can match against the same rpm.
        let mut p = pkg("gpg-pubkey", "3fa7e0328081bff6", "a4d3d5e9");
        p.sourcerpm = "(none)".to_string();
        p.arch = "(none)".to_string();

        assert_eq!(p.recipe(), None);

        let purl = p.purl();
        assert!(
            !purl.contains("(none)") && !purl.contains("arch="),
            "an absent arch is dropped rather than carried as a qualifier that matches nothing; \
             got: {purl}"
        );
        assert!(
            purl.starts_with("pkg:rpm/avocado/gpg-pubkey@3fa7e0328081bff6-a4d3d5e9"),
            "the rest of the purl is unchanged; got: {purl}"
        );

        // The epoch qualifier has to keep its leading `?` now that `arch` is
        // no longer guaranteed to be the first one.
        p.epoch = "2".to_string();
        assert_eq!(
            p.purl(),
            "pkg:rpm/avocado/gpg-pubkey@3fa7e0328081bff6-a4d3d5e9?epoch=2"
        );
    }

    #[test]
    fn a_package_with_no_recipe_carries_no_attribution_line() {
        // The document side of the same row: an absent recipe means the
        // property is left off, the way every other unset tag is, rather than
        // emitted as prose naming a recipe that does not exist.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row(
                "gpg-pubkey",
                "3fa7e0328081bff6",
                "a4d3d5e9",
                "(none)",
                "MIT"
            ),
        );

        let c = cmd(false);
        let mut scopes = c.parse_scopes(&dump);
        scopes[0].packages[0].sourcerpm = "(none)".to_string();

        let doc = c.build_document(&scopes, "qemuarm64", None, None, None);
        let pkg = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "gpg-pubkey")
            .expect("the package is in the document");

        assert!(pkg.get("software_attributionText").is_none(), "got: {pkg}");
        assert!(
            !pkg["software_packageUrl"]
                .as_str()
                .unwrap()
                .contains("(none)"),
            "got: {pkg}"
        );
    }

    fn pkg(name: &str, version: &str, release: &str) -> Package {
        Package {
            name: name.to_string(),
            version: version.to_string(),
            release: release.to_string(),
            arch: "cortexa57".to_string(),
            epoch: "(none)".to_string(),
            license: "MIT".to_string(),
            url: "(none)".to_string(),
            packager: "(none)".to_string(),
            sourcerpm: format!("{name}-{version}-{release}.src.rpm"),
            sha256: "(none)".to_string(),
            buildtime: "1684449060".to_string(),
            installtid: "1000".to_string(),
            summary: "(none)".to_string(),
        }
    }

    #[test]
    fn rpm_none_and_a_bad_timestamp_leave_the_property_out() {
        assert_eq!(present("(none)"), None);
        assert_eq!(present("  "), None);
        assert_eq!(present(" x "), Some("x"));
        assert_eq!(
            spdx_time("1684449060").as_deref(),
            Some("2023-05-18T22:31:00Z")
        );
        // The spec pins the format, so an unparseable epoch must drop the
        // property rather than emit something the shapes reject.
        assert_eq!(spdx_time("not-a-number"), None);
    }

    #[test]
    fn a_package_in_two_scopes_is_one_element_with_two_containments() {
        // The whole reason this command emits one document rather than one per
        // scope: split across files, rootfs's libc6 and initramfs's libc6 are
        // two SPDX elements, and a scanner counts the same exposure twice.
        let dump = format!(
            "##SCOPE\trootfs\t/opt/_avocado/qemuarm64/rootfs\n{}{}\
             ##SCOPE\tinitramfs\t/opt/_avocado/qemuarm64/initramfs\n{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "LGPL-2.1-or-later"),
            row("busybox", "1.36.1", "r0.2", "cortexa57", "GPL-2.0-only"),
            row("libc6", "2.39", "r0.2", "cortexa57", "LGPL-2.1-or-later"),
        );

        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        assert_eq!(scopes.len(), 2);

        let doc = c.build_document(&scopes, "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let packages: Vec<&str> = graph
            .iter()
            .filter(|e| e["type"] == "software_Package")
            .filter_map(|e| e["name"].as_str())
            .collect();
        // Two real packages plus the two scope roots, and libc6 exactly once.
        assert_eq!(packages.iter().filter(|n| **n == "libc6").count(), 1);

        let contains: Vec<&serde_json::Value> = graph
            .iter()
            .filter(|e| e["relationshipType"] == "contains")
            .collect();
        assert_eq!(contains.len(), 2);
        let libc_id = graph
            .iter()
            .find(|e| e["name"] == "libc6")
            .and_then(|e| e["spdxId"].as_str())
            .unwrap();
        assert_eq!(
            contains
                .iter()
                .filter(|r| r["to"].as_array().unwrap().iter().any(|t| t == libc_id))
                .count(),
            2,
            "one element, contained by both scopes"
        );

        let sbom = graph.iter().find(|e| e["type"] == "software_Sbom").unwrap();
        assert_eq!(sbom["software_sbomType"][0], "deployed");
        // The two distinct packages and the two scope roots: libc6 is one
        // element however many scopes hold it, and the roots are members of
        // the collection they root.
        assert_eq!(sbom["element"].as_array().unwrap().len(), 4);
        assert_eq!(sbom["rootElement"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_different_rpm_header_moves_the_namespace() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT")
        );
        let c = cmd(false);
        let mut scopes = c.parse_scopes(&dump);
        let digest = |scopes: &[Scope]| {
            SbomCommand::namespace_digest(&scopes.iter().collect::<Vec<_>>(), None)
        };
        scopes[0].packages[0].sha256 = "a".repeat(64);
        let a = digest(&scopes);
        scopes[0].packages[0].sha256 = "b".repeat(64);
        assert_ne!(a, digest(&scopes));
    }

    #[test]
    fn package_ids_do_not_depend_on_scan_order() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}##SCOPE\tinitramfs\t/initramfs\n{}",
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
        );
        let c = cmd(false);
        let mut scopes = c.parse_scopes(&dump);
        scopes[0].packages[0].sha256 = "b".repeat(64);
        scopes[1].packages[0].sha256 = "a".repeat(64);
        let ids_by_header = |scopes: &[Scope]| -> BTreeMap<String, String> {
            let doc = c.build_document(scopes, "qemuarm64", None, None, None);
            doc["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["name"] == "curl")
                .map(|e| {
                    (
                        e["verifiedUsing"][0]["hashValue"]
                            .as_str()
                            .unwrap()
                            .to_string(),
                        e["spdxId"].as_str().unwrap().to_string(),
                    )
                })
                .collect()
        };
        let forward = ids_by_header(&scopes);
        scopes.reverse();
        let reversed = ids_by_header(&scopes);
        assert_eq!(forward.len(), 2);
        assert_eq!(forward, reversed);
    }

    #[test]
    fn two_manifest_entries_naming_one_image_get_one_fragment() {
        let dump = format!(
            "##SCOPE\text:dev/a\t/a\n{}##SCOPE\text:dev/b\t/b\n{}",
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            row("zlib", "1.3.1", "r0.0", "cortexa57", "Zlib"),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let manifest = serde_json::json!({
            "extensions": [
                {"name": "a", "version": "1.0", "image_id": "same-image"},
                {"name": "b", "version": "1.0", "image_id": "same-image"},
            ],
        });
        let fragments =
            c.build_fragments(&scopes, &manifest, "qemuarm64", None, "dev", &mut |_| {});
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].image_id, "same-image");
        assert_eq!(fragments[0].package_count, 2);
    }

    #[test]
    fn the_summary_counts_each_rpm_header_as_its_own_package() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}##SCOPE\tinitramfs\t/initramfs\n{}",
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
        );
        let c = cmd(false);
        let mut scopes = c.parse_scopes(&dump);
        scopes[0].packages[0].sha256 = "a".repeat(64);
        scopes[1].packages[0].sha256 = "a".repeat(64);
        assert_eq!(SbomCommand::distinct_packages(&scopes), 1);
        scopes[1].packages[0].sha256 = "b".repeat(64);
        assert_eq!(SbomCommand::distinct_packages(&scopes), 2);
    }

    #[test]
    fn different_headers_for_one_nevra_survive_in_one_image_fragment() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\tinitramfs\t/initramfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}{}",
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            row("curl", "8.5.0", "r0.0", "cortexa57", "MIT"),
            // A real runtime transaction includes something beyond the base;
            // otherwise the scan intentionally classifies it as seeded data.
            row("app-marker", "1.0", "r0.0", "cortexa57", "MIT"),
        );
        let c = cmd(false);
        let mut scopes = c.parse_scopes(&dump);
        // The last two deliberately share the shortened id suffix. The full
        // digest is the dedup key, and even shortened-id collisions must not
        // merge elements or misattribute their scopes.
        let headers = [
            "a".repeat(64),
            "b".repeat(64),
            format!("{}{}", "b".repeat(12), "c".repeat(52)),
        ];
        for (scope, header) in scopes.iter_mut().zip(&headers) {
            scope.packages[0].sha256 = header.clone();
        }
        for count in [2, 3] {
            let mut warnings = Vec::new();
            let fragments = c.build_fragments(
                &scopes[..count],
                &jetson_manifest(),
                "qemuarm64",
                None,
                "dev",
                &mut |warning| warnings.push(warning.to_string()),
            );
            assert!(warnings.is_empty());
            assert_eq!(fragments.len(), 1);
            let doc: serde_json::Value = serde_json::from_slice(&fragments[0].bytes).unwrap();
            let graph = doc["@graph"].as_array().unwrap();
            let packages: Vec<_> = graph.iter().filter(|e| e["name"] == "curl").collect();
            assert_eq!(packages.len(), count);
            let ids: BTreeSet<_> = packages
                .iter()
                .map(|p| p["spdxId"].as_str().unwrap())
                .collect();
            assert_eq!(ids.len(), count, "every artifact has a distinct element id");
            for (scope, header) in scopes[..count].iter().zip(&headers) {
                let element = packages
                    .iter()
                    .find(|p| p["verifiedUsing"][0]["hashValue"] == *header)
                    .unwrap();
                let scope_id = &graph.iter().find(|e| e["name"] == scope.name).unwrap()["spdxId"];
                let contains = graph
                    .iter()
                    .find(|e| {
                        e["relationshipType"] == "contains"
                            && e["from"] == *scope_id
                            && e["to"]
                                .as_array()
                                .is_some_and(|members| members.contains(&element["spdxId"]))
                    })
                    .unwrap();
                let curl_members: Vec<_> = contains["to"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|id| ids.contains(id.as_str().unwrap()))
                    .collect();
                assert_eq!(curl_members, vec![&element["spdxId"]]);
            }
            let second = packages
                .iter()
                .find(|p| p["verifiedUsing"][0]["hashValue"] == headers[1])
                .unwrap();
            assert!(second["spdxId"]
                .as_str()
                .unwrap()
                .ends_with(&format!("-header-{}", &headers[1][..12])));
            // The first occurrence keeps exactly the id a single-header input
            // had. The existing stability test covers repeated generation.
            let single = c.build_fragments(
                &scopes[..1],
                &jetson_manifest(),
                "qemuarm64",
                None,
                "dev",
                &mut |_| {},
            );
            let single_doc: serde_json::Value = serde_json::from_slice(&single[0].bytes).unwrap();
            let single_id = &single_doc["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == "curl")
                .unwrap()["spdxId"];
            let first = packages
                .iter()
                .find(|p| p["verifiedUsing"][0]["hashValue"] == headers[0])
                .unwrap();
            assert_eq!(&first["spdxId"], single_id);
        }
    }

    /// Every `spdxId` in the graph carrying the given element name.
    fn ids_named(graph: &[serde_json::Value], name: &str) -> Vec<String> {
        graph
            .iter()
            .filter(|e| e["name"] == name)
            .filter_map(|e| e["spdxId"].as_str())
            .map(str::to_string)
            .collect()
    }

    fn strings(v: &serde_json::Value) -> Vec<&str> {
        v.as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn an_extension_hangs_from_the_runtime_that_carries_it() {
        // The project declares an extension under a runtime and the runtime is
        // what ships. Left as sibling roots, the document cannot say which
        // runtime a given extension belongs to.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.0",
                "cortexa57",
                "MIT",
                "(none)",
                2000
            ),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 3000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let runtime = ids_named(graph, "runtime:dev").remove(0);
        let ext = ids_named(graph, "ext:dev/app").remove(0);

        let sbom = graph.iter().find(|e| e["type"] == "software_Sbom").unwrap();
        let roots = strings(&sbom["rootElement"]);
        assert!(roots.contains(&runtime.as_str()));
        assert!(
            !roots.contains(&ext.as_str()),
            "an extension carried by a runtime is not a peer of it"
        );

        // Still a member of the collection: the containment below would
        // otherwise point at an element the SBOM does not hold.
        assert!(strings(&sbom["element"]).contains(&ext.as_str()));

        assert!(
            graph.iter().any(|e| {
                e["relationshipType"] == "contains"
                    && e["from"] == runtime.as_str()
                    && strings(&e["to"]).contains(&ext.as_str())
            }),
            "the runtime contains its extension"
        );
    }

    #[test]
    fn a_legacy_extension_naming_no_runtime_stays_a_root() {
        // The discovery walk still matches a flat `extensions/<name>` layout,
        // whose scope name carries no runtime to attach to. Describing it as a
        // root beats guessing at a parent.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:app\t/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 3000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();
        let ext = ids_named(graph, "ext:app").remove(0);

        let sbom = graph.iter().find(|e| e["type"] == "software_Sbom").unwrap();
        assert!(strings(&sbom["rootElement"]).contains(&ext.as_str()));
    }

    #[test]
    fn provenance_names_the_snapshot_the_packages_were_resolved_from() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT")
        );
        let c = cmd(false);
        let snap = RepoSnapshot {
            release: "2024".into(),
            channel: "edge".into(),
            snapshot: "5".into(),
            // Trailing slash on purpose: it is a configured value, and the
            // locator must not come out with a doubled separator.
            repo_url: Some("https://repo.avocadolinux.org/".into()),
            created: Some("2026-07-08T02:17:53Z".into()),
            org: None,
        };

        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", Some(&snap), None, None);
        let graph = doc["@graph"].as_array().unwrap();
        let sbom = graph.iter().find(|e| e["type"] == "software_Sbom").unwrap();

        let description = sbom["description"].as_str().unwrap();
        assert!(description.contains("2024/edge"), "{description}");
        assert!(description.contains("snapshot 5"), "{description}");

        assert_eq!(sbom["externalRef"][0]["externalRefType"], "buildMeta");
        assert_eq!(
            sbom["externalRef"][0]["locator"][0],
            "https://repo.avocadolinux.org/2024/edge/snapshots/5/target/qemuarm64/"
        );

        // Unpinned, the document says nothing rather than repeating the
        // release and channel the config asked for: the channel head moves, so
        // that would be provenance the document cannot stand behind.
        let bare = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let bare = bare["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "software_Sbom")
            .unwrap()
            .clone();
        assert!(bare.get("description").is_none());
        assert!(bare.get("externalRef").is_none());

        // An org pin names the org and points at the org's subtree, which is
        // where the private host serves the snapshot.
        let org_snap = RepoSnapshot {
            org: Some("acme-org".into()),
            repo_url: Some("https://repos.peridio.com/private".into()),
            ..snap.clone()
        };
        let doc = c.build_document(
            &c.parse_scopes(&dump),
            "qemuarm64",
            Some(&org_snap),
            None,
            None,
        );
        let sbom = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "software_Sbom")
            .unwrap()
            .clone();
        let description = sbom["description"].as_str().unwrap();
        assert!(description.contains("acme-org"), "{description}");
        assert!(!description.contains("Avocado"), "{description}");
        assert_eq!(
            sbom["externalRef"][0]["locator"][0],
            "https://repos.peridio.com/private/2024/orgs/acme-org/edge/snapshots/5/target/qemuarm64/"
        );
    }

    #[test]
    fn the_document_licenses_itself_with_an_element_not_a_url() {
        // `dataLicense` ranges over AnyLicenseInfo, so pointing it at the bare
        // license-list URL would name a node this graph never defines and the
        // shapes would have nothing to check the class of.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            // A CC0 package shares the document's own license element rather
            // than minting a second one carrying the same expression.
            row("public-domain-thing", "1.0", "r0.0", "cortexa57", "CC0-1.0"),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let spdx_doc = graph.iter().find(|e| e["type"] == "SpdxDocument").unwrap();
        let license_id = spdx_doc["dataLicense"].as_str().unwrap();

        let cc0: Vec<&serde_json::Value> = graph
            .iter()
            .filter(|e| e["simplelicensing_licenseExpression"] == "CC0-1.0")
            .collect();
        assert_eq!(cc0.len(), 1, "one element for one expression");
        assert_eq!(cc0[0]["type"], "simplelicensing_LicenseExpression");
        assert_eq!(cc0[0]["spdxId"], license_id);
    }

    #[test]
    fn source_date_epoch_pins_the_timestamp_that_would_otherwise_be_now() {
        // The one field that varies between two runs over an unchanged
        // sysroot. Pinned, the whole document is byte-stable, which is what
        // the content-derived namespace exists to deliver.
        assert_eq!(
            created_timestamp(Some("1720404000")),
            "2024-07-08T02:00:00Z"
        );
        // Whitespace survives the shell and the exporting tool.
        assert_eq!(created_timestamp(Some(" 0 ")), "1970-01-01T00:00:00Z");

        // Anything unusable falls back to now rather than to a fixed epoch: a
        // typo silently dating every document to 1970 is worse than a document
        // that is honestly not reproducible.
        for bad in [None, Some(""), Some("yesterday"), Some("1.5e9")] {
            assert_ne!(created_timestamp(bad), "1970-01-01T00:00:00Z");
        }
    }

    #[test]
    fn a_seeded_scope_does_not_claim_the_rootfs_database_it_was_given() {
        // ext/install.rs copies $AVOCADO_PREFIX/rootfs/var/lib/rpm into the
        // extension's installroot so dnf can resolve against the base. Listing
        // those as the extension's contents would say every extension ships the
        // whole base system.
        //
        // `myapp` carries a later transaction than the seed because that is
        // what it would have: the copy happens when the installroot is
        // created, and anything the extension installs is a transaction after
        // it.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 2000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        assert_eq!(ext.packages.len(), 1);
        assert_eq!(ext.packages[0].name, "myapp");
    }

    fn deps(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|d| d.to_string()).collect()))
            .collect()
    }

    fn ext_names<'a>(scopes: &'a [Scope], scope: &str) -> Vec<&'a str> {
        scopes
            .iter()
            .find(|s| s.name == scope)
            .unwrap_or_else(|| panic!("no scope {scope}"))
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .collect()
    }

    #[test]
    fn seed_dep_three_level_chain() {
        // base is seeded from the rootfs and installs cuda; app is seeded
        // from base, so its database arrives holding libc6 and cuda.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["myapp"]);
        assert_eq!(ext_names(&scopes, "ext:dev/base"), vec!["cuda"]);
    }

    fn assert_dependent_builds(
        rootfs: &str,
        seed: &str,
        dependent: &str,
        expected: &[(&str, &str, &str, &str)],
    ) {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/x/dev/base\n{seed}\
             ##SCOPE\text:dev/app\t/x/dev/app\n{dependent}\
             ##SCOPE\text:base\t/x/base\n{seed}\
             ##SCOPE\text:app\t/x/app\n{dependent}",
        );
        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        for scope in ["ext:dev/app", "ext:app"] {
            let packages = &scopes.iter().find(|s| s.name == scope).unwrap().packages;
            let builds: Vec<_> = packages
                .iter()
                .map(|p| {
                    (
                        p.name.as_str(),
                        p.version.as_str(),
                        p.arch.as_str(),
                        p.sha256.as_str(),
                    )
                })
                .collect();
            assert_eq!(builds, expected, "{scope}");
        }
    }

    fn libfoo(version: &str, epoch: &str, tid: u64) -> String {
        row_full("libfoo", version, "r0", "cortexa57", "MIT", epoch, tid)
    }

    #[test]
    fn seed_dep_keeps_different_version_in_its_own_transaction() {
        assert_dependent_builds(
            "",
            &libfoo("2", "(none)", 2000),
            &libfoo("1", "(none)", 3000),
            &[("libfoo", "1", "cortexa57", TEST_HEADER)],
        );
    }

    #[test]
    fn seed_dep_keeps_same_version_with_different_header() {
        let rebuilt_header = "a".repeat(64);
        assert_dependent_builds(
            "",
            &libfoo("2", "(none)", 2000),
            &libfoo("2", "(none)", 3000).replace(TEST_HEADER, &rebuilt_header),
            &[("libfoo", "2", "cortexa57", &rebuilt_header)],
        );
    }

    #[test]
    fn seed_dep_keeps_same_name_with_different_architecture() {
        let noarch = row_full("libfoo", "2", "r0", "noarch", "MIT", "(none)", 3000);
        assert_dependent_builds(
            "",
            &libfoo("2", "(none)", 2000),
            &noarch,
            &[("libfoo", "2", "noarch", TEST_HEADER)],
        );
    }

    #[test]
    fn seed_dep_matches_only_one_of_two_architectures_of_the_same_name() {
        let seed_arch = libfoo("2", "(none)", 2000);
        let seed_noarch = row_full("libfoo", "2", "r0", "noarch", "MIT", "(none)", 2000);
        let app_arch = libfoo("1", "(none)", 3000);
        let app_noarch = row_full("libfoo", "2", "r0", "noarch", "MIT", "(none)", 4000);
        assert_dependent_builds(
            "",
            &format!("{seed_arch}{seed_noarch}"),
            &format!("{app_arch}{app_noarch}"),
            &[("libfoo", "1", "cortexa57", TEST_HEADER)],
        );
    }

    #[test]
    fn seed_dep_keeps_replacement_of_a_build_inherited_from_rootfs() {
        // The current rootfs already has the replacement, but the dependency
        // still holds the older build from when its own database was seeded.
        let inherited = libfoo("1", "(none)", 1000);
        let current_rootfs = libfoo("2", "(none)", 2000);
        let replacement = libfoo("2", "(none)", 3000);
        assert_dependent_builds(
            &current_rootfs,
            &inherited,
            &replacement,
            &[("libfoo", "2", "cortexa57", TEST_HEADER)],
        );
    }

    #[test]
    fn seed_dep_drops_seed_transaction_after_dependency_upgrade() {
        // app was seeded when base held libfoo 1 and libbar 1; base later
        // upgraded libfoo, which app's copy never sees.
        let libbar = row_full("libbar", "1", "r0", "cortexa57", "MIT", "(none)", 2000);
        let zlib = row_full("zlib", "1", "r0", "cortexa57", "MIT", "(none)", 3000);
        assert_dependent_builds(
            "",
            &format!("{}{libbar}", libfoo("2", "(none)", 2500)),
            &format!("{}{libbar}{zlib}", libfoo("1", "(none)", 2000)),
            &[("zlib", "1", "cortexa57", TEST_HEADER)],
        );
    }

    #[test]
    fn seed_dep_drops_identical_reinstall() {
        assert_dependent_builds(
            "",
            &libfoo("2", "(none)", 2000),
            &libfoo("2", "(none)", 3000),
            &[],
        );
    }

    #[test]
    fn seed_dep_drops_transaction_matching_seed_including_inherited_rows() {
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 2000);
        let seed = format!("{rootfs}{}", libfoo("2", "(none)", 2000));
        assert_dependent_builds(&rootfs, &seed, &seed, &[]);
    }

    #[test]
    fn seed_dep_keeps_matching_rows_in_a_transaction_with_a_different_build() {
        let seed_libfoo = libfoo("2", "(none)", 2000);
        let seed_libbar = row_full("libbar", "1", "r0", "cortexa57", "MIT", "(none)", 2000);
        let app_libbar = row_full("libbar", "1", "r0", "cortexa57", "MIT", "(none)", 3000);
        assert_dependent_builds(
            "",
            &format!("{seed_libfoo}{seed_libbar}"),
            &format!("{}{app_libbar}", libfoo("1", "(none)", 3000)),
            &[
                ("libfoo", "1", "cortexa57", TEST_HEADER),
                ("libbar", "1", "cortexa57", TEST_HEADER),
            ],
        );
    }

    #[test]
    fn seed_dep_treats_zero_and_absent_epoch_as_equal() {
        assert_dependent_builds(
            "",
            &libfoo("2", "0", 2000),
            &libfoo("2", "(none)", 3000),
            &[],
        );
    }

    #[test]
    fn seed_dep_matches_by_nevra_if_either_header_is_missing() {
        let with_header = libfoo("2", "(none)", 3000);
        let without_header = with_header.replace(TEST_HEADER, "(none)");
        assert_dependent_builds("", &with_header, &without_header, &[]);
        assert_dependent_builds("", &without_header, &with_header, &[]);
    }

    #[test]
    fn seed_dep_own_transaction_overlap_kept() {
        // app upgrades libfoo, which base holds, in the same transaction that
        // installs myapp. The transaction installed something new, so it is
        // kept whole.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("libfoo", "1.0", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("libfoo", "1.1", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["libfoo", "myapp"]);
        assert_eq!(ext_names(&scopes, "ext:dev/base"), vec!["cuda", "libfoo"]);
    }

    #[test]
    fn seed_dep_two_dependencies_first_only() {
        // The seed is the first dependency (ext/install.rs); what only the
        // second one holds is the extension's own as far as the database can
        // tell.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}\
             ##SCOPE\text:dev/other\t/runtimes/dev/extensions/other\n{rootfs}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("onlyother", "1.0", "r0", "cortexa57", "MIT", "(none)", 2500),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("onlyother", "1.0", "r0", "cortexa57", "MIT", "(none)", 2500),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base", "other"])]));
        assert_eq!(
            ext_names(&scopes, "ext:dev/app"),
            vec!["onlyother", "myapp"]
        );
    }

    /// A composed config, not a hand-built map: the dependency name carries a
    /// `{{ avocado.target }}` template that composition interpolates, and one
    /// extension declares two dependencies of which only the first seeds.
    #[test]
    fn a_composed_config_seeds_each_scope_from_its_first_declared_dependency() {
        fn no_warn(_: &str) {}
        let yaml = r#"
default_target: jetson-agx-orin
supported_targets:
  - jetson-agx-orin
runtimes:
  j5012:
    target-jetson-agx-orin:
      extensions:
        - user-fleet
        - user-nav
extensions:
  "avocado-bsp-{{ avocado.target }}":
    version: "1.0.0"
    packages: { nvidia: '*' }
  user-nvidia:
    version: "1.0.0"
    depends_on:
      - "avocado-bsp-{{ avocado.target }}"
    packages: { cuda: '*' }
  user-fleet:
    version: "1.0.0"
    depends_on:
      - user-nvidia
      - user-other
    packages: { caddy: '*' }
  user-other:
    version: "1.0.0"
    packages: { onlyother: '*' }
  user-nav:
    version: "1.0.0"
    depends_on:
      - user-nvidia
    packages: { user-microros: '*' }
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, yaml).unwrap();
        let composed = Config::load_composed(path.to_str().unwrap(), Some("jetson-agx-orin"))
            .expect("composes");

        let map = extension_dependencies_of(&composed, "jetson-agx-orin", no_warn);
        assert_eq!(
            map,
            deps(&[
                ("user-nvidia", &["avocado-bsp-jetson-agx-orin"]),
                ("user-fleet", &["user-nvidia", "user-other"]),
                ("user-nav", &["user-nvidia"]),
            ])
        );

        // One scope's dump: the rootfs row every installroot is seeded with,
        // then the rows its database holds.
        let scope_dump = |name: &str, rows: &[(&str, u64)]| -> String {
            let mut s = format!("##SCOPE\t{name}\t/x/{name}\n");
            s.push_str(&row_full(
                "libc6",
                "2.39",
                "r0",
                "cortexa57",
                "MIT",
                "(none)",
                1000,
            ));
            for (p, t) in rows {
                s.push_str(&row_full(p, "1", "r0", "cortexa57", "MIT", "(none)", *t));
            }
            s
        };
        let bsp_rows = [("nvidia", 2000)];
        let nvidia_rows = [("nvidia", 2000), ("cuda", 2500)];
        // user-fleet's second dependency is not its seed, so what only
        // user-other holds stays in user-fleet's own list.
        let fleet_rows = [
            ("nvidia", 2000),
            ("cuda", 2500),
            ("onlyother", 2700),
            ("caddy", 3000),
        ];
        let nav_rows = [("nvidia", 2000), ("cuda", 2500), ("user-microros", 3000)];

        for prefix in ["ext:j5012/", "ext:"] {
            let name = |ext: &str| format!("{prefix}{ext}");
            let mut dump = String::from("##SCOPE\trootfs\t/rootfs\n");
            dump.push_str(&row_full(
                "libc6",
                "2.39",
                "r0",
                "cortexa57",
                "MIT",
                "(none)",
                1000,
            ));
            dump.push_str(&scope_dump(&name("avocado-bsp-jetson-agx-orin"), &bsp_rows));
            dump.push_str(&scope_dump(&name("user-nvidia"), &nvidia_rows));
            dump.push_str(&scope_dump(&name("user-fleet"), &fleet_rows));
            dump.push_str(&scope_dump(&name("user-nav"), &nav_rows));

            let scopes = cmd(false).parse_scopes_with(&dump, &map);
            let names = |ext: &str| ext_names(&scopes, &name(ext));
            assert_eq!(names("avocado-bsp-jetson-agx-orin"), vec!["nvidia"]);
            assert_eq!(names("user-nvidia"), vec!["cuda"]);
            assert_eq!(names("user-fleet"), vec!["onlyother", "caddy"]);
            assert_eq!(names("user-nav"), vec!["user-microros"]);
        }
    }

    #[test]
    fn seed_dep_none_matches_rootfs_rule() {
        // No declared dependency: only the rootfs transaction is dropped, so
        // a package another extension also holds stays.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("base", &[])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["cuda", "myapp"]);
        assert_eq!(ext_names(&scopes, "ext:dev/base"), vec!["cuda"]);
    }

    #[test]
    fn a_dependency_with_no_scope_is_reported_and_the_rootfs_is_still_subtracted() {
        // app declares base, but the scan holds no base scope. The rootfs rule
        // still applies, and without a warning the chained seed that was left
        // in place would go unnoticed.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}",
            row_full("zlib", "1.3", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["myapp"]);
        assert_eq!(
            seeding_warnings(&scopes),
            vec![
                "ext:dev/app declares dependency base, but base has no scope in the scan, so \
                 only the rootfs transactions were subtracted from it. Its installroot was \
                 seeded from base, so what it reports may still include packages inherited \
                 from base."
                    .to_string()
            ]
        );
    }

    #[test]
    fn a_chained_scope_as_large_as_its_seed_is_warned_about() {
        // The subtraction against base failed: app's database holds base's rows
        // in the same transaction as its own package, so the rule cannot tell
        // them apart and keeps the transaction whole. base's database held 3
        // rows (the rootfs one and two of its own), and app reports 3.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(
            seeding_warnings(&scopes),
            vec![
                "ext:dev/app still reports 2 of the 2 packages in ext:dev/base, the scope its \
                 installroot was seeded from. Either it re-installs most of them, or the \
                 inherited packages could not be told apart from its own."
                    .to_string()
            ]
        );
    }

    #[test]
    fn a_total_leak_is_warned_about_even_when_the_seed_inherited_a_large_rootfs() {
        // base's database holds 4 rootfs rows and 2 of its own. app leaks both
        // own rows. Against all 6 rows that is 2 of 6, under the threshold;
        // against base's 2 own packages it is all of them.
        let rootfs_rows = |tid: u32| {
            ["a", "b", "c", "d"]
                .iter()
                .map(|n| row_full(n, "1", "r0", "cortexa57", "MIT", "(none)", tid.into()))
                .collect::<String>()
        };
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{}{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}{}{}",
            rootfs_rows(1000),
            rootfs_rows(1000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 2000),
            rootfs_rows(1000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        let warnings = seeding_warnings(&scopes);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("still reports 2 of the 2 packages in ext:dev/base")),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_healthy_chain_emits_no_warning() {
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}{}{}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{}{}{}",
            row_full("zlib", "1.3", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("bash", "5.2", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["myapp"]);
        assert!(seeding_warnings(&scopes).is_empty());
    }

    #[test]
    fn a_chain_adding_more_than_the_seeds_own_packages_emits_no_warning() {
        // base inherits four rootfs packages and adds two, so it reports 2 once
        // the seed is subtracted but its database held 6 rows. app is seeded
        // from that database and adds eight of its own: more than base's 6
        // unsubtracted rows, sharing none of them. A size comparison would warn
        // on every healthy chain whose dependent outgrows its seed (492 against
        // 359 on a real project); only overlap with the seed marks a failure.
        let rootfs = format!(
            "{}{}{}{}",
            row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("zlib", "1.3", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("bash", "5.2", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("sed", "4.9", "r0", "cortexa57", "MIT", "(none)", 1000),
        );
        let base_own = format!(
            "{}{}",
            row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 2000),
        );
        let app_own: String = (0..8)
            .map(|i| {
                row_full(
                    &format!("myapp{i}"),
                    "1.0",
                    "r0",
                    "cortexa57",
                    "MIT",
                    "(none)",
                    3000,
                )
            })
            .collect();
        // The rootfs holds more packages than any extension here, so the
        // rootfs tripwire stays quiet and only the chain rule is exercised.
        let rootfs_extra: String = (0..8)
            .map(|i| {
                row_full(
                    &format!("r{i}"),
                    "1",
                    "r0",
                    "cortexa57",
                    "MIT",
                    "(none)",
                    1000,
                )
            })
            .collect();
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}{rootfs_extra}\
             ##SCOPE\text:dev/base\t/runtimes/dev/extensions/base\n{rootfs}{base_own}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{rootfs}{base_own}{app_own}",
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/base"), vec!["cuda", "cudnn"]);
        assert_eq!(ext_names(&scopes, "ext:dev/app").len(), 8);
        assert_eq!(seeding_warnings(&scopes), Vec::<String>::new());
    }

    /// A seed `ext:dev/base` of 1 rootfs package and 9 of its own (10 in all),
    /// and an `ext:dev/app` whose dump is that seed plus `app_tx`, the rows of
    /// its own transaction.
    fn overlap_dump(app_tx: &str) -> String {
        let row = |n: &str, tid| row_full(n, "1", "r0", "cortexa57", "MIT", "(none)", tid);
        let rootfs = row("libc6", 1000);
        let base_own: String = (0..9).map(|i| row(&format!("p{i}"), 2000)).collect();
        format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/base\t/x/base\n{rootfs}{base_own}\
             ##SCOPE\text:dev/app\t/x/app\n{rootfs}{base_own}{app_tx}"
        )
    }

    #[test]
    fn a_chained_scope_reinstalling_a_few_seed_packages_emits_no_warning() {
        // app re-installs p0 and p1 in its own transaction and adds 20: it
        // shares 2 of the seed's 10 packages, a legitimate partial overlap.
        let row = |n: &str| row_full(n, "2", "r0", "cortexa57", "MIT", "(none)", 3000);
        let mut tx = format!("{}{}", row("p0"), row("p1"));
        tx.extend((0..20).map(|i| row(&format!("n{i}"))));

        let scopes = cmd(false).parse_scopes_with(&overlap_dump(&tx), &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:dev/app").len(), 22);
        assert_eq!(seeding_warnings(&scopes), Vec::<String>::new());
    }

    #[test]
    fn a_chained_scope_still_holding_most_seed_packages_warns() {
        // app's own transaction carries p0..p5 beside myapp, so the rule keeps
        // it whole: 6 of the seed's 10 packages remain.
        let row = |n: &str| row_full(n, "2", "r0", "cortexa57", "MIT", "(none)", 3000);
        let mut tx = row("myapp");
        tx.extend((0..6).map(|i| row(&format!("p{i}"))));

        let scopes = cmd(false).parse_scopes_with(&overlap_dump(&tx), &deps(&[("app", &["base"])]));
        assert_eq!(
            seeding_warnings(&scopes),
            vec![
                "ext:dev/app still reports 6 of the 9 packages in ext:dev/base, the scope its \
                 installroot was seeded from. Either it re-installs most of them, or the \
                 inherited packages could not be told apart from its own."
                    .to_string()
            ]
        );
    }

    /// One extension in all three names the scan gives it, each seeded from
    /// the same dependency's scope of the same layout.
    fn three_layout_dump() -> String {
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let cuda = row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000);
        let myapp = row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000);
        let mut dump = format!("##SCOPE\trootfs\t/rootfs\n{rootfs}");
        for name in ["ext:dev/base", "ext:j5012/base", "ext:base"] {
            dump.push_str(&format!("##SCOPE\t{name}\t/x/base\n{rootfs}{cuda}"));
        }
        for name in ["ext:dev/app", "ext:j5012/app", "ext:app"] {
            dump.push_str(&format!("##SCOPE\t{name}\t/x/app\n{rootfs}{cuda}{myapp}"));
        }
        dump
    }

    #[test]
    fn seed_dep_legacy_scope_names_are_subtracted() {
        // The install tree's `ext:<name>` scope names no runtime, and
        // ext/install.rs seeds it from the first dependency's sysroot just the
        // same.
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let cuda = row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:base\t/extensions/base\n{rootfs}{cuda}\
             ##SCOPE\text:app\t/extensions/app\n{rootfs}{cuda}{}",
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:app"), vec!["myapp"]);
        assert_eq!(ext_names(&scopes, "ext:base"), vec!["cuda"]);
        assert_eq!(seeding_warnings(&scopes), Vec::<String>::new());
    }

    #[test]
    fn seed_dep_both_layouts_in_one_dump_are_all_subtracted() {
        // A project scanned with a runtime holds ext:<runtime>/<name> for each
        // runtime plus the runtime-less install-tree scope.
        let scopes =
            cmd(false).parse_scopes_with(&three_layout_dump(), &deps(&[("app", &["base"])]));
        for name in ["ext:dev/app", "ext:j5012/app", "ext:app"] {
            assert_eq!(ext_names(&scopes, name), vec!["myapp"], "{name}");
        }
        for name in ["ext:dev/base", "ext:j5012/base", "ext:base"] {
            assert_eq!(ext_names(&scopes, name), vec!["cuda"], "{name}");
        }
        assert_eq!(seeding_warnings(&scopes), Vec::<String>::new());
    }

    #[test]
    fn seed_dep_legacy_scope_whose_seed_is_missing_warns_and_uses_the_rootfs_rule() {
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}{}\
             ##SCOPE\text:app\t/extensions/app\n{rootfs}{}",
            row_full("zlib", "1.3", "r0", "cortexa57", "MIT", "(none)", 1000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:app"), vec!["myapp"]);
        assert_eq!(
            seeding_warnings(&scopes),
            vec![
                "ext:app declares dependency base, but base has no scope in the scan, so \
                 only the rootfs transactions were subtracted from it. Its installroot was \
                 seeded from base, so what it reports may still include packages inherited \
                 from base."
                    .to_string()
            ]
        );
    }

    #[test]
    fn seed_dep_legacy_three_level_chain() {
        let rootfs = row_full("libc6", "2.39", "r0", "cortexa57", "MIT", "(none)", 1000);
        let cuda = row_full("cuda", "12", "r0", "cortexa57", "MIT", "(none)", 2000);
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:base\t/extensions/base\n{rootfs}{cuda}\
             ##SCOPE\text:mid\t/extensions/mid\n{rootfs}{cuda}{}\
             ##SCOPE\text:app\t/extensions/app\n{rootfs}{cuda}{}{}",
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("cudnn", "9", "r0", "cortexa57", "MIT", "(none)", 3000),
            row_full("myapp", "1.0", "r0", "cortexa57", "MIT", "(none)", 4000),
        );

        let scopes =
            cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["mid"]), ("mid", &["base"])]));
        assert_eq!(ext_names(&scopes, "ext:app"), vec!["myapp"]);
        assert_eq!(ext_names(&scopes, "ext:mid"), vec!["cudnn"]);
        assert_eq!(ext_names(&scopes, "ext:base"), vec!["cuda"]);
    }

    #[test]
    fn upload_fragments_leave_out_the_runtime_less_extension_scopes() {
        // Subtracting the legacy scopes must not pull them into a runtime's
        // upload: build_fragments keeps only the scopes in_runtime names.
        let c = cmd(false);
        let dump = three_layout_dump();
        let scopes = c.parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
        let manifest = serde_json::json!({
            "os_bundle": {"image_id": "os-image"},
            "extensions": [
                {"name": "base", "image_id": "base-image"},
                {"name": "app", "image_id": "app-image"},
            ],
        });
        let mut warnings: Vec<String> = Vec::new();
        let fragments = c.build_fragments(&scopes, &manifest, "jetson", None, "dev", &mut |w| {
            warnings.push(w.to_string())
        });

        assert!(warnings.is_empty(), "{warnings:?}");
        let counts: BTreeMap<&str, usize> = fragments
            .iter()
            .map(|f| (f.image_id.as_str(), f.package_count))
            .collect();
        assert_eq!(
            counts,
            BTreeMap::from([("os-image", 1), ("base-image", 1), ("app-image", 1)])
        );
        for fragment in &fragments {
            let text = String::from_utf8(fragment.bytes.clone()).unwrap();
            for name in ["ext:app", "ext:base", "ext:j5012/app", "ext:j5012/base"] {
                assert!(
                    !text.contains(&format!("\"{name}\"")),
                    "{name} leaked into {}",
                    fragment.artifact_name
                );
            }
        }
    }

    #[test]
    fn a_rootfs_seeded_scope_is_compared_against_the_rootfs_only() {
        // No declared dependency: a scope as large as the rootfs is named for
        // the rootfs tripwire alone, and the dependency tripwire stays out.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("bash", "5.2", "r0.0", "cortexa57", "GPL-3.0-or-later"),
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 7),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 7),
        );

        let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &[])]));
        let warnings = seeding_warnings(&scopes);
        assert_eq!(warnings.len(), 1, "got: {warnings:?}");
        assert!(warnings[0].contains("at least as many packages as the rootfs"));
    }

    #[test]
    fn the_json_summary_reports_every_scope_including_the_empty_ones() {
        // With `--output json -o file` the document goes to the file and stdout
        // carries the summary. The human path prints a table there; on a stream
        // a consumer parses as JSON those lines are garbage, so the same
        // numbers have to leave as one object — scopes that contributed nothing
        // included, since "scanned and empty" and "not scanned" differ.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\tincludes:etc\t/includes/etc\n",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("busybox", "1.36.1", "r0.2", "cortexa57", "GPL-2.0-only"),
        );

        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let summary = c.summary_json(&scopes, Some("sbom.json"), 2, 2);

        assert_eq!(summary["output_path"], "sbom.json");
        assert_eq!(summary["packages"], 2);
        assert_eq!(summary["occurrences"], 2);
        assert_eq!(summary["include_sdk"], false);

        let by_scope: Vec<(&str, u64)> = summary["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s["name"].as_str().unwrap(), s["packages"].as_u64().unwrap()))
            .collect();
        assert_eq!(by_scope, vec![("rootfs", 2), ("includes:etc", 0)]);
    }

    #[test]
    fn an_empty_scope_is_kept_out_of_the_document() {
        // The discovery walk globs includes/*/, which matches plain directories
        // (includes/etc, includes/var) as readily as an extension installroot.
        // A root asserting includes:etc exists and contains nothing describes a
        // directory as a shipped artifact — and an empty `contains` is rejected
        // by the SPDX shapes outright, since Relationship.to is min_count=1.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\tincludes:etc\t/includes/etc\n",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
        );

        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        assert_eq!(scopes.len(), 2, "still scanned, and still summarised");

        let doc = c.build_document(&scopes, "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();
        assert!(!graph.iter().any(|e| e["name"] == "includes:etc"));
        assert!(graph.iter().all(
            |e| e["relationshipType"] != "contains" || !e["to"].as_array().unwrap().is_empty()
        ));
    }

    #[test]
    fn the_sdk_is_excluded_unless_asked_for() {
        let dump = format!(
            "##SCOPE\tsdk\t/opt/_avocado/sdk\n{}\
             ##SCOPE\trootfs\t/rootfs\n{}",
            row("nativesdk-curl", "8.7", "r0.0", "x86_64", "MIT"),
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
        );

        let without = cmd(false).parse_scopes(&dump);
        assert!(!without.iter().any(|s| s.name == "sdk"));

        let with = cmd(true).parse_scopes(&dump);
        assert!(with.iter().any(|s| s.name == "sdk"));
    }

    #[test]
    fn ids_distinguish_strings_the_slug_alone_would_merge() {
        // `slug` maps every non-alphanumeric run to one `-`, so `GPL-2.0+` and
        // `GPL-2.0` collapse together. Two graph nodes at one spdxId carrying
        // different content means a consumer resolving `hasDeclaredLicense`
        // gets whichever it read last: a package under the wrong license.
        assert_eq!(slug("GPL-2.0+"), slug("GPL-2.0"), "the hazard being fixed");
        assert_ne!(slug_id("GPL-2.0+"), slug_id("GPL-2.0"));

        // The common case stays readable rather than being hashed wholesale.
        assert_eq!(slug_id("GPL-2.0"), "GPL-2.0");
        assert_eq!(
            slug_id("busybox-1.36.1-r0.2.cortexa57"),
            "busybox-1.36.1-r0.2.cortexa57"
        );

        // Still a usable id when nothing of the input survives slugging.
        assert!(!slug_id("+++").is_empty());
        assert_ne!(slug_id("+++"), slug_id("///"));
    }

    #[test]
    fn two_devices_on_one_target_do_not_share_element_ids() {
        // The namespace used to be a pure function of the target, so every
        // qemuarm64 document reused one set of IRIs. Ingest two devices into
        // one graph and the elements merge — device A's packages land under
        // device B's `contains`.
        let a = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT")
        );
        let b = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("openssh", "9.6", "r0.1", "cortexa57", "BSD-2-Clause"),
        );

        let c = cmd(false);
        let doc_a = c.build_document(&c.parse_scopes(&a), "qemuarm64", None, None, None);
        let doc_b = c.build_document(&c.parse_scopes(&b), "qemuarm64", None, None, None);

        let id = |d: &serde_json::Value| {
            d["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["type"] == "software_Sbom")
                .unwrap()["spdxId"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_ne!(id(&doc_a), id(&doc_b));

        // Same input, same IRIs — the byte-stability guarantee has to survive
        // the namespace becoming content-derived.
        assert_eq!(
            id(&doc_a),
            id(&c.build_document(&c.parse_scopes(&a), "qemuarm64", None, None, None))
        );
    }

    #[test]
    fn a_stale_rootfs_seed_transaction_is_still_dropped() {
        // An installroot's rootfs copy can go stale after an in-place upgrade.
        // Comparing full builds would report the whole seeded transaction as
        // extension content because libc6 changed in the current rootfs.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}{}",
            // rootfs upgraded libc6 in a later transaction than the seed
            row_full("libc6", "2.39", "r0.3", "cortexa57", "MIT", "(none)", 2000),
            row_full(
                "busybox",
                "1.36.1",
                "r0.2",
                "cortexa57",
                "GPL-2.0-only",
                "(none)",
                1000
            ),
            // the extension's installroot still holds the pre-upgrade copy
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "busybox",
                "1.36.1",
                "r0.2",
                "cortexa57",
                "GPL-2.0-only",
                "(none)",
                1000
            ),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 3000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        let names: Vec<&str> = ext.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["myapp"], "stale seed row must not be claimed");
    }

    #[test]
    fn an_extension_installing_a_package_the_rootfs_also_has_keeps_it() {
        // The converse failure of NVRA subtraction: a package the extension
        // genuinely installs at the rootfs's own version was dropped from its
        // scope entirely. It is kept because it arrived in a transaction that
        // also installed something the rootfs does not have — which is what an
        // extension installing a dependency looks like.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}",
            row_full("curl", "8.7", "r0.1", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7", "r0.1", "cortexa57", "MIT", "(none)", 4000),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 4000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        let mut names: Vec<&str> = ext.packages.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["curl", "myapp"]);
    }

    #[test]
    fn an_extension_that_adds_nothing_new_is_read_as_seed_and_that_is_the_known_limit() {
        // Pinned deliberately, because it is the price of matching whole
        // transactions.
        //
        // A transaction whose name and architecture pairs all occur in the
        // rootfs is treated as inherited, even for an explicit reinstall.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("curl", "8.7", "r0.1", "cortexa57", "MIT", "(none)", 1000),
            // installed by the extension, in its own later transaction, with
            // nothing alongside it that the rootfs lacks
            row_full("curl", "8.7", "r0.1", "cortexa57", "MIT", "(none)", 4000),
        );

        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        assert!(ext.packages.is_empty(), "the known limitation");

        // Still in the inventory, under the rootfs.
        let doc = c.build_document(&scopes, "qemuarm64", None, None, None);
        assert!(doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "software_Package" && e["name"] == "curl"));
    }

    #[test]
    fn a_forced_reinstall_of_the_rootfs_does_not_hand_every_extension_the_base_system() {
        // From a real project, with the transaction ids it actually produced.
        // `avocado install -f` twice: the extension installroots were seeded
        // during the first run (1786562080) and left alone by the second,
        // which reinstalled the rootfs in one transaction (1786562364) and so
        // replaced every id the seed had been copied from.
        //
        // Matching seeded rows *by* transaction id therefore matched nothing,
        // and each extension claimed the whole 139-package base as its own.
        // Whole transactions survive it: the seed keeps its own id whatever
        // the rootfs does. `--output json` enables --force by itself, so this
        // was the default in CI.
        const BASE: u64 = 1786562364;
        const SEED: u64 = 1786562080;
        const OWN: u64 = 1786562118;

        let base_pkgs = ["libc6", "busybox", "openssl"];
        let rootfs: String = base_pkgs
            .iter()
            .map(|n| row_full(n, "2.39", "r0.2", "cortexa57", "MIT", "(none)", BASE))
            .collect();
        // The seed is a byte copy: same NVRA, and the id it was copied with.
        let seeded: String = base_pkgs
            .iter()
            .map(|n| row_full(n, "2.39", "r0.2", "cortexa57", "MIT", "(none)", SEED))
            .collect();

        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{rootfs}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{seeded}{}",
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", OWN),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        let names: Vec<&str> = ext.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["myapp"],
            "the seed transaction must not survive"
        );
    }

    #[test]
    fn a_transaction_that_installed_anything_new_is_kept_whole() {
        // The other half, and why subtracting by NVRA is not enough: a runtime
        // installing curl and vim pulls in dependencies the rootfs already
        // has. On the real project that was 57 of 113 packages — dropping them
        // would take more than half of what the runtime installed out of its
        // scope. The transaction installed something new, so all of it is the
        // runtime's.
        const BASE: u64 = 1786562364;
        const OWN: u64 = 1786562421;

        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", BASE),
            row_full("zlib", "1.3", "r0.0", "cortexa57", "Zlib", "(none)", BASE),
            // shared with the rootfs at the same version…
            row_full("zlib", "1.3", "r0.0", "cortexa57", "Zlib", "(none)", OWN),
            // …but installed in the same transaction as something new
            row_full("curl", "8.7", "r0.1", "cortexa57", "MIT", "(none)", OWN),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let rt = scopes.iter().find(|s| s.name == "runtime:dev").unwrap();
        let mut names: Vec<&str> = rt.packages.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            vec!["curl", "zlib"],
            "the overlap is still installed"
        );
    }

    #[test]
    fn a_rootfs_that_later_installs_the_same_package_does_not_erase_it_from_an_extension() {
        // The rootfs installing `jq` at 3000 must not reach back and delete
        // the `jq` this extension installed at 2000 — comparing a row against
        // the rootfs's newest transaction used to do exactly that. The
        // extension's transaction also carries `myapp`, which the rootfs does
        // not have, so the transaction is the extension's and all of it stays.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("jq", "1.7", "r0.0", "cortexa57", "MIT", "(none)", 3000),
            // seeded: a byte copy of the rootfs row, same id
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            // the extension's own transaction
            row_full("jq", "1.7", "r0.0", "cortexa57", "MIT", "(none)", 2000),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 2000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let ext = scopes.iter().find(|s| s.name == "ext:dev/app").unwrap();
        let mut names: Vec<&str> = ext.packages.iter().map(|p| p.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            vec!["jq", "myapp"],
            "the seed goes, the extension's transaction stays whole"
        );
    }

    #[test]
    fn a_row_the_mapping_cannot_read_is_counted_rather_than_silently_dropped() {
        // A tab inside an rpm tag shifts every field after it, so the row
        // cannot be mapped. It is still one package the device holds and the
        // document does not name, which is the thing this command refuses to
        // do quietly for a whole scope.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            "busybox\t1.36.1\ttoo\tfew\tfields\n",
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let rootfs = scopes.iter().find(|s| s.name == "rootfs").unwrap();
        assert_eq!(rootfs.packages.len(), 1);
        assert_eq!(rootfs.unreadable, 1);
    }

    #[test]
    fn vendor_blob_licenses_do_not_reach_the_document_as_bare_identifiers() {
        // `Proprietary` and the `Firmware-*` family are what BSP blobs
        // declare, and neither is on the SPDX license list — so emitted bare
        // they produce an expression no consumer can resolve, on exactly the
        // packages whose licensing someone opened the document to check.
        assert_eq!(spdx_license("Proprietary"), "LicenseRef-Proprietary");
        assert_eq!(spdx_license("Firmware-qcom"), "LicenseRef-Firmware-qcom");
        assert_eq!(
            spdx_license("Firmware-amd-ucode & MIT"),
            "LicenseRef-Firmware-amd-ucode AND MIT"
        );
        // A listed identifier this table has no opinion about still passes
        // through untouched: rewriting one would be a guess.
        assert_eq!(spdx_license("Apache-2.0"), "Apache-2.0");
    }

    #[test]
    fn the_collection_lists_its_own_roots_among_its_elements() {
        // A consumer enumerating `element` must reach the scope packages, or
        // it never reaches the `contains` relationships that say which sysroot
        // holds what.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT")
        );
        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let sbom = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "software_Sbom")
            .unwrap();

        let elements: Vec<&str> = sbom["element"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        for root in sbom["rootElement"].as_array().unwrap() {
            assert!(
                elements.contains(&root.as_str().unwrap()),
                "root {root} is missing from element"
            );
        }
    }

    #[test]
    fn a_supplier_named_avocado_does_not_land_on_the_tool_agent() {
        // `slug_id("avocado")` is `avocado` unchanged, so a PACKAGER of that
        // bare string collided with the document's own Agent — two nodes, one
        // spdxId, different names.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000)
                .replace("Avocado Developers <info@avocadolinux.org>", "avocado")
        );
        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);

        let mut ids: Vec<&str> = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == "Agent")
            .map(|e| e["spdxId"].as_str().unwrap())
            .collect();
        let before = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(before, ids.len(), "two Agents share one spdxId: {ids:?}");
    }

    #[test]
    fn the_epoch_reaches_the_purl_and_the_identity() {
        // A purl without the epoch does not match the one a scanner derives
        // from the same rpm, so the CVE match silently misses.
        let mut p = pkg("libc6", "2.39", "r0.2");
        p.epoch = "1".to_string();

        let (_, _, _, _, qualifiers) = parse_purl(&p.purl());
        assert!(qualifiers.contains(&("epoch".to_string(), "1".to_string())));
        assert_eq!(p.evr(), "1:2.39-r0.2");

        // Two packages differing only in epoch are two packages.
        let mut without = p.clone();
        without.epoch = "(none)".to_string();
        assert_ne!(p.key(), without.key());
        assert_eq!(without.evr(), "2.39-r0.2");
        assert!(!without.purl().contains("epoch"));
    }

    #[test]
    fn an_unset_license_is_noassertion_rather_than_a_parenthesised_none() {
        // rpm prints `(none)` for an unset tag, and the parentheses are read as
        // structure: the expression came out as `( none )`, which looks
        // resolvable and is not.
        assert_eq!(spdx_license("(none)"), "NOASSERTION");
        assert_eq!(spdx_license(""), "NOASSERTION");

        // Yocto's marker for a recipe with no redistributable license is not a
        // listed SPDX identifier either.
        assert_eq!(spdx_license("CLOSED"), "LicenseRef-CLOSED");
    }

    #[test]
    fn a_row_with_the_wrong_field_count_is_dropped() {
        // A SUMMARY holding a tab would otherwise put a description where the
        // checksum belongs, and the document would look complete.
        let dump = concat!(
            "##SCOPE\trootfs\t/rootfs\n",
            "truncated\t1.0\tr0.0\n",
            "libc6\t2.39\tr0.2\tcortexa57\t(none)\tMIT\thttps://e.invalid\tp\ts.src.rpm\tabc\t1\t\
             1000\tS\n",
        );
        let scopes = cmd(false).parse_scopes(dump);
        assert_eq!(scopes[0].packages.len(), 1);
        assert_eq!(scopes[0].packages[0].name, "libc6");
    }

    #[test]
    fn the_document_is_byte_stable_across_runs_for_the_same_input() {
        // A consumer diffing two SBOMs must see only what changed on the
        // device, not iteration order.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}{}",
            row("zlib", "1.3", "r0.0", "cortexa57", "Zlib"),
            row("busybox", "1.36.1", "r0.2", "cortexa57", "GPL-2.0-only"),
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let strip = |v: serde_json::Value| {
            // `created` is the one field that still moves here, because this
            // runs without `SOURCE_DATE_EPOCH`. Set it and nothing does — see
            // `created_timestamp`. Stripped rather than pinned because the env
            // is process-wide and these tests run in parallel.
            serde_json::to_string(&v).unwrap().replace(
                &v["@graph"][0]["created"].as_str().unwrap().to_string(),
                "T",
            )
        };
        assert_eq!(
            strip(c.build_document(&scopes, "qemuarm64", None, None, None)),
            strip(c.build_document(&scopes, "qemuarm64", None, None, None))
        );
    }

    #[test]
    fn a_rootfs_that_contributed_nothing_is_warned_about_on_its_own() {
        // The seed subtraction needs rootfs rows to compare against. With none
        // — the scope missing from the dump, or every row of it unreadable —
        // nothing is subtracted and the extension keeps its whole copy of the
        // base. The count tripwire cannot see this: it compares against a
        // rootfs count that is now zero.
        //
        // The second extension installed nothing, so it holds no base to be
        // wrong about and naming it would send the reader to a scope with
        // nothing in it.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}\
             ##SCOPE\text:dev/empty\t/runtimes/dev/extensions/empty\n",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("myapp", "1.0", "r0.0", "cortexa57", "MIT"),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let warnings = seeding_warnings(&scopes);
        assert_eq!(warnings.len(), 1, "got: {warnings:?}");
        assert!(
            warnings[0].contains("rootfs contributed no packages")
                && warnings[0].contains("ext:dev/app"),
            "the warning has to name the scopes now carrying the base; got: {}",
            warnings[0]
        );
        assert!(
            !warnings[0].contains("ext:dev/empty"),
            "a scope with no packages carries no unsubtracted base; got: {}",
            warnings[0]
        );
    }

    #[test]
    fn a_seeded_scope_as_large_as_the_rootfs_is_warned_about() {
        // The shape a failed subtraction takes: the extension reports the base
        // system as its own content. Same transaction id on every row, so the
        // rows read as one transaction the rootfs does not fully cover.
        //
        // The two counts are made equal rather than the extension made larger,
        // on purpose. A subtraction that failed leaves the extension holding
        // exactly the base, so a tripwire spelled `>` instead of `>=` would
        // miss the case it exists for; only equality pins that.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("bash", "5.2", "r0.0", "cortexa57", "GPL-3.0-or-later"),
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 7),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 7),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        let warnings = seeding_warnings(&scopes);
        assert_eq!(warnings.len(), 1, "got: {warnings:?}");
        assert!(
            warnings[0].contains("at least as many packages as the rootfs")
                && warnings[0].contains("ext:dev/app"),
            "got: {}",
            warnings[0]
        );
    }

    #[test]
    fn a_subtraction_that_worked_produces_no_warning() {
        // The healthy shape, and the one that keeps both guards honest: a
        // rootfs that contributed rows, and an extension left holding only
        // what it installed itself. Neither tripwire may fire here.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}{}{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row("bash", "5.2", "r0.0", "cortexa57", "GPL-3.0-or-later"),
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "bash",
                "5.2",
                "r0.0",
                "cortexa57",
                "GPL-3.0-or-later",
                "(none)",
                1000
            ),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 2000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        assert_eq!(
            scopes
                .iter()
                .find(|s| s.name == "ext:dev/app")
                .unwrap()
                .packages
                .len(),
            1,
            "precondition: the seed was subtracted"
        );
        assert!(seeding_warnings(&scopes).is_empty());
    }

    #[test]
    fn a_single_package_rootfs_is_too_small_to_compare_against() {
        // One package is not evidence either way — every extension carrying a
        // dependency reports at least that many — so the count tripwire stays
        // quiet rather than firing on every scope of a minimal image.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row("libc6", "2.39", "r0.2", "cortexa57", "MIT"),
            row_full("myapp", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 2000),
        );

        let scopes = cmd(false).parse_scopes(&dump);
        assert!(seeding_warnings(&scopes).is_empty());
    }

    #[test]
    fn ids_are_iri_safe() {
        assert_eq!(slug("ext:dev/app"), "ext-dev-app");
        assert_eq!(slug("2.39+git0+ce65d944e3"), "2.39-git0-ce65d944e3");
        assert_eq!(slug("  --x--  "), "x");
        assert_eq!(
            slug("GPL-2.0-only AND LicenseRef-PD"),
            "GPL-2.0-only-AND-LicenseRef-PD"
        );
    }

    #[test]
    fn a_remote_or_legacy_extension_gets_a_document_but_joins_no_runtime() {
        // `includes:<n>` (remote) and `ext:<n>` (legacy) name no runtime, so
        // no runtime claims them — but each is still an extension.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}\
             ##SCOPE\tincludes:remote\t/includes/remote\n{}\
             ##SCOPE\text:legacy\t/extensions/legacy\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.0",
                "cortexa57",
                "MIT",
                "(none)",
                2000
            ),
            row_full(
                "nginx",
                "1.25.4",
                "r0.2",
                "cortexa57",
                "MIT",
                "(none)",
                3000
            ),
            row_full(
                "dropbear",
                "2024.84",
                "r0.1",
                "cortexa57",
                "MIT",
                "(none)",
                4000
            ),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let names: Vec<&str> = graph
            .iter()
            .filter(|e| e["type"] == "software_Sbom")
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(
            names.contains(&"avocado qemuarm64 extension includes:remote SBOM"),
            "a remote extension is an extension; got: {names:?}"
        );
        assert!(
            names.contains(&"avocado qemuarm64 extension ext:legacy SBOM"),
            "so is a legacy-layout one; got: {names:?}"
        );

        let runtime_sbom = graph
            .iter()
            .find(|e| e["name"] == "avocado qemuarm64 runtime dev SBOM")
            .expect("the runtime got one");
        let elements = strings(&runtime_sbom["element"]);
        let remote_pkg = ids_named(graph, "nginx").remove(0);
        let legacy_pkg = ids_named(graph, "dropbear").remove(0);
        assert!(
            !elements.contains(&remote_pkg.as_str()) && !elements.contains(&legacy_pkg.as_str()),
            "got: {elements:?}"
        );
        assert!(!in_runtime("includes:remote", "dev"));
        assert!(!in_runtime("ext:legacy", "dev"));
        assert!(in_runtime("ext:dev/app", "dev"));
        assert!(in_runtime("rootfs", "dev") && in_runtime("runtime:dev", "dev"));
    }

    #[test]
    fn a_group_whose_own_scope_is_empty_gets_no_document() {
        // No scope element, so a document named for it would name nothing.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:bare\t/runtimes/bare\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            // Same package and transaction id: pure seed, subtracted away.
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let names: Vec<&str> = graph
            .iter()
            .filter(|e| e["type"] == "software_Sbom")
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec!["avocado qemuarm64 device SBOM"],
            "the device SBOM still covers the rootfs; the empty runtime gets none"
        );
    }

    #[test]
    fn each_runtime_and_extension_gets_an_sbom_of_its_own() {
        // Criteria 1 and 2: a runtime's SBOM lists what it installs, and each
        // extension gets one narrow enough to hand over alone.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.0",
                "cortexa57",
                "MIT",
                "(none)",
                2000
            ),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 3000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let sboms: Vec<&serde_json::Value> = graph
            .iter()
            .filter(|e| e["type"] == "software_Sbom")
            .collect();
        assert_eq!(
            sboms.len(),
            3,
            "device + one runtime + one extension; got: {sboms:#?}"
        );

        let rootfs_pkg = ids_named(graph, "libc6").remove(0);
        let rootfs_scope = ids_named(graph, "rootfs").remove(0);
        let ext_scope = ids_named(graph, "ext:dev/app").remove(0);
        let ext_pkg = ids_named(graph, "curl").remove(0);

        let runtime_sbom = sboms
            .iter()
            .find(|s| s["name"] == "avocado qemuarm64 runtime dev SBOM")
            .expect("the runtime got a software_Sbom of its own");
        let runtime_elements = strings(&runtime_sbom["element"]);
        assert!(
            runtime_elements.contains(&rootfs_pkg.as_str()),
            "the runtime's slice includes what rootfs installs too; got: {runtime_elements:?}"
        );
        assert!(
            runtime_elements.contains(&ext_scope.as_str()),
            "and its own extension's scope; got: {runtime_elements:?}"
        );

        let ext_sbom = sboms
            .iter()
            .find(|s| s["name"] == "avocado qemuarm64 extension ext:dev/app SBOM")
            .expect("the extension got a software_Sbom of its own");
        let ext_elements = strings(&ext_sbom["element"]);
        assert!(
            ext_elements.contains(&ext_pkg.as_str()),
            "got: {ext_elements:?}"
        );
        assert!(
            !ext_elements.contains(&rootfs_pkg.as_str())
                && !ext_elements.contains(&rootfs_scope.as_str()),
            "an extension's own SBOM must not carry the rootfs's package or scope; got: \
             {ext_elements:?}"
        );
    }

    #[test]
    fn an_sbom_says_whether_it_describes_what_is_running_or_what_was_built() {
        // Criterion 4: an SBOM has to say, in the open, whether it describes
        // what runs on the device or what produced it — not leave a reader to
        // infer that from `software_sbomType` alone.
        let dump = format!(
            "##SCOPE\tsdk\t/opt/_avocado/sdk\n{}\
             ##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}",
            row_full(
                "nativesdk-curl",
                "8.7",
                "r0.0",
                "x86_64",
                "MIT",
                "(none)",
                1000
            ),
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 2000),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.0",
                "cortexa57",
                "MIT",
                "(none)",
                3000
            ),
        );

        // include_sdk=true so the build-host group is in the slice at all.
        let c = cmd(true);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let runtime_sbom = graph
            .iter()
            .find(|e| {
                e["type"] == "software_Sbom" && e["name"] == "avocado qemuarm64 runtime dev SBOM"
            })
            .unwrap();
        assert_eq!(runtime_sbom["software_sbomType"][0], "deployed");
        assert!(runtime_sbom["comment"].as_str().unwrap().contains("device"));

        let build_host_sbom = graph
            .iter()
            .find(|e| {
                e["type"] == "software_Sbom" && e["name"] == "avocado qemuarm64 build host SBOM"
            })
            .expect("--include-sdk puts the build-host scopes in the slice");
        assert_eq!(build_host_sbom["software_sbomType"][0], "build");
        assert!(build_host_sbom["comment"]
            .as_str()
            .unwrap()
            .contains("build host"));

        // The device-level SBOM states it too. Criterion 4 is about the
        // document, and this is the element a reader reaches first.
        let device_sbom = graph.iter().find(|e| e["type"] == "software_Sbom").unwrap();
        assert_eq!(device_sbom["software_sbomType"][0], "deployed");
        assert!(device_sbom["comment"].as_str().unwrap().contains("device"));
    }

    #[test]
    fn the_device_sbom_is_the_first_one_in_the_graph() {
        // Seven existing tests do `graph.iter().find(|e| e["type"] ==
        // "software_Sbom")` and take the first match as the device SBOM. The
        // per-runtime/per-extension elements this ticket adds must come after
        // it, never before.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.0",
                "cortexa57",
                "MIT",
                "(none)",
                2000
            ),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 3000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();

        let sbom_positions: Vec<usize> = graph
            .iter()
            .enumerate()
            .filter(|(_, e)| e["type"] == "software_Sbom")
            .map(|(i, _)| i)
            .collect();
        assert!(
            sbom_positions.len() > 1,
            "need more than one software_Sbom to pin an order"
        );
        assert_eq!(
            graph[sbom_positions[0]]["name"], "avocado qemuarm64 device SBOM",
            "the device SBOM must be the first software_Sbom pushed"
        );
    }

    #[test]
    fn a_runtime_scoped_document_does_not_call_itself_the_device_sbom() {
        // What `connect upload` attaches. Its root element is what a consumer
        // reads the document's coverage off, so a one-runtime slice calling
        // itself the device SBOM under-reports every other runtime.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 2000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, Some("dev"), None);
        let names: Vec<&str> = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == "software_Sbom")
            .map(|e| e["name"].as_str().unwrap())
            .collect();

        assert_eq!(
            names,
            vec!["avocado qemuarm64 runtime dev SBOM"],
            "one element, named for the runtime: the top-level one is already \
             the runtime's, so the group loop must not repeat it"
        );
    }

    #[test]
    fn a_runtime_scoped_document_does_not_reuse_the_device_documents_ids() {
        // Same scopes, two documents: `avocado sbom` writes the device-wide
        // one, `connect upload` attaches the runtime-scoped one. On a
        // single-runtime project the scope sets differ only by scopes the
        // digest skips when empty, so both used to land on `{ns}/sbom` and
        // `{ns}/document` while asserting different coverage — and collapse
        // into one element when ingested together.
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 2000),
        );

        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let device = c.build_document(&scopes, "qemuarm64", None, None, None);
        let runtime = c.build_document(&scopes, "qemuarm64", None, Some("dev"), None);

        let doc_id = |d: &serde_json::Value| {
            d["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["type"] == "SpdxDocument")
                .unwrap()["spdxId"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_ne!(doc_id(&device), doc_id(&runtime));

        // Still byte-stable: the same runtime slice twice is the same document.
        assert_eq!(
            doc_id(&runtime),
            doc_id(&c.build_document(&scopes, "qemuarm64", None, Some("dev"), None))
        );
    }

    #[test]
    fn a_shared_includes_root_rides_along_with_every_runtime() {
        // A nested-layout remote extension has no rpmdb of its own, so its
        // packages are only ever under the bare `includes` scope. Dropped from
        // `in_runtime`, they are in no runtime SBOM and in nothing Connect is
        // sent.
        assert!(in_runtime("includes", "dev"));

        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\tincludes\t/includes\n{}\
             ##SCOPE\truntime:dev\t/runtimes/dev\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("tunnels", "1.0", "r0.0", "cortexa57", "MIT", "(none)", 2000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 3000),
        );

        let c = cmd(false);
        let doc = c.build_document(&c.parse_scopes(&dump), "qemuarm64", None, None, None);
        let graph = doc["@graph"].as_array().unwrap();
        let includes_id = graph
            .iter()
            .find(|e| e["name"] == "includes")
            .expect("the shared includes root is a scope element")["spdxId"]
            .as_str()
            .unwrap();
        let runtime_sbom = graph
            .iter()
            .find(|e| e["name"] == "avocado qemuarm64 runtime dev SBOM")
            .unwrap();

        assert!(runtime_sbom["element"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == includes_id));
    }

    // The manifest shape a real build writes: rootfs, initramfs and kernel
    // carry image ids that are never uploaded, four extensions, one of them
    // (`app`) locally built with no packages of its own, and the OS bundle.
    const OS_BUNDLE: &str = "a21a89b3-3753-5a57-b4b0-39a15c1cd818";
    const BSP: &str = "2098d8e0-2496-527d-a542-6524f02ab2e2";
    const DEV: &str = "316c9c39-d425-527a-b246-95b101c37693";
    const SSHD: &str = "bc38e32d-cf70-54b8-a293-2c365ad1bdaa";
    const APP: &str = "c524b388-8e10-5e74-9109-b47e6dd2bff1";

    fn jetson_manifest() -> serde_json::Value {
        serde_json::json!({
            "manifest_version": 2,
            "id": "6ff2890b-1a28-40ba-bb39-6642cd5f5993",
            "runtime": { "name": "dev", "version": "6ff2890b" },
            "rootfs": { "version": "0.0.0", "image_id": "c8cfa92f-1bf9-5194-9ef9-0db5467f2e4f" },
            "initramfs": { "version": "0.0.0", "image_id": "ea5745f5-22eb-5c04-8d4a-493817f108e2" },
            "kernel": { "version": "0.0.0", "image_id": "331ab5ad-0bf7-5aa0-8206-85ff61df67cf" },
            "extensions": [
                { "name": "avocado-ext-dev", "version": "0.1.0", "image_id": DEV },
                { "name": "avocado-ext-sshd-dev", "version": "0.1.0", "image_id": SSHD },
                { "name": "avocado-bsp-jetson-orin-nano-devkit", "version": "0.1.0", "image_id": BSP },
                { "name": "app", "version": "0.1.0", "image_id": APP },
            ],
            "os_bundle": { "image_id": OS_BUNDLE },
        })
    }

    /// The scan a Jetson build produces, in miniature: every scope the real
    /// one has, with `bash` in both initramfs and the BSP extension the way
    /// it really is, and no `ext:dev/app` at all.
    fn jetson_dump(runtime: &str) -> String {
        format!(
            "##SCOPE\trootfs\t/rootfs\n{}{}\
             ##SCOPE\tinitramfs\t/initramfs\n{}{}\
             ##SCOPE\truntime:{runtime}\t/runtimes/{runtime}\n{}\
             ##SCOPE\text:{runtime}/avocado-bsp-jetson-orin-nano-devkit\t/bsp\n{}{}\
             ##SCOPE\text:{runtime}/avocado-ext-dev\t/dev\n{}\
             ##SCOPE\text:{runtime}/avocado-ext-sshd-dev\t/sshd\n{}",
            row_full(
                "avocadoctl",
                "0.10.0",
                "r0.8",
                "aarch64",
                "MIT",
                "(none)",
                1000
            ),
            row_full(
                "base-files",
                "3.0.14",
                "r0.1",
                "aarch64",
                "MIT",
                "(none)",
                1000
            ),
            row_full(
                "avocado-tegra-init",
                "1.0",
                "r0.8",
                "aarch64",
                "MIT",
                "(none)",
                1100
            ),
            row_full("bash", "5.2.21", "r0.8", "aarch64", "GPL-3.0", "(none)", 1100),
            row_full(
                "avocado-runtime",
                "0.0.0",
                "r0.2",
                "aarch64",
                "MIT",
                "(none)",
                2000
            ),
            row_full(
                "cuda-cudart",
                "12.6.68+1",
                "r0.0",
                "aarch64",
                "Proprietary",
                "(none)",
                3000
            ),
            row_full("bash", "5.2.21", "r0.8", "aarch64", "GPL-3.0", "(none)", 3000),
            row_full("gptfdisk", "1.0.9", "r0.8", "aarch64", "GPL-2.0", "(none)", 4000),
            row_full("openssh", "9.6p1", "r0.0", "aarch64", "BSD", "(none)", 5000),
        )
    }

    fn fragments_for(runtime: &str) -> (Vec<Fragment>, Vec<String>) {
        let c = cmd(false);
        let scopes = c.parse_scopes(&jetson_dump(runtime));
        let mut warnings = Vec::new();
        let fragments = c.build_fragments(
            &scopes,
            &jetson_manifest(),
            "jetson-orin-nano-devkit",
            None,
            runtime,
            &mut |m| warnings.push(m.to_string()),
        );
        (fragments, warnings)
    }

    fn purls(fragment: &Fragment) -> BTreeSet<String> {
        let doc: serde_json::Value = serde_json::from_slice(&fragment.bytes).unwrap();
        doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("software_packageUrl")?.as_str().map(str::to_string))
            .collect()
    }

    #[test]
    fn empty_runtime_scope_keeps_base_and_extension_fragments() {
        let c = cmd(false);
        let mut scopes = c.parse_scopes(&jetson_dump("dev"));
        scopes
            .iter_mut()
            .filter(|s| s.name == "runtime:dev")
            .for_each(|s| s.packages.clear());
        let fragments = c.build_fragments(
            &scopes,
            &jetson_manifest(),
            "jetson",
            None,
            "dev",
            &mut |_| {},
        );
        assert_eq!(fragments.len(), 4);
        assert!(
            fragments
                .iter()
                .find(|f| f.artifact_name == "os-bundle")
                .unwrap()
                .package_count
                > 0
        );
        for fragment in fragments {
            let value: serde_json::Value = serde_json::from_slice(&fragment.bytes).unwrap();
            assert_eq!(fragment.bytes, serde_json::to_vec(&value).unwrap());
        }
        assert!(c
            .build_fragments(&[], &jetson_manifest(), "jetson", None, "dev", &mut |_| {})
            .is_empty());
    }

    #[test]
    fn build_fragments_stamps_scope_elements_with_manifest_image_ids() {
        let c = cmd(false);
        let scopes = c.parse_scopes(&jetson_dump("dev"));
        let mut manifest = jetson_manifest();
        manifest["extensions"][0]["sha256"] = "img-dev-sha".into();
        manifest["os_bundle"]["os_build_id"] = "os-build-id".into();
        manifest["os_bundle"]["initramfs_build_id"] = "initramfs-build-id".into();
        let fragments = c.build_fragments(&scopes, &manifest, "jetson", None, "dev", &mut |_| {});

        let scope = |artifact: &str, name: &str| -> serde_json::Value {
            let fragment = fragments
                .iter()
                .find(|f| f.artifact_name == artifact)
                .unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&fragment.bytes).unwrap();
            doc["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["software_primaryPurpose"] == "archive" && e["name"] == name)
                .cloned()
                .unwrap()
        };

        let dev = scope("avocado-ext-dev", "ext:dev/avocado-ext-dev");
        assert_eq!(dev["externalIdentifier"][0]["identifier"], DEV);
        assert_eq!(
            dev["externalIdentifier"][0]["issuingAuthority"],
            "https://avocadolinux.org/image-id"
        );
        assert_eq!(dev["verifiedUsing"][0]["hashValue"], "img-dev-sha");

        // No sha256 in the manifest: stamped with the id alone.
        let sshd = scope("avocado-ext-sshd-dev", "ext:dev/avocado-ext-sshd-dev");
        assert_eq!(sshd["externalIdentifier"][0]["identifier"], SSHD);
        assert!(sshd.get("verifiedUsing").is_none());

        for (name, id) in [
            ("rootfs", "os-build-id"),
            ("initramfs", "initramfs-build-id"),
        ] {
            let element = scope("os-bundle", name);
            assert_eq!(element["externalIdentifier"][0]["identifier"], id);
            assert_eq!(
                element["externalIdentifier"][0]["issuingAuthority"],
                "https://avocadolinux.org/os-build-id"
            );
            assert!(element.get("verifiedUsing").is_none());
        }
        assert!(scope("os-bundle", "runtime:dev")
            .get("externalIdentifier")
            .is_none());
    }

    #[test]
    fn each_uploaded_image_gets_one_fragment_and_app_gets_none() {
        let (fragments, warnings) = fragments_for("dev");
        assert!(warnings.is_empty(), "{warnings:?}");

        let by_image: BTreeMap<&str, &Fragment> =
            fragments.iter().map(|f| (f.image_id.as_str(), f)).collect();
        assert_eq!(
            by_image.keys().copied().collect::<Vec<_>>(),
            {
                let mut ids = vec![OS_BUNDLE, BSP, DEV, SSHD];
                ids.sort();
                ids
            },
            "one fragment per image that has a scope; `app` has none"
        );
        assert!(!by_image.contains_key(APP));

        let os = by_image[OS_BUNDLE];
        assert_eq!(os.artifact_name, "os-bundle");
        // rootfs 2 + initramfs 2 + runtime 1: `bash` is in the BSP too but
        // that is a different image, so it is not deduplicated across.
        assert_eq!(os.package_count, 5);
        assert!(purls(os).iter().any(|p| p.contains("avocado-runtime")));
        assert!(purls(os).iter().any(|p| p.contains("/bash@")));

        let bsp = by_image[BSP];
        assert_eq!(bsp.artifact_name, "avocado-bsp-jetson-orin-nano-devkit");
        assert_eq!(bsp.package_count, 2);
        assert!(purls(bsp).iter().any(|p| p.contains("/bash@")));
        assert!(!purls(bsp).iter().any(|p| p.contains("avocadoctl")));

        assert_eq!(by_image[DEV].package_count, 1);
        assert_eq!(by_image[SSHD].package_count, 1);
    }

    #[test]
    fn a_fragment_is_one_collection_rooted_at_its_scopes() {
        let (fragments, _) = fragments_for("dev");
        for fragment in &fragments {
            let doc: serde_json::Value = serde_json::from_slice(&fragment.bytes).unwrap();
            let graph = doc["@graph"].as_array().unwrap();

            let sboms: Vec<&serde_json::Value> = graph
                .iter()
                .filter(|e| e["type"] == "software_Sbom")
                .collect();
            assert_eq!(sboms.len(), 1, "{}: {sboms:#?}", fragment.artifact_name);

            let document = graph.iter().find(|e| e["type"] == "SpdxDocument").unwrap();
            assert_eq!(
                strings(&document["rootElement"]),
                vec![sboms[0]["spdxId"].as_str().unwrap()]
            );

            // Every package is reachable from the root through a scope's
            // `contains`, which is the walk Connect does.
            let roots: BTreeSet<&str> = strings(&sboms[0]["rootElement"]).into_iter().collect();
            let mut reached: BTreeSet<&str> = BTreeSet::new();
            for rel in graph.iter().filter(|e| e["relationshipType"] == "contains") {
                if roots.contains(rel["from"].as_str().unwrap()) {
                    reached.extend(strings(&rel["to"]));
                }
            }
            let packages: BTreeSet<&str> = graph
                .iter()
                .filter(|e| e.get("software_packageUrl").is_some())
                .map(|e| e["spdxId"].as_str().unwrap())
                .collect();
            assert_eq!(packages, reached, "{}", fragment.artifact_name);
            assert_eq!(packages.len(), fragment.package_count);
        }
    }

    #[test]
    fn a_fragments_bytes_hash_to_its_declared_digest() {
        let (fragments, _) = fragments_for("dev");
        assert!(!fragments.is_empty());
        for fragment in &fragments {
            let digest: String = Sha256::digest(&fragment.bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(fragment.digest, digest);
            assert_eq!(fragment.digest.len(), 64);
        }
    }

    #[test]
    fn a_fragments_namespace_is_the_images_not_the_runtimes() {
        let (dev, _) = fragments_for("dev");
        let (prod, _) = fragments_for("prod");
        let ns = |fragments: &[Fragment], image: &str| {
            let f = fragments.iter().find(|f| f.image_id == image).unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&f.bytes).unwrap();
            let id = doc["@graph"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["type"] == "SpdxDocument")
                .unwrap()["spdxId"]
                .as_str()
                .unwrap()
                .to_string();
            id.strip_suffix("/document").unwrap().to_string()
        };
        for image in [OS_BUNDLE, BSP, DEV, SSHD] {
            assert_eq!(ns(&dev, image), ns(&prod, image));
            assert!(ns(&dev, image).ends_with(&format!("/image/{image}")));
        }
    }

    #[test]
    fn a_scope_with_no_image_is_warned_about_once_and_left_out() {
        // A remote extension the manifest does not list, and the shared
        // nested-layout `includes` root, both hold packages no uploaded image
        // can be said to carry.
        let dump = format!(
            "{}##SCOPE\tincludes:tunnels\t/includes/tunnels\n{}\
             ##SCOPE\tincludes\t/includes\n{}",
            jetson_dump("dev"),
            row_full("tunnels", "1.0", "r0.0", "aarch64", "MIT", "(none)", 6000),
            row_full("nested", "1.0", "r0.0", "aarch64", "MIT", "(none)", 7000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let mut warnings = Vec::new();
        let fragments = c.build_fragments(
            &scopes,
            &jetson_manifest(),
            "jetson-orin-nano-devkit",
            None,
            "dev",
            &mut |m| warnings.push(m.to_string()),
        );

        assert_eq!(fragments.len(), 4);
        assert!(
            !fragments.iter().any(|f| purls(f)
                .iter()
                .any(|p| p.contains("tunnels") || p.contains("nested"))),
            "unmapped packages must not land in some other image's fragment"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("includes:tunnels") && warnings[0].contains("includes"));
    }

    #[test]
    fn a_remote_extension_the_manifest_lists_maps_onto_its_image() {
        let mut manifest = jetson_manifest();
        manifest["extensions"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "name": "tunnels", "version": "1.0", "image_id": "11111111-1111-5111-8111-111111111111",
            }));
        let dump = format!(
            "{}##SCOPE\tincludes:tunnels\t/includes/tunnels\n{}",
            jetson_dump("dev"),
            row_full("tunnels", "1.0", "r0.0", "aarch64", "MIT", "(none)", 6000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let mut warnings = Vec::new();
        let fragments = c.build_fragments(
            &scopes,
            &manifest,
            "jetson-orin-nano-devkit",
            None,
            "dev",
            &mut |m| warnings.push(m.to_string()),
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        let tunnels = fragments
            .iter()
            .find(|f| f.image_id == "11111111-1111-5111-8111-111111111111")
            .expect("the listed remote extension got a fragment");
        assert_eq!(tunnels.artifact_name, "tunnels");
        assert_eq!(tunnels.package_count, 1);
    }

    #[test]
    fn another_runtimes_scopes_stay_out_of_this_runtimes_fragments() {
        let dump = format!(
            "{}##SCOPE\truntime:prod\t/runtimes/prod\n{}\
             ##SCOPE\text:prod/avocado-ext-dev\t/prod-dev\n{}",
            jetson_dump("dev"),
            row_full("prod-only", "1.0", "r0.0", "aarch64", "MIT", "(none)", 8000),
            row_full("prod-ext", "1.0", "r0.0", "aarch64", "MIT", "(none)", 9000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);
        let mut warnings = Vec::new();
        let fragments = c.build_fragments(
            &scopes,
            &jetson_manifest(),
            "jetson-orin-nano-devkit",
            None,
            "dev",
            &mut |m| warnings.push(m.to_string()),
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!fragments
            .iter()
            .any(|f| purls(f).iter().any(|p| p.contains("prod-"))));
    }

    #[test]
    fn from_manifest_maps_extensions_by_name_and_skips_entries_without_an_id() {
        let manifest = serde_json::json!({
            "extensions": [
                {"name": "app", "version": "1.0", "image_id": "img-app", "sha256": "sha-app"},
                {"name": "no-id", "version": "1.0"},
            ],
        });

        let images = ImageIds::from_manifest(&manifest, "dev");
        let app = images.get("ext:dev/app").expect("app was mapped");
        assert_eq!(app.image_id, "img-app");
        assert_eq!(app.sha256.as_deref(), Some("sha-app"));
        assert!(images.get("ext:dev/no-id").is_none());
        assert!(images.get("ext:other/app").is_none());
        assert!(images.get("app").is_none());
    }

    #[test]
    fn from_manifest_maps_os_bundle_build_ids_onto_rootfs_and_initramfs() {
        let manifest = serde_json::json!({
            "os_bundle": {
                "image_id": "aos-bundle-id",
                "sha256": "aos-bundle-sha",
                "os_build_id": "os-build-id",
                "initramfs_build_id": "initramfs-build-id",
            },
        });

        let images = ImageIds::from_manifest(&manifest, "dev");
        let rootfs = images.get("rootfs").expect("rootfs was mapped");
        assert_eq!(rootfs.image_id, "os-build-id");
        assert!(rootfs.sha256.is_none());
        let initramfs = images.get("initramfs").expect("initramfs was mapped");
        assert_eq!(initramfs.image_id, "initramfs-build-id");
        assert!(initramfs.sha256.is_none());
        assert_ne!(rootfs.image_id, "aos-bundle-id");
        assert_ne!(initramfs.image_id, "aos-bundle-id");
    }

    #[test]
    fn from_manifest_leaves_rootfs_and_initramfs_unmapped_without_an_os_bundle() {
        let manifest = serde_json::json!({
            "extensions": [],
        });
        let images = ImageIds::from_manifest(&manifest, "dev");
        assert!(images.get("rootfs").is_none());
        assert!(images.get("initramfs").is_none());
    }

    #[test]
    fn merge_drops_a_shared_scope_the_runtimes_disagree_on() {
        let bundle = |id: &str| {
            ImageIds::from_manifest(
                &serde_json::json!({"os_bundle": {"os_build_id": id, "initramfs_build_id": "same"}}),
                "x",
            )
        };
        let mut images = bundle("first");
        assert_eq!(images.merge(bundle("second")), vec!["rootfs".to_string()]);
        assert!(images.get("rootfs").is_none());
        assert_eq!(images.get("initramfs").unwrap().image_id, "same");

        // A third runtime agreeing with either side doesn't bring it back.
        assert!(images.merge(bundle("first")).is_empty());
        assert!(images.get("rootfs").is_none());
    }

    #[test]
    fn manifest_script_output_decodes_one_runtime_per_line_and_drops_the_rest() {
        let dev = serde_json::json!({"extensions": [{"name": "app", "image_id": "a"}]});
        let prod = serde_json::json!({"extensions": []});
        let output = format!(
            "entrypoint noise before any marker\n\
             ##MANIFEST\tdev\t{}\n\
             not a marker at all\n\
             ##MANIFEST\tprod\t{}\n\
             ##MANIFEST\tbroken\tnot-valid-base64!!\n",
            BASE64_STANDARD.encode(dev.to_string()),
            BASE64_STANDARD.encode(prod.to_string()),
        );

        let manifests = parse_manifests(&output);
        assert_eq!(manifests.len(), 2);
        assert_eq!(manifests["dev"], dev);
        assert_eq!(manifests["prod"], prod);
        assert!(!manifests.contains_key("broken"));
    }

    #[test]
    fn a_scope_with_an_image_entry_carries_identifiers_one_without_does_not() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 2000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);

        let manifest = serde_json::json!({
            "extensions": [
                {"name": "app", "version": "1.0", "image_id": "img-app-id", "sha256": "img-app-sha"},
            ],
        });
        let images = ImageIds::from_manifest(&manifest, "dev");

        let doc = c.build_document(&scopes, "qemuarm64", None, None, Some(&images));
        let graph = doc["@graph"].as_array().unwrap();

        let ext_scope = graph
            .iter()
            .find(|e| e["name"] == "ext:dev/app")
            .expect("the extension scope element exists");
        assert_eq!(
            ext_scope["externalIdentifier"],
            serde_json::json!([{
                "type": "ExternalIdentifier",
                "externalIdentifierType": "other",
                "identifier": "img-app-id",
                "issuingAuthority": "https://avocadolinux.org/image-id",
            }])
        );
        assert_eq!(
            ext_scope["verifiedUsing"],
            serde_json::json!([{
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": "img-app-sha",
            }])
        );

        let rootfs_scope = graph
            .iter()
            .find(|e| e["name"] == "rootfs")
            .expect("the rootfs scope element exists");
        assert!(rootfs_scope.get("externalIdentifier").is_none());
        assert!(rootfs_scope.get("verifiedUsing").is_none());
    }

    #[test]
    fn an_image_entry_with_no_sha256_gets_no_verifiedusing() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);

        let manifest = serde_json::json!({"os_bundle": {"os_build_id": "os-build-id"}});
        let images = ImageIds::from_manifest(&manifest, "dev");

        let doc = c.build_document(&scopes, "qemuarm64", None, None, Some(&images));
        let rootfs_scope = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "rootfs")
            .unwrap();
        assert_eq!(
            rootfs_scope["externalIdentifier"][0]["identifier"],
            "os-build-id"
        );
        assert_eq!(
            rootfs_scope["externalIdentifier"][0]["issuingAuthority"],
            "https://avocadolinux.org/os-build-id"
        );
        assert!(rootfs_scope.get("verifiedUsing").is_none());
    }

    #[test]
    fn image_ids_never_move_the_namespace_or_any_spdxid() {
        let dump = format!(
            "##SCOPE\trootfs\t/rootfs\n{}\
             ##SCOPE\text:dev/app\t/runtimes/dev/extensions/app\n{}",
            row_full("libc6", "2.39", "r0.2", "cortexa57", "MIT", "(none)", 1000),
            row_full("curl", "8.7.1", "r0.2", "cortexa57", "MIT", "(none)", 2000),
        );
        let c = cmd(false);
        let scopes = c.parse_scopes(&dump);

        let manifest = serde_json::json!({
            "extensions": [
                {"name": "app", "version": "1.0", "image_id": "img-app-id", "sha256": "img-app-sha"},
            ],
        });
        let images = ImageIds::from_manifest(&manifest, "dev");

        let without = c.build_document(&scopes, "qemuarm64", None, None, None);
        let with = c.build_document(&scopes, "qemuarm64", None, None, Some(&images));

        let strip_image_props = |mut v: serde_json::Value| {
            if let Some(graph) = v["@graph"].as_array_mut() {
                for el in graph.iter_mut() {
                    if let Some(obj) = el.as_object_mut() {
                        obj.remove("externalIdentifier");
                        obj.remove("verifiedUsing");
                    }
                }
            }
            v
        };
        assert_eq!(strip_image_props(without), strip_image_props(with));
    }

    mod fragment_scope {
        use super::*;

        fn b64(s: &str) -> String {
            BASE64_STANDARD.encode(s)
        }

        fn frag(scope: &str, file: &str, body: &str) -> String {
            format!("##FRAGMENT\t{scope}\t{file}\t{}\n", b64(body))
        }

        fn skip(scope: &str, file: &str, reason: &str) -> String {
            format!("##FRAGMENT_SKIP\t{scope}\t{file}\t{reason}\n")
        }

        fn comp(name: &str) -> String {
            format!(
                r#"{{"format":1,"components":[{{"name":"{name}","version":"1","purl":"pkg:generic/{name}@1"}}]}}"#
            )
        }

        fn scope<'a>(scopes: &'a [Scope], name: &str) -> &'a Scope {
            scopes
                .iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("no scope {name}"))
        }

        fn rpm(name: &str, tid: u64) -> String {
            row_full(name, "1.0", "r0", "cortexa57", "MIT", "(none)", tid)
        }

        #[test]
        fn dump_without_fragment_records_leaves_scopes_empty() {
            let dump = format!(
                "##SCOPE\trootfs\t/rootfs\n{}##SCOPE\text:dev/a\t/a\n{}",
                rpm("libc6", 1000),
                rpm("x", 2000)
            );
            for s in cmd(false).parse_scopes(&dump) {
                assert_eq!(s.component_count(), 0, "{}", s.name);
                assert_eq!(s.fragment_file_count(), 0);
                assert!(s.fragment_warnings().is_empty());
            }
        }

        #[test]
        fn components_and_file_count_are_filled_and_rpm_count_excludes_them() {
            let dump = format!(
                "##SCOPE\text:dev/a\t/a\n{}{}{}",
                rpm("x", 2000),
                frag(
                    "ext:dev/a",
                    "one.json",
                    &comp("c1").replace(
                        "]}",
                        ",{\"name\":\"c3\",\"version\":\"1\",\"purl\":\"pkg:generic/c3@1\"}]}"
                    )
                ),
                frag("ext:dev/a", "two.json", &comp("c2")),
            );
            let scopes = cmd(false).parse_scopes(&dump);
            let a = scope(&scopes, "ext:dev/a");
            assert_eq!(a.rpm_package_count(), 1);
            assert_eq!(a.component_count(), 3);
            assert_eq!(a.fragment_file_count(), 2);
            assert!(a.fragment_warnings().is_empty());
        }

        #[test]
        fn app_extension_keeps_own_components_while_rpm_rows_are_subtracted() {
            let rootfs = rpm("libc6", 1000);
            let dump = format!(
                "##SCOPE\trootfs\t/rootfs\n{rootfs}\
                 ##SCOPE\text:dev/base\t/b\n{rootfs}{}{}\
                 ##SCOPE\text:dev/app\t/p\n{rootfs}{}{}{}",
                rpm("cuda", 2000),
                frag("ext:dev/base", "base.json", &comp("basec")),
                rpm("cuda", 2000),
                rpm("myapp", 3000),
                frag("ext:dev/app", "app.json", &comp("appc")),
            );
            let scopes = cmd(false).parse_scopes_with(&dump, &deps(&[("app", &["base"])]));
            let app = scope(&scopes, "ext:dev/app");
            let base = scope(&scopes, "ext:dev/base");
            assert_eq!(ext_names(&scopes, "ext:dev/app"), vec!["myapp"]);
            assert_eq!(app.rpm_package_count(), 1);
            assert_eq!(app.components.len(), 1);
            assert_eq!(app.components[0].name, "appc");
            assert_eq!(base.components.len(), 1);
            assert_eq!(base.components[0].name, "basec");
        }

        #[test]
        fn seeding_warnings_count_rpm_rows_only() {
            // Two rootfs rows arm the "as many as the rootfs" check; the
            // extension has one rpm row and three components.
            let rootfs = format!("{}{}", rpm("libc6", 1000), rpm("zlib", 1000));
            let dump = format!(
                "##SCOPE\trootfs\t/rootfs\n{rootfs}\
                 ##SCOPE\text:dev/app\t/p\n{rootfs}{}{}",
                rpm("myapp", 3000),
                ["a", "b", "c"]
                    .iter()
                    .map(|n| frag("ext:dev/app", &format!("{n}.json"), &comp(n)))
                    .collect::<String>(),
            );
            let scopes = cmd(false).parse_scopes(&dump);
            assert_eq!(scope(&scopes, "ext:dev/app").component_count(), 3);
            assert_eq!(seeding_warnings(&scopes), Vec::<String>::new());
        }

        #[test]
        fn each_skip_reason_yields_a_warning_with_its_cause() {
            let cases = [
                ("symlink", "is or is below a symbolic link"),
                ("too_large", "is larger than 512 KiB"),
                (
                    "bad_name",
                    "has a name with characters other than letters, digits, dot, dash and underscore",
                ),
                ("over_limit", "is beyond the limit of 16 files"),
                ("undecodable", "could not be decoded"),
            ];
            for (reason, cause) in cases {
                let dump = format!(
                    "##SCOPE\text:dev/a\t/a\n{}",
                    skip("ext:dev/a", "f.json", reason)
                );
                let scopes = cmd(false).parse_scopes(&dump);
                assert_eq!(
                    scope(&scopes, "ext:dev/a").fragment_warnings(),
                    [format!("ext:dev/a: f.json {cause}")],
                    "{reason}"
                );
            }
        }

        #[test]
        fn undecodable_fragment_record_warns() {
            let dump = "##SCOPE\text:dev/a\t/a\n##FRAGMENT\text:dev/a\tf.json\t!!!\n";
            let scopes = cmd(false).parse_scopes(dump);
            assert_eq!(
                scope(&scopes, "ext:dev/a").fragment_warnings(),
                ["ext:dev/a: f.json could not be decoded"]
            );
        }

        #[test]
        fn invalid_file_warns_with_scope_and_text_and_does_not_fail() {
            let dump = format!(
                "##SCOPE\text:dev/a\t/a\n{}{}",
                frag("ext:dev/a", "bad.json", "{not json"),
                frag("ext:dev/a", "good.json", &comp("ok")),
            );
            let scopes = cmd(false).parse_scopes(&dump);
            let a = scope(&scopes, "ext:dev/a");
            assert_eq!(a.component_count(), 1);
            assert_eq!(a.fragment_file_count(), 1);
            assert_eq!(a.fragment_warnings().len(), 1);
            let w = &a.fragment_warnings()[0];
            assert!(w.starts_with("ext:dev/a: bad.json: not valid JSON"), "{w}");
        }

        #[test]
        fn extension_name_for_both_scope_forms_and_others() {
            let dump = "##SCOPE\text:dev/a\t/a\n##SCOPE\text:b\t/b\n\
                        ##SCOPE\trootfs\t/rootfs\n##SCOPE\truntime:dev\t/r\n";
            let scopes = cmd(false).parse_scopes(dump);
            assert_eq!(scope(&scopes, "ext:dev/a").extension_name(), Some("a"));
            assert_eq!(scope(&scopes, "ext:b").extension_name(), Some("b"));
            assert_eq!(scope(&scopes, "rootfs").extension_name(), None);
            assert_eq!(scope(&scopes, "runtime:dev").extension_name(), None);
        }

        #[test]
        fn both_scope_forms_as_distinct_trees_each_carry_their_copy() {
            let dump = format!(
                "##SCOPE\text:dev/a\t/a\n{}##SCOPE\text:a\t/legacy/a\n{}",
                frag("ext:dev/a", "f.json", &comp("c")),
                frag("ext:a", "f.json", &comp("c")),
            );
            let scopes = cmd(false).parse_scopes(&dump);
            assert_eq!(scope(&scopes, "ext:dev/a").component_count(), 1);
            assert_eq!(scope(&scopes, "ext:a").component_count(), 1);
        }
    }

    mod fragment_document {
        use super::*;

        fn frag(scope: &str, file: &str, body: &str) -> String {
            format!(
                "##FRAGMENT\t{scope}\t{file}\t{}\n",
                BASE64_STANDARD.encode(body)
            )
        }

        const FULL: &str = r#"{"format":1,"components":[{"name":"zlib","version":"1.3.1","purl":"pkg:generic/zlib@1.3.1","license":"Zlib","supplier":"Acme Corp","homepage":"https://zlib.net"}]}"#;
        const MINIMAL: &str = r#"{"format":1,"components":[{"name":"tiny","version":"2","purl":"pkg:cargo/tiny@2"}]}"#;
        const ZLIB: &str = "pkg:generic/zlib@1.3.1";

        fn rpm(name: &str, tid: u64) -> String {
            row_full(name, "1.0", "r0", "cortexa57", "MIT", "(none)", tid)
        }

        /// A rootfs, a runtime and one extension holding an rpm `zlib` plus
        /// whatever `extra` records the caller appends.
        fn dump_with(extra: &str) -> String {
            format!(
                "##SCOPE\trootfs\t/rootfs\n{}##SCOPE\truntime:dev\t/r\n{}\
                 ##SCOPE\text:dev/a\t/a\n{}{extra}",
                rpm("libc6", 1000),
                rpm("avocado-runtime", 2000),
                rpm("zlib", 3000),
            )
        }

        fn graph(doc: &serde_json::Value) -> &Vec<serde_json::Value> {
            doc["@graph"].as_array().unwrap()
        }

        fn build(scopes: &[Scope]) -> serde_json::Value {
            cmd(false).build_document(scopes, "qemuarm64", None, None, None)
        }

        fn doc_for(extra: &str) -> serde_json::Value {
            build(&cmd(false).parse_scopes(&dump_with(extra)))
        }

        fn by_purl<'a>(doc: &'a serde_json::Value, purl: &str) -> &'a serde_json::Value {
            graph(doc)
                .iter()
                .find(|e| e["software_packageUrl"] == purl)
                .unwrap_or_else(|| panic!("no package {purl}"))
        }

        fn id_of(e: &serde_json::Value) -> &str {
            e["spdxId"].as_str().unwrap()
        }

        fn scope_element<'a>(doc: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
            graph(doc)
                .iter()
                .find(|e| e["type"] == "software_Package" && e["name"] == name)
                .unwrap_or_else(|| panic!("no scope {name}"))
        }

        fn relationship_to<'a>(doc: &'a serde_json::Value, from: &str, kind: &str) -> Vec<&'a str> {
            graph(doc)
                .iter()
                .filter(|e| {
                    e["type"] == "Relationship"
                        && e["from"] == from
                        && e["relationshipType"] == kind
                })
                .flat_map(|e| e["to"].as_array().unwrap())
                .map(|v| v.as_str().unwrap())
                .collect()
        }

        /// The document with its one clock-driven field masked, so two builds
        /// compare byte for byte.
        fn masked(v: &serde_json::Value) -> String {
            let created = v["@graph"][0]["created"].as_str().unwrap().to_string();
            serde_json::to_string(v).unwrap().replace(&created, "T")
        }

        #[test]
        fn a_component_carries_no_verification_value_and_no_rpm_purl() {
            let doc = doc_for(&frag("ext:dev/a", "x.json", FULL));
            let comp = by_purl(&doc, ZLIB);
            assert!(comp.get("verifiedUsing").is_none(), "{comp}");
            assert!(!comp["software_packageUrl"]
                .as_str()
                .unwrap()
                .starts_with("pkg:rpm"));
            // No element other than an rpm row holds an rpm purl, and every
            // verification value in the document belongs to an rpm row.
            for e in graph(&doc) {
                let rpm_purl = e["software_packageUrl"]
                    .as_str()
                    .is_some_and(|p| p.starts_with("pkg:rpm/"));
                if e["comment"]
                    .as_str()
                    .is_some_and(|c| c.starts_with("declared by SBOM fragment"))
                {
                    assert!(!rpm_purl && e.get("verifiedUsing").is_none(), "{e}");
                }
            }
            // The rpm package of the same scope still has both.
            let rpm_zlib = graph(&doc)
                .iter()
                .find(|e| {
                    e["software_packageUrl"]
                        .as_str()
                        .is_some_and(|p| p.starts_with("pkg:rpm/") && p.contains("zlib"))
                })
                .unwrap();
            assert!(rpm_zlib.get("verifiedUsing").is_some());
        }

        #[test]
        fn a_component_comment_names_its_file() {
            let doc = doc_for(&format!(
                "{}{}",
                frag("ext:dev/a", "one.json", FULL),
                frag("ext:dev/a", "two.json", MINIMAL)
            ));
            assert_eq!(
                by_purl(&doc, ZLIB)["comment"],
                "declared by SBOM fragment one.json"
            );
            assert_eq!(
                by_purl(&doc, "pkg:cargo/tiny@2")["comment"],
                "declared by SBOM fragment two.json"
            );
        }

        #[test]
        fn a_component_is_contained_like_an_rpm_package_of_the_scope() {
            let doc = doc_for(&frag("ext:dev/a", "x.json", FULL));
            let scope = id_of(scope_element(&doc, "ext:dev/a")).to_string();
            let contained = relationship_to(&doc, &scope, "contains");
            let comp = id_of(by_purl(&doc, ZLIB));
            assert!(contained.contains(&comp), "{contained:?}");
            // The rpm zlib of the same scope is in the same relationship.
            assert_eq!(contained.len(), 2, "{contained:?}");
            let elements = |sbom: &serde_json::Value| -> Vec<String> {
                sbom["element"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect()
            };
            let sboms: Vec<&serde_json::Value> = graph(&doc)
                .iter()
                .filter(|e| e["type"] == "software_Sbom")
                .collect();
            // Named in the extension's own software_Sbom.
            let ext = sboms
                .iter()
                .find(|e| e["name"].as_str().unwrap().contains("extension ext:dev/a"))
                .unwrap();
            assert!(elements(ext).contains(&comp.to_string()));
            // And in the device software_Sbom, the first one in the graph.
            assert!(sboms[0]["name"].as_str().unwrap().contains("device SBOM"));
            let device = elements(sboms[0]);
            assert!(device.contains(&comp.to_string()), "{device:?}");

            // An image document has one software_Sbom, so its components are
            // reachable through that collection or not at all.
            let scopes = cmd(false).parse_scopes(&jetson_with_component());
            let fragments = upload(&scopes);
            let dev = fragments.iter().find(|f| f.image_id == DEV).unwrap();
            let image: serde_json::Value = serde_json::from_slice(&dev.bytes).unwrap();
            let image_sboms: Vec<&serde_json::Value> = graph(&image)
                .iter()
                .filter(|e| e["type"] == "software_Sbom")
                .collect();
            assert_eq!(image_sboms.len(), 1);
            let image_comp = id_of(by_purl(&image, ZLIB)).to_string();
            let held = elements(image_sboms[0]);
            assert!(held.contains(&image_comp), "{held:?}");
        }

        #[test]
        fn a_component_sharing_a_name_with_an_rpm_package_is_its_own_element() {
            let doc = doc_for(&frag("ext:dev/a", "x.json", FULL));
            let named: Vec<&serde_json::Value> = graph(&doc)
                .iter()
                .filter(|e| {
                    e["type"] == "software_Package"
                        && e["name"] == "zlib"
                        && e.get("software_packageUrl").is_some()
                })
                .collect();
            assert_eq!(named.len(), 2, "{named:?}");
            assert_ne!(id_of(named[0]), id_of(named[1]));
            let rpm_count = named
                .iter()
                .filter(|e| {
                    e["software_packageUrl"]
                        .as_str()
                        .unwrap()
                        .starts_with("pkg:rpm/")
                })
                .count();
            assert_eq!(rpm_count, 1);
        }

        #[test]
        fn license_supplier_and_homepage_are_carried_when_given() {
            let doc = doc_for(&frag("ext:dev/a", "x.json", FULL));
            let comp = by_purl(&doc, ZLIB);
            assert_eq!(comp["software_packageVersion"], "1.3.1");
            assert_eq!(comp["software_homePage"], "https://zlib.net");
            let sup = graph(&doc)
                .iter()
                .find(|e| e["spdxId"] == comp["suppliedBy"])
                .unwrap();
            assert_eq!(sup["type"], "Agent");
            assert_eq!(sup["name"], "Acme Corp");
            let lic = relationship_to(&doc, id_of(comp), "hasDeclaredLicense");
            assert_eq!(lic.len(), 1);
            let lic = graph(&doc).iter().find(|e| e["spdxId"] == lic[0]).unwrap();
            assert_eq!(lic["simplelicensing_licenseExpression"], "Zlib");
        }

        #[test]
        fn a_minimal_component_has_no_license_supplier_or_homepage() {
            let doc = doc_for(&frag("ext:dev/a", "x.json", MINIMAL));
            let comp = by_purl(&doc, "pkg:cargo/tiny@2");
            assert_eq!(comp["name"], "tiny");
            assert_eq!(comp["software_packageVersion"], "2");
            assert!(comp.get("suppliedBy").is_none());
            assert!(comp.get("software_homePage").is_none());
            assert!(relationship_to(&doc, id_of(comp), "hasDeclaredLicense").is_empty());
        }

        #[test]
        fn a_scope_holding_only_components_is_in_the_document() {
            let dump = format!(
                "##SCOPE\trootfs\t/rootfs\n{}##SCOPE\text:dev/only\t/o\n{}",
                rpm("libc6", 1000),
                frag("ext:dev/only", "x.json", MINIMAL)
            );
            let doc = build(&cmd(false).parse_scopes(&dump));
            let scope = id_of(scope_element(&doc, "ext:dev/only")).to_string();
            assert_eq!(
                relationship_to(&doc, &scope, "contains"),
                vec![id_of(by_purl(&doc, "pkg:cargo/tiny@2"))]
            );
        }

        fn upload(scopes: &[Scope]) -> Vec<Fragment> {
            cmd(false).build_fragments(
                scopes,
                &jetson_manifest(),
                "jetson",
                None,
                "dev",
                &mut |_| {},
            )
        }

        fn jetson_with_component() -> String {
            // A scope's fragment records follow its rows, as the script prints them.
            let next = "##SCOPE\text:dev/avocado-ext-sshd-dev";
            jetson_dump("dev").replacen(
                next,
                &format!("{}{next}", frag("ext:dev/avocado-ext-dev", "x.json", FULL)),
                1,
            )
        }

        /// Upload warnings for a Jetson scan whose dev extension holds
        /// `extra` more rpm packages than its one.
        fn upload_warnings_with(extra: usize) -> (usize, Vec<String>) {
            let next = "##SCOPE\text:dev/avocado-ext-sshd-dev";
            let rows: String = (0..extra)
                .map(|i| rpm(&format!("bulk{i}"), 10_000 + i as u64))
                .collect();
            let dump = jetson_dump("dev").replacen(next, &format!("{rows}{next}"), 1);
            let scopes = cmd(false).parse_scopes(&dump);
            let mut warnings = Vec::new();
            let fragments = cmd(false).build_fragments(
                &scopes,
                &jetson_manifest(),
                "jetson",
                None,
                "dev",
                &mut |w| warnings.push(w.to_string()),
            );
            let dev = fragments.iter().find(|f| f.image_id == DEV).unwrap();
            (dev.package_count, warnings)
        }

        #[test]
        fn an_image_of_exactly_10000_packages_gets_no_size_warning() {
            let (count, warnings) = upload_warnings_with(9_999);
            assert_eq!(count, 10_000);
            assert!(
                !warnings.iter().any(|w| w.contains("may be rejected")),
                "{warnings:?}"
            );
        }

        #[test]
        fn an_image_of_10001_packages_is_warned_about_naming_the_count() {
            let (count, warnings) = upload_warnings_with(10_000);
            assert_eq!(count, 10_001);
            let sized: Vec<&String> = warnings
                .iter()
                .filter(|w| w.contains("may be rejected"))
                .collect();
            assert_eq!(sized.len(), 1, "{warnings:?}");
            assert!(
                sized[0].contains("avocado-ext-dev")
                    && sized[0].contains(DEV)
                    && sized[0].contains("10001 packages"),
                "{sized:?}"
            );
        }

        #[test]
        fn upload_documents_include_the_components_of_their_image() {
            let scopes = cmd(false).parse_scopes(&jetson_with_component());
            let fragments = upload(&scopes);
            let holders: Vec<&str> = fragments
                .iter()
                .filter(|f| purls(f).contains(ZLIB))
                .map(|f| f.image_id.as_str())
                .collect();
            assert_eq!(holders, vec![DEV]);
            let dev = fragments.iter().find(|f| f.image_id == DEV).unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&dev.bytes).unwrap();
            let comp = by_purl(&doc, ZLIB);
            assert!(comp.get("verifiedUsing").is_none());
            assert_eq!(comp["comment"], "declared by SBOM fragment x.json");
            let scope = id_of(scope_element(&doc, "ext:dev/avocado-ext-dev")).to_string();
            assert!(relationship_to(&doc, &scope, "contains").contains(&id_of(comp)));
        }

        #[test]
        fn an_extension_with_only_components_still_gets_an_upload_document() {
            let mut scopes = cmd(false).parse_scopes(&jetson_with_component());
            scopes
                .iter_mut()
                .filter(|s| s.name == "ext:dev/avocado-ext-dev")
                .for_each(|s| s.packages.clear());
            let fragments = upload(&scopes);
            let dev = fragments.iter().find(|f| f.image_id == DEV).unwrap();
            assert!(purls(dev).contains(ZLIB));
        }

        #[test]
        fn a_scan_without_components_builds_the_same_documents_as_before() {
            let c = cmd(false);
            // The same scan, once with a component file whose components are
            // then removed from the scope, once never having had one.
            let mut cleared = c.parse_scopes(&dump_with(&frag("ext:dev/a", "x.json", FULL)));
            cleared.iter_mut().for_each(|s| s.components.clear());
            let never = c.parse_scopes(&dump_with(""));
            assert_eq!(masked(&build(&cleared)), masked(&build(&never)));
            let text = masked(&build(&never));
            assert!(!text.contains("declared by SBOM fragment"));
            assert!(!text.contains("/component/"));

            let mk = |scopes: &[Scope]| {
                upload(scopes)
                    .into_iter()
                    .map(|f| {
                        let v: serde_json::Value = serde_json::from_slice(&f.bytes).unwrap();
                        (f.image_id, f.package_count, masked(&v))
                    })
                    .collect::<Vec<_>>()
            };
            let a = c.parse_scopes(&jetson_dump("dev"));
            let mut b = c.parse_scopes(&jetson_with_component());
            b.iter_mut().for_each(|s| s.components.clear());
            assert_eq!(mk(&a), mk(&b));
        }

        #[test]
        fn a_component_version_change_moves_the_namespace_and_none_keeps_it() {
            let c = cmd(false);
            let ns = |scopes: &[Scope]| {
                let doc = build(scopes);
                id_of(&graph(&doc)[1])
                    .split("/agent/")
                    .next()
                    .unwrap()
                    .to_string()
            };
            let none = ns(&c.parse_scopes(&dump_with("")));
            let one = ns(&c.parse_scopes(&dump_with(&frag("ext:dev/a", "x.json", MINIMAL))));
            let bumped = MINIMAL.replace("\"version\":\"2\"", "\"version\":\"3\"");
            let two = ns(&c.parse_scopes(&dump_with(&frag("ext:dev/a", "x.json", &bumped))));
            assert_ne!(none, one);
            assert_ne!(one, two);
            // Pinned: the digest of the rpm rows alone, which is what a scan
            // without components produced before components existed.
            assert_eq!(
                none,
                "https://avocadolinux.org/spdx/qemuarm64/7ec7ef2fa5ce629c"
            );
        }

        #[test]
        fn a_component_field_other_than_the_version_also_moves_the_namespace() {
            // The element id comes from the whole component, so two documents
            // that differ only in a license or supplier must not share a
            // namespace and an element id.
            let c = cmd(false);
            let ns = |body: &str| {
                let doc = build(&c.parse_scopes(&dump_with(&frag("ext:dev/a", "x.json", body))));
                id_of(&graph(&doc)[1])
                    .split("/agent/")
                    .next()
                    .unwrap()
                    .to_string()
            };
            let base = r#"{"format":1,"components":[{"name":"z","version":"2","purl":"pkg:generic/z@2","license":"MIT","supplier":"A","homepage":"https://a"}]}"#;
            let same = ns(base);
            assert_ne!(same, ns(&base.replace("MIT", "Apache-2.0")));
            assert_ne!(same, ns(&base.replace("\"A\"", "\"B\"")));
            assert_ne!(same, ns(&base.replace("https://a", "https://b")));
        }

        #[test]
        fn a_component_in_two_scopes_is_one_element_with_two_containments() {
            let dump = format!(
                "{}##SCOPE\text:a\t/legacy/a\n{}{}",
                dump_with(&frag("ext:dev/a", "x.json", FULL)),
                rpm("zlib", 3000),
                frag("ext:a", "x.json", FULL),
            );
            let doc = build(&cmd(false).parse_scopes(&dump));
            let count = graph(&doc)
                .iter()
                .filter(|e| e["software_packageUrl"] == ZLIB)
                .count();
            assert_eq!(count, 1);
            let comp = id_of(by_purl(&doc, ZLIB));
            for name in ["ext:dev/a", "ext:a"] {
                let scope = id_of(scope_element(&doc, name)).to_string();
                assert!(
                    relationship_to(&doc, &scope, "contains").contains(&comp),
                    "{name}"
                );
            }
        }
    }
}
