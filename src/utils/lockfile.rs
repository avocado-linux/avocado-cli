//! Lock file utilities for reproducible DNF package installations.
//!
//! This module provides functionality to track and pin package versions
//! across different sysroots to ensure reproducible builds.

use crate::commands::rootfs::install::is_explicit_version;
use crate::utils::output::{print_info, OutputLevel};
use crate::utils::shell::shell_escape;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Process-wide serialization gate for lockfile read-modify-write sequences.
///
/// Concurrent ext install / runtime install tasks each hold their own
/// `LockFile` instance in memory. Without coordination, two tasks racing on
/// `save()` would clobber each other's state — task A loads at T0,
/// task B loads at T0, both modify their local copy, B saves last and
/// wins, A's changes are gone.
///
/// `save()` acquires this mutex, reloads the on-disk state inside the
/// critical section, **merges** with self (self wins for any entry it
/// changed since it was loaded; every other entry keeps the disk value),
/// and writes the merged result.
/// All modifications by parallel callers thus accumulate without explicit
/// coordination from the call sites.
static LOCKFILE_SAVE_GATE: Mutex<()> = Mutex::new(());

/// Current lock file format version
/// Version 3: Extensions now use ExtensionLock with optional source metadata and packages
/// Version 4: Adds per-sysroot `kernel-versions` map for pinned KERNEL_VERSION
/// Version 5: Adds `kernels` map (per-target, content-addressed by KERNEL_VERSION)
///            and `boot` record tracking the active flashed kernel-version /
///            runtime. Both fields are additive — v4 lockfiles read as v5
///            with empty `kernels` and no `boot`.
/// Version 6: `runtimes` value type changes from a flat package map to a
///            `RuntimeLock` carrying both `packages` and per-runtime
///            `extensions`. Migration from v5 wraps the old flat map as
///            `{ packages: <old>, extensions: {} }`.
/// Version 8: Adds per-target `feeds`, the feed set a target was built against —
///            name, order, the locator *as configured*, and a content digest for
///            on-disk feeds. As configured, not as used: no loopback rewrite, no
///            minted host, and a `path:` feed exactly as written, because those
///            are per-machine facts rather than inputs. Additive: a v7 lockfile
///            reads as v8 with no feed record. Per target, not global, because a
///            configured locator can contain `$target` and `targets:` can
///            exclude a feed entirely, so two targets in one project genuinely
///            resolve different sets.
/// Version 7: Adds per-target `repo-snapshot`, the immutable channel snapshot
///            the target's packages were resolved against. Additive — v6
///            lockfiles read as v7 with `repo_snapshot: None` and behave
///            exactly as before (track the live channel head).
/// Version 9: Adds per-target `feed-snapshots`, the snapshot pin of each `org:`
///            feed, keyed by the feed's name. Additive, but written only while some
///            target holds an entry (see [`LockFile::version_on_disk`]); a lock
///            without one is still written as version 8. A CLI that predates the
///            map must keep reading such a lock, and one that meets a pin must
///            refuse it with its own "newer than supported" error rather than
///            read past the pin and track the feed head.
const LOCKFILE_VERSION: u32 = 9;

/// The version written while no target holds a `feed-snapshots` entry: the last
/// one a CLI without the map understands.
const LOCKFILE_VERSION_UNPINNED: u32 = 8;

/// Lock file name. Lives at the top level of `src_dir` (like `Cargo.lock` /
/// `flake.lock`) so `.avocado/` can be a purely-scratch, gitignored directory.
const LOCKFILE_NAME: &str = "avocado.lock";

/// Legacy lock file location, used before the lock was promoted to a top-level
/// `avocado.lock`: `<src_dir>/.avocado/lock.json`. Read once and migrated to the
/// new path by [`LockFile::load`].
const LEGACY_LOCKFILE_DIR: &str = ".avocado";
const LEGACY_LOCKFILE_NAME: &str = "lock.json";

/// Represents different sysroot types for package installation
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SysrootType {
    /// SDK sysroot ($AVOCADO_SDK_PREFIX) - keyed by host architecture
    /// SDK packages are nativesdk packages that run on the host, so they need
    /// to be tracked per host architecture (e.g., x86_64, aarch64).
    /// The String parameter is the host architecture.
    Sdk(String),
    /// Rootfs sysroot ($AVOCADO_PREFIX/rootfs)
    Rootfs,
    /// Initramfs sysroot ($AVOCADO_PREFIX/initramfs)
    Initramfs,
    /// Target sysroot ($AVOCADO_PREFIX/sdk/target-sysroot)
    TargetSysroot,
    /// Extension sysroot ($AVOCADO_EXT_SYSROOTS/{name})
    /// Uses ext-rpm-config-scripts for RPM database
    Extension(String),
    /// Runtime sysroot ($AVOCADO_PREFIX/runtimes/{name})
    Runtime(String),
    /// Kernel sysroot ($AVOCADO_PREFIX/kernel/{KERNEL_VERSION}) — content-addressed.
    /// Holds the kernel `Image` (and DTBs, in future) shared across runtimes
    /// pinning the same KERNEL_VERSION. The bytes are a pure function of the
    /// version, so two runtimes pinning the same kver share storage.
    #[allow(dead_code)] // Constructed by per-runtime install path (Phase 2c+).
    Kernel(String),
    /// Per-runtime extension sysroot
    /// ($AVOCADO_PREFIX/runtimes/{runtime}/extensions/{ext}).
    /// Replaces the global `Extension(name)` variant for runtime-scoped
    /// extension sysroots — every extension owns the kernel it was built
    /// against by living under its runtime's tree, so switching kernel
    /// pins for a runtime cleanly invalidates that runtime's extensions
    /// without affecting other runtimes.
    #[allow(dead_code)] // Constructed by ext command rewiring (Phase 2d.3+).
    RuntimeExtension { runtime: String, extension: String },
}

impl SysrootType {
    /// Get the RPM query command environment and root path for this sysroot type
    /// Returns (rpm_etcconfigdir, rpm_configdir, root_path) as shell variable expressions
    ///
    /// For SDK packages, root_path is None because SDK packages are installed into
    /// the native container root but tracked via custom RPM_CONFIGDIR macros that
    /// point to $AVOCADO_SDK_PREFIX/var/lib/rpm.
    pub fn get_rpm_query_config(&self) -> RpmQueryConfig {
        match self {
            // SDK config is the same regardless of which host arch we're tracking
            SysrootType::Sdk(_arch) => RpmQueryConfig {
                // SDK needs custom RPM config to find the SDK's RPM database
                rpm_etcconfigdir: Some("$AVOCADO_SDK_PREFIX".to_string()),
                rpm_configdir: Some("$AVOCADO_SDK_PREFIX/usr/lib/rpm".to_string()),
                // No --root flag - SDK packages use native root with custom RPM_CONFIGDIR
                root_path: None,
            },
            SysrootType::Rootfs => RpmQueryConfig {
                // For installroots, we don't need RPM_ETCCONFIGDIR - the --root flag is sufficient
                // Setting it can interfere with the query by pointing to the wrong rpmrc
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some("$AVOCADO_PREFIX/rootfs".to_string()),
            },
            SysrootType::Initramfs => RpmQueryConfig {
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some("$AVOCADO_PREFIX/initramfs".to_string()),
            },
            SysrootType::TargetSysroot => RpmQueryConfig {
                // Target-sysroot: same approach as rootfs - unset config and use --root
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some("$AVOCADO_PREFIX/sdk/target-sysroot".to_string()),
            },
            SysrootType::Extension(name) => RpmQueryConfig {
                // Extensions use ext-rpm-config-scripts
                // The database is at standard location, so --root is sufficient
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some(format!("$AVOCADO_EXT_SYSROOTS/{name}")),
            },
            SysrootType::Runtime(name) => RpmQueryConfig {
                // Runtime: same approach as rootfs - unset config and use --root
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some(format!("$AVOCADO_PREFIX/runtimes/{name}")),
            },
            SysrootType::Kernel(version) => RpmQueryConfig {
                // Kernel sysroot: content-addressed under $AVOCADO_PREFIX/kernel/<kver>.
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some(format!("$AVOCADO_PREFIX/kernel/{version}")),
            },
            SysrootType::RuntimeExtension { runtime, extension } => RpmQueryConfig {
                // Per-runtime extension sysroot: same ext-rpm-config-scripts
                // story as global Extension(name), but the path lives under
                // the owning runtime so the kernel pin scopes naturally.
                rpm_etcconfigdir: None,
                rpm_configdir: None,
                root_path: Some(format!(
                    "$AVOCADO_PREFIX/runtimes/{runtime}/extensions/{extension}"
                )),
            },
        }
    }

    /// Stable string key used to index into per-sysroot lockfile maps (e.g.
    /// `kernel-versions`). Mirrors the naming convention already used in the
    /// v1 → v3 migration.
    pub fn lock_key(&self) -> String {
        match self {
            SysrootType::Sdk(arch) => format!("sdk/{arch}"),
            SysrootType::Rootfs => "rootfs".to_string(),
            SysrootType::Initramfs => "initramfs".to_string(),
            SysrootType::TargetSysroot => "target-sysroot".to_string(),
            SysrootType::Extension(name) => format!("extensions/{name}"),
            SysrootType::Runtime(name) => format!("runtimes/{name}"),
            SysrootType::Kernel(version) => format!("kernels/{version}"),
            SysrootType::RuntimeExtension { runtime, extension } => {
                format!("runtimes/{runtime}/extensions/{extension}")
            }
        }
    }
}

/// Configuration for RPM query command
#[derive(Debug, Clone)]
pub struct RpmQueryConfig {
    /// RPM_ETCCONFIGDIR environment variable value (optional - only needed for SDK)
    pub rpm_etcconfigdir: Option<String>,
    /// RPM_CONFIGDIR environment variable value (optional)
    pub rpm_configdir: Option<String>,
    /// Root path for --root flag (None means query native/default database)
    pub root_path: Option<String>,
}

/// `--qf` for an SBOM listing. Wider than a plain name/version listing because
/// SPDX asks for provenance a version comparison never needed: a license
/// expression, a supplier, a homepage, a checksum, a build time.
///
/// VERSION and RELEASE are separate fields because SPDX wants the upstream
/// version on its own and the purl wants both. SOURCERPM carries the producing
/// recipe, so a device SBOM does not have to be joined against the build's
/// pkgdata to say where a package came from.
///
/// SHA256HEADER is the digest of the rpm header, which survives installation;
/// the `.rpm` file itself is gone by then, so nothing here can be a digest of
/// the delivered artifact.
///
/// Public because callers that discover sysroots at run time have to build the
/// rpm invocation in shell rather than here; sharing this constant keeps the
/// output format, which their parser depends on, defined in one place.
/// EPOCH is queried because it is part of a package's identity: `1:2.39-r0.2`
/// and `2.39-r0.2` are different packages, and a purl that omits the epoch does
/// not match the one a scanner derives from the same rpm.
///
/// INSTALLTID is the transaction that installed the row. An extension's
/// installroot is seeded with a *copy* of the rootfs database, so the seeded
/// rows carry the rootfs's transaction ids while anything the extension itself
/// installed carries a later one — which is the only reliable way to tell the
/// two apart once the rootfs has moved on.
///
/// SUMMARY stays last: it is the one field that can hold a tab, so a stray one
/// can only ever corrupt the field after it, of which there is none.
pub const RPM_SBOM_FORMAT: &str = r#"--qf '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{EPOCH}\t%{LICENSE}\t%{URL}\t%{PACKAGER}\t%{SOURCERPM}\t%{SHA256HEADER}\t%{BUILDTIME}\t%{INSTALLTID}\t%{SUMMARY}\n'"#;

/// Number of tab-separated fields `RPM_SBOM_FORMAT` produces. A row with any
/// other count is a package whose SUMMARY held a tab, or a truncated read;
/// either way it cannot be mapped onto the fields below.
pub const RPM_SBOM_FIELDS: usize = 13;

impl RpmQueryConfig {
    /// Build an `rpm -qa` command listing every installed package in the sysroot.
    ///
    /// `build_query_command` asks about a known package list; an SBOM needs the
    /// full dependency closure instead, since most of what a device holds is
    /// something nothing declared.
    ///
    /// Unlike `build_query_command` this does not append `|| true`. That guard
    /// exists there because `rpm -q` returns non-zero merely when a named
    /// package is absent; `rpm -qa` has no such case, so a non-zero exit is
    /// always a real error and the caller must be able to see it.
    ///
    /// `root_path` is deliberately not honoured: the only caller is the SDK
    /// query, for which `get_rpm_query_config` pins it to `None`, and the
    /// per-root queries are built in shell as the constant above describes. A
    /// `--root` branch here would be production code no build ever runs, kept
    /// honest only by a test that hand-constructs the config.
    ///
    /// `qf` is the caller's, not this module's: the SDK query has to use the
    /// same `--qf` as the per-root queries built in shell, or its rows would
    /// not parse alongside them.
    pub fn build_query_all_command(&self, qf: &str) -> String {
        let mut cmd = String::new();
        if let Some(ref etcconfigdir) = self.rpm_etcconfigdir {
            cmd.push_str(&format!("RPM_ETCCONFIGDIR=\"{etcconfigdir}\" "));
        }
        if let Some(ref configdir) = self.rpm_configdir {
            cmd.push_str(&format!("RPM_CONFIGDIR=\"{configdir}\" "));
        }
        cmd.push_str(&format!("rpm -qa {qf}"));
        cmd
    }

    /// A dnf query for each installed package's origin repository.
    ///
    /// `rpm` cannot answer this — it records the package, not where it came from.
    /// dnf can, because it did the resolution, and it keeps the answer in the
    /// installroot's own history database. `--disablerepo="*"` makes the query
    /// entirely local: no metadata fetch, no network, so it cannot fail because a
    /// feed is unreachable.
    ///
    /// Returns `None` for a sysroot with no installroot — the SDK's own packages,
    /// which come from the SDK image rather than a feed.
    pub fn build_origin_query_command(&self) -> Option<String> {
        let root = self.root_path.as_ref()?;
        // Unset for the same reason `build_query_command` unsets them on its
        // installroot branch: the entrypoint exports
        // `RPM_ETCCONFIGDIR="$AVOCADO_SDK_PREFIX"` on every container run, and
        // pointing librpm at the SDK's rpmrc while asking about a target
        // installroot is how that query reads the wrong database. dnf reaches the
        // rpmdb through librpm too, so it inherits the hazard.
        //
        // Nothing is re-exported afterwards because there is nothing to
        // re-export: every sysroot with a `root_path` has both fields `None`, and
        // the only one that sets them — the SDK — has no installroot and returns
        // above.
        //
        // `|| true` for the same reason the rpm query needs it: the entrypoint runs
        // under `set -e` and a query that matches nothing must not abort the script.
        Some(format!(
            "(unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; \
             dnf --installroot=\"{root}\" --disablerepo=\"*\" repoquery --installed \
             --qf '%{{name}}|%{{from_repo}}' 2>/dev/null) || true"
        ))
    }

    /// Build a command that asks, for each name, which installed package
    /// provides it. Each answer is preceded by an `@@ <name>` marker line so
    /// [`parse_provides_output`] can attribute provider lines to names; `rpm`
    /// prints nothing attributable for a miss.
    ///
    /// Unlike `build_query_command`, every name is single-quoted: this command
    /// runs in a container shell and a config-supplied name must not become
    /// code. The environment handling and `--root` match that function.
    pub fn build_provides_query_command(&self, names: &[String]) -> String {
        let mut queries = String::new();
        for name in names {
            let marker = shell_escape(&format!("@@ {name}"));
            let name = shell_escape(name);
            let root = match self.root_path {
                Some(ref root_path) => format!(" --root=\"{root_path}\""),
                None => String::new(),
            };
            queries.push_str(&format!(
                "printf '%s\\n' {marker}; rpm -q --whatprovides{root} \
                 --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}}.%{{ARCH}}\\n' {name} || true; "
            ));
        }

        // An installroot query must not inherit the SDK's rpm config from the
        // container entrypoint; the native SDK query keeps it.
        let mut env_setup = String::new();
        if self.root_path.is_some() {
            env_setup.push_str("unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; ");
        }
        if let Some(ref etcconfigdir) = self.rpm_etcconfigdir {
            env_setup.push_str(&format!("export RPM_ETCCONFIGDIR=\"{etcconfigdir}\"; "));
        }
        if let Some(ref configdir) = self.rpm_configdir {
            env_setup.push_str(&format!("export RPM_CONFIGDIR=\"{configdir}\"; "));
        }
        format!("({env_setup}{queries}) || true")
    }

    /// Build the rpm -q command with proper environment and flags
    pub fn build_query_command(&self, packages: &[String]) -> String {
        // Build rpm command with query format
        // Output format: NAME VERSION-RELEASE.ARCH
        // Note: We append "|| true" because the entrypoint uses "set -e" and rpm -q
        // returns non-zero if ANY package is not found, which would cause the script
        // to exit. We want to get partial results even if some packages aren't found.

        if let Some(ref root_path) = self.root_path {
            // For installroot queries, we use a subshell to control env vars precisely
            // The container entrypoint sets RPM_ETCCONFIGDIR and RPM_CONFIGDIR to SDK values
            // which can interfere with --root queries, so we need to override them.

            let mut env_setup = String::new();

            // Build the environment variable setup
            // We unset both first, then set only what we need
            env_setup.push_str("unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; ");

            if let Some(ref etcconfigdir) = self.rpm_etcconfigdir {
                env_setup.push_str(&format!("export RPM_ETCCONFIGDIR=\"{etcconfigdir}\"; "));
            }
            if let Some(ref configdir) = self.rpm_configdir {
                env_setup.push_str(&format!("export RPM_CONFIGDIR=\"{configdir}\"; "));
            }

            format!(
                "({}rpm -q --root=\"{}\" --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}}.%{{ARCH}}\\n' {}) || true",
                env_setup,
                root_path,
                packages.join(" ")
            )
        } else {
            // For SDK native queries (no --root), set the custom RPM config paths
            let mut cmd = String::new();
            if let Some(ref etcconfigdir) = self.rpm_etcconfigdir {
                cmd.push_str(&format!("RPM_ETCCONFIGDIR=\"{etcconfigdir}\" "));
            }
            if let Some(ref configdir) = self.rpm_configdir {
                cmd.push_str(&format!("RPM_CONFIGDIR=\"{configdir}\" "));
            }
            cmd.push_str(&format!(
                "rpm -q --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}}.%{{ARCH}}\\n' {} || true",
                packages.join(" ")
            ));
            cmd
        }
    }
}

/// Package versions map: package_name -> version
/// A package as the lock records it: its version, and which feed it came from
/// when that is known.
///
/// **Serializes as a bare version string when the origin is unknown.** That keeps
/// a single-feed project's lockfile byte-identical to what it was before
/// provenance existed, so existing locks do not churn and diffs stay small; only
/// packages whose origin we actually resolved take the object form. It
/// deserializes from either shape, which is what makes the format change
/// additive.
///
/// The origin cannot come from `rpm`, which records the package and not the
/// repository it was fetched from. It comes from dnf, which knows because it did
/// the resolution, and which keeps it in the installroot's own history database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    pub version: String,
    pub repo: Option<String>,
}

impl LockedPackage {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            repo: None,
        }
    }

    pub fn with_repo(version: impl Into<String>, repo: Option<String>) -> Self {
        Self {
            version: version.into(),
            repo,
        }
    }
}

impl Serialize for LockedPackage {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        match &self.repo {
            // Bare string: identical to the pre-provenance format.
            None => ser.serialize_str(&self.version),
            Some(repo) => {
                use serde::ser::SerializeMap;
                let mut m = ser.serialize_map(Some(2))?;
                m.serialize_entry("version", &self.version)?;
                m.serialize_entry("repo", repo)?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for LockedPackage {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            Plain(String),
            Full {
                version: String,
                #[serde(default)]
                repo: Option<String>,
            },
        }
        Ok(match Either::deserialize(de)? {
            Either::Plain(version) => Self {
                version,
                repo: None,
            },
            Either::Full { version, repo } => Self { version, repo },
        })
    }
}

pub type PackageVersions = HashMap<String, LockedPackage>;

/// Nested package versions map: sub_key -> package_name -> version
/// Used for SDK (keyed by host arch) and runtimes (keyed by name)
pub type NestedPackageVersions = HashMap<String, PackageVersions>;

/// One feed a target was resolved against, as it stood at install time.
///
/// Records the *source*, never a credential. `repo-snapshot` pins the distro
/// feed's content; nothing equivalent exists for a third-party or on-disk feed,
/// which is why this exists: it cannot make an unpinned feed reproducible, but it
/// makes the set that was used, and the order it was used in, part of the lock
/// rather than something only the machine that ran the build knew.
///
/// Order matters and is why `position` is recorded rather than implied by
/// serialization: declaration order is a strict dnf priority override, so the
/// same package name and version can come from a different feed — and therefore
/// be different bytes — purely because the list was reordered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedFeed {
    /// The feed's name under `repos:`.
    pub name: String,
    /// Position in `distro.feeds`, which is its dnf priority order. First wins.
    pub position: u32,
    /// The source as configured, not the container's view of it: a `url:` with
    /// `$releasever` and `$target` expanded but WITHOUT the loopback rewrite, a
    /// `path:` exactly as written in the config, and the `connect://<org>/...`
    /// placeholder for a Connect feed — never the minted host, which changes per
    /// build and is not an input.
    pub url: String,
    /// Digest of an on-disk feed's `repodata/repomd.xml` at install time. The one
    /// case where content *can* be pinned without the feed serving snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Which build stages the feed applied to. Absent means every stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stages: Option<Vec<String>>,
}

/// The immutable channel snapshot a target's packages were resolved against.
///
/// Recorded on the first fetch that resolves a snapshot (auto-pin). Subsequent
/// fetches — including after `avocado clean` — re-resolve against this exact
/// snapshot subtree (`{release}/{channel}/snapshots/{snapshot}`) so the build
/// reproduces even after the live channel head advances or evicts the NEVRAs
/// this lockfile pins. `avocado update` advances it; `avocado unlock` clears it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSnapshot {
    /// Distro release (feed year) the snapshot belongs to, e.g. "2026".
    pub release: String,
    /// Channel the snapshot belongs to, e.g. "edge".
    pub channel: String,
    /// Snapshot id — the immutable `snapshots/<id>` path segment.
    pub snapshot: String,
    /// Provenance: the base repo URL resolved against at pin time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    /// Provenance: snapshot mint time (from `snapshots-latest.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// The organization whose private feed the snapshot belongs to
    /// (`distro.org`), absent for Avocado's public feed. Part of the pin's
    /// identity: the same release, channel and snapshot id under another org
    /// is a different feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

impl RepoSnapshot {
    /// The channel as it appears in feed paths: `orgs/<org>/<channel>` for an
    /// org's feed. See `Config::get_distro_feed_channel`.
    pub fn feed_channel(&self) -> String {
        match &self.org {
            Some(org) => format!("orgs/{org}/{}", self.channel),
            None => self.channel.clone(),
        }
    }
}

/// Source metadata for a fetched extension in the lock file
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSourceLock {
    /// Source type (e.g., "package")
    #[serde(rename = "type")]
    pub source_type: String,
    /// RPM package name (may differ from extension name)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Actual installed version, as reported by the installroot's rpmdb after
    /// the transaction — not the version that was *requested*.
    ///
    /// The distinction is the whole point of the field. Writing back the
    /// request means a `version: "*"` declaration round-trips as `"*"` and
    /// pins nothing, so two builds a week apart can resolve to different
    /// extensions with a lock file that claims otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// True when this extension was pulled in by the depsolver rather than
    /// declared in the config.
    ///
    /// Recorded so a clean checkout can reproduce the same closure: nothing
    /// in `avocado.yaml` names these, so without the lock naming them there
    /// is no way to pin them, and the first fetch on a fresh tree would
    /// re-solve freely.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub implied: bool,
}

/// Lock data for a single extension — unifies sysroot packages and source metadata
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExtensionLock {
    /// Source metadata (only present for remote/fetched extensions)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ExtensionSourceLock>,
    /// Packages installed in this extension's sysroot
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub packages: PackageVersions,
}

impl ExtensionLock {
    pub fn is_empty(&self) -> bool {
        self.source.is_none() && self.packages.is_empty()
    }
}

/// Helper for serde skip_serializing_if on extensions map
fn extensions_are_empty(extensions: &HashMap<String, ExtensionLock>) -> bool {
    extensions.is_empty() || extensions.values().all(|e| e.is_empty())
}

/// Stricter empty check for runtime-scoped extensions: any entry — even one
/// with no source metadata and no pinned packages — represents a membership
/// declaration ("this extension belongs to this runtime"). Drop the map only
/// when literally empty so the lockfile faithfully records membership for
/// extensions that have no `packages:` to pin (e.g. file-only or
/// compile-only extensions).
fn runtime_extensions_are_empty(extensions: &HashMap<String, ExtensionLock>) -> bool {
    extensions.is_empty()
}

/// Lock data for a single runtime — packages installed into its sysroot plus
/// per-runtime extension state.
///
/// Introduced in lockfile v6 as the structural anchor for moving extensions
/// out of the global `targets.<t>.extensions` namespace into per-runtime
/// scope. v5 lockfiles stored runtime state as a flat `name → packages`
/// map; the v5→v6 migration wraps that as `{ packages: <old>, extensions: {} }`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuntimeLock {
    /// Packages installed in the runtime's sysroot.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub packages: PackageVersions,
    /// Extensions scoped to this runtime — each carries its own source
    /// metadata and per-extension sysroot package state. Membership-only
    /// entries (empty `ExtensionLock`) persist as `{}` so the lockfile
    /// records that an extension belongs to this runtime even when nothing
    /// is pinned.
    #[serde(default, skip_serializing_if = "runtime_extensions_are_empty")]
    pub extensions: HashMap<String, ExtensionLock>,
}

impl RuntimeLock {
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty() && runtime_extensions_are_empty(&self.extensions)
    }
}

fn runtimes_are_empty(runtimes: &HashMap<String, RuntimeLock>) -> bool {
    runtimes.is_empty() || runtimes.values().all(|r| r.is_empty())
}

/// Authoritative record of what's flashed on the device for a given target.
/// Written by `provision`/`deploy`; read by `deploy` to decide between a
/// userspace push (kernel unchanged) and a full OS update (kernel changed).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BootRecord {
    /// KERNEL_VERSION of the kernel currently flashed on the device.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "kernel-version"
    )]
    pub kernel_version: Option<String>,
    /// Name of the runtime that drove the current boot kernel choice.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "active-runtime"
    )]
    pub active_runtime: Option<String>,
}

impl BootRecord {
    pub fn is_empty(&self) -> bool {
        self.kernel_version.is_none() && self.active_runtime.is_none()
    }
}

fn boot_record_is_empty(b: &BootRecord) -> bool {
    b.is_empty()
}

/// Lock data for a single target
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetLocks {
    /// SDK packages keyed by host architecture (x86_64, aarch64, etc.)
    /// SDK packages are nativesdk packages that run on the host, so versions
    /// can differ per host architecture.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub sdk: NestedPackageVersions,

    /// Rootfs packages (shared across all host architectures)
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub rootfs: PackageVersions,

    /// Initramfs packages (shared across all host architectures)
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub initramfs: PackageVersions,

    /// Target-sysroot packages (shared across all host architectures)
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        rename = "target-sysroot"
    )]
    pub target_sysroot: PackageVersions,

    /// Extension data keyed by extension name (source metadata + sysroot packages)
    #[serde(default, skip_serializing_if = "extensions_are_empty")]
    pub extensions: HashMap<String, ExtensionLock>,

    /// Per-runtime lock state: packages installed in the runtime sysroot
    /// plus extension state scoped to that runtime. Lockfile v6+ shape;
    /// v5 lockfiles using a flat `name → packages` map are migrated at
    /// load time.
    #[serde(default, skip_serializing_if = "runtimes_are_empty")]
    pub runtimes: HashMap<String, RuntimeLock>,

    /// Resolved KERNEL_VERSION per sysroot, pinned at first install so that
    /// subsequent installs against the same lockfile produce the same kernel
    /// even if the feed gained newer kernels in the meantime. Keys use the
    /// same naming convention as the v1→v3 migration: `"rootfs"`,
    /// `"initramfs"`, `"runtimes/<name>"`, `"extensions/<name>"`,
    /// `"target-sysroot"`.
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        rename = "kernel-versions"
    )]
    pub kernel_versions: HashMap<String, String>,

    /// Per-kernel-sysroot package state. Keyed by KERNEL_VERSION; each entry
    /// records the packages installed in `$AVOCADO_PREFIX/kernel/<kver>/`.
    /// Content-addressed by version — multiple runtimes pinning the same
    /// kver share a single sysroot and a single entry here.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub kernels: NestedPackageVersions,

    /// Active boot record: which kernel is flashed and which runtime drove
    /// that choice. Populated by `provision`/`deploy`.
    #[serde(default, skip_serializing_if = "boot_record_is_empty")]
    pub boot: BootRecord,

    /// The immutable channel snapshot this target's packages were resolved
    /// against (lockfile v7+). Auto-pinned on first fetch; reused on every
    /// later fetch so a clean+rebuild reproduces exactly. `None` means the
    /// target tracks the live channel head (pre-v7 behavior, or a feed that
    /// doesn't serve snapshots).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "repo-snapshot"
    )]
    pub repo_snapshot: Option<RepoSnapshot>,

    /// The snapshot each `org:` feed of this target was resolved against
    /// (lockfile v9+), keyed by the feed's name under `repos:`. One entry covers
    /// both repositories of an org feed, `target/<t>` and `target/<t>-ext`,
    /// because they are published in the same snapshot. Kept apart from
    /// `repo-snapshot` so that each pin drifts, and is refused, on its own.
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        rename = "feed-snapshots"
    )]
    pub feed_snapshots: HashMap<String, RepoSnapshot>,

    /// The feed set this target was resolved against, in priority order.
    ///
    /// `None` means "no writer has recorded a feed set for this target"; an empty
    /// vec means "a writer recorded that this target resolves no named feeds".
    /// `LockFile::merge_with` needs the two apart: a writer that changes the
    /// record to an empty vec keeps it empty, so removing the last named feed
    /// from a config clears the record instead of having `save()` bring the old
    /// list back from disk. A writer that did not change the record takes the
    /// disk value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feeds: Option<Vec<LockedFeed>>,

    /// Per sysroot (keyed by [`SysrootType::lock_key`]), the packages that
    /// provide each requested name: requested name -> `NAME VERSION-RELEASE.ARCH`
    /// strings. A name declared as a virtual provide has no package of that name
    /// in the version map, so this is where the lock records what satisfied it.
    /// Never mixed into the version maps, whose keys are the declared package set.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub providers: HashMap<String, HashMap<String, Vec<String>>>,

    /// In-memory only: sysroot sections explicitly cleared during this process
    /// run (e.g., "rootfs" / "initramfs" after a kernel-pin-change clean).
    /// Not persisted. `merge_with` checks "rootfs", "initramfs" and
    /// "target-sysroot": for those it keeps the in-memory section as it is and
    /// ignores the disk copy, so a `save()` after a clean doesn't pull old
    /// packages back from the on-disk lockfile. Other keys are recorded but not
    /// read.
    #[serde(skip)]
    pub cleared_sections: HashSet<String>,
}

/// Lock file structure for tracking installed package versions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockFile {
    /// Lock file format version
    pub version: u32,
    /// Distro release (feed year) at lock time — compatibility guard for feed year changes
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_release: Option<String>,
    /// Package versions organized by target
    pub targets: HashMap<String, TargetLocks>,
    /// In-memory only: the state [`LockFile::load`] read from disk. `save()`
    /// compares `self` with it to find what this instance changed. Only those
    /// changes are written; every other entry keeps the disk value, which a
    /// parallel task may have updated since this instance was loaded.
    /// `None` for a lock that was not loaded: then every entry `self` holds
    /// counts as changed.
    #[serde(skip)]
    as_loaded: Option<Box<LockFile>>,
}

impl Default for LockFile {
    fn default() -> Self {
        Self::new()
    }
}

impl LockFile {
    /// Create a new empty lock file
    pub fn new() -> Self {
        Self {
            version: LOCKFILE_VERSION,
            distro_release: None,
            targets: HashMap::new(),
            as_loaded: None,
        }
    }

    /// Get the lock file path for a given src_dir.
    pub fn get_path(src_dir: &Path) -> PathBuf {
        src_dir.join(LOCKFILE_NAME)
    }

    /// Pre-relocation lock file path (`<src_dir>/.avocado/lock.json`). Used by
    /// [`LockFile::load`] to migrate an existing lock to the new top-level path.
    pub fn legacy_path(src_dir: &Path) -> PathBuf {
        src_dir.join(LEGACY_LOCKFILE_DIR).join(LEGACY_LOCKFILE_NAME)
    }

    /// Load lock file from disk, or return a new one if it doesn't exist
    ///
    /// This function also handles migration from older lock file versions:
    /// - Version 1 -> 6: SDK packages nested under arch key, extensions use ExtensionLock,
    ///   plus v3 → v4 (kernel-versions added), v4 → v5 (kernels map + boot record),
    ///   v5 → v6 (per-runtime extensions).
    /// - Version 2 -> 6: Extensions migrated from flat packages to ExtensionLock structure,
    ///   plus v3 → v4 → v5 → v6.
    /// - Version 3, 4 -> 6: Empty `kernel-versions`/`kernels`/`boot` defaults; schema
    ///   is otherwise compatible.
    /// - Version 5 -> 6: `runtimes` field reshapes from `name → packages` flat map to
    ///   `name → { packages, extensions }`. Migration wraps each entry as
    ///   `{ packages: <old>, extensions: {} }`.
    pub fn load(src_dir: &Path) -> Result<Self> {
        let path = Self::get_path(src_dir);
        let legacy_path = Self::legacy_path(src_dir);

        // Prefer the top-level `avocado.lock`; fall back to reading a legacy
        // `.avocado/lock.json`. `load()` is read-only: it never writes or
        // relocates, so it can be called (including from within `save()`, which
        // holds the save gate) without racing or leaving the legacy file
        // half-migrated. Physical migration — writing `avocado.lock` and dropping
        // the legacy file — happens on the next `save()` via `write_to_disk`,
        // which runs under the gate.
        let (content, read_path) = if path.exists() {
            let content = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read lock file: {}", path.display()))?;
            (content, path)
        } else if legacy_path.exists() {
            let content = fs::read_to_string(&legacy_path)
                .with_context(|| format!("Failed to read lock file: {}", legacy_path.display()))?;
            (content, legacy_path)
        } else {
            return Ok(Self::new());
        };

        let mut lock_file = Self::parse_and_migrate(&content, &read_path)?;
        lock_file.as_loaded = Some(Box::new(lock_file.clone()));

        Ok(lock_file)
    }

    /// Parse lock file `content`, migrating older on-disk versions to the
    /// current `LOCKFILE_VERSION`. `path` is used only for error messages.
    fn parse_and_migrate(content: &str, path: &Path) -> Result<Self> {
        // First, try to parse as current format. The newer fields use
        // `#[serde(default)]`, so v3/v4 files parse here and differ only in
        // the `version` field (bumped below). v5 files have the old runtime
        // shape and fail to parse, so they fall through to the explicit
        // migration path.
        if let Ok(mut lock_file) = serde_json::from_str::<LockFile>(content) {
            if lock_file.version > LOCKFILE_VERSION {
                anyhow::bail!(
                    "Lock file version {} is newer than supported version {}. Please upgrade avocado-cli.",
                    lock_file.version,
                    LOCKFILE_VERSION
                );
            }
            if lock_file.version == LOCKFILE_VERSION {
                return Ok(lock_file);
            }
            if matches!(lock_file.version, 3 | 4 | 6 | 7 | 8) {
                // v3 → v4 → v5 → v6 → v7 → v8 → v9: each of these parses cleanly
                // as the current shape: the intervening additions (kernel-versions,
                // kernels/boot, repo-snapshot, feeds, feed-snapshots) are all
                // `#[serde(default)]`, and v6's runtime shape is already the
                // current one. Only the `version` field differs, bumped here.
                // (v5's runtime map shape is incompatible, so it still falls
                // through to migration.)
                //
                // Every version that parses cleanly must be listed here, not just
                // the ones that needed it when the list was written: a version is
                // silently covered while it equals LOCKFILE_VERSION and breaks the
                // moment that changes. Bumping to 8 sent every v7 lockfile — which
                // is every real project's — to the `bail!` below.
                lock_file.version = LOCKFILE_VERSION;
                return Ok(lock_file);
            }
        }

        // Fall through: parse as JSON and migrate from older shapes.
        let old_lock: serde_json::Value = serde_json::from_str(content)
            .with_context(|| format!("Failed to parse lock file: {}", path.display()))?;

        let version = old_lock
            .get("version")
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as u32;

        match version {
            1 => Ok(Self::migrate_v1_to_v3(&old_lock)),
            2 => Ok(Self::migrate_v2_to_v3(&old_lock)),
            5 => Ok(Self::migrate_v5_to_v6(&old_lock)),
            _ => anyhow::bail!("Unable to parse lock file format"),
        }
    }

    /// Migrate lock file from version 5 to version 6.
    ///
    /// v5 stored runtime state as `targets.<t>.runtimes.<name>: { pkg: ver }`.
    /// v6 wraps it as `targets.<t>.runtimes.<name>: { packages: { pkg: ver }, extensions: {} }`.
    /// All other v5 fields (kernels, boot, kernel-versions, etc.) carry forward
    /// unchanged.
    fn migrate_v5_to_v6(v5_lock: &serde_json::Value) -> LockFile {
        // Strategy: clone the JSON, transform each target's `runtimes` field
        // in place, then deserialize as a v6 LockFile.
        let mut transformed = v5_lock.clone();
        if let Some(targets) = transformed
            .get_mut("targets")
            .and_then(|t| t.as_object_mut())
        {
            for (_target_name, target_data) in targets.iter_mut() {
                let Some(target_map) = target_data.as_object_mut() else {
                    continue;
                };
                let Some(runtimes_val) = target_map.get_mut("runtimes") else {
                    continue;
                };
                let Some(runtimes_map) = runtimes_val.as_object_mut() else {
                    continue;
                };
                // Transform each entry from `pkgs` → `{ packages: pkgs, extensions: {} }`.
                for (_name, value) in runtimes_map.iter_mut() {
                    let old = std::mem::replace(value, serde_json::Value::Null);
                    let mut wrapped = serde_json::Map::new();
                    wrapped.insert("packages".to_string(), old);
                    wrapped.insert(
                        "extensions".to_string(),
                        serde_json::Value::Object(serde_json::Map::new()),
                    );
                    *value = serde_json::Value::Object(wrapped);
                }
            }
        }
        if let Some(version_val) = transformed.get_mut("version") {
            *version_val = serde_json::Value::Number(LOCKFILE_VERSION.into());
        }

        serde_json::from_value::<LockFile>(transformed).unwrap_or_else(|_| LockFile::new())
    }

    /// Migrate lock file from version 1 to version 3
    ///
    /// Version 1 stored:
    /// - SDK packages under flat "sdk" key
    /// - Extensions under "extensions/{name}"
    /// - Runtimes under "runtimes/{name}"
    ///
    /// Since we can't know what architecture the v1 SDK packages were installed for,
    /// we discard them. Users will need to re-run `avocado sdk install`.
    fn migrate_v1_to_v3(v1_lock: &serde_json::Value) -> LockFile {
        let mut lock_file = LockFile::new();

        if let Some(targets) = v1_lock.get("targets").and_then(|t| t.as_object()) {
            for (target_name, sysroots) in targets {
                let target_locks = lock_file.targets.entry(target_name.clone()).or_default();

                if let Some(sysroots_map) = sysroots.as_object() {
                    for (key, packages) in sysroots_map {
                        if let Some(packages_map) = packages.as_object() {
                            let pkg_versions: PackageVersions = packages_map
                                .iter()
                                .filter_map(|(k, v)| {
                                    v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                                })
                                .collect();

                            match key.as_str() {
                                "sdk" => {
                                    // Discard - we don't know the host arch
                                }
                                "rootfs" => {
                                    target_locks.rootfs = pkg_versions;
                                }
                                "target-sysroot" => {
                                    target_locks.target_sysroot = pkg_versions;
                                }
                                _ if key.starts_with("extensions/") => {
                                    if let Some(name) = key.strip_prefix("extensions/") {
                                        target_locks.extensions.insert(
                                            name.to_string(),
                                            ExtensionLock {
                                                source: None,
                                                packages: pkg_versions,
                                            },
                                        );
                                    }
                                }
                                _ if key.starts_with("runtimes/") => {
                                    if let Some(name) = key.strip_prefix("runtimes/") {
                                        target_locks.runtimes.insert(
                                            name.to_string(),
                                            RuntimeLock {
                                                packages: pkg_versions,
                                                extensions: HashMap::new(),
                                            },
                                        );
                                    }
                                }
                                _ => {
                                    // Unknown key, ignore
                                }
                            }
                        }
                    }
                }
            }
        }

        lock_file
    }

    /// Migrate lock file from version 2 to version 3
    ///
    /// Version 2 stored extensions as flat package maps: extensions -> {name} -> {pkg: ver}
    /// Version 3 wraps them in ExtensionLock: extensions -> {name} -> {packages: {pkg: ver}}
    ///
    /// Also migrates any "fetched-extensions" entries into the unified extensions structure
    /// with source metadata.
    fn migrate_v2_to_v3(v2_lock: &serde_json::Value) -> LockFile {
        let mut lock_file = LockFile::new();

        if let Some(targets) = v2_lock.get("targets").and_then(|t| t.as_object()) {
            for (target_name, target_data) in targets {
                let target_locks = lock_file.targets.entry(target_name.clone()).or_default();

                if let Some(target_map) = target_data.as_object() {
                    // Migrate SDK (already nested by arch in v2)
                    if let Some(sdk) = target_map.get("sdk").and_then(|v| v.as_object()) {
                        for (arch, packages) in sdk {
                            if let Some(pkg_map) = packages.as_object() {
                                let pkg_versions: PackageVersions = pkg_map
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                                    })
                                    .collect();
                                target_locks.sdk.insert(arch.clone(), pkg_versions);
                            }
                        }
                    }

                    // Migrate rootfs
                    if let Some(rootfs) = target_map.get("rootfs").and_then(|v| v.as_object()) {
                        target_locks.rootfs = rootfs
                            .iter()
                            .filter_map(|(k, v)| {
                                v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                            })
                            .collect();
                    }

                    // Migrate target-sysroot
                    if let Some(ts) = target_map.get("target-sysroot").and_then(|v| v.as_object()) {
                        target_locks.target_sysroot = ts
                            .iter()
                            .filter_map(|(k, v)| {
                                v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                            })
                            .collect();
                    }

                    // Migrate extensions: v2 has flat {name: {pkg: ver}}
                    if let Some(exts) = target_map.get("extensions").and_then(|v| v.as_object()) {
                        for (name, packages) in exts {
                            if let Some(pkg_map) = packages.as_object() {
                                let pkg_versions: PackageVersions = pkg_map
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                                    })
                                    .collect();
                                let ext_lock =
                                    target_locks.extensions.entry(name.clone()).or_default();
                                ext_lock.packages = pkg_versions;
                            }
                        }
                    }

                    // Migrate fetched-extensions into unified extensions with source metadata
                    if let Some(fetched) = target_map
                        .get("fetched-extensions")
                        .and_then(|v| v.as_object())
                    {
                        for (name, packages) in fetched {
                            if let Some(pkg_map) = packages.as_object() {
                                // In v2, fetched-extensions stored {ext_name: {pkg_name: version}}
                                // The package name and version represent the fetched RPM
                                let ext_lock =
                                    target_locks.extensions.entry(name.clone()).or_default();
                                // Convert the single package entry to source metadata
                                if let Some((pkg_name, version)) = pkg_map.iter().next() {
                                    if let Some(ver_str) = version.as_str() {
                                        ext_lock.source = Some(ExtensionSourceLock {
                                            source_type: "package".to_string(),
                                            package: Some(pkg_name.clone()),
                                            version: Some(ver_str.to_string()),
                                            // Legacy-format migration: these came
                                            // from a declared entry.
                                            implied: false,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    // Migrate runtimes (already nested by name in v2)
                    if let Some(runtimes) = target_map.get("runtimes").and_then(|v| v.as_object()) {
                        for (name, packages) in runtimes {
                            if let Some(pkg_map) = packages.as_object() {
                                let pkg_versions: PackageVersions = pkg_map
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.as_str().map(|s| (k.clone(), LockedPackage::new(s)))
                                    })
                                    .collect();
                                target_locks.runtimes.insert(
                                    name.clone(),
                                    RuntimeLock {
                                        packages: pkg_versions,
                                        extensions: HashMap::new(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        lock_file
    }

    /// Save lock file to disk as pretty-printed JSON with deterministically
    /// sorted keys. Routing through `serde_json::Value` lands every map in
    /// `serde_json::Map` (a `BTreeMap` without the `preserve_order` feature),
    /// so key order is stable regardless of the `HashMap` insertion order in
    /// the in-memory struct.
    ///
    /// After a successful write, the state that this instance compares with
    /// on its next save becomes this instance's own content, not the merged
    /// result written to disk. A second save from the same instance then
    /// writes only what changed after the first one.
    pub fn save(&mut self, src_dir: &Path) -> Result<()> {
        // Serialize all read-modify-write sequences across concurrent
        // tasks. The mutex is briefly held — long enough to reload the
        // on-disk state, merge in self's changes (self wins for any entry
        // it changed since load; disk wins for the rest), and write the
        // result.
        let _guard = LOCKFILE_SAVE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Reload current disk state (if any) and merge self's changes on
        // top so concurrent writers' updates accumulate instead of
        // clobbering each other.
        let path = Self::get_path(src_dir);
        // Merge with whatever `load()` returns so a save that happens before an
        // explicit load doesn't clobber existing pins. `load()` reads the
        // top-level `avocado.lock` if present, else a legacy `.avocado/lock.json`
        // (an existing `avocado.lock` takes precedence — a legacy file alongside
        // it is ignored). `write_to_disk` below then drops the legacy file.
        let to_write = if path.exists() || Self::legacy_path(src_dir).exists() {
            let on_disk = Self::load(src_dir).context(
                "Failed to reload lock file before merging — concurrent writer left disk in an unreadable state",
            )?;
            self.clone().merge_with(on_disk)
        } else {
            self.clone()
        };

        Self::write_to_disk(&to_write, src_dir)?;
        self.refresh_as_loaded();
        Ok(())
    }

    /// Save without merging — write `self` verbatim, replacing any disk
    /// state entirely. Use this when the caller needs deletion semantics
    /// to take effect (e.g., `avocado unlock` clearing pinned versions);
    /// the regular `save()` would re-read disk and re-add the cleared
    /// entries through merge.
    ///
    /// Still serializes against the global save gate so it doesn't race
    /// with concurrent merging writers.
    ///
    /// Refreshes the compare state the same way as `save()`, so a later
    /// `save()` from this instance does not count the replaced content as
    /// changes.
    pub fn save_replacing(&mut self, src_dir: &Path) -> Result<()> {
        let _guard = LOCKFILE_SAVE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::write_to_disk(self, src_dir)?;
        self.refresh_as_loaded();
        Ok(())
    }

    /// Make the current content the state that the next `save()` compares
    /// with. The copy holds no copy of its own, so the copies do not nest.
    ///
    /// The cleared flags are reset first: the clear is on disk now, so a
    /// later save of rootfs or initramfs follows the three-way rule again
    /// instead of ignoring the disk copy.
    fn refresh_as_loaded(&mut self) {
        for target in self.targets.values_mut() {
            target.cleared_sections.clear();
        }
        self.as_loaded = None;
        self.as_loaded = Some(Box::new(self.clone()));
    }

    /// The version a lock is written with: 9 while any target holds a feed pin,
    /// else 8. See [`LOCKFILE_VERSION`].
    fn version_on_disk(&self) -> u32 {
        if self.targets.values().any(|t| !t.feed_snapshots.is_empty()) {
            LOCKFILE_VERSION
        } else {
            LOCKFILE_VERSION_UNPINNED
        }
    }

    /// Internal: serialize and write `lock` to the lockfile path under
    /// `src_dir`. Caller is responsible for holding the save gate.
    ///
    /// Writes via temp-file + rename so concurrent readers (which are not
    /// gated by `LOCKFILE_SAVE_GATE`) never observe a truncated file.
    fn write_to_disk(lock: &Self, src_dir: &Path) -> Result<()> {
        let path = Self::get_path(src_dir);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create lock file directory: {}", parent.display())
            })?;
        }

        let mut value =
            serde_json::to_value(lock).with_context(|| "Failed to serialize lock file")?;
        // What a reader needs follows from what the lock holds, so the version
        // is decided here and not read from the in-memory field.
        value["version"] = lock.version_on_disk().into();
        let content = serde_json::to_string_pretty(&value)
            .with_context(|| "Failed to serialize lock file")?;
        let content_with_newline = format!("{content}\n");

        let tmp_path = path.with_extension("lock.tmp");
        fs::write(&tmp_path, content_with_newline)
            .with_context(|| format!("Failed to write lock file temp: {}", tmp_path.display()))?;
        fs::rename(&tmp_path, &path).with_context(|| {
            format!(
                "Failed to rename lock file temp into place: {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;

        // Physical migration point: now that the canonical `avocado.lock` is on
        // disk, drop any legacy `.avocado/lock.json` so the two can't diverge and
        // no bundle ships both. Runs under the save gate (every writer holds it),
        // and is best-effort: a lingering legacy is harmless since `load()` always
        // prefers `avocado.lock`.
        let legacy = Self::legacy_path(src_dir);
        if legacy.exists() {
            let _ = fs::remove_file(&legacy);
        }
        Ok(())
    }

    /// Combine `self` with the disk state so concurrent writers' updates
    /// accumulate. Used inside the `LOCKFILE_SAVE_GATE` critical section.
    ///
    /// A three-way merge against the state `self` was loaded from: an entry
    /// `self` changed since load (set, updated or removed) takes self's
    /// value, and every other entry takes the disk value. A parallel install
    /// loads the whole lock but changes only its own sysroot, so its save
    /// must not put a sibling's entry back to the version it read at load.
    /// A lock that was not loaded has no base, so every entry it holds wins
    /// and disk-only entries are kept.
    fn merge_with(mut self, other: Self) -> Self {
        let base = self.as_loaded.take().map(|b| *b).unwrap_or_default();
        let empty_target = TargetLocks::default();

        // Bump version to whichever is newer.
        self.version = self.version.max(other.version);
        // Not every writer sets the release, so a writer with none keeps the
        // recorded one. A set release follows the three-way rule.
        self.distro_release = match self.distro_release {
            None => other.distro_release,
            mine => merge_value(mine, &base.distro_release, other.distro_release),
        };

        // A target that only self holds is not in `other.targets`, so it is
        // written whole.
        for (target_name, other_target) in other.targets {
            let base_target = base.targets.get(&target_name).unwrap_or(&empty_target);
            let self_target = self.targets.entry(target_name).or_default();
            // SDK packages — keyed by host arch, then package name.
            self_target.sdk = merge_nested(
                std::mem::take(&mut self_target.sdk),
                &base_target.sdk,
                other_target.sdk,
                merge_packages,
            );
            // Skip the merge entirely for sections that were explicitly
            // cleared in self (kernel-pin-change clean): the cleared flag
            // means "my version of this section is authoritative" — pulling
            // in disk-only package keys (old kernel packages) would corrupt
            // the sysroot's recorded state.
            if !self_target.cleared_sections.contains("rootfs") {
                self_target.rootfs = merge_packages(
                    std::mem::take(&mut self_target.rootfs),
                    &base_target.rootfs,
                    other_target.rootfs,
                );
            }
            if !self_target.cleared_sections.contains("initramfs") {
                self_target.initramfs = merge_packages(
                    std::mem::take(&mut self_target.initramfs),
                    &base_target.initramfs,
                    other_target.initramfs,
                );
            }
            if !self_target
                .cleared_sections
                .contains(&SysrootType::TargetSysroot.lock_key())
            {
                self_target.target_sysroot = merge_packages(
                    std::mem::take(&mut self_target.target_sysroot),
                    &base_target.target_sysroot,
                    other_target.target_sysroot,
                );
            }
            // Legacy/global extensions namespace — still authoritative
            // for fetched-extension source metadata.
            self_target.extensions = merge_nested(
                std::mem::take(&mut self_target.extensions),
                &base_target.extensions,
                other_target.extensions,
                merge_extension,
            );
            // Per-runtime state: recurse into RuntimeLock and down into the
            // per-extension package maps, so a runtime install's save and an
            // ext install's save each keep only their own changes.
            self_target.runtimes = merge_nested(
                std::mem::take(&mut self_target.runtimes),
                &base_target.runtimes,
                other_target.runtimes,
                |mine, base, disk| RuntimeLock {
                    packages: merge_packages(mine.packages, &base.packages, disk.packages),
                    extensions: merge_nested(
                        mine.extensions,
                        &base.extensions,
                        disk.extensions,
                        merge_extension,
                    ),
                },
            );
            // Pinned kernel-versions per sysroot.
            self_target.kernel_versions = merge_entries(
                std::mem::take(&mut self_target.kernel_versions),
                &base_target.kernel_versions,
                other_target.kernel_versions,
                keep_mine,
            );
            // Per-kernel-sysroot package state.
            self_target.kernels = merge_nested(
                std::mem::take(&mut self_target.kernels),
                &base_target.kernels,
                other_target.kernels,
                merge_packages,
            );
            self_target.boot = merge_value(
                std::mem::take(&mut self_target.boot),
                &base_target.boot,
                other_target.boot,
            );
            // `None` is "did not touch feeds"; `Some(vec![])` is "recorded
            // that there are none". That is why the field is an Option: a
            // writer that cleared the record keeps it cleared, where an
            // empty vec read as "untouched" would bring the old list back
            // from disk on every save. An explicit clear of the snapshot pin
            // (unlock) goes through `save_replacing`, which never merges.
            self_target.feeds = merge_value(
                self_target.feeds.take(),
                &base_target.feeds,
                other_target.feeds,
            );
            self_target.repo_snapshot = merge_value(
                self_target.repo_snapshot.take(),
                &base_target.repo_snapshot,
                other_target.repo_snapshot,
            );
            // Org feed pins, per feed name: a pin that `self` set or moved wins.
            self_target.feed_snapshots = merge_entries(
                std::mem::take(&mut self_target.feed_snapshots),
                &base_target.feed_snapshots,
                other_target.feed_snapshots,
                keep_mine,
            );
            // Providers per sysroot key. A cleared section keeps this
            // writer's entry and drops the disk one: a lock that was never
            // loaded has an empty base, so removal-by-absence cannot fire and
            // the stale disk providers would come back.
            let mut mine = std::mem::take(&mut self_target.providers);
            let mut disk = other_target.providers;
            let mut kept = Vec::new();
            for key in ["rootfs", "initramfs", "target-sysroot"] {
                if self_target.cleared_sections.contains(key) {
                    disk.remove(key);
                    if let Some(entry) = mine.remove(key) {
                        kept.push((key.to_string(), entry));
                    }
                }
            }
            let mut merged = merge_entries(mine, &base_target.providers, disk, keep_mine);
            merged.extend(kept);
            self_target.providers = merged;
        }

        self
    }

    /// Check if the lock file's distro release matches the config's.
    /// Warns if there's a mismatch (e.g., feed year changed from 2024 to 2026).
    pub fn check_distro_release_compat(&self, config_release: Option<&str>) {
        if let (Some(locked_release), Some(current_release)) =
            (&self.distro_release, config_release)
        {
            if locked_release != current_release {
                eprintln!(
                    "[WARNING] Lock file was created with distro.release '{locked_release}' but config has '{current_release}'. \
                     This may indicate an incompatible feed year change. \
                     Run 'avocado unlock' and reinstall to update."
                );
            }
        }
    }

    /// Get the recorded repo snapshot pin for a target, if any.
    pub fn get_repo_snapshot(&self, target: &str) -> Option<&RepoSnapshot> {
        self.targets.get(target)?.repo_snapshot.as_ref()
    }

    /// Get the snapshot pin recorded for the `org:` feed `feed` of a target.
    pub fn get_feed_snapshot(&self, target: &str, feed: &str) -> Option<&RepoSnapshot> {
        self.targets.get(target)?.feed_snapshots.get(feed)
    }

    /// Drop the snapshot pins of `target` whose feed is not in `keep`. A feed
    /// that left the resolved set has no use for its pin, which would keep the
    /// lock at a version older CLIs refuse and be reused if the feed came back.
    /// Whether any pin is dropped is returned.
    pub fn retain_feed_snapshots(&mut self, target: &str, keep: &[&str]) -> bool {
        let Some(locks) = self.targets.get_mut(target) else {
            return false;
        };
        let before = locks.feed_snapshots.len();
        locks
            .feed_snapshots
            .retain(|feed, _| keep.contains(&feed.as_str()));
        locks.feed_snapshots.len() != before
    }

    /// The feed set recorded for a target, in priority order.
    pub fn get_feeds(&self, target: &str) -> &[LockedFeed] {
        self.targets
            .get(target)
            .and_then(|t| t.feeds.as_deref())
            .unwrap_or(&[])
    }

    /// Whether any writer has recorded a feed set for this target, as distinct
    /// from having recorded that it resolves none. [`Self::get_feeds`] flattens
    /// the two; the recorder needs them apart to know whether it has anything to
    /// clear.
    pub fn has_feed_record(&self, target: &str) -> bool {
        self.targets.get(target).is_some_and(|t| t.feeds.is_some())
    }

    /// Record (or replace) the feed set for a target.
    ///
    /// Replace, not merge: the set is a snapshot of what this install resolved,
    /// and a feed removed from the config has to disappear from the lock, or the
    /// record would accumulate feeds no build uses.
    pub fn set_feeds(&mut self, target: &str, feeds: Vec<LockedFeed>) {
        self.targets.entry(target.to_string()).or_default().feeds = Some(feeds);
    }

    /// Record (or replace) the repo snapshot pin for a target. Used by the
    /// auto-pin-on-first-fetch path and by `avocado update`.
    pub fn set_repo_snapshot(&mut self, target: &str, snapshot: RepoSnapshot) {
        self.targets
            .entry(target.to_string())
            .or_default()
            .repo_snapshot = Some(snapshot);
    }

    /// Record (or replace) the snapshot pin of the `org:` feed `feed` of a
    /// target. Used by the pin step the first time the feed is read.
    pub fn set_feed_snapshot(&mut self, target: &str, feed: &str, snapshot: RepoSnapshot) {
        self.targets
            .entry(target.to_string())
            .or_default()
            .feed_snapshots
            .insert(feed.to_string(), snapshot);
    }

    /// Get the locked version for a package in a specific target and sysroot.
    ///
    /// Returns the version only, so its ~80 callers are unaffected by the record
    /// gaining an origin. Use [`Self::get_locked_package`] when the origin matters.
    pub fn get_locked_version(
        &self,
        target: &str,
        sysroot: &SysrootType,
        package: &str,
    ) -> Option<&String> {
        self.get_locked_package(target, sysroot, package)
            .map(|p| &p.version)
    }

    /// The full record for a package, version and origin.
    pub fn get_locked_package(
        &self,
        target: &str,
        sysroot: &SysrootType,
        package: &str,
    ) -> Option<&LockedPackage> {
        let target_locks = self.targets.get(target)?;

        match sysroot {
            SysrootType::Sdk(arch) => target_locks
                .sdk
                .get(arch)
                .and_then(|pkgs| pkgs.get(package)),
            SysrootType::Rootfs => target_locks.rootfs.get(package),
            SysrootType::Initramfs => target_locks.initramfs.get(package),
            SysrootType::TargetSysroot => target_locks.target_sysroot.get(package),
            SysrootType::Extension(name) => target_locks
                .extensions
                .get(name)
                .and_then(|ext| ext.packages.get(package)),
            SysrootType::Runtime(name) => target_locks
                .runtimes
                .get(name)
                .and_then(|rt| rt.packages.get(package)),
            SysrootType::Kernel(version) => target_locks
                .kernels
                .get(version)
                .and_then(|pkgs| pkgs.get(package)),
            SysrootType::RuntimeExtension { runtime, extension } => target_locks
                .runtimes
                .get(runtime)
                .and_then(|rt| rt.extensions.get(extension))
                .and_then(|ext| ext.packages.get(package)),
        }
    }

    /// The package map of a sysroot, created empty if the lock has no entry yet.
    fn sysroot_packages_mut(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
    ) -> &mut PackageVersions {
        let target_locks = self.targets.entry(target.to_string()).or_default();
        match sysroot {
            SysrootType::Sdk(arch) => target_locks.sdk.entry(arch.clone()).or_default(),
            SysrootType::Rootfs => &mut target_locks.rootfs,
            SysrootType::Initramfs => &mut target_locks.initramfs,
            SysrootType::TargetSysroot => &mut target_locks.target_sysroot,
            SysrootType::Extension(name) => {
                &mut target_locks
                    .extensions
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Runtime(name) => {
                &mut target_locks
                    .runtimes
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Kernel(version) => {
                target_locks.kernels.entry(version.clone()).or_default()
            }
            SysrootType::RuntimeExtension { runtime, extension } => {
                &mut target_locks
                    .runtimes
                    .entry(runtime.clone())
                    .or_default()
                    .extensions
                    .entry(extension.clone())
                    .or_default()
                    .packages
            }
        }
    }

    /// Forget every package pin of one sysroot, keeping its kernel pin and the
    /// rest of the lock. Rootfs and initramfs do this (`clear_rootfs`,
    /// `clear_initramfs`) when a kernel pin change wipes the sysroot: a stale
    /// package map over an empty sysroot would ask dnf for exact old versions a
    /// rolling feed may no longer carry.
    pub fn clear_sysroot_packages(&mut self, target: &str, sysroot: &SysrootType) {
        self.sysroot_packages_mut(target, sysroot).clear();
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.providers.remove(&sysroot.lock_key());
        }
    }

    /// The kernel pin recorded for an extension under whichever scope holds
    /// one: the legacy `extensions/<ext>` key first, then each runtime's
    /// `runtimes/<rt>/extensions/<ext>` in name order -- the same walk as
    /// [`Self::get_extension_packages_any_scope`]. `ext install` pins under the
    /// scope it installs into while `ext build`/`ext image` resolve a runtime
    /// on their own, so a scope-specific read on either side makes the two
    /// disagree; both fold this instead.
    pub fn get_kernel_version_any_scope(&self, target: &str, ext_name: &str) -> Option<&String> {
        let tl = self.targets.get(target)?;
        let legacy = SysrootType::Extension(ext_name.to_string()).lock_key();
        if let Some(k) = tl.kernel_versions.get(&legacy) {
            return Some(k);
        }
        // Pins are a flat map keyed by lock key, so the runtime scopes are
        // found on the keys themselves rather than under `runtimes`.
        let suffix = format!("/extensions/{ext_name}");
        let mut runtime_keys: Vec<&String> = tl
            .kernel_versions
            .keys()
            .filter(|k| k.starts_with("runtimes/") && k.ends_with(&suffix))
            .collect();
        runtime_keys.sort();
        runtime_keys.first().map(|k| &tl.kernel_versions[*k])
    }

    /// Get the pinned KERNEL_VERSION for a specific target and sysroot, if any.
    pub fn get_kernel_version(&self, target: &str, sysroot: &SysrootType) -> Option<&String> {
        self.targets
            .get(target)?
            .kernel_versions
            .get(&sysroot.lock_key())
    }

    /// Pin the resolved KERNEL_VERSION for a specific target and sysroot.
    pub fn set_kernel_version(&mut self, target: &str, sysroot: &SysrootType, kver: &str) {
        self.targets
            .entry(target.to_string())
            .or_default()
            .kernel_versions
            .insert(sysroot.lock_key(), kver.to_string());
    }

    /// Read the boot record for a target. Returns the empty default
    /// `BootRecord` (both fields `None`) when the target is unrecorded.
    #[allow(dead_code)] // Consumed by deploy decision-tree (Phase 4+).
    pub fn get_boot_record(&self, target: &str) -> BootRecord {
        self.targets
            .get(target)
            .map(|t| t.boot.clone())
            .unwrap_or_default()
    }

    /// Record runtime → extension membership in the lockfile, creating an
    /// empty `ExtensionLock` entry if none exists. No-op when an entry is
    /// already present (preserves source metadata and pinned packages).
    ///
    /// Called at install time so `runtimes.<r>.extensions.<ext>` reflects
    /// membership even for extensions with no `packages:` to pin (which
    /// otherwise wouldn't get a lockfile entry through the dual-write
    /// path).
    pub fn record_runtime_extension_membership(
        &mut self,
        target: &str,
        runtime: &str,
        extension: &str,
    ) {
        let target_locks = self.targets.entry(target.to_string()).or_default();
        target_locks
            .runtimes
            .entry(runtime.to_string())
            .or_default()
            .extensions
            .entry(extension.to_string())
            .or_default();
    }

    /// Record the boot kernel-version and active-runtime for a target.
    /// Called by `provision`/`deploy` after a successful flash to capture
    /// what's actually running on the device.
    #[allow(dead_code)] // Consumed by provision/deploy wiring (Phase 4+).
    pub fn set_boot_record(&mut self, target: &str, kernel_version: &str, active_runtime: &str) {
        let target_locks = self.targets.entry(target.to_string()).or_default();
        target_locks.boot.kernel_version = Some(kernel_version.to_string());
        target_locks.boot.active_runtime = Some(active_runtime.to_string());
    }

    /// Verify that lockfile state for a given target represents a
    /// kernel-consistent set of sysroots.
    ///
    /// Catches the cross-sysroot drift class structurally:
    ///   * `rootfs` and `initramfs` must agree on KERNEL_VERSION (or both
    ///     be unset). Disagreement means modules in the two sysroots target
    ///     different kernels, which boots in a broken state.
    ///   * If rootfs has a pinned KERNEL_VERSION, the corresponding kernel
    ///     sysroot (`lock.kernels[<kver>]`) must be populated. This guards
    ///     against the case where staging from rootfs to the kernel sysroot
    ///     silently failed and provision would end up reading stale `Image`
    ///     bytes.
    ///
    /// Designed to be wired in as a precondition before any state-mutating
    /// action that depends on a coherent boot kernel — provision, deploy,
    /// `ext build/image`. Failures abort with a specific message naming
    /// the conflict.
    ///
    /// Returns `Ok(())` for a fresh lockfile (no kernel pins yet) — that's
    /// the pre-first-install case where there's nothing to validate.
    #[allow(dead_code)] // Consumed by per-command wiring (subsequent commits).
    pub fn validate_kernel_consistency(&self, target: &str) -> Result<()> {
        let Some(target_locks) = self.targets.get(target) else {
            return Ok(());
        };

        let rootfs_kver = target_locks
            .kernel_versions
            .get(&SysrootType::Rootfs.lock_key());
        let initramfs_kver = target_locks
            .kernel_versions
            .get(&SysrootType::Initramfs.lock_key());

        if let (Some(rk), Some(ik)) = (rootfs_kver, initramfs_kver) {
            if rk != ik {
                anyhow::bail!(
                    "Kernel version drift on target '{target}': rootfs is pinned to '{rk}' \
                     but initramfs is pinned to '{ik}'. Modules in the two sysroots will not \
                     match the running kernel. Run 'avocado clean -t {target}' and reinstall."
                );
            }
        }

        // The pinned kver (rootfs wins; initramfs is checked for agreement above).
        let pinned_kver = rootfs_kver.or(initramfs_kver);
        if let Some(kver) = pinned_kver {
            // Kernel sysroot must be populated when rootfs has a pinned kver.
            // An empty kernels[<kver>] entry is treated as not-populated.
            let populated = target_locks
                .kernels
                .get(kver)
                .is_some_and(|m| !m.is_empty());
            if !populated {
                anyhow::bail!(
                    "Kernel sysroot at $AVOCADO_PREFIX/kernel/{kver} is not populated for \
                     target '{target}', but rootfs is pinned to '{kver}'. \
                     Re-run 'avocado rootfs install -t {target}' to stage the kernel sysroot."
                );
            }
        }

        Ok(())
    }

    /// Set the locked version for a package in a specific target and sysroot
    #[allow(dead_code)]
    pub fn set_locked_version(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        package: &str,
        version: &str,
    ) {
        let target_locks = self.targets.entry(target.to_string()).or_default();

        Self::packages_mut_for(target_locks, sysroot)
            .insert(package.to_string(), LockedPackage::new(version));
    }

    /// The package map a sysroot's records live in, creating intermediate entries.
    /// Shared by the setters so they cannot disagree about where a sysroot's
    /// packages belong.
    fn packages_mut_for<'a>(
        target_locks: &'a mut TargetLocks,
        sysroot: &SysrootType,
    ) -> &'a mut PackageVersions {
        match sysroot {
            SysrootType::Sdk(arch) => target_locks.sdk.entry(arch.clone()).or_default(),
            SysrootType::Rootfs => &mut target_locks.rootfs,
            SysrootType::Initramfs => &mut target_locks.initramfs,
            SysrootType::TargetSysroot => &mut target_locks.target_sysroot,
            SysrootType::Extension(name) => {
                &mut target_locks
                    .extensions
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Runtime(name) => {
                &mut target_locks
                    .runtimes
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Kernel(version) => {
                target_locks.kernels.entry(version.clone()).or_default()
            }
            SysrootType::RuntimeExtension { runtime, extension } => {
                &mut target_locks
                    .runtimes
                    .entry(runtime.clone())
                    .or_default()
                    .extensions
                    .entry(extension.clone())
                    .or_default()
                    .packages
            }
        }
    }

    /// Update multiple package versions for a target and sysroot at once
    pub fn update_sysroot_versions(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        versions: HashMap<String, String>,
    ) {
        let target_locks = self.targets.entry(target.to_string()).or_default();

        let packages = match sysroot {
            SysrootType::Sdk(arch) => target_locks.sdk.entry(arch.clone()).or_default(),
            SysrootType::Rootfs => &mut target_locks.rootfs,
            SysrootType::Initramfs => &mut target_locks.initramfs,
            SysrootType::TargetSysroot => &mut target_locks.target_sysroot,
            SysrootType::Extension(name) => {
                &mut target_locks
                    .extensions
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Runtime(name) => {
                &mut target_locks
                    .runtimes
                    .entry(name.clone())
                    .or_default()
                    .packages
            }
            SysrootType::Kernel(version) => {
                target_locks.kernels.entry(version.clone()).or_default()
            }
            SysrootType::RuntimeExtension { runtime, extension } => {
                &mut target_locks
                    .runtimes
                    .entry(runtime.clone())
                    .or_default()
                    .extensions
                    .entry(extension.clone())
                    .or_default()
                    .packages
            }
        };

        for (package, version) in versions {
            // Preserve an origin already recorded for this package: the caller
            // here has versions only, and dropping the origin would make a second
            // install erase provenance the first one established.
            match packages.get_mut(&package) {
                Some(existing) => existing.version = version,
                None => {
                    packages.insert(package, LockedPackage::new(version));
                }
            }
        }
    }

    /// Record where each package came from, for packages already in the lock.
    ///
    /// Applied after the versions, not instead of them: versions are
    /// authoritative and come from `rpm`, origins are best effort and come from
    /// dnf. A package with no origin keeps its bare-version form, which is what
    /// keeps the format additive and a single-feed project's lock unchanged.
    pub fn set_sysroot_origins(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        origins: &HashMap<String, String>,
    ) {
        if origins.is_empty() {
            return;
        }
        let target_locks = self.targets.entry(target.to_string()).or_default();
        let packages = Self::packages_mut_for(target_locks, sysroot);
        for (name, repo) in origins {
            // Only for packages the lock already tracks: the origin query returns
            // everything installed in the sysroot, including dependencies pulled
            // in transitively, while the lock records the packages the config
            // named. Adding the rest here would change what the lock is.
            if let Some(entry) = packages.get_mut(name) {
                *entry = LockedPackage::with_repo(entry.version.clone(), Some(repo.clone()));
            }
        }
    }

    /// Get all locked versions for a target and sysroot
    /// Returns None if no packages are recorded for this sysroot
    #[allow(dead_code)]
    pub fn get_sysroot_versions(
        &self,
        target: &str,
        sysroot: &SysrootType,
    ) -> Option<&PackageVersions> {
        let target_locks = self.targets.get(target)?;

        let result = match sysroot {
            SysrootType::Sdk(arch) => target_locks.sdk.get(arch),
            SysrootType::Rootfs => Some(&target_locks.rootfs),
            SysrootType::Initramfs => Some(&target_locks.initramfs),
            SysrootType::TargetSysroot => Some(&target_locks.target_sysroot),
            SysrootType::Extension(name) => {
                target_locks.extensions.get(name).map(|ext| &ext.packages)
            }
            SysrootType::Runtime(name) => target_locks.runtimes.get(name).map(|rt| &rt.packages),
            SysrootType::Kernel(version) => target_locks.kernels.get(version),
            SysrootType::RuntimeExtension { runtime, extension } => target_locks
                .runtimes
                .get(runtime)
                .and_then(|rt| rt.extensions.get(extension))
                .map(|ext| &ext.packages),
        };

        // Return None for empty collections (matches expected behavior)
        result.filter(|m| !m.is_empty())
    }

    /// Check if the lock file has any entries
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
            || self.targets.values().all(|target_locks| {
                target_locks.sdk.is_empty()
                    && target_locks.rootfs.is_empty()
                    && target_locks.initramfs.is_empty()
                    && target_locks.target_sysroot.is_empty()
                    && extensions_are_empty(&target_locks.extensions)
                    && runtimes_are_empty(&target_locks.runtimes)
                    && target_locks.kernels.is_empty()
                    && target_locks.boot.is_empty()
                    && target_locks.providers.is_empty()
                    && target_locks.feed_snapshots.is_empty()
            })
    }

    /// Clear all SDK entries for a specific target (all architectures)
    pub fn clear_sdk(&mut self, target: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.sdk.clear();
            target_locks.providers.retain(|k, _| !k.starts_with("sdk/"));
        }
    }

    /// Clear rootfs entries for a specific target and mark the section as
    /// explicitly cleared so `merge_with` doesn't re-insert disk packages.
    pub fn clear_rootfs(&mut self, target: &str) {
        let entry = self.targets.entry(target.to_string()).or_default();
        entry.rootfs.clear();
        entry.providers.remove("rootfs");
        entry.cleared_sections.insert("rootfs".to_string());
    }

    /// Clear initramfs entries for a specific target and mark the section as
    /// explicitly cleared so `merge_with` doesn't re-insert disk packages.
    pub fn clear_initramfs(&mut self, target: &str) {
        let entry = self.targets.entry(target.to_string()).or_default();
        entry.initramfs.clear();
        entry.providers.remove("initramfs");
        entry.cleared_sections.insert("initramfs".to_string());
    }

    /// Remove the pinned `KERNEL_VERSION` entry for a specific sysroot under
    /// a target. Used after a kernel-pin-change clean+reinstall so a failed
    /// re-install doesn't leave a stale kver entry pointing at an empty
    /// sysroot. The next successful install rewrites the entry via
    /// [`Self::set_kernel_version`].
    pub fn remove_kernel_version(&mut self, target: &str, sysroot: &SysrootType) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.kernel_versions.remove(&sysroot.lock_key());
        }
    }

    /// Clear target-sysroot entries for a specific target and mark the section
    /// as explicitly cleared so `merge_with` doesn't re-insert disk packages.
    pub fn clear_target_sysroot(&mut self, target: &str) {
        let entry = self.targets.entry(target.to_string()).or_default();
        entry.target_sysroot.clear();
        entry
            .providers
            .remove(&SysrootType::TargetSysroot.lock_key());
        entry
            .cleared_sections
            .insert(SysrootType::TargetSysroot.lock_key());
    }

    /// Clear a specific extension's entries for a target, in the global
    /// namespace and under every runtime of that target
    pub fn clear_extension(&mut self, target: &str, extension_name: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.extensions.remove(extension_name);
            for runtime in target_locks.runtimes.values_mut() {
                runtime.extensions.remove(extension_name);
            }
            let global = format!("extensions/{extension_name}");
            let scoped = format!("/extensions/{extension_name}");
            target_locks.providers.retain(|k, _| {
                *k != global && !(k.starts_with("runtimes/") && k.ends_with(&scoped))
            });
        }
    }

    /// Clear all extension entries for a target
    #[allow(dead_code)]
    pub fn clear_all_extensions(&mut self, target: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.extensions.clear();
            target_locks.providers.retain(|k, _| {
                !(k.starts_with("extensions/")
                    || (k.starts_with("runtimes/") && k.contains("/extensions/")))
            });
        }
    }

    /// Clear a specific runtime's entries for a target
    pub fn clear_runtime(&mut self, target: &str, runtime_name: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.runtimes.remove(runtime_name);
            let own = format!("runtimes/{runtime_name}");
            let nested = format!("{own}/extensions/");
            target_locks
                .providers
                .retain(|k, _| *k != own && !k.starts_with(&nested));
        }
    }

    /// Clear all runtime entries for a target
    #[allow(dead_code)]
    pub fn clear_all_runtimes(&mut self, target: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.runtimes.clear();
            target_locks
                .providers
                .retain(|k, _| !k.starts_with("runtimes/"));
        }
    }

    /// Record which installed packages provide each requested name in a
    /// sysroot, replacing the sysroot's whole entry. An empty map removes it.
    ///
    /// Kept apart from the version map on purpose: the removal checks read that
    /// map's keys as the declared package set, so a provider key there would
    /// wipe the sysroot on the next install.
    pub fn set_sysroot_providers(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        providers: HashMap<String, Vec<String>>,
    ) {
        if providers.is_empty() {
            if let Some(target_locks) = self.targets.get_mut(target) {
                target_locks.providers.remove(&sysroot.lock_key());
            }
            return;
        }
        self.targets
            .entry(target.to_string())
            .or_default()
            .providers
            .insert(sysroot.lock_key(), providers);
    }

    /// Fold the outcome of a providers query into the lock for one sysroot.
    ///
    /// `unresolved` is the declared names the version query did not return and
    /// `queried` is the providers query result, `None` when that query could
    /// not run. Nothing unresolved clears the entry, so one from an earlier
    /// install cannot outlive the names it described. A failed query leaves the
    /// entry alone: "could not ask" is not "nothing provides it". A provider
    /// whose package name equals the requested name is the package itself and
    /// not a Provides, so it is not recorded; without that, a failed version
    /// query would copy every plain package into this map.
    pub fn apply_providers_query(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        unresolved: &[String],
        queried: Option<HashMap<String, Vec<String>>>,
    ) {
        if unresolved.is_empty() {
            self.set_sysroot_providers(target, sysroot, HashMap::new());
            return;
        }
        let Some(queried) = queried else {
            return;
        };
        let providers = queried
            .into_iter()
            .filter_map(|(name, provs)| {
                let others: Vec<String> = provs
                    .into_iter()
                    .filter(|p| p.split_whitespace().next() != Some(name.as_str()))
                    .collect();
                (!others.is_empty()).then_some((name, others))
            })
            .collect();
        self.set_sysroot_providers(target, sysroot, providers);
    }

    /// The providers recorded for a sysroot, requested name -> providers.
    pub fn get_sysroot_providers(
        &self,
        target: &str,
        sysroot: &SysrootType,
    ) -> Option<&HashMap<String, Vec<String>>> {
        self.targets.get(target)?.providers.get(&sysroot.lock_key())
    }

    /// Copy one sysroot's providers entry from another lock, removing ours when
    /// `other` has none. `avocado sdk install` installs the rootfs and initramfs
    /// on separate lock clones and merges field by field, so without this a
    /// providers entry written on a clone is dropped at the merge.
    pub fn copy_sysroot_providers_from(
        &mut self,
        other: &LockFile,
        target: &str,
        sysroot: &SysrootType,
    ) {
        let providers = other
            .get_sysroot_providers(target, sysroot)
            .cloned()
            .unwrap_or_default();
        self.set_sysroot_providers(target, sysroot, providers);
    }

    /// Get the set of package names previously locked for a target and sysroot.
    /// Returns an empty set if no packages are recorded.
    pub fn get_locked_package_names(
        &self,
        target: &str,
        sysroot: &SysrootType,
    ) -> std::collections::HashSet<String> {
        self.get_sysroot_versions(target, sysroot)
            .map(|versions| versions.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Remove specific package entries from a sysroot's lock data.
    /// Used during sync to remove only the packages that were removed from the config
    /// while preserving version pinning for packages that remain.
    pub fn remove_packages_from_sysroot(
        &mut self,
        target: &str,
        sysroot: &SysrootType,
        packages_to_remove: &[String],
    ) {
        let Some(target_locks) = self.targets.get_mut(target) else {
            return;
        };

        let pkg_map = match sysroot {
            SysrootType::Sdk(arch) => target_locks.sdk.get_mut(arch),
            SysrootType::Rootfs => Some(&mut target_locks.rootfs),
            SysrootType::Initramfs => Some(&mut target_locks.initramfs),
            SysrootType::TargetSysroot => Some(&mut target_locks.target_sysroot),
            SysrootType::Extension(name) => target_locks
                .extensions
                .get_mut(name)
                .map(|ext| &mut ext.packages),
            SysrootType::Runtime(name) => target_locks
                .runtimes
                .get_mut(name)
                .map(|rt| &mut rt.packages),
            SysrootType::Kernel(version) => target_locks.kernels.get_mut(version),
            SysrootType::RuntimeExtension { runtime, extension } => target_locks
                .runtimes
                .get_mut(runtime)
                .and_then(|rt| rt.extensions.get_mut(extension))
                .map(|ext| &mut ext.packages),
        };

        let mut removed_any = false;
        if let Some(packages) = pkg_map {
            for pkg in packages_to_remove {
                removed_any |= packages.remove(pkg).is_some();
            }
        }

        // Mark the section authoritative, exactly as `clear_rootfs` does. The
        // three-way merge in `save()` already keeps a removal made on a loaded
        // lock. For rootfs and initramfs this flag also makes `save()` ignore
        // the disk copy of the section entirely, so a removal converges even
        // for a lock that was not loaded: otherwise the next run sees the
        // resurrected package, detects the removal again, and wipes and
        // reinstalls forever.
        //
        // "Cleared" is the right flag even though only some keys were dropped:
        // the caller goes on to reinstall and record the full installed set, so
        // by save time the in-memory section *is* the complete intended state.
        if removed_any {
            target_locks.cleared_sections.insert(sysroot.lock_key());
        }

        // A provider entry is keyed by the requested name, so it goes with
        // that name; one left behind would outlive its package.
        let key = sysroot.lock_key();
        if let Some(entries) = target_locks.providers.get_mut(&key) {
            for pkg in packages_to_remove {
                entries.remove(pkg);
            }
            if entries.is_empty() {
                target_locks.providers.remove(&key);
            }
        }
    }

    /// Get the source metadata for a fetched extension
    /// Resolved package versions recorded for an extension's sysroot.
    ///
    /// Used to fingerprint a dependency so its dependents invalidate when its
    /// contents change.
    /// Read an extension's locked package versions, falling back to the
    /// runtime-scoped namespaces (`runtimes.<r>.extensions.<ext>`) when the
    /// global map has no entry. A runtime-scoped install records versions
    /// ONLY there (see [`SysrootType::RuntimeExtension`]), so a reader that
    /// only checks the global map sees an empty package set for such an
    /// extension. Runtimes are scanned in sorted-name order so the answer is
    /// deterministic when several carry the extension.
    pub fn get_extension_packages_any_scope(
        &self,
        target: &str,
        ext_name: &str,
    ) -> Option<&PackageVersions> {
        let tl = self.targets.get(target)?;
        if let Some(ext) = tl.extensions.get(ext_name) {
            if !ext.packages.is_empty() {
                return Some(&ext.packages);
            }
        }
        let mut runtime_names: Vec<&String> = tl.runtimes.keys().collect();
        runtime_names.sort();
        for rt in runtime_names {
            if let Some(ext) = tl.runtimes.get(rt).and_then(|r| r.extensions.get(ext_name)) {
                if !ext.packages.is_empty() {
                    return Some(&ext.packages);
                }
            }
        }
        tl.extensions.get(ext_name).map(|e| &e.packages)
    }

    /// Whether every EXACT package pin declared for an extension in
    /// `avocado.yaml` matches the version the lock holds for it, in the scope
    /// the installer records.
    ///
    /// The ext-install fast path calls this to decide whether its "up to date"
    /// skip is safe. The skip leaves the lock untouched, so it must not run
    /// while the lock still names a version the yaml no longer pins: the normal
    /// path's re-lock arm ([`build_package_spec_with_lock`]) would otherwise
    /// never get the chance to correct it. When this returns false the fast
    /// path reinstalls, which re-locks to the yaml pin.
    ///
    /// The caller passes the exact same inputs the normal install path uses, so
    /// the gate judges the entry that path would re-lock:
    /// - `sysroot` is `extension_sysroot(ext)` -- runtime-scoped when a runtime
    ///   is set, legacy otherwise. The lock read is scope-specific
    ///   ([`Self::get_locked_version`]), not any-scope: a sibling legacy or
    ///   other-runtime entry must not stand in for the scope being installed, or
    ///   a stale sibling would force a reinstall every time while a matching
    ///   sibling would hide real drift in the install scope.
    /// - `resolved_ext` is the extension node after
    ///   [`Config::resolve_overrides_in_value`](crate::utils::config::Config::resolve_overrides_in_value),
    ///   so target/kernel override pins are already folded into `packages`. The
    ///   gate reads that node's `packages`, matching the effective pins the
    ///   installer locks instead of the unresolved base pins.
    ///
    /// Only exact pins gate, mirroring the `exact_pin` test the re-lock arm
    /// uses: a `*`, a glob (`*`/`?`/`[`) or an empty version follows the feed
    /// and never forces a reinstall. An exact pin with no matching lock entry in
    /// this scope also fails the gate, so the normal path records one.
    ///
    /// The gate reads the lock by the name exactly as `avocado.yaml` declares
    /// it, matching what the installer records. Two cases are deliberately left
    /// out, because gating on them would force a reinstall on every run:
    /// - A mapping that is a compile dependency (`compile:`) or an extension
    ///   dependency (string `extensions:`), checked in the same order the
    ///   installer checks them. Those are never repo pins, so no lock entry is
    ///   ever written for them, even if override merging left a stray `version:`
    ///   key alongside.
    /// - A templated name (`{{ avocado.kernel.version }}`). The lock is keyed
    ///   by the resolved name dnf installed, while this gate reads the name as
    ///   declared, so it skips templated names; such a pin is judged by the
    ///   install itself.
    pub fn extension_exact_pins_match_lock(
        &self,
        target: &str,
        sysroot: &SysrootType,
        resolved_ext: Option<&serde_yaml::Value>,
    ) -> bool {
        let Some(packages) = resolved_ext
            .and_then(|ext| ext.get("packages"))
            .and_then(|p| p.as_mapping())
        else {
            // No declared packages: nothing to gate on.
            return true;
        };

        for (name_val, spec) in packages {
            let Some(name) = name_val.as_str() else {
                continue;
            };
            // A repo pin is a bare version string, or a `{ version: "..." }`
            // map. Mirror the installer's dependency-type checks (ext/install
            // `install_single_extension`): a `compile:` mapping is SDK-built and
            // a string `extensions:` mapping is an extension dependency -- both
            // are skipped before any `version:` is read, so neither is pinned
            // against the lock.
            let version = match spec {
                serde_yaml::Value::String(v) => v.as_str(),
                serde_yaml::Value::Mapping(m) => {
                    if m.contains_key("compile")
                        || m.get("extensions").and_then(|v| v.as_str()).is_some()
                    {
                        continue;
                    }
                    match m.get("version").and_then(|v| v.as_str()) {
                        Some(v) => v,
                        None => continue,
                    }
                }
                _ => continue,
            };
            // Only exact pins gate -- identical test to the re-lock arm.
            if !is_explicit_version(Some(version)) || version.contains(['*', '?', '[']) {
                continue;
            }
            // The lock is keyed by the resolved name (the one dnf installs); this
            // gate sees the name as the yaml declares it, so a templated name is
            // skipped here and left to the normal path.
            if name.contains("{{") {
                continue;
            }
            match self.get_locked_version(target, sysroot, name) {
                Some(locked) if config_pin_matches_locked(version, locked) => {}
                // Mismatch or no lock entry for an exact pin: refuse the skip.
                _ => return false,
            }
        }
        true
    }

    pub fn get_extension_source(
        &self,
        target: &str,
        ext_name: &str,
    ) -> Option<&ExtensionSourceLock> {
        self.targets
            .get(target)
            .and_then(|tl| tl.extensions.get(ext_name))
            .and_then(|ext| ext.source.as_ref())
    }

    /// Extensions the lock recorded as pulled in by the depsolver rather than
    /// declared in the config, with their pinned sources.
    ///
    /// These are the entries nothing in `avocado.yaml` names, so the lock is
    /// the only record that they belong to the closure at all. A fetch has to
    /// seed them explicitly or a clean checkout will re-solve them freely.
    ///
    /// Returned owned and sorted so the caller can mutate the lock while
    /// iterating, and so the resulting transaction is deterministic.
    pub fn implied_extension_sources(&self, target: &str) -> Vec<(String, ExtensionSourceLock)> {
        let Some(target_locks) = self.targets.get(target) else {
            return Vec::new();
        };
        let mut out: Vec<(String, ExtensionSourceLock)> = target_locks
            .extensions
            .iter()
            .filter_map(|(name, ext)| {
                let source = ext.source.as_ref()?;
                source.implied.then(|| (name.clone(), source.clone()))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Set the source metadata for a fetched extension
    pub fn set_extension_source(
        &mut self,
        target: &str,
        ext_name: &str,
        source: ExtensionSourceLock,
    ) {
        let target_locks = self.targets.entry(target.to_string()).or_default();
        let ext_lock = target_locks
            .extensions
            .entry(ext_name.to_string())
            .or_default();
        ext_lock.source = Some(source);
    }

    /// Clear the source metadata for a fetched extension (preserves sysroot packages)
    #[allow(dead_code)]
    pub fn clear_extension_source(&mut self, target: &str, ext_name: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            if let Some(ext_lock) = target_locks.extensions.get_mut(ext_name) {
                ext_lock.source = None;
            }
        }
    }

    /// Clear all entries for a target. Drops package locks across every
    /// sysroot AND releases the pinned `KERNEL_VERSION` map + the
    /// per-kernel sysroot table.
    ///
    /// Leaving `kernel_versions` / `kernels` populated after an unlock
    /// caused the desktop's Unlock + reinstall flow to fail with
    /// `No match for argument: kernel-image-<old-pinned-version>`:
    /// the package locks were cleared so dnf re-resolved sysroot
    /// content from the latest feed, but the pinned KERNEL_VERSION
    /// was still demanded by name. When the feed had since dropped
    /// the exact pinned version (rolling distro), dnf bailed.
    /// Unlock semantically means "let me re-pick latest"; the kernel
    /// pins must come along for the ride.
    pub fn clear_all(&mut self, target: &str) {
        if let Some(target_locks) = self.targets.get_mut(target) {
            target_locks.sdk.clear();
            target_locks.rootfs.clear();
            target_locks.initramfs.clear();
            target_locks.target_sysroot.clear();
            target_locks.extensions.clear();
            target_locks.runtimes.clear();
            target_locks.kernel_versions.clear();
            target_locks.kernels.clear();
            target_locks.providers.clear();
            // Drop the snapshot pin too: unlock means "re-pick latest snapshot
            // on the next fetch", mirroring the kernel-pin reset above.
            target_locks.repo_snapshot = None;
            target_locks.feed_snapshots.clear();
        }
    }

    /// Get all target names in the lock file
    #[allow(dead_code)]
    pub fn get_targets(&self) -> Vec<String> {
        self.targets.keys().cloned().collect()
    }
}

/// Three-way merge of one value for [`LockFile::merge_with`]: self's value
/// when it differs from the value at load, else the disk value.
fn merge_value<T: PartialEq>(mine: T, base: &T, disk: T) -> T {
    if mine == *base {
        disk
    } else {
        mine
    }
}

/// Three-way merge of one keyed map for [`LockFile::merge_with`].
///
/// - A key that `self` removed since load stays removed.
/// - A key whose value `self` did not change takes the disk value, or is
///   dropped when the disk no longer has it.
/// - A key that `self` added or changed goes through `merge_changed` with
///   the value at load and the disk value, when they exist. So a key that
///   `self` changed is written back even when a sibling removed it from disk.
///   For a nested entry, only the sub-entries that `self` changed are written
///   back then; the sub-entries it did not change are dropped with the
///   parent that the sibling removed.
fn merge_entries<V, F>(
    mine: HashMap<String, V>,
    base: &HashMap<String, V>,
    disk: HashMap<String, V>,
    merge_changed: F,
) -> HashMap<String, V>
where
    V: PartialEq,
    F: Fn(V, Option<&V>, Option<V>) -> V,
{
    let mut out = disk;
    for key in base.keys() {
        if !mine.contains_key(key) {
            out.remove(key);
        }
    }
    for (key, value) in mine {
        let base_value = base.get(&key);
        if base_value == Some(&value) {
            continue;
        }
        let disk_value = out.remove(&key);
        let merged = merge_changed(value, base_value, disk_value);
        out.insert(key, merged);
    }
    out
}

/// [`merge_entries`] for a map of maps or structs: an entry that `self`
/// changed merges one level down, with an empty value in place of a missing
/// one.
fn merge_nested<V, F>(
    mine: HashMap<String, V>,
    base: &HashMap<String, V>,
    disk: HashMap<String, V>,
    merge_changed: F,
) -> HashMap<String, V>
where
    V: PartialEq + Default,
    F: Fn(V, &V, V) -> V,
{
    let empty = V::default();
    merge_entries(mine, base, disk, |mine, base, disk| {
        merge_changed(mine, base.unwrap_or(&empty), disk.unwrap_or_default())
    })
}

/// One sysroot's package map: per package, a change made by `self` wins.
fn merge_packages(
    mine: PackageVersions,
    base: &PackageVersions,
    disk: PackageVersions,
) -> PackageVersions {
    merge_entries(mine, base, disk, keep_mine)
}

/// `merge_changed` for leaf values: the value that `self` changed wins.
fn keep_mine<V>(mine: V, _base: Option<&V>, _disk: Option<V>) -> V {
    mine
}

/// One extension entry that `self` changed: its packages merge per package,
/// and its source follows the same rule as any other value.
fn merge_extension(
    mine: ExtensionLock,
    base: &ExtensionLock,
    disk: ExtensionLock,
) -> ExtensionLock {
    ExtensionLock {
        source: merge_value(mine.source, &base.source, disk.source),
        packages: merge_packages(mine.packages, &base.packages, disk.packages),
    }
}

/// Parse rpm -q output into a map of package names to versions
/// Expected format: "NAME VERSION-RELEASE.ARCH" per line
///
/// Returns a map of package name -> full version string (including architecture suffix).
/// Parse `name|repoid` lines from the origin query.
///
/// Skips anything that does not look like an answer: dnf writes warnings to
/// stdout in some configurations, an unexpanded `%{from_repo}` means this dnf
/// does not support the tag, and `@System` means dnf has no record of where the
/// package came from — all three are "unknown", not a repository name.
pub fn parse_origin_query_output(output: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for line in output.lines() {
        let line = line.trim();
        let Some((name, repo)) = line.split_once('|') else {
            continue;
        };
        if name.is_empty()
            || repo.is_empty()
            || repo.starts_with('%')
            || repo.starts_with('@')
            || name.contains(' ')
            || name.starts_with('[')
        {
            continue;
        }
        result.insert(name.to_string(), repo.to_string());
    }
    result
}

pub fn parse_rpm_query_output(output: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Skip lines that indicate package not installed
        if line.contains("is not installed") {
            continue;
        }

        // Skip info/error/debug lines from container output
        if line.starts_with("[INFO]")
            || line.starts_with("[ERROR]")
            || line.starts_with("[SUCCESS]")
            || line.starts_with("[DEBUG]")
            || line.starts_with("[WARNING]")
        {
            continue;
        }

        // Split on first space: NAME VERSION-RELEASE.ARCH
        if let Some((name, version)) = line.split_once(' ') {
            // Additional validation: package names shouldn't contain brackets or special chars
            if name.starts_with('[') || name.contains('=') {
                continue;
            }

            result.insert(name.to_string(), version.to_string());
        }
    }

    result
}

/// Locked package names that the config no longer declares, sorted.
///
/// The lock is keyed by the name dnf installed, so the declared names are
/// resolved the same way the install line resolves them. Comparing raw yaml
/// keys would read a `{{ avocado.kernel.version }}` package as removed on every
/// run after the first and wipe the sysroot.
pub fn removed_package_names<'a>(
    locked: &HashSet<String>,
    declared: impl IntoIterator<Item = &'a str>,
    kernel_version: Option<&str>,
) -> Vec<String> {
    let declared: HashSet<String> = declared
        .into_iter()
        .map(|n| crate::utils::kernel_version::resolved_package_name(n, kernel_version))
        .collect();
    let mut removed: Vec<String> = locked.difference(&declared).cloned().collect();
    removed.sort();
    removed
}

/// The declared package names the `rpm -q` version map did not resolve: the
/// ones a provider, rather than a package of that name, satisfied.
pub fn unresolved_declared_names(
    declared: &[String],
    versions: &HashMap<String, String>,
) -> Vec<String> {
    declared
        .iter()
        .filter(|name| !versions.contains_key(name.as_str()))
        .cloned()
        .collect()
}

/// Parse the output of [`RpmQueryConfig::build_provides_query_command`] into
/// requested name -> `NAME VERSION-RELEASE.ARCH` providers.
///
/// A provider line belongs to the nearest preceding `@@ <name>` marker. It must
/// be exactly two whitespace-separated tokens: `rpm` prints `no package
/// provides x` (four tokens) for a miss, and container output or a warning must
/// never turn into a key or a provider. A name with no provider is omitted.
pub fn parse_provides_output(output: &str) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<&str> = None;

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        if let Some(name) = line.strip_prefix("@@ ") {
            current = Some(name.trim());
            continue;
        }
        let Some(name) = current else {
            continue;
        };
        let mut tokens = line.split_whitespace();
        let (Some(pkg), Some(version), None) = (tokens.next(), tokens.next(), tokens.next()) else {
            continue;
        };
        // `warning: foo` is two tokens too.
        if pkg.ends_with(':') {
            continue;
        }
        let provider = format!("{pkg} {version}");
        let providers = result.entry(name.to_string()).or_default();
        if !providers.contains(&provider) {
            providers.push(provider);
        }
    }

    result
}

/// Whether an avocado.yaml pin names the version the lock holds.
///
/// The lock stores `VERSION-RELEASE.ARCH`; the pin matches when it equals
/// `VERSION`, `VERSION-RELEASE` or the whole string. A plain prefix test is
/// not enough: `1.2.3` is a prefix of `1.2.30-r0.x86_64` and must not match.
/// The last dot segment is the architecture only when it has a letter in it
/// (`x86_64`, `aarch64`, `noarch`); an all-digit segment such as the `.4` of
/// `7.88.1-r0.4` is part of the release, so the pin `7.88.1-r0` must not
/// match it.
pub(crate) fn config_pin_matches_locked(config_version: &str, locked_version: &str) -> bool {
    let version_end = locked_version.find('-').unwrap_or(locked_version.len());
    let release_end = locked_version[version_end..]
        .rfind('.')
        .map(|i| version_end + i)
        .filter(|&i| locked_version[i + 1..].contains(|c: char| c.is_ascii_alphabetic()))
        .unwrap_or(locked_version.len());
    config_version == locked_version
        || config_version == &locked_version[..release_end]
        || config_version == &locked_version[..version_end]
}

/// The trimmed version of an exact pin: not empty, not `*`, no glob characters.
/// `None` for a declaration that follows the feed or the lock.
pub(crate) fn exact_version_pin(declared: &str) -> Option<&str> {
    let v = declared.trim();
    (is_explicit_version(Some(v)) && !v.contains(['*', '?', '['])).then_some(v)
}

/// Build a package specification for DNF install, using locked version if available
/// Returns the package spec string (e.g., "curl" or "curl-7.88.1-r0.core2_64")
///
/// An exact pin in avocado.yaml (no `*`, `?` or `[`) that the locked version
/// does not match wins over the lock: the user changed the pin, and the
/// install that follows records what dnf put down.
pub fn build_package_spec_with_lock(
    lock_file: &LockFile,
    target: &str,
    sysroot: &SysrootType,
    package_name: &str,
    config_version: &str,
) -> String {
    let exact_pin = exact_version_pin(config_version);
    let config_version = config_version.trim();
    match lock_file.get_locked_version(target, sysroot, package_name) {
        Some(locked_version)
            if exact_pin.is_some()
                && !config_pin_matches_locked(config_version, locked_version) =>
        {
            print_info(
                &format!(
                    "{package_name}: avocado.yaml pins {config_version}, avocado.lock has \
                     {locked_version}. Using the yaml pin and re-locking."
                ),
                OutputLevel::Normal,
            );
            format!("{package_name}-{config_version}")
        }
        // Use the full locked version (NEVRA format)
        Some(locked_version) => format!("{package_name}-{locked_version}"),
        // No lock and config says latest - just use package name
        None if config_version == "*" => package_name.to_string(),
        // No lock but config specifies a version
        None => format!("{package_name}-{config_version}"),
    }
}

#[cfg(test)]
mod tests {
    /// The feed set is per target, and it has to be: a feed's resolved URL
    /// contains `$target`, and `targets:` can exclude a feed entirely, so two
    /// targets in one project genuinely resolve different sets. A single global
    /// list would record one target's sources against the other's packages.
    #[test]
    fn the_feed_set_is_recorded_per_target() {
        use super::{LockFile, LockedFeed};
        let feed = |name: &str, pos: u32, url: &str| LockedFeed {
            name: name.into(),
            position: pos,
            url: url.into(),
            digest: None,
            stages: None,
        };
        let mut lock = LockFile::default();
        lock.set_feeds(
            "jetson-agx-thor",
            vec![feed("local", 10, "file:///run/avocado-feeds/paths/local")],
        );
        lock.set_feeds(
            "qemux86-64",
            vec![
                feed("local", 10, "file:///run/avocado-feeds/paths/local"),
                feed("avocado", 20, "https://repo.example/2026/next"),
            ],
        );
        assert_eq!(lock.get_feeds("jetson-agx-thor").len(), 1);
        assert_eq!(lock.get_feeds("qemux86-64").len(), 2);
        assert_eq!(lock.get_feeds("never-built").len(), 0);
        // Order is the record, because order is a strict priority override.
        assert_eq!(lock.get_feeds("qemux86-64")[0].name, "local");
        assert_eq!(lock.get_feeds("qemux86-64")[1].position, 20);
    }

    /// Replaced, not merged: a feed removed from the config must leave the lock,
    /// or the record accumulates sources no build uses.
    #[test]
    fn recording_a_feed_set_replaces_the_previous_one() {
        use super::{LockFile, LockedFeed};
        let f = |name: &str| LockedFeed {
            name: name.into(),
            position: 10,
            url: "https://x".into(),
            digest: None,
            stages: None,
        };
        let mut lock = LockFile::default();
        lock.set_feeds("t", vec![f("a"), f("b")]);
        lock.set_feeds("t", vec![f("a")]);
        let names: Vec<&str> = lock
            .get_feeds("t")
            .iter()
            .map(|x| x.name.as_str())
            .collect();
        assert_eq!(names, vec!["a"], "dropped feed must not linger");
    }

    /// Removing the last named feed from a config has to clear the record, and
    /// `save()` merges with disk, so "recorded as empty" must be distinguishable
    /// from "never recorded". While an empty vec meant "untouched", the merge
    /// pulled the old list back in and the lock kept describing feeds the build
    /// no longer used — for every write from then on.
    #[test]
    fn an_emptied_feed_set_survives_the_merge_with_disk() {
        use super::{LockFile, LockedFeed};
        let feed = LockedFeed {
            name: "vendor".into(),
            position: 10,
            url: "https://v".into(),
            digest: None,
            stages: None,
        };
        let mut on_disk = LockFile::default();
        on_disk.set_feeds("t", vec![feed]);

        // A writer that never touched feeds adopts the disk value.
        let untouched = LockFile::default().merge_with(on_disk.clone());
        assert_eq!(untouched.get_feeds("t").len(), 1, "None means untouched");

        // A writer that recorded "no feeds" clears it.
        let mut emptied = LockFile::default();
        emptied.set_feeds("t", vec![]);
        let merged = emptied.merge_with(on_disk);
        assert!(merged.get_feeds("t").is_empty(), "an empty set must stick");
        assert!(
            merged.has_feed_record("t"),
            "and must still read as recorded, not as absent"
        );
    }

    /// A v7 lockfile has no `feeds` key at all and must still load.
    #[test]
    fn a_lockfile_without_a_feed_set_still_loads() {
        // Through `load`, not `serde_json` — deserializing directly bypasses
        // `parse_and_migrate`, which is exactly where a version bump breaks. The
        // first version of this test deserialized and therefore passed while a v7
        // lockfile could not actually be loaded at all.
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("avocado.lock"),
            r#"{"version": 7, "distro_release": "2026", "targets": {"t": {"rootfs": {"pkg": "1.0-r0"}}}}"#,
        )
        .unwrap();
        let lock = super::LockFile::load(dir.path()).expect("a v7 lockfile must load");
        assert_eq!(
            lock.version,
            super::LOCKFILE_VERSION,
            "carried forward to the current version"
        );
        assert_eq!(lock.get_feeds("t").len(), 0, "no feed set recorded yet");
        assert_eq!(
            lock.get_locked_version("t", &super::SysrootType::Rootfs, "pkg")
                .map(|v| v.as_str()),
            Some("1.0-r0"),
            "packages survive the migration"
        );
    }

    /// A package with no known origin serializes as a bare version string, so a
    /// single-feed project's lockfile is byte-identical to what it was before
    /// provenance existed. That is what makes this format change additive: no
    /// churn, and no diff for anyone who gains nothing from it.
    #[test]
    fn a_package_without_an_origin_round_trips_as_a_bare_string() {
        use super::{LockedPackage, PackageVersions};
        let plain: PackageVersions =
            PackageVersions::from([("pkg".to_string(), LockedPackage::new("1.0-r0"))]);
        let json = serde_json::to_string(&plain).unwrap();
        assert_eq!(
            json, r#"{"pkg":"1.0-r0"}"#,
            "bare string, exactly as before"
        );

        let with_origin: PackageVersions = PackageVersions::from([(
            "pkg".to_string(),
            LockedPackage::with_repo("1.0-r0", Some("local-build".into())),
        )]);
        let json = serde_json::to_string(&with_origin).unwrap();
        assert!(json.contains(r#""repo":"local-build""#), "got: {json}");

        // And both shapes read back.
        for text in [
            r#"{"pkg":"1.0-r0"}"#,
            r#"{"pkg":{"version":"1.0-r0","repo":"r"}}"#,
        ] {
            let back: PackageVersions = serde_json::from_str(text).unwrap();
            assert_eq!(back["pkg"].version, "1.0-r0", "from {text}");
        }
    }

    /// The origin query runs with the SDK's rpm config unset.
    ///
    /// The container entrypoint exports `RPM_ETCCONFIGDIR="$AVOCADO_SDK_PREFIX"`
    /// on every run. `build_query_command` already unsets it before an installroot
    /// query, because pointing librpm at the SDK's rpmrc while asking about a
    /// target root is how that query reads the wrong database — and dnf reaches
    /// the rpmdb through librpm too.
    #[test]
    fn the_origin_query_unsets_the_sdk_rpm_config() {
        use super::SysrootType;
        let cmd = SysrootType::Rootfs
            .get_rpm_query_config()
            .build_origin_query_command()
            .expect("a sysroot with an installroot has an origin query");
        assert!(
            cmd.starts_with("(unset RPM_ETCCONFIGDIR RPM_CONFIGDIR;"),
            "{cmd}"
        );
        assert!(
            cmd.contains("--installroot=\"$AVOCADO_PREFIX/rootfs\""),
            "{cmd}"
        );
        // The subshell has to close before `|| true`, or the unset leaks into the
        // rest of the entrypoint and every later rpm call sees the wrong config.
        assert!(cmd.ends_with(") || true"), "{cmd}");

        // The SDK has no installroot: its packages come from the image, not a feed.
        assert!(SysrootType::Sdk("x86_64".into())
            .get_rpm_query_config()
            .build_origin_query_command()
            .is_none());
    }

    /// Origins are applied only to packages the lock already tracks. The query
    /// returns everything installed in the sysroot, dependencies included, while
    /// the lock records what the config named — adding the rest would change what
    /// the lock is.
    #[test]
    fn origins_apply_only_to_packages_the_lock_tracks() {
        use super::{LockFile, SysrootType};
        let mut lock = LockFile::default();
        lock.set_locked_version("t", &SysrootType::Rootfs, "named", "1.0-r0");
        let origins = super::HashMap::from([
            ("named".to_string(), "local-build".to_string()),
            ("a-transitive-dep".to_string(), "avocado".to_string()),
        ]);
        lock.set_sysroot_origins("t", &SysrootType::Rootfs, &origins);
        let pkgs = lock
            .get_sysroot_versions("t", &SysrootType::Rootfs)
            .unwrap();
        assert_eq!(pkgs["named"].repo.as_deref(), Some("local-build"));
        assert!(
            !pkgs.contains_key("a-transitive-dep"),
            "not the lock's business"
        );
        // An empty map is a no-op, not a wipe: the origin query is best effort.
        lock.set_sysroot_origins("t", &SysrootType::Rootfs, &super::HashMap::new());
        let pkgs = lock
            .get_sysroot_versions("t", &SysrootType::Rootfs)
            .unwrap();
        assert_eq!(pkgs["named"].repo.as_deref(), Some("local-build"));
        // And a later version-only install must not erase it.
        lock.update_sysroot_versions(
            "t",
            &SysrootType::Rootfs,
            super::HashMap::from([("named".to_string(), "2.0-r0".to_string())]),
        );
        let pkgs = lock
            .get_sysroot_versions("t", &SysrootType::Rootfs)
            .unwrap();
        assert_eq!(pkgs["named"].version, "2.0-r0");
        assert_eq!(
            pkgs["named"].repo.as_deref(),
            Some("local-build"),
            "a version-only update must not drop provenance"
        );
    }

    /// The parser treats anything that is not a repository name as unknown: dnf
    /// warnings on stdout, an unexpanded tag when the tag is unsupported, and
    /// `@System` when dnf has no record of the origin.
    #[test]
    fn the_origin_parser_rejects_non_answers() {
        let out = super::parse_origin_query_output(
            "good|local-build\n\
             unsupported|%{from_repo}\n\
             unknown|@System\n\
             [WARNING] something|else\n\
             malformed-no-pipe\n\
             |empty-name\n\
             emptyrepo|",
        );
        assert_eq!(out.len(), 1, "got: {out:?}");
        assert_eq!(out["good"], "local-build");
    }

    /// A REAL v7 lockfile from a live project, not a minimal synthetic one.
    ///
    /// The synthetic test is not enough on its own: a real lock carries
    /// `kernels`, `kernel-versions`, `repo-snapshot`, `runtimes` and
    /// `extensions`, and any one of those failing to parse as the current shape
    /// sends the whole file to the migration fallback and its `bail!`. The
    /// version list is only half of what can break a bump.
    #[test]
    fn a_real_v7_lockfile_loads() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("avocado.lock"),
            include_str!("testdata/v7-real.lock"),
        )
        .unwrap();
        let lock = super::LockFile::load(dir.path()).expect("a real v7 lockfile must load");
        assert_eq!(lock.version, super::LOCKFILE_VERSION);
        assert!(
            lock.get_repo_snapshot("qemux86-64").is_some(),
            "the snapshot pin survives the migration"
        );
    }

    /// Every version the fast path can carry forward, exercised through `load`.
    /// The list is easy to under-fill because a version is silently covered while
    /// it equals `LOCKFILE_VERSION`.
    #[test]
    fn every_carryable_lockfile_version_loads() {
        for v in [3u32, 4, 6, 7, 8] {
            let dir = tempfile::TempDir::new().unwrap();
            std::fs::write(
                dir.path().join("avocado.lock"),
                format!(
                    r#"{{"version": {v}, "distro_release": "2026", "targets": {{"t": {{"rootfs": {{"pkg": "1.0-r0"}}}}}}}}"#
                ),
            )
            .unwrap();
            let lock = super::LockFile::load(dir.path())
                .unwrap_or_else(|e| panic!("v{v} lockfile must load: {e}"));
            assert_eq!(
                lock.version,
                super::LOCKFILE_VERSION,
                "v{v} carried forward"
            );
        }
    }

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_lock_file_new() {
        let lock = LockFile::new();
        assert_eq!(lock.version, LOCKFILE_VERSION);
        assert!(lock.targets.is_empty());
    }

    // ---- implied (depsolver-pulled) extension pins ----------------------

    fn src(pkg: &str, version: &str, implied: bool) -> ExtensionSourceLock {
        ExtensionSourceLock {
            source_type: "package".to_string(),
            package: Some(pkg.to_string()),
            version: Some(version.to_string()),
            implied,
        }
    }

    #[test]
    fn implied_sources_are_separable_from_declared_ones() {
        let mut lock = LockFile::new();
        lock.set_extension_source("t", "app-a", src("app-a", "0.1.0-r0", false));
        lock.set_extension_source("t", "base", src("base", "1.2.0-r0", true));
        lock.set_extension_source("t", "mid", src("mid", "0.3.0-r0", true));

        let implied = lock.implied_extension_sources("t");
        let names: Vec<&str> = implied.iter().map(|(n, _)| n.as_str()).collect();
        // Sorted, so the replayed transaction is deterministic.
        assert_eq!(names, vec!["base", "mid"]);
        assert_eq!(implied[0].1.version.as_deref(), Some("1.2.0-r0"));
    }

    #[test]
    fn implied_sources_are_empty_for_an_unknown_target() {
        let mut lock = LockFile::new();
        lock.set_extension_source("t", "base", src("base", "1.2.0-r0", true));
        assert!(lock.implied_extension_sources("other-target").is_empty());
    }

    #[test]
    fn implied_defaults_to_false_and_is_omitted_when_false() {
        // Additive field: existing locks deserialize with implied=false, and a
        // declared entry must not start emitting a new key.
        let json = r#"{"type":"package","package":"app-a","version":"0.1.0-r0"}"#;
        let parsed: ExtensionSourceLock = serde_json::from_str(json).unwrap();
        assert!(!parsed.implied);

        let round = serde_json::to_string(&parsed).unwrap();
        assert!(
            !round.contains("implied"),
            "declared entries must stay byte-identical: {round}"
        );
    }

    #[test]
    fn implied_true_survives_a_round_trip() {
        let s = src("base", "1.2.0-r0", true);
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("implied"));
        let back: ExtensionSourceLock = serde_json::from_str(&json).unwrap();
        assert!(back.implied);
        assert_eq!(back.version.as_deref(), Some("1.2.0-r0"));
    }

    #[test]
    fn test_lock_file_get_set_version() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());

        lock.set_locked_version(target, &sdk_x86, "test-package", "1.0.0-r0.x86_64");

        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "test-package"),
            Some(&"1.0.0-r0.x86_64".to_string())
        );

        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "nonexistent"),
            None
        );

        // Different host architecture should not have the package
        assert_eq!(
            lock.get_locked_version(target, &sdk_aarch64, "test-package"),
            None
        );

        assert_eq!(
            lock.get_locked_version(target, &SysrootType::Rootfs, "test-package"),
            None
        );

        // Different target should not have the package
        assert_eq!(
            lock.get_locked_version("qemuarm64", &sdk_x86, "test-package"),
            None
        );
    }

    #[test]
    fn test_lock_file_save_load() {
        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path();
        let target = "qemux86-64";

        let mut lock = LockFile::new();
        lock.set_locked_version(
            target,
            &SysrootType::Extension("my-app".to_string()),
            "curl",
            "7.88.1-r0.core2_64",
        );

        lock.save(src_dir).unwrap();

        let loaded = LockFile::load(src_dir).unwrap();
        assert_eq!(loaded.version, LOCKFILE_VERSION);
        assert_eq!(
            loaded.get_locked_version(
                target,
                &SysrootType::Extension("my-app".to_string()),
                "curl"
            ),
            Some(&"7.88.1-r0.core2_64".to_string())
        );
    }

    #[test]
    fn test_lock_file_load_nonexistent() {
        let temp_dir = TempDir::new().unwrap();
        let lock = LockFile::load(temp_dir.path()).unwrap();
        assert!(lock.is_empty());
    }

    #[test]
    fn test_parse_rpm_query_output() {
        let output = r#"curl 7.88.1-r0.core2_64
openssl 3.0.8-r0.core2_64
package-xyz is not installed
wget 1.21-r0.core2_64
"#;

        let result = parse_rpm_query_output(output);
        assert_eq!(result.len(), 3);
        assert_eq!(result.get("curl"), Some(&"7.88.1-r0.core2_64".to_string()));
        assert_eq!(
            result.get("openssl"),
            Some(&"3.0.8-r0.core2_64".to_string())
        );
        assert_eq!(result.get("wget"), Some(&"1.21-r0.core2_64".to_string()));
        assert_eq!(result.get("package-xyz"), None);
    }

    /// `RPM_SBOM_FORMAT` is shared with `commands::sbom`, whose parser splits on
    /// tabs and reads exactly `RPM_SBOM_FIELDS` fields in this order. A change
    /// here that is not mirrored there makes every line fail to parse and every
    /// scope come back empty, so the contract is pinned.
    #[test]
    fn test_rpm_sbom_format_field_count_matches_constant() {
        assert_eq!(
            RPM_SBOM_FORMAT.matches("\\t").count() + 1,
            RPM_SBOM_FIELDS,
            "RPM_SBOM_FIELDS must match the tab count in RPM_SBOM_FORMAT"
        );
    }

    #[test]
    fn test_build_query_all_command_ignores_root_path() {
        // Per-root queries are built in shell, not here, so a root_path that
        // somehow reaches this must not silently produce a second, divergent
        // way of spelling the same query.
        let cfg = RpmQueryConfig {
            rpm_etcconfigdir: None,
            rpm_configdir: None,
            root_path: Some("$AVOCADO_PREFIX/rootfs".to_string()),
        };
        let cmd = cfg.build_query_all_command(RPM_SBOM_FORMAT);

        assert_eq!(cmd, format!("rpm -qa {RPM_SBOM_FORMAT}"));
        // rpm -qa never exits non-zero for a benign reason, so the caller has
        // to be able to observe the failure.
        assert!(!cmd.contains("|| true"));
    }

    #[test]
    fn test_build_query_all_command_sdk_has_no_root() {
        // The SDK database is found through RPM_CONFIGDIR macros, not --root.
        let cfg = SysrootType::Sdk("x86_64".to_string()).get_rpm_query_config();
        let cmd = cfg.build_query_all_command(RPM_SBOM_FORMAT);

        assert_eq!(
            cmd,
            format!(
                "RPM_ETCCONFIGDIR=\"$AVOCADO_SDK_PREFIX\" \
                 RPM_CONFIGDIR=\"$AVOCADO_SDK_PREFIX/usr/lib/rpm\" \
                 rpm -qa {RPM_SBOM_FORMAT}"
            )
        );
        assert!(!cmd.contains("--root"));
        assert!(!cmd.contains("|| true"));
    }

    /// The SDK query config discards the target it is constructed with, so no
    /// caller-supplied value reaches the generated shell string.
    #[test]
    fn test_sdk_query_config_ignores_target_value() {
        let benign = SysrootType::Sdk("x86_64".to_string()).get_rpm_query_config();
        let hostile = SysrootType::Sdk("$(id); \"".to_string()).get_rpm_query_config();

        assert_eq!(
            benign.build_query_all_command(RPM_SBOM_FORMAT),
            hostile.build_query_all_command(RPM_SBOM_FORMAT)
        );
    }

    #[test]
    fn a_query_built_from_a_resolved_templated_name_is_one_token_per_package() {
        let names: Vec<String> = ["daemons", "kernel-module-x-{{ avocado.kernel.version }}"]
            .iter()
            .map(|n| crate::utils::kernel_version::resolved_package_name(n, Some("6.6.1")))
            .collect();
        let cmd = SysrootType::Extension("e".to_string())
            .get_rpm_query_config()
            .build_query_command(&names);
        let args = cmd.split("\\n' ").nth(1).expect("package list after --qf");
        let tokens: Vec<&str> = args
            .split_whitespace()
            .take(2)
            .map(|t| t.trim_end_matches(')'))
            .collect();
        assert_eq!(tokens, ["daemons", "kernel-module-x-6.6.1"]);
        assert!(!cmd.contains("{{"), "{cmd}");
    }

    fn names(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_locked_resolved_name_is_not_a_removal_for_its_templated_declaration() {
        let locked = names(&["busybox", "kernel-module-x-6.6.1"]);
        let declared = ["busybox", "kernel-module-x-{{ avocado.kernel.version }}"];
        assert!(removed_package_names(&locked, declared, Some("6.6.1")).is_empty());
    }

    #[test]
    fn a_package_dropped_from_the_config_is_still_reported_as_removed() {
        let locked = names(&[
            "busybox",
            "gone",
            "kernel-module-x-6.6.1",
            "kernel-module-y-6.6.1",
        ]);
        let declared = ["busybox", "kernel-module-x-{{ avocado.kernel.version }}"];
        assert_eq!(
            removed_package_names(&locked, declared, Some("6.6.1")),
            ["gone", "kernel-module-y-6.6.1"]
        );
    }

    #[test]
    fn a_runtime_kernel_package_declared_with_the_template_is_not_a_removal() {
        // The runtime path adds the kernel package to the declared names.
        let locked = names(&["busybox", "kernel-image-6.6.1"]);
        let declared = ["busybox", "kernel-image-{{ avocado.kernel.version }}"];
        assert!(removed_package_names(&locked, declared, Some("6.6.1")).is_empty());
        // No resolved kernel: the name stays verbatim, as the install does.
        assert_eq!(
            removed_package_names(&locked, declared, None),
            ["kernel-image-6.6.1"]
        );
    }

    #[test]
    fn a_declared_version_with_surrounding_whitespace_is_trimmed_before_use() {
        let target = "qemux86-64";
        let sdk = SysrootType::Sdk("x86_64".to_string());
        let mut lock = LockFile::new();
        lock.set_locked_version(target, &sdk, "curl", "1.2.3-r0.x86_64");
        // Matches the lock: replay it, not a spec carrying the blanks.
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk, "curl", " 1.2.3 "),
            "curl-1.2.3-r0.x86_64"
        );
        // Moved past the lock: the yaml pin wins, trimmed.
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk, "curl", " 1.2.4\t"),
            "curl-1.2.4"
        );
    }

    #[test]
    fn test_build_package_spec_with_lock() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());
        lock.set_locked_version(target, &sdk_x86, "curl", "7.88.1-r0.x86_64");

        // Should use locked version
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk_x86, "curl", "*"),
            "curl-7.88.1-r0.x86_64"
        );

        // No lock, config says latest
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk_x86, "wget", "*"),
            "wget"
        );

        // No lock, config specifies version
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk_x86, "wget", "1.21"),
            "wget-1.21"
        );

        // Different target should not have curl locked
        assert_eq!(
            build_package_spec_with_lock(&lock, "qemuarm64", &sdk_x86, "curl", "*"),
            "curl"
        );

        // Different host architecture should not have curl locked
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &sdk_aarch64, "curl", "*"),
            "curl"
        );
    }

    #[test]
    fn test_rpm_query_config_build_command() {
        // Test with root_path (for installroot sysroot queries)
        // These must explicitly UNSET the env vars to override entrypoint settings
        let config = RpmQueryConfig {
            rpm_etcconfigdir: None,
            rpm_configdir: None,
            root_path: Some("$AVOCADO_EXT_SYSROOTS/my-ext".to_string()),
        };

        let cmd = config.build_query_command(&["curl".to_string(), "wget".to_string()]);
        // Should use a subshell with unset to properly remove env vars
        assert!(cmd.contains("unset RPM_ETCCONFIGDIR RPM_CONFIGDIR"));
        assert!(cmd.contains("--root=\"$AVOCADO_EXT_SYSROOTS/my-ext\""));
        assert!(cmd.contains("curl wget"));

        // Test without root_path (for SDK native queries)
        let sdk_config = RpmQueryConfig {
            rpm_etcconfigdir: Some("$AVOCADO_SDK_PREFIX".to_string()),
            rpm_configdir: Some("$AVOCADO_SDK_PREFIX/usr/lib/rpm".to_string()),
            root_path: None,
        };

        let sdk_cmd = sdk_config.build_query_command(&["pkg1".to_string(), "pkg2".to_string()]);
        assert!(sdk_cmd.contains("RPM_ETCCONFIGDIR=\"$AVOCADO_SDK_PREFIX\""));
        assert!(sdk_cmd.contains("RPM_CONFIGDIR=\"$AVOCADO_SDK_PREFIX/usr/lib/rpm\""));
        assert!(!sdk_cmd.contains("--root"));
        assert!(sdk_cmd.contains("pkg1 pkg2"));
    }

    #[test]
    fn test_update_sysroot_versions() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        let mut versions = HashMap::new();
        versions.insert("pkg1".to_string(), "1.0.0-r0.x86_64".to_string());
        versions.insert("pkg2".to_string(), "2.0.0-r0.x86_64".to_string());

        lock.update_sysroot_versions(target, &sdk_x86, versions);

        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "pkg1"),
            Some(&"1.0.0-r0.x86_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "pkg2"),
            Some(&"2.0.0-r0.x86_64".to_string())
        );
    }

    #[test]
    fn test_multiple_targets_and_host_archs() {
        let mut lock = LockFile::new();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());

        // Set versions for two different targets on same host arch
        lock.set_locked_version("qemux86-64", &sdk_x86, "curl", "7.88.1-r0");
        lock.set_locked_version("qemuarm64", &sdk_x86, "curl", "7.88.1-r0");

        // Set version for same target but different host arch
        lock.set_locked_version("qemux86-64", &sdk_aarch64, "curl", "7.88.1-r0.4");

        // Each target+arch combo should have its own version
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sdk_x86, "curl"),
            Some(&"7.88.1-r0".to_string())
        );
        assert_eq!(
            lock.get_locked_version("qemuarm64", &sdk_x86, "curl"),
            Some(&"7.88.1-r0".to_string())
        );
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sdk_aarch64, "curl"),
            Some(&"7.88.1-r0.4".to_string())
        );
    }

    #[test]
    fn test_is_empty() {
        let lock = LockFile::new();
        assert!(lock.is_empty());

        let mut lock = LockFile::new();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        lock.set_locked_version("qemux86-64", &sdk_x86, "curl", "7.88.1-r0.x86_64");
        assert!(!lock.is_empty());
    }

    #[test]
    fn test_lock_file_path() {
        let path = LockFile::get_path(std::path::Path::new("/home/user/project"));
        assert_eq!(
            path,
            std::path::PathBuf::from("/home/user/project/avocado.lock")
        );
        let legacy = LockFile::legacy_path(std::path::Path::new("/home/user/project"));
        assert_eq!(
            legacy,
            std::path::PathBuf::from("/home/user/project/.avocado/lock.json")
        );
    }

    #[test]
    fn test_legacy_lock_is_migrated_to_top_level() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path();

        // Seed a legacy `.avocado/lock.json` and ensure the new path is absent.
        let legacy = LockFile::legacy_path(src_dir);
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let mut seed = LockFile::new();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        seed.set_locked_version("qemux86-64", &sdk_x86, "curl", "7.88.1-r0.x86_64");
        fs::write(&legacy, serde_json::to_string_pretty(&seed).unwrap()).unwrap();

        // `load()` reads the legacy pins but does NOT write/relocate on its own.
        let mut loaded = LockFile::load(src_dir).unwrap();
        assert_eq!(
            loaded
                .get_locked_version("qemux86-64", &sdk_x86, "curl")
                .map(String::as_str),
            Some("7.88.1-r0.x86_64")
        );
        assert!(!LockFile::get_path(src_dir).exists());
        assert!(legacy.exists());

        // Migration happens on the next save (the gated write path): avocado.lock
        // is written and the legacy file is dropped, pins preserved.
        loaded.save(src_dir).unwrap();
        assert!(LockFile::get_path(src_dir).exists());
        assert!(!legacy.exists());

        // Re-loading reads the new path and is stable.
        let reloaded = LockFile::load(src_dir).unwrap();
        assert_eq!(
            reloaded
                .get_locked_version("qemux86-64", &sdk_x86, "curl")
                .map(String::as_str),
            Some("7.88.1-r0.x86_64")
        );
    }

    #[test]
    fn test_multiple_sysroots_same_target() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        // Set versions for different sysroots under the same target
        lock.set_locked_version(target, &sdk_x86, "toolchain", "1.0.0-r0.x86_64");
        lock.set_locked_version(
            target,
            &SysrootType::Rootfs,
            "base-files",
            "3.0.0-r0.core2_64",
        );
        lock.set_locked_version(
            target,
            &SysrootType::Extension("my-app".to_string()),
            "libfoo",
            "2.0.0-r0.core2_64",
        );
        lock.set_locked_version(
            target,
            &SysrootType::Runtime("dev".to_string()),
            "runtime-base",
            "1.5.0-r0.core2_64",
        );
        lock.set_locked_version(
            target,
            &SysrootType::TargetSysroot,
            "glibc",
            "2.37-r0.core2_64",
        );

        // Verify each sysroot has its package
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "toolchain"),
            Some(&"1.0.0-r0.x86_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(target, &SysrootType::Rootfs, "base-files"),
            Some(&"3.0.0-r0.core2_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(
                target,
                &SysrootType::Extension("my-app".to_string()),
                "libfoo"
            ),
            Some(&"2.0.0-r0.core2_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(
                target,
                &SysrootType::Runtime("dev".to_string()),
                "runtime-base"
            ),
            Some(&"1.5.0-r0.core2_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(target, &SysrootType::TargetSysroot, "glibc"),
            Some(&"2.37-r0.core2_64".to_string())
        );

        // Verify cross-sysroot isolation
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "base-files"),
            None
        );
    }

    #[test]
    fn test_version_update_overwrites() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        lock.set_locked_version(target, &sdk_x86, "curl", "7.88.0-r0.x86_64");
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "curl"),
            Some(&"7.88.0-r0.x86_64".to_string())
        );

        // Update to new version
        lock.set_locked_version(target, &sdk_x86, "curl", "7.88.1-r0.x86_64");
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "curl"),
            Some(&"7.88.1-r0.x86_64".to_string())
        );
    }

    #[test]
    fn test_update_sysroot_versions_merges() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        // Add initial packages
        let mut versions1 = HashMap::new();
        versions1.insert("pkg1".to_string(), "1.0.0-r0.x86_64".to_string());
        lock.update_sysroot_versions(target, &sdk_x86, versions1);

        // Add more packages (should merge, not replace)
        let mut versions2 = HashMap::new();
        versions2.insert("pkg2".to_string(), "2.0.0-r0.x86_64".to_string());
        lock.update_sysroot_versions(target, &sdk_x86, versions2);

        // Both packages should exist
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "pkg1"),
            Some(&"1.0.0-r0.x86_64".to_string())
        );
        assert_eq!(
            lock.get_locked_version(target, &sdk_x86, "pkg2"),
            Some(&"2.0.0-r0.x86_64".to_string())
        );
    }

    #[test]
    fn test_get_sysroot_versions() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        lock.set_locked_version(target, &sdk_x86, "pkg1", "1.0.0-r0.x86_64");
        lock.set_locked_version(target, &sdk_x86, "pkg2", "2.0.0-r0.x86_64");

        let versions = lock.get_sysroot_versions(target, &sdk_x86);
        assert!(versions.is_some());
        let versions = versions.unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(
            versions.get("pkg1").map(|p| p.version.as_str()),
            Some("1.0.0-r0.x86_64")
        );
        assert_eq!(
            versions.get("pkg2").map(|p| p.version.as_str()),
            Some("2.0.0-r0.x86_64")
        );

        // Non-existent sysroot should return None
        assert!(lock
            .get_sysroot_versions(target, &SysrootType::Rootfs)
            .is_none());

        // Non-existent target should return None
        assert!(lock.get_sysroot_versions("nonexistent", &sdk_x86).is_none());
    }

    #[test]
    fn test_parse_rpm_query_output_edge_cases() {
        // Empty output
        let result = parse_rpm_query_output("");
        assert!(result.is_empty());

        // Whitespace only
        let result = parse_rpm_query_output("   \n  \n  ");
        assert!(result.is_empty());

        // Only "not installed" messages
        let result =
            parse_rpm_query_output("package-a is not installed\npackage-b is not installed");
        assert!(result.is_empty());

        // Mixed valid and invalid
        let output =
            "valid-pkg 1.0.0-r0.x86_64\nbad-pkg is not installed\nanother-pkg 2.0.0-r0.x86_64";
        let result = parse_rpm_query_output(output);
        assert_eq!(result.len(), 2);
        assert!(result.contains_key("valid-pkg"));
        assert!(result.contains_key("another-pkg"));
    }

    #[test]
    fn test_parse_rpm_query_output_filters_info_lines() {
        // Output mixed with container info messages
        let output = r#"[INFO] Using repo URL: 'http://192.168.1.10:8080'
[INFO] Using repo release: 'latest/apollo/edge'
curl 7.88.1-r0.core2_64
openssl 3.0.8-r0.core2_64
[ERROR] Some error message
[SUCCESS] Something succeeded
wget 1.21-r0.core2_64
[DEBUG] Debug info
[WARNING] Warning message
"#;

        let result = parse_rpm_query_output(output);
        assert_eq!(result.len(), 3);
        assert_eq!(result.get("curl"), Some(&"7.88.1-r0.core2_64".to_string()));
        assert_eq!(
            result.get("openssl"),
            Some(&"3.0.8-r0.core2_64".to_string())
        );
        assert_eq!(result.get("wget"), Some(&"1.21-r0.core2_64".to_string()));
        // These should NOT be in the result
        assert_eq!(result.get("[INFO]"), None);
        assert_eq!(result.get("[ERROR]"), None);
        assert_eq!(result.get("[SUCCESS]"), None);
        assert_eq!(result.get("[DEBUG]"), None);
        assert_eq!(result.get("[WARNING]"), None);
    }

    #[test]
    fn test_parse_rpm_query_output_preserves_full_version_for_sdk() {
        // SDK package versions should be preserved in full (including architecture suffix)
        // since SDK packages are already nested per host architecture in the lock file
        let output = r#"nativesdk-curl 7.88.1-r0.x86_64_avocadosdk
nativesdk-openssl 3.0.8-r0.x86_64_avocadosdk
avocado-sdk-toolchain 0.1.0-r0.x86_64_avocadosdk
"#;

        let result = parse_rpm_query_output(output);
        assert_eq!(result.len(), 3);
        assert_eq!(
            result.get("nativesdk-curl"),
            Some(&"7.88.1-r0.x86_64_avocadosdk".to_string())
        );
        assert_eq!(
            result.get("nativesdk-openssl"),
            Some(&"3.0.8-r0.x86_64_avocadosdk".to_string())
        );
        assert_eq!(
            result.get("avocado-sdk-toolchain"),
            Some(&"0.1.0-r0.x86_64_avocadosdk".to_string())
        );
    }

    #[test]
    fn test_rpm_query_config_without_configdir() {
        // For installroot queries, we must explicitly UNSET env vars to override entrypoint
        let config = RpmQueryConfig {
            rpm_etcconfigdir: None,
            rpm_configdir: None,
            root_path: Some("$AVOCADO_PREFIX/rootfs".to_string()),
        };

        let cmd = config.build_query_command(&["curl".to_string()]);
        // Should use a subshell with unset to properly remove env vars
        assert!(cmd.contains("unset RPM_ETCCONFIGDIR RPM_CONFIGDIR"));
        assert!(cmd.contains("--root=\"$AVOCADO_PREFIX/rootfs\""));
        // Command should start with subshell
        assert!(cmd.starts_with("(unset"));
    }

    #[test]
    fn test_sysroot_type_get_rpm_query_config() {
        // Test SDK config - no root_path because SDK uses native container with custom RPM_CONFIGDIR
        // The arch in SDK sysroot type doesn't affect the RPM query config
        let sdk_config = SysrootType::Sdk("x86_64".to_string()).get_rpm_query_config();
        assert_eq!(
            sdk_config.rpm_etcconfigdir,
            Some("$AVOCADO_SDK_PREFIX".to_string())
        );
        assert!(sdk_config.rpm_configdir.is_some());
        assert!(sdk_config.root_path.is_none()); // SDK doesn't use --root

        // Different arch should produce the same RPM query config
        let sdk_config_aarch64 = SysrootType::Sdk("aarch64".to_string()).get_rpm_query_config();
        assert_eq!(
            sdk_config.rpm_etcconfigdir,
            sdk_config_aarch64.rpm_etcconfigdir
        );
        assert_eq!(sdk_config.rpm_configdir, sdk_config_aarch64.rpm_configdir);

        // Test Rootfs config - installroots don't need RPM_ETCCONFIGDIR, just --root
        let rootfs_config = SysrootType::Rootfs.get_rpm_query_config();
        assert!(rootfs_config.rpm_etcconfigdir.is_none());
        assert!(rootfs_config.rpm_configdir.is_none());
        assert_eq!(
            rootfs_config.root_path,
            Some("$AVOCADO_PREFIX/rootfs".to_string())
        );

        // Test Extension config - extensions don't need RPM_CONFIGDIR
        let ext_config = SysrootType::Extension("my-ext".to_string()).get_rpm_query_config();
        assert!(ext_config.rpm_etcconfigdir.is_none());
        assert!(ext_config.rpm_configdir.is_none());
        assert_eq!(
            ext_config.root_path,
            Some("$AVOCADO_EXT_SYSROOTS/my-ext".to_string())
        );

        // Test Runtime config - same as rootfs, no custom config needed
        let runtime_config = SysrootType::Runtime("dev".to_string()).get_rpm_query_config();
        assert!(runtime_config.rpm_etcconfigdir.is_none());
        assert!(runtime_config.rpm_configdir.is_none());
        assert_eq!(
            runtime_config.root_path,
            Some("$AVOCADO_PREFIX/runtimes/dev".to_string())
        );

        // Test TargetSysroot config - same as rootfs, no custom config needed
        let target_config = SysrootType::TargetSysroot.get_rpm_query_config();
        assert!(target_config.rpm_etcconfigdir.is_none());
        assert!(target_config.rpm_configdir.is_none());
        assert_eq!(
            target_config.root_path,
            Some("$AVOCADO_PREFIX/sdk/target-sysroot".to_string())
        );
    }

    #[test]
    fn test_lock_file_json_format() {
        let mut lock = LockFile::new();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());
        lock.set_locked_version("qemux86-64", &sdk_x86, "curl", "7.88.1-r0.x86_64");
        lock.set_locked_version(
            "qemux86-64",
            &SysrootType::Extension("app".to_string()),
            "libfoo",
            "1.0.0-r0.core2_64",
        );
        lock.set_locked_version("qemuarm64", &sdk_aarch64, "curl", "7.88.1-r0.aarch64");

        let json = serde_json::to_string_pretty(&lock).unwrap();

        // Verify JSON structure - SDK is nested under arch, extensions use ExtensionLock
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["version"], LOCKFILE_VERSION);
        // SDK packages nested under sdk -> {arch} -> {package}
        assert!(parsed["targets"]["qemux86-64"]["sdk"]["x86_64"]["curl"].is_string());
        // Extensions nested under extensions -> {name} -> packages -> {package}
        assert!(
            parsed["targets"]["qemux86-64"]["extensions"]["app"]["packages"]["libfoo"].is_string()
        );
        assert!(parsed["targets"]["qemuarm64"]["sdk"]["aarch64"]["curl"].is_string());
    }

    #[test]
    fn test_lock_file_persistence_multiple_targets() {
        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());

        // Create lock file with multiple targets and sysroots
        let mut lock = LockFile::new();
        lock.set_locked_version("qemux86-64", &sdk_x86, "toolchain", "1.0.0-r0.x86_64");
        lock.set_locked_version(
            "qemux86-64",
            &SysrootType::Rootfs,
            "base",
            "1.0.0-r0.core2_64",
        );
        lock.set_locked_version("qemuarm64", &sdk_aarch64, "toolchain", "1.0.0-r0.aarch64");
        lock.set_locked_version(
            "qemuarm64",
            &SysrootType::Extension("app".to_string()),
            "libapp",
            "2.0.0-r0.cortexa57",
        );

        lock.save(src_dir).unwrap();

        // Load and verify
        let loaded = LockFile::load(src_dir).unwrap();

        assert_eq!(
            loaded.get_locked_version("qemux86-64", &sdk_x86, "toolchain"),
            Some(&"1.0.0-r0.x86_64".to_string())
        );
        assert_eq!(
            loaded.get_locked_version("qemux86-64", &SysrootType::Rootfs, "base"),
            Some(&"1.0.0-r0.core2_64".to_string())
        );
        assert_eq!(
            loaded.get_locked_version("qemuarm64", &sdk_aarch64, "toolchain"),
            Some(&"1.0.0-r0.aarch64".to_string())
        );
        assert_eq!(
            loaded.get_locked_version(
                "qemuarm64",
                &SysrootType::Extension("app".to_string()),
                "libapp"
            ),
            Some(&"2.0.0-r0.cortexa57".to_string())
        );
    }

    /// A lock entry pins what the feed resolved last time. An exact pin in
    /// avocado.yaml that the entry does not match is the user changing their
    /// mind, and the lock must follow the yaml, not block it. Anything looser
    /// than an exact pin (`*`, a glob) keeps today's rule: the lock wins.
    #[test]
    fn an_exact_yaml_pin_wins_over_a_lock_entry_that_does_not_match_it() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        lock.set_locked_version(target, &sdk_x86, "curl", "7.88.1-r0.x86_64");
        let spec =
            |config: &str| build_package_spec_with_lock(&lock, target, &sdk_x86, "curl", config);

        // The pin matches the lock at any of its three boundaries.
        assert_eq!(spec("7.88.1"), "curl-7.88.1-r0.x86_64");
        assert_eq!(spec("7.88.1-r0"), "curl-7.88.1-r0.x86_64");
        assert_eq!(spec("7.88.1-r0.x86_64"), "curl-7.88.1-r0.x86_64");

        // A different exact pin wins over the lock.
        assert_eq!(spec("7.80.0"), "curl-7.80.0");

        // Not an exact pin: the lock wins.
        assert_eq!(spec("*"), "curl-7.88.1-r0.x86_64");
        assert_eq!(spec("7.88.*"), "curl-7.88.1-r0.x86_64");
    }

    /// `1.2.3` is a prefix of `1.2.30-r0.x86_64` but not the same version.
    #[test]
    fn a_yaml_pin_that_is_only_a_prefix_of_the_lock_entry_does_not_match_it() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let rootfs = SysrootType::Rootfs;
        lock.set_locked_version(target, &rootfs, "curl", "1.2.30-r0.x86_64");
        assert_eq!(
            build_package_spec_with_lock(&lock, target, &rootfs, "curl", "1.2.3"),
            "curl-1.2.3"
        );

        assert!(config_pin_matches_locked("1.2.30", "1.2.30-r0.x86_64"));
        assert!(!config_pin_matches_locked("1.2.3", "1.2.30-r0.x86_64"));
        assert!(!config_pin_matches_locked("1.2", "1.2.30-r0.x86_64"));
        assert!(!config_pin_matches_locked("1.2.30-r", "1.2.30-r0.x86_64"));
        assert!(!config_pin_matches_locked(
            "1.2.30-r0.x86",
            "1.2.30-r0.x86_64"
        ));
        // A lock entry without an arch still matches on version or version-release.
        assert!(config_pin_matches_locked("2.6.1", "2.6.1-r0"));
        assert!(config_pin_matches_locked("2.6.1-r0", "2.6.1-r0"));
        assert!(!config_pin_matches_locked("2.6", "2.6.1-r0"));
        // A dotted release with no architecture: the all-digit tail is
        // release, not arch, so the shorter pin is a different release.
        assert!(!config_pin_matches_locked("7.88.1-r0", "7.88.1-r0.4"));
        assert!(config_pin_matches_locked("7.88.1-r0.4", "7.88.1-r0.4"));
        assert!(config_pin_matches_locked("7.88.1", "7.88.1-r0.4"));
        assert!(config_pin_matches_locked(
            "7.88.1-r0.4",
            "7.88.1-r0.4.x86_64"
        ));
        assert!(!config_pin_matches_locked(
            "7.88.1-r0",
            "7.88.1-r0.4.x86_64"
        ));
        assert!(config_pin_matches_locked("1.0", "1.0-r0.noarch"));
    }

    // --- ext-install fast-path skip gate (B-9 / ENG-2792) ---

    /// The fast path must refuse the "up to date" skip when an exact yaml pin
    /// no longer matches the locked version, so the normal path re-locks.
    #[test]
    fn an_exact_pin_that_mismatches_the_lock_fails_the_fast_path_gate() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        lock.set_locked_version(target, &ext, "alsa-conf", "1.2.15.3-r0.0.x86_64");

        let resolved_ext: serde_yaml::Value =
            serde_yaml::from_str("packages:\n  alsa-conf: \"1.2.15.3-r0.1\"\n").unwrap();

        assert!(!lock.extension_exact_pins_match_lock(target, &ext, Some(&resolved_ext)));
    }

    /// An exact pin that still matches the lock lets the fast path skip.
    #[test]
    fn an_exact_pin_that_matches_the_lock_passes_the_fast_path_gate() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        lock.set_locked_version(target, &ext, "alsa-conf", "1.2.15.3-r0.0.x86_64");

        // The lock stores VERSION-RELEASE.ARCH; the bare VERSION-RELEASE pin matches.
        let resolved_ext: serde_yaml::Value =
            serde_yaml::from_str("packages:\n  alsa-conf: \"1.2.15.3-r0.0\"\n").unwrap();

        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&resolved_ext)));
    }

    /// A `*` (follow the feed) pin never gates the skip, even when the lock
    /// holds another version. Only exact pins gate, as on the normal path.
    #[test]
    fn a_non_exact_pin_never_fails_the_fast_path_gate() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        lock.set_locked_version(target, &ext, "alsa-conf", "1.2.15.3-r0.0.x86_64");

        let resolved_ext: serde_yaml::Value =
            serde_yaml::from_str("packages:\n  alsa-conf: \"*\"\n").unwrap();

        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&resolved_ext)));
    }

    /// An exact pin recorded under the runtime scope gates against that scope.
    #[test]
    fn a_runtime_scoped_mismatch_fails_the_fast_path_gate() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let rt_ext = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "ext-b".to_string(),
        };
        lock.set_locked_version(target, &rt_ext, "alsa-conf", "1.2.15.3-r0.0.x86_64");

        let resolved_ext: serde_yaml::Value =
            serde_yaml::from_str("packages:\n  alsa-conf: \"1.2.15.3-r0.1\"\n").unwrap();

        assert!(!lock.extension_exact_pins_match_lock(target, &rt_ext, Some(&resolved_ext)));
    }

    /// The gate judges only the scope the install re-locks, never a sibling
    /// scope. With a stale legacy entry and a correct runtime entry for the
    /// same extension, a runtime-scoped install must see its own (matching)
    /// entry and skip, and a legacy-scoped install must not be fooled by the
    /// runtime entry. An any-scope read (legacy-first) would get both wrong.
    #[test]
    fn the_gate_reads_only_the_install_scope_not_a_sibling_scope() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let legacy = SysrootType::Extension("ext-b".to_string());
        let runtime = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "ext-b".to_string(),
        };
        // Stale legacy entry, correct runtime entry.
        lock.set_locked_version(target, &legacy, "alsa-conf", "1.2.15.3-r0.0.x86_64");
        lock.set_locked_version(target, &runtime, "alsa-conf", "1.2.15.3-r0.1.x86_64");

        let resolved_ext: serde_yaml::Value =
            serde_yaml::from_str("packages:\n  alsa-conf: \"1.2.15.3-r0.1\"\n").unwrap();

        // Runtime-scoped install: its own entry matches, so the skip is allowed.
        assert!(lock.extension_exact_pins_match_lock(target, &runtime, Some(&resolved_ext)));
        // Legacy-scoped install: its own entry is stale, so the skip is refused.
        assert!(!lock.extension_exact_pins_match_lock(target, &legacy, Some(&resolved_ext)));
    }

    /// The caller resolves `target-<name>`/`kernel-<spec>` overrides before the
    /// gate compares, so a base pin overridden for the target is judged by the
    /// override value the installer actually locks -- a correctly locked
    /// override passes, and an override-only pin that drifted is still caught.
    #[test]
    fn override_resolved_pins_are_what_the_gate_compares() {
        use crate::utils::config::Config;
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        let config =
            Config::load_from_yaml_str("supported_targets:\n  - qemux86-64\nextensions: {}\n")
                .unwrap();

        // Base pins 1.0; the target override bumps it to 2.0, which is what the
        // installer locks. The unresolved base pin would have mismatched 2.0.
        let raw_overridden: serde_yaml::Value = serde_yaml::from_str(
            "packages:\n  demo-pkg: \"1.0\"\ntarget-qemux86-64:\n  packages:\n    demo-pkg: \"2.0\"\n",
        )
        .unwrap();
        let resolved =
            config.resolve_overrides_in_value(raw_overridden, target, None, "extensions.ext-b");
        let mut lock = LockFile::new();
        lock.set_locked_version(target, &ext, "demo-pkg", "2.0-r0.x86_64");
        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&resolved)));

        // A pin that exists only in the override: the base has none, so an
        // unresolved read would never check it. Resolved, its drift is caught.
        let raw_override_only: serde_yaml::Value = serde_yaml::from_str(
            "packages: {}\ntarget-qemux86-64:\n  packages:\n    demo-pkg: \"2.0\"\n",
        )
        .unwrap();
        let resolved_only =
            config.resolve_overrides_in_value(raw_override_only, target, None, "extensions.ext-b");
        let mut drifted = LockFile::new();
        drifted.set_locked_version(target, &ext, "demo-pkg", "1.9-r0.x86_64");
        assert!(!drifted.extension_exact_pins_match_lock(target, &ext, Some(&resolved_only)));
    }

    /// A compile dependency and a string `extensions:` dependency are not repo
    /// pins -- the installer skips them before reading any `version`, and never
    /// writes a lock entry for them. The gate must skip them too, even when
    /// override merging left a stray `version:` alongside, or it would demand a
    /// lock entry that never exists and reinstall on every run.
    #[test]
    fn compile_and_extension_dependencies_never_gate_the_skip() {
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        // No lock entries exist for either dependency.
        let lock = LockFile::new();

        // A compile dependency carrying a stray exact `version`.
        let compile_dep: serde_yaml::Value = serde_yaml::from_str(
            "packages:\n  tool:\n    compile: build\n    install: run.sh\n    version: \"1.0\"\n",
        )
        .unwrap();
        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&compile_dep)));

        // An extension dependency carrying a stray exact `version`.
        let ext_dep: serde_yaml::Value = serde_yaml::from_str(
            "packages:\n  dep:\n    extensions: other-ext\n    version: \"1.0\"\n",
        )
        .unwrap();
        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&ext_dep)));
    }

    /// A templated package name is recorded in the lock under the unresolved
    /// form the installer queries, so a resolved lookup would never match. The
    /// gate skips such names rather than forcing a reinstall on every run when a
    /// sibling package makes `has_pins` true.
    #[test]
    fn a_templated_name_never_gates_the_skip() {
        let target = "qemux86-64";
        let ext = SysrootType::Extension("ext-b".to_string());
        // No lock entry under any form of the templated name.
        let lock = LockFile::new();
        let templated: serde_yaml::Value = serde_yaml::from_str(
            "packages:\n  kernel-module-host1x-{{ avocado.kernel.version }}: \"1.0-r0\"\n",
        )
        .unwrap();
        assert!(lock.extension_exact_pins_match_lock(target, &ext, Some(&templated)));
    }

    /// With no lock entry the yaml decides, as before.
    #[test]
    fn without_a_lock_entry_the_yaml_version_or_bare_name_is_used() {
        let lock = LockFile::new();
        let rootfs = SysrootType::Rootfs;
        assert_eq!(
            build_package_spec_with_lock(&lock, "qemux86-64", &rootfs, "curl", "7.80.0"),
            "curl-7.80.0"
        );
        assert_eq!(
            build_package_spec_with_lock(&lock, "qemux86-64", &rootfs, "curl", "*"),
            "curl"
        );
    }

    /// `avocado unlock -e <ext>` has to forget the extension wherever the
    /// target recorded it. The runtime-scoped entry is the one an install
    /// reads back, so leaving it behind keeps the stale pin alive.
    #[test]
    fn clearing_an_extension_also_drops_its_runtime_scoped_entries() {
        let mut lock = LockFile::new();
        let target = "icam-540";
        let global = SysrootType::Extension("acme-nfs".to_string());
        let scoped = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "acme-nfs".to_string(),
        };
        let other = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "acme-tools".to_string(),
        };
        lock.set_locked_version(target, &global, "nfs-utils", "2.6.1-r0.x86_64");
        lock.set_locked_version(target, &scoped, "nfs-utils", "2.6.1-r0.x86_64");
        lock.set_locked_version(target, &other, "jq", "1.7-r0.x86_64");

        lock.clear_extension(target, "acme-nfs");

        let target_locks = lock.targets.get(target).unwrap();
        assert!(!target_locks.extensions.contains_key("acme-nfs"));
        let dev = target_locks.runtimes.get("dev").unwrap();
        assert!(!dev.extensions.contains_key("acme-nfs"));
        assert_eq!(
            lock.get_locked_version(target, &other, "jq"),
            Some(&"1.7-r0.x86_64".to_string())
        );
    }

    #[test]
    fn test_default_impl() {
        let lock: LockFile = Default::default();
        assert_eq!(lock.version, LOCKFILE_VERSION);
        assert!(lock.targets.is_empty());
    }

    #[test]
    fn test_save_merges_with_existing_disk_state() {
        // Concurrent writers race scenario: task A and task B both load the
        // same disk state, modify their own copies (A updates ext-a, B
        // updates ext-b), and call save in some order. Without merge, the
        // second saver clobbers the first. With merge, both updates land.
        let temp_dir = tempfile::tempdir().unwrap();

        // Disk state (a previous save by some earlier task).
        let mut initial = LockFile::new();
        let target = "icam-540";
        let mut a_packages = HashMap::new();
        a_packages.insert("pkg-a".to_string(), "1.0".to_string());
        initial.update_sysroot_versions(
            target,
            &SysrootType::RuntimeExtension {
                runtime: "dev".to_string(),
                extension: "ext-a".to_string(),
            },
            a_packages,
        );
        initial.save(temp_dir.path()).unwrap();

        // Task A loads, modifies its own ext-a entry (no-op for this test;
        // imagine it added another package).
        let mut task_a = LockFile::load(temp_dir.path()).unwrap();

        // Task B loads the same state independently.
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();
        let mut b_packages = HashMap::new();
        b_packages.insert("pkg-b".to_string(), "2.0".to_string());
        task_b.update_sysroot_versions(
            target,
            &SysrootType::RuntimeExtension {
                runtime: "dev".to_string(),
                extension: "ext-b".to_string(),
            },
            b_packages,
        );

        // Task B saves first (its in-memory state has ext-a + ext-b).
        task_b.save(temp_dir.path()).unwrap();

        // Task A saves second (its in-memory state has ONLY ext-a — it
        // wasn't aware of ext-b). Without merge, this would clobber B's
        // ext-b. With merge, it preserves both.
        task_a.save(temp_dir.path()).unwrap();

        // Final disk state must contain BOTH ext-a and ext-b.
        let final_state = LockFile::load(temp_dir.path()).unwrap();
        let dev = final_state
            .targets
            .get(target)
            .unwrap()
            .runtimes
            .get("dev")
            .unwrap();
        assert!(
            dev.extensions.contains_key("ext-a"),
            "ext-a (from disk) must survive task A's save"
        );
        assert!(
            dev.extensions.contains_key("ext-b"),
            "ext-b (from task B) must survive task A's later save (merge race-fix)"
        );
        assert_eq!(
            dev.extensions
                .get("ext-b")
                .unwrap()
                .packages
                .get("pkg-b")
                .map(|p| p.version.as_str()),
            Some("2.0")
        );
    }

    #[test]
    fn test_save_is_pretty_and_deterministic() {
        use std::fs;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path();
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());

        // Create a lock file with packages in non-alphabetical order
        let mut lock1 = LockFile::new();
        lock1.set_locked_version("qemux86-64", &sdk_x86, "zebra", "1.0.0-r0");
        lock1.set_locked_version("qemux86-64", &sdk_x86, "alpha", "2.0.0-r0");
        lock1.set_locked_version("qemux86-64", &SysrootType::Rootfs, "beta", "3.0.0-r0");
        lock1.set_locked_version("qemuarm64", &sdk_aarch64, "gamma", "4.0.0-r0");

        lock1.save(src_dir).unwrap();
        let content1 = fs::read_to_string(LockFile::get_path(src_dir)).unwrap();

        // Create another lock file with same data but added in different order
        let mut lock2 = LockFile::new();
        lock2.set_locked_version("qemuarm64", &sdk_aarch64, "gamma", "4.0.0-r0");
        lock2.set_locked_version("qemux86-64", &SysrootType::Rootfs, "beta", "3.0.0-r0");
        lock2.set_locked_version("qemux86-64", &sdk_x86, "alpha", "2.0.0-r0");
        lock2.set_locked_version("qemux86-64", &sdk_x86, "zebra", "1.0.0-r0");

        // Remove the first lock file and save the second
        fs::remove_file(LockFile::get_path(src_dir)).unwrap();
        lock2.save(src_dir).unwrap();
        let content2 = fs::read_to_string(LockFile::get_path(src_dir)).unwrap();

        assert_eq!(
            content1, content2,
            "save() should produce identical output regardless of insertion order"
        );

        // Pretty-printed output spans multiple lines with indentation so PR
        // diffs stay readable.
        assert!(
            content1.contains("\n  "),
            "lock file should be pretty-printed with indentation, got:\n{content1}"
        );
        assert!(
            content1.lines().count() > 5,
            "lock file should span multiple lines, got:\n{content1}"
        );

        // Verify keys are sorted (targets should be alphabetically ordered)
        assert!(
            content1.find("qemuarm64").unwrap() < content1.find("qemux86-64").unwrap(),
            "Target keys should be alphabetically sorted"
        );

        // Verify package keys are sorted within sdk -> x86_64 nested object
        let sdk_start = content1.find("\"sdk\"").unwrap();
        let x86_start = content1[sdk_start..].find("\"x86_64\"").unwrap() + sdk_start;
        let alpha_pos = content1[x86_start..].find("\"alpha\"").unwrap() + x86_start;
        let zebra_pos = content1[x86_start..].find("\"zebra\"").unwrap() + x86_start;
        assert!(
            alpha_pos < zebra_pos,
            "Package keys should be alphabetically sorted"
        );
    }

    #[test]
    fn test_migrate_v1_to_v3() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path();

        // Create a v1 lock file manually (with old flat key format)
        // v1 had: "sdk", "rootfs", "extensions/name", "runtimes/name" as flat keys
        let v1_content = r#"{"targets":{"jetson-orin-nano-devkit":{"extensions/my-app":{"libfoo":"1.0.0-r0"},"rootfs":{"avocado-pkg-rootfs":"0.1.0-r0.0.avocado_jetson_orin_nano_devkit"},"runtimes/dev":{"runtime-base":"2.0.0-r0"},"sdk":{"avocado-sdk-bootstrap":"0.1.0-r0.0","avocado-sdk-toolchain":"0.1.0-r0.4"}}},"version":1}
"#;

        let lock_path = LockFile::get_path(src_dir);
        std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
        std::fs::write(&lock_path, v1_content).unwrap();

        // Load the lock file - should trigger migration
        let lock = LockFile::load(src_dir).unwrap();

        // Version should be updated to the current version
        assert_eq!(lock.version, LOCKFILE_VERSION);

        // Old "sdk" entries should be removed (we can't determine their host arch)
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());
        let sdk_aarch64 = SysrootType::Sdk("aarch64".to_string());
        assert_eq!(
            lock.get_locked_version("jetson-orin-nano-devkit", &sdk_x86, "avocado-sdk-toolchain"),
            None
        );
        assert_eq!(
            lock.get_locked_version(
                "jetson-orin-nano-devkit",
                &sdk_aarch64,
                "avocado-sdk-toolchain"
            ),
            None
        );

        // Rootfs entries should be preserved (they're not arch-dependent)
        assert_eq!(
            lock.get_locked_version(
                "jetson-orin-nano-devkit",
                &SysrootType::Rootfs,
                "avocado-pkg-rootfs"
            ),
            Some(&"0.1.0-r0.0.avocado_jetson_orin_nano_devkit".to_string())
        );

        // Extensions should be migrated from "extensions/name" to ExtensionLock
        assert_eq!(
            lock.get_locked_version(
                "jetson-orin-nano-devkit",
                &SysrootType::Extension("my-app".to_string()),
                "libfoo"
            ),
            Some(&"1.0.0-r0".to_string())
        );
        // No source metadata for v1 extensions
        assert!(lock
            .get_extension_source("jetson-orin-nano-devkit", "my-app")
            .is_none());

        // Runtimes should be migrated from "runtimes/name" to nested structure
        assert_eq!(
            lock.get_locked_version(
                "jetson-orin-nano-devkit",
                &SysrootType::Runtime("dev".to_string()),
                "runtime-base"
            ),
            Some(&"2.0.0-r0".to_string())
        );
    }

    #[test]
    fn test_migrate_v2_to_v3() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path();

        // Create a v2 lock file with both extensions and fetched-extensions
        let v2_content = r#"{"targets":{"qemux86-64":{"extensions":{"my-app":{"curl":"8.0.0-r0","libfoo":"1.0.0-r0"}},"fetched-extensions":{"remote-ext":{"avocado-ext-remote":"1.0.0-1.el9.x86_64"}},"rootfs":{"base":"1.0.0-r0"},"sdk":{"x86_64":{"toolchain":"1.0.0-r0"}}}},"version":2}
"#;

        let lock_path = LockFile::get_path(src_dir);
        std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
        std::fs::write(&lock_path, v2_content).unwrap();

        // Load the lock file - should trigger v2 migration (to current version)
        let lock = LockFile::load(src_dir).unwrap();

        // Version should be updated to the current version
        assert_eq!(lock.version, LOCKFILE_VERSION);

        // SDK should be preserved
        assert_eq!(
            lock.get_locked_version(
                "qemux86-64",
                &SysrootType::Sdk("x86_64".to_string()),
                "toolchain"
            ),
            Some(&"1.0.0-r0".to_string())
        );

        // Rootfs preserved
        assert_eq!(
            lock.get_locked_version("qemux86-64", &SysrootType::Rootfs, "base"),
            Some(&"1.0.0-r0".to_string())
        );

        // Regular extensions should be migrated with packages
        assert_eq!(
            lock.get_locked_version(
                "qemux86-64",
                &SysrootType::Extension("my-app".to_string()),
                "curl"
            ),
            Some(&"8.0.0-r0".to_string())
        );
        assert_eq!(
            lock.get_locked_version(
                "qemux86-64",
                &SysrootType::Extension("my-app".to_string()),
                "libfoo"
            ),
            Some(&"1.0.0-r0".to_string())
        );

        // Fetched extension should have source metadata
        let source = lock
            .get_extension_source("qemux86-64", "remote-ext")
            .expect("should have source metadata");
        assert_eq!(source.source_type, "package");
        assert_eq!(source.package.as_deref(), Some("avocado-ext-remote"));
        assert_eq!(source.version.as_deref(), Some("1.0.0-1.el9.x86_64"));
    }

    #[test]
    fn test_extension_source_get_set() {
        let mut lock = LockFile::new();
        let target = "qemux86-64";
        let ext_name = "remote-ext";

        // Initially no source
        assert!(lock.get_extension_source(target, ext_name).is_none());

        // Set source
        lock.set_extension_source(
            target,
            ext_name,
            ExtensionSourceLock {
                source_type: "package".to_string(),
                package: Some("avocado-ext-remote".to_string()),
                version: Some("1.0.0-1.el9.x86_64".to_string()),
                implied: false,
            },
        );

        let source = lock.get_extension_source(target, ext_name).unwrap();
        assert_eq!(source.source_type, "package");
        assert_eq!(source.package.as_deref(), Some("avocado-ext-remote"));
        assert_eq!(source.version.as_deref(), Some("1.0.0-1.el9.x86_64"));

        // Clear source (preserves packages)
        lock.set_locked_version(
            target,
            &SysrootType::Extension(ext_name.to_string()),
            "some-pkg",
            "1.0.0",
        );
        lock.clear_extension_source(target, ext_name);
        assert!(lock.get_extension_source(target, ext_name).is_none());
        // Package should still be there
        assert_eq!(
            lock.get_locked_version(
                target,
                &SysrootType::Extension(ext_name.to_string()),
                "some-pkg"
            ),
            Some(&"1.0.0".to_string())
        );

        // clear_extension removes everything (source + packages)
        lock.set_extension_source(
            target,
            ext_name,
            ExtensionSourceLock {
                source_type: "package".to_string(),
                package: None,
                version: None,
                implied: false,
            },
        );
        lock.clear_extension(target, ext_name);
        assert!(lock.get_extension_source(target, ext_name).is_none());
        assert!(lock
            .get_locked_version(
                target,
                &SysrootType::Extension(ext_name.to_string()),
                "some-pkg"
            )
            .is_none());
    }

    #[test]
    fn test_get_locked_package_names_empty() {
        let lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());
        let names = lock.get_locked_package_names("qemux86-64", &sysroot);
        assert!(names.is_empty());
    }

    #[test]
    fn test_get_locked_package_names_returns_keys() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());
        let mut versions = HashMap::new();
        versions.insert("curl".to_string(), "8.0.0-r0".to_string());
        versions.insert("iperf3".to_string(), "3.14-r0".to_string());
        lock.update_sysroot_versions("qemux86-64", &sysroot, versions);

        let names = lock.get_locked_package_names("qemux86-64", &sysroot);
        assert_eq!(names.len(), 2);
        assert!(names.contains("curl"));
        assert!(names.contains("iperf3"));
    }

    #[test]
    fn test_get_locked_package_names_different_sysroot_isolated() {
        let mut lock = LockFile::new();
        let ext_a = SysrootType::Extension("ext-a".to_string());
        let ext_b = SysrootType::Extension("ext-b".to_string());

        let mut versions_a = HashMap::new();
        versions_a.insert("curl".to_string(), "8.0.0".to_string());
        lock.update_sysroot_versions("qemux86-64", &ext_a, versions_a);

        let mut versions_b = HashMap::new();
        versions_b.insert("nginx".to_string(), "1.0.0".to_string());
        lock.update_sysroot_versions("qemux86-64", &ext_b, versions_b);

        let names_a = lock.get_locked_package_names("qemux86-64", &ext_a);
        assert_eq!(names_a.len(), 1);
        assert!(names_a.contains("curl"));
        assert!(!names_a.contains("nginx"));
    }

    #[test]
    fn test_remove_packages_from_sysroot_selective() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());
        let mut versions = HashMap::new();
        versions.insert("curl".to_string(), "8.0.0-r0".to_string());
        versions.insert("iperf3".to_string(), "3.14-r0".to_string());
        versions.insert("wget".to_string(), "1.21-r0".to_string());
        lock.update_sysroot_versions("qemux86-64", &sysroot, versions);

        // Remove only iperf3 -- curl and wget should remain with their versions
        lock.remove_packages_from_sysroot("qemux86-64", &sysroot, &["iperf3".to_string()]);

        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "curl"),
            Some(&"8.0.0-r0".to_string())
        );
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "iperf3"),
            None
        );
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "wget"),
            Some(&"1.21-r0".to_string())
        );
    }

    #[test]
    fn test_remove_packages_from_sysroot_nonexistent_target() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());

        // Should not panic when target doesn't exist
        lock.remove_packages_from_sysroot("nonexistent", &sysroot, &["curl".to_string()]);
    }

    #[test]
    fn test_remove_packages_from_runtime_sysroot() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Runtime("dev".to_string());
        let mut versions = HashMap::new();
        versions.insert("avocado-runtime".to_string(), "0.1.0".to_string());
        versions.insert("kernel-tools".to_string(), "6.1.0".to_string());
        lock.update_sysroot_versions("qemux86-64", &sysroot, versions);

        lock.remove_packages_from_sysroot("qemux86-64", &sysroot, &["kernel-tools".to_string()]);

        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "avocado-runtime"),
            Some(&"0.1.0".to_string())
        );
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "kernel-tools"),
            None
        );
    }

    #[test]
    fn test_removal_detection_scenario() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());

        // Simulate initial install: curl + iperf3
        let mut initial_versions = HashMap::new();
        initial_versions.insert("curl".to_string(), "8.0.0-r0".to_string());
        initial_versions.insert("iperf3".to_string(), "3.14-r0".to_string());
        lock.update_sysroot_versions("qemux86-64", &sysroot, initial_versions);

        // Simulate user removing iperf3 from config
        let current_config_packages: std::collections::HashSet<String> =
            ["curl".to_string()].into_iter().collect();
        let locked_names = lock.get_locked_package_names("qemux86-64", &sysroot);

        let removed: Vec<String> = locked_names
            .difference(&current_config_packages)
            .cloned()
            .collect();

        assert_eq!(removed, vec!["iperf3".to_string()]);

        // Remove stale entries preserving curl's version pin
        lock.remove_packages_from_sysroot("qemux86-64", &sysroot, &removed);

        // curl version is preserved
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "curl"),
            Some(&"8.0.0-r0".to_string())
        );
        // iperf3 is gone
        assert_eq!(
            lock.get_locked_version("qemux86-64", &sysroot, "iperf3"),
            None
        );
    }

    #[test]
    fn test_no_removal_when_packages_only_added() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());

        // Initial: just curl
        let mut initial = HashMap::new();
        initial.insert("curl".to_string(), "8.0.0-r0".to_string());
        lock.update_sysroot_versions("qemux86-64", &sysroot, initial);

        // Config now has curl + iperf3 (addition only)
        let config_packages: std::collections::HashSet<String> =
            ["curl".to_string(), "iperf3".to_string()]
                .into_iter()
                .collect();
        let locked_names = lock.get_locked_package_names("qemux86-64", &sysroot);

        let removed: Vec<String> = locked_names.difference(&config_packages).cloned().collect();

        assert!(removed.is_empty());
    }

    #[test]
    fn test_no_removal_when_lock_is_empty() {
        let lock = LockFile::new();
        let sysroot = SysrootType::Extension("app".to_string());

        let config_packages: std::collections::HashSet<String> =
            ["curl".to_string()].into_iter().collect();
        let locked_names = lock.get_locked_package_names("qemux86-64", &sysroot);

        let removed: Vec<String> = locked_names.difference(&config_packages).cloned().collect();

        assert!(removed.is_empty());
    }

    // --- v5 schema additions: kernel sysroot + boot record ---

    #[test]
    fn test_record_runtime_extension_membership_persists_empty_entry() {
        let mut lock = LockFile::new();
        lock.record_runtime_extension_membership("icam-540", "dev", "config-only-ext");

        // Membership entry exists in memory.
        let target = lock.targets.get("icam-540").unwrap();
        let dev = target.runtimes.get("dev").unwrap();
        assert!(dev.extensions.contains_key("config-only-ext"));
        assert!(dev.extensions.get("config-only-ext").unwrap().is_empty());

        // Round-trip through serialization preserves the empty entry —
        // the runtime_extensions_are_empty predicate keeps single-empty
        // maps, so membership info doesn't get lost on save/load.
        let temp_dir = tempfile::tempdir().unwrap();
        lock.save(temp_dir.path()).unwrap();
        let reloaded = LockFile::load(temp_dir.path()).unwrap();
        let reloaded_target = reloaded.targets.get("icam-540").unwrap();
        let reloaded_dev = reloaded_target.runtimes.get("dev").unwrap();
        assert!(reloaded_dev.extensions.contains_key("config-only-ext"));
        assert!(reloaded_dev
            .extensions
            .get("config-only-ext")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn test_record_runtime_extension_membership_idempotent_preserves_packages() {
        let mut lock = LockFile::new();
        // First populate the entry with real packages.
        let mut versions = HashMap::new();
        versions.insert("nfs-utils".to_string(), "2.6.1-r0".to_string());
        lock.update_sysroot_versions(
            "icam-540",
            &SysrootType::RuntimeExtension {
                runtime: "dev".to_string(),
                extension: "acme-nfs".to_string(),
            },
            versions,
        );

        // Record membership again — should be a no-op, not clobber packages.
        lock.record_runtime_extension_membership("icam-540", "dev", "acme-nfs");

        let dev = lock
            .targets
            .get("icam-540")
            .unwrap()
            .runtimes
            .get("dev")
            .unwrap();
        let ext = dev.extensions.get("acme-nfs").unwrap();
        assert_eq!(
            ext.packages.get("nfs-utils").map(|p| p.version.as_str()),
            Some("2.6.1-r0")
        );
    }

    #[test]
    fn test_runtime_extension_sysroot_keys_paths_and_lockfile_path() {
        let s = SysrootType::RuntimeExtension {
            runtime: "prod".to_string(),
            extension: "acme-nfs".to_string(),
        };
        assert_eq!(s.lock_key(), "runtimes/prod/extensions/acme-nfs");
        let cfg = s.get_rpm_query_config();
        assert_eq!(
            cfg.root_path.as_deref(),
            Some("$AVOCADO_PREFIX/runtimes/prod/extensions/acme-nfs")
        );

        // Round-trip lockfile state lives under runtimes.<r>.extensions.<ext>,
        // not the global targets.<t>.extensions namespace.
        let mut lock = LockFile::new();
        let mut versions = HashMap::new();
        versions.insert("nfs-utils".to_string(), "2.6.1-r0".to_string());
        lock.update_sysroot_versions("icam-540", &s, versions);

        let target = lock.targets.get("icam-540").unwrap();
        // Global extensions map untouched.
        assert!(target.extensions.is_empty());
        // Runtime-scoped storage populated.
        let prod = target.runtimes.get("prod").unwrap();
        let ext = prod.extensions.get("acme-nfs").unwrap();
        assert_eq!(
            ext.packages.get("nfs-utils").map(|p| p.version.as_str()),
            Some("2.6.1-r0")
        );

        // Read back through the accessor.
        assert_eq!(
            lock.get_locked_version("icam-540", &s, "nfs-utils"),
            Some(&"2.6.1-r0".to_string())
        );
    }

    #[test]
    fn test_kernel_sysroot_lock_key_and_path() {
        let s = SysrootType::Kernel("6.6.123-yocto-standard".to_string());
        assert_eq!(s.lock_key(), "kernels/6.6.123-yocto-standard");
        let cfg = s.get_rpm_query_config();
        assert_eq!(
            cfg.root_path.as_deref(),
            Some("$AVOCADO_PREFIX/kernel/6.6.123-yocto-standard")
        );
    }

    #[test]
    fn test_kernel_sysroot_packages_round_trip() {
        let mut lock = LockFile::new();
        let s = SysrootType::Kernel("6.6.123-yocto-standard".to_string());
        let mut versions = HashMap::new();
        versions.insert("kernel-image".to_string(), "6.6.123-r0".to_string());
        versions.insert("kernel-image-image".to_string(), "6.6.123-r0".to_string());
        lock.update_sysroot_versions("icam-540", &s, versions);

        // Read back
        let versions = lock.get_sysroot_versions("icam-540", &s).unwrap();
        assert_eq!(
            versions.get("kernel-image").map(|p| p.version.as_str()),
            Some("6.6.123-r0")
        );
        assert_eq!(
            lock.get_locked_version("icam-540", &s, "kernel-image"),
            Some(&"6.6.123-r0".to_string())
        );
        // Distinct from rootfs / extensions / runtimes — content-addressed bucket
        let target = lock.targets.get("icam-540").unwrap();
        assert_eq!(target.kernels.len(), 1);
        assert!(target.rootfs.is_empty());
    }

    #[test]
    fn test_boot_record_round_trip_through_save_load() {
        let temp_dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::new();
        let target_locks = lock.targets.entry("icam-540".to_string()).or_default();
        target_locks.boot.kernel_version = Some("6.6.123-yocto-standard".to_string());
        target_locks.boot.active_runtime = Some("prod".to_string());
        lock.save(temp_dir.path()).unwrap();

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        let boot = &loaded.targets.get("icam-540").unwrap().boot;
        assert_eq!(
            boot.kernel_version.as_deref(),
            Some("6.6.123-yocto-standard")
        );
        assert_eq!(boot.active_runtime.as_deref(), Some("prod"));
        assert_eq!(loaded.version, LOCKFILE_VERSION);
    }

    // --- validate_kernel_consistency (Phase 4) ---

    #[test]
    fn test_validate_kernel_consistency_passes_when_unset() {
        let lock = LockFile::new();
        // Empty target: nothing to validate.
        assert!(lock.validate_kernel_consistency("icam-540").is_ok());
    }

    #[test]
    fn test_validate_kernel_consistency_passes_when_rootfs_initramfs_match_and_kernel_populated() {
        let mut lock = LockFile::new();
        lock.set_kernel_version("icam-540", &SysrootType::Rootfs, "6.6.123-yocto-standard");
        lock.set_kernel_version(
            "icam-540",
            &SysrootType::Initramfs,
            "6.6.123-yocto-standard",
        );
        // Populate the kernel sysroot entry so validation sees it as staged.
        let mut versions = HashMap::new();
        versions.insert(
            "kernel-image-6.6.123-yocto-standard".to_string(),
            "6.6.123-r0".to_string(),
        );
        lock.update_sysroot_versions(
            "icam-540",
            &SysrootType::Kernel("6.6.123-yocto-standard".to_string()),
            versions,
        );
        assert!(lock.validate_kernel_consistency("icam-540").is_ok());
    }

    #[test]
    fn test_validate_kernel_consistency_rejects_rootfs_initramfs_drift() {
        let mut lock = LockFile::new();
        lock.set_kernel_version("icam-540", &SysrootType::Rootfs, "6.6.123-yocto-standard");
        lock.set_kernel_version(
            "icam-540",
            &SysrootType::Initramfs,
            "5.15.185-l4t-r36.5-1033.33",
        );
        let err = lock
            .validate_kernel_consistency("icam-540")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("drift")
                && err.contains("6.6.123-yocto-standard")
                && err.contains("5.15.185-l4t-r36.5-1033.33"),
            "got: {err}"
        );
    }

    #[test]
    fn test_validate_kernel_consistency_rejects_unpopulated_kernel_sysroot() {
        let mut lock = LockFile::new();
        lock.set_kernel_version("icam-540", &SysrootType::Rootfs, "6.6.123-yocto-standard");
        // No update_sysroot_versions on Kernel sysroot — entry absent.
        let err = lock
            .validate_kernel_consistency("icam-540")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not populated") && err.contains("6.6.123-yocto-standard"),
            "got: {err}"
        );
    }

    #[test]
    fn test_boot_record_set_and_get() {
        let mut lock = LockFile::new();
        // No target yet — accessor returns empty.
        let empty = lock.get_boot_record("icam-540");
        assert!(empty.is_empty());

        lock.set_boot_record("icam-540", "6.6.123-yocto-standard", "prod");
        let recorded = lock.get_boot_record("icam-540");
        assert_eq!(
            recorded.kernel_version.as_deref(),
            Some("6.6.123-yocto-standard")
        );
        assert_eq!(recorded.active_runtime.as_deref(), Some("prod"));

        // Overwrite path.
        lock.set_boot_record("icam-540", "5.15.185-l4t", "dev-l4t");
        let recorded = lock.get_boot_record("icam-540");
        assert_eq!(recorded.kernel_version.as_deref(), Some("5.15.185-l4t"));
        assert_eq!(recorded.active_runtime.as_deref(), Some("dev-l4t"));
    }

    /// The writer pins under the scope it installs into and the readers
    /// resolve a runtime of their own; both must land on the same pin, so the
    /// lookup walks scopes the way the package lookup does.
    #[test]
    fn kernel_pin_any_scope_walks_legacy_then_runtimes() {
        let mut lock = LockFile::new();
        assert!(lock.get_kernel_version_any_scope("t", "foo").is_none());
        let rt = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "foo".to_string(),
        };
        lock.set_kernel_version("t", &rt, "6.6.6");
        assert_eq!(
            lock.get_kernel_version_any_scope("t", "foo")
                .map(String::as_str),
            Some("6.6.6")
        );
        // The legacy global scope wins when both are present, as for packages.
        lock.set_kernel_version("t", &SysrootType::Extension("foo".to_string()), "6.6.5");
        assert_eq!(
            lock.get_kernel_version_any_scope("t", "foo")
                .map(String::as_str),
            Some("6.6.5")
        );
        // Another extension's pin is not this extension's.
        assert!(lock.get_kernel_version_any_scope("t", "bar").is_none());
    }

    /// A kernel pin change wipes the sysroot; the package pins must go with it
    /// while the kernel pin and everything else stays.
    #[test]
    fn clear_sysroot_packages_drops_pins_but_not_the_kernel() {
        let mut lock = LockFile::new();
        let rt = SysrootType::RuntimeExtension {
            runtime: "dev".to_string(),
            extension: "foo".to_string(),
        };
        lock.update_sysroot_versions(
            "t",
            &rt,
            HashMap::from([("pkg".to_string(), "1.0-r0".to_string())]),
        );
        lock.set_kernel_version("t", &rt, "6.6.6");
        lock.update_sysroot_versions(
            "t",
            &SysrootType::Rootfs,
            HashMap::from([("base".to_string(), "2.0-r0".to_string())]),
        );

        lock.clear_sysroot_packages("t", &rt);

        assert!(lock.get_locked_version("t", &rt, "pkg").is_none());
        assert_eq!(
            lock.get_kernel_version("t", &rt).map(String::as_str),
            Some("6.6.6")
        );
        assert!(lock
            .get_locked_version("t", &SysrootType::Rootfs, "base")
            .is_some());
    }

    #[test]
    fn test_remove_kernel_version_clears_only_named_sysroot() {
        let mut lock = LockFile::new();
        lock.set_kernel_version("icam-540", &SysrootType::Rootfs, "6.6.123-yocto-standard");
        lock.set_kernel_version(
            "icam-540",
            &SysrootType::Initramfs,
            "6.6.123-yocto-standard",
        );

        lock.remove_kernel_version("icam-540", &SysrootType::Rootfs);

        assert!(lock
            .get_kernel_version("icam-540", &SysrootType::Rootfs)
            .is_none());
        // Sibling entries untouched.
        assert_eq!(
            lock.get_kernel_version("icam-540", &SysrootType::Initramfs)
                .map(String::as_str),
            Some("6.6.123-yocto-standard")
        );
    }

    #[test]
    fn test_remove_kernel_version_noop_when_target_missing() {
        let mut lock = LockFile::new();
        // Should not panic when target has no entry.
        lock.remove_kernel_version("icam-540", &SysrootType::Rootfs);
    }

    #[test]
    fn test_v5_to_v6_migration_wraps_runtimes_with_packages_field() {
        // v5 stored runtimes as `name → packages` flat map; v6 wraps them as
        // `name → { packages, extensions }`. Migration must reshape on load.
        let v5_json = r#"{
            "version": 5,
            "targets": {
                "icam-540": {
                    "rootfs": { "avocado-pkg-rootfs": "1.0.0-r0" },
                    "runtimes": {
                        "dev": { "avocado-runtime": "2.0.0-r0", "vim": "9.0-r0" },
                        "prod": { "avocado-runtime": "2.0.0-r0" }
                    }
                }
            }
        }"#;
        let temp_dir = tempfile::tempdir().unwrap();
        fs::write(LockFile::get_path(temp_dir.path()), v5_json).unwrap();

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(loaded.version, LOCKFILE_VERSION);
        let target = loaded.targets.get("icam-540").unwrap();
        assert_eq!(
            target
                .rootfs
                .get("avocado-pkg-rootfs")
                .map(|p| p.version.as_str()),
            Some("1.0.0-r0")
        );
        let dev = target.runtimes.get("dev").unwrap();
        assert_eq!(dev.packages.len(), 2);
        assert_eq!(
            dev.packages
                .get("avocado-runtime")
                .map(|p| p.version.as_str()),
            Some("2.0.0-r0")
        );
        assert_eq!(
            dev.packages.get("vim").map(|p| p.version.as_str()),
            Some("9.0-r0")
        );
        assert!(dev.extensions.is_empty());
        let prod = target.runtimes.get("prod").unwrap();
        assert_eq!(prod.packages.len(), 1);
        assert!(prod.extensions.is_empty());
    }

    #[test]
    fn test_v4_lockfile_loads_as_v5_with_empty_kernels_and_boot() {
        // v4 lockfile (current production format pre-v5): version=4 + kernel-versions,
        // no `kernels` or `boot` fields.
        let v4_json = r#"{
            "version": 4,
            "targets": {
                "icam-540": {
                    "rootfs": { "avocado-pkg-rootfs": "1.0.0-r0" },
                    "kernel-versions": { "rootfs": "6.6.123-yocto-standard" }
                }
            }
        }"#;
        let temp_dir = tempfile::tempdir().unwrap();
        fs::write(LockFile::get_path(temp_dir.path()), v4_json).unwrap();

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(loaded.version, LOCKFILE_VERSION); // bumped to v5
        let target = loaded.targets.get("icam-540").unwrap();
        // Existing v4 state preserved.
        assert_eq!(
            target
                .rootfs
                .get("avocado-pkg-rootfs")
                .map(|p| p.version.as_str()),
            Some("1.0.0-r0")
        );
        assert_eq!(
            target.kernel_versions.get("rootfs").map(String::as_str),
            Some("6.6.123-yocto-standard")
        );
        // New v5 fields default to empty.
        assert!(target.kernels.is_empty());
        assert!(target.boot.is_empty());
    }

    #[test]
    fn test_migrate_v6_to_v7_additive() {
        use tempfile::TempDir;

        // A v6 lockfile parses directly as v7 (repo-snapshot is #[serde(default)]),
        // with only the version bumped and no snapshot pin recorded.
        let v6_json = r#"{"version":6,"distro_release":"2026","targets":{"qemux86-64":{"rootfs":{"avocado-pkg-rootfs":"1.0.0-r0"},"runtimes":{"dev":{"packages":{"base":"2.0.0-r0"}}}}}}
"#;
        let temp_dir = TempDir::new().unwrap();
        fs::write(LockFile::get_path(temp_dir.path()), v6_json).unwrap();

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        // Version bumped to v7.
        assert_eq!(loaded.version, LOCKFILE_VERSION);
        // Existing v6 state preserved.
        assert_eq!(
            loaded.get_locked_version("qemux86-64", &SysrootType::Rootfs, "avocado-pkg-rootfs"),
            Some(&"1.0.0-r0".to_string())
        );
        // New v7 field defaults to None — behaves as "track head".
        assert!(loaded.get_repo_snapshot("qemux86-64").is_none());
    }

    #[test]
    fn test_repo_snapshot_round_trip() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut lock = LockFile::new();
        lock.set_repo_snapshot(
            "qemux86-64",
            RepoSnapshot {
                release: "2026".to_string(),
                channel: "edge".to_string(),
                snapshot: "20260531T120000Z-qemux86-64".to_string(),
                repo_url: Some("https://repo.example.com".to_string()),
                created: Some("2026-05-31T12:00:00Z".to_string()),
                org: None,
            },
        );
        lock.save(temp_dir.path()).unwrap();

        // Persisted under the kebab-case key and reloads intact.
        let raw = fs::read_to_string(LockFile::get_path(temp_dir.path())).unwrap();
        assert!(raw.contains("\"repo-snapshot\""));

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        let snap = loaded.get_repo_snapshot("qemux86-64").unwrap();
        assert_eq!(snap.release, "2026");
        assert_eq!(snap.channel, "edge");
        assert_eq!(snap.snapshot, "20260531T120000Z-qemux86-64");
    }

    #[test]
    fn test_clear_all_clears_repo_snapshot() {
        let mut lock = LockFile::new();
        lock.set_repo_snapshot(
            "qemux86-64",
            RepoSnapshot {
                release: "2026".to_string(),
                channel: "edge".to_string(),
                snapshot: "SNAP".to_string(),
                repo_url: None,
                created: None,
                org: None,
            },
        );
        assert!(lock.get_repo_snapshot("qemux86-64").is_some());
        // Unlock semantics: clearing a target drops the snapshot pin too.
        lock.clear_all("qemux86-64");
        assert!(lock.get_repo_snapshot("qemux86-64").is_none());
    }

    #[test]
    fn test_merge_adopts_disk_snapshot_when_self_unset() {
        use tempfile::TempDir;

        // Disk has a pin; an in-memory writer that didn't touch the pin must
        // not drop it on save() (merge adopts disk's value).
        let temp_dir = TempDir::new().unwrap();
        let mut on_disk = LockFile::new();
        on_disk.set_repo_snapshot(
            "qemux86-64",
            RepoSnapshot {
                release: "2026".to_string(),
                channel: "edge".to_string(),
                snapshot: "DISK".to_string(),
                repo_url: None,
                created: None,
                org: None,
            },
        );
        on_disk.save(temp_dir.path()).unwrap();

        // A fresh writer recording an unrelated package, no snapshot in hand.
        let mut writer = LockFile::new();
        writer.set_locked_version("qemux86-64", &SysrootType::Rootfs, "curl", "8.0.0-r0");
        writer.save(temp_dir.path()).unwrap();

        let loaded = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            loaded
                .get_repo_snapshot("qemux86-64")
                .map(|s| s.snapshot.as_str()),
            Some("DISK")
        );
        assert_eq!(
            loaded.get_locked_version("qemux86-64", &SysrootType::Rootfs, "curl"),
            Some(&"8.0.0-r0".to_string())
        );
    }

    /// Versions as a `HashMap<String, String>`, the shape installs record.
    fn versions(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn runtime_ext(runtime: &str, extension: &str) -> SysrootType {
        SysrootType::RuntimeExtension {
            runtime: runtime.to_string(),
            extension: extension.to_string(),
        }
    }

    /// Two parallel ext installs load the same lock, each updates its own
    /// extension, both save. The second save must not put the first one's
    /// extension back to the version it held at load time (ENG-2769).
    #[test]
    fn stale_snapshot_save_keeps_sibling_extension_update() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = SysrootType::Extension("ext-a".to_string());
        let ext_b = SysrootType::Extension("ext-b".to_string());

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_a.save(temp_dir.path()).unwrap();
        task_b.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "2.0")]));
        task_b.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string()),
            "task B's save reverted ext-a to its stale snapshot"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"2.0".to_string())
        );
    }

    /// Same race on the runtime-scoped path, which is where a runtime install
    /// records its extensions.
    #[test]
    fn stale_snapshot_save_keeps_sibling_runtime_extension_update() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_a.save(temp_dir.path()).unwrap();
        task_b.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "2.0")]));
        task_b.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string()),
            "task B's save reverted dev/ext-a to its stale snapshot"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"2.0".to_string())
        );
    }

    /// The membership save at the start of an ext install writes the whole
    /// snapshot too. It must not revert a sibling that finished meanwhile.
    #[test]
    fn membership_save_keeps_sibling_extension_update() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_a.save(temp_dir.path()).unwrap();
        task_b.record_runtime_extension_membership(target, "dev", "ext-b");
        task_b.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string()),
            "the membership save reverted dev/ext-a to its stale snapshot"
        );
        let dev = &on_disk.targets[target].runtimes["dev"];
        assert!(dev.extensions.contains_key("ext-b"));
    }

    /// The real ext install flow saves twice from one instance: membership
    /// first, then the installed versions. A sibling that saved between the
    /// two must survive the second save as well.
    #[test]
    fn second_save_of_one_instance_keeps_sibling_update() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.record_runtime_extension_membership(target, "dev", "ext-a");
        task_a.save(temp_dir.path()).unwrap();
        task_b.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "2.0")]));
        task_b.save(temp_dir.path()).unwrap();
        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_a.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string())
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"2.0".to_string()),
            "task A's second save reverted dev/ext-b to its stale snapshot"
        );
    }

    /// A save refreshes the state that the next save compares with. Without
    /// that, the second save of task A sees its own earlier write as a
    /// change and puts task B's newer value back to it.
    #[test]
    fn resave_does_not_revert_a_newer_value_from_another_task() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_a.save(temp_dir.path()).unwrap();

        let mut task_b = LockFile::load(temp_dir.path()).unwrap();
        task_b.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "3.0")]));
        task_b.save(temp_dir.path()).unwrap();

        task_a.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        task_a.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"3.0".to_string()),
            "task A's second save reverted task B's newer value"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"1.0".to_string())
        );
    }

    /// An instance that saves a value, sets it back to the value at load and
    /// saves again must write the value it holds now.
    #[test]
    fn resave_writes_a_value_set_back_to_the_value_at_load() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task = LockFile::load(temp_dir.path()).unwrap();
        task.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task.save(temp_dir.path()).unwrap();
        task.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        task.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"1.0".to_string())
        );
    }

    /// `save_replacing` refreshes the compare state too: a later `save()`
    /// from the same instance keeps a sibling value written in between.
    #[test]
    fn save_after_save_replacing_keeps_sibling_update() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut task_a = LockFile::new();
        task_a.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        task_a.save_replacing(temp_dir.path()).unwrap();

        let mut task_b = LockFile::load(temp_dir.path()).unwrap();
        task_b.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        task_b.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        task_b.save(temp_dir.path()).unwrap();

        task_a.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string())
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"1.0".to_string())
        );
    }

    /// A lock that was never loaded has nothing to compare with: every entry
    /// it holds wins, and entries only on disk stay.
    #[test]
    fn unloaded_lock_wins_for_its_entries_and_keeps_disk_only_entries() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = SysrootType::Extension("ext-a".to_string());
        let ext_b = SysrootType::Extension("ext-b".to_string());

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "1.0")]));
        initial.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut writer = LockFile::new();
        writer.update_sysroot_versions(target, &ext_a, versions(&[("pkg-a", "2.0")]));
        writer.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"2.0".to_string())
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"1.0".to_string())
        );
    }

    /// Runtime package maps follow the same rule: two runtime installs from
    /// the same snapshot both keep their update.
    #[test]
    fn stale_snapshot_save_keeps_sibling_runtime_packages() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let dev = SysrootType::Runtime("dev".to_string());
        let prod = SysrootType::Runtime("prod".to_string());

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &dev, versions(&[("base", "1.0")]));
        initial.update_sysroot_versions(target, &prod, versions(&[("base", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_dev = LockFile::load(temp_dir.path()).unwrap();
        let mut task_prod = LockFile::load(temp_dir.path()).unwrap();

        task_dev.update_sysroot_versions(target, &dev, versions(&[("base", "2.0")]));
        task_dev.save(temp_dir.path()).unwrap();
        task_prod.update_sysroot_versions(target, &prod, versions(&[("base", "2.0")]));
        task_prod.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &dev, "base"),
            Some(&"2.0".to_string())
        );
        assert_eq!(
            on_disk.get_locked_version(target, &prod, "base"),
            Some(&"2.0".to_string())
        );
    }

    fn feed(name: &str) -> LockedFeed {
        LockedFeed {
            name: name.to_string(),
            position: 0,
            url: format!("https://example.com/{name}"),
            digest: None,
            stages: None,
        }
    }

    fn snapshot(id: &str) -> RepoSnapshot {
        RepoSnapshot {
            release: "2026".to_string(),
            channel: "edge".to_string(),
            snapshot: id.to_string(),
            repo_url: None,
            created: None,
            org: None,
        }
    }

    /// `feeds` and `repo-snapshot` on a loaded lock: a stale save keeps the
    /// newer disk value, and a change of this instance (an empty feed set)
    /// wins.
    #[test]
    fn feeds_and_repo_snapshot_follow_the_three_way_rule() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";

        let mut initial = LockFile::new();
        initial.set_feeds(target, vec![feed("old")]);
        initial.set_repo_snapshot(target, snapshot("OLD"));
        initial.save(temp_dir.path()).unwrap();

        let mut stale = LockFile::load(temp_dir.path()).unwrap();
        let mut newer = LockFile::load(temp_dir.path()).unwrap();
        newer.set_feeds(target, vec![feed("new")]);
        newer.set_repo_snapshot(target, snapshot("NEW"));
        newer.save(temp_dir.path()).unwrap();

        stale.set_locked_version(target, &SysrootType::Rootfs, "curl", "8.0.0-r0");
        stale.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(on_disk.get_feeds(target), &[feed("new")]);
        assert_eq!(
            on_disk
                .get_repo_snapshot(target)
                .map(|s| s.snapshot.as_str()),
            Some("NEW")
        );

        let mut clearing = LockFile::load(temp_dir.path()).unwrap();
        clearing.set_feeds(target, Vec::new());
        clearing.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert!(on_disk.has_feed_record(target));
        assert!(on_disk.get_feeds(target).is_empty());
    }

    fn org_pin(id: &str) -> RepoSnapshot {
        RepoSnapshot {
            release: "2026".to_string(),
            channel: "main".to_string(),
            snapshot: id.to_string(),
            repo_url: Some("https://repos.example/private".to_string()),
            created: Some("2026-12-15T12:00:00Z".to_string()),
            org: Some("0190a0b1-0000-7000-8000-00000000c0de".to_string()),
        }
    }

    /// The `version` key as written to the file, not as held in memory.
    fn on_disk_version(dir: &Path) -> serde_json::Value {
        let raw = fs::read_to_string(LockFile::get_path(dir)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["version"].clone()
    }

    #[test]
    fn a_feed_pin_round_trips_beside_the_distro_pin() {
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::new();
        lock.set_repo_snapshot("t", snapshot("DISTRO"));
        lock.set_feed_snapshot("t", "acme", org_pin("42"));
        lock.set_feed_snapshot("t", "vendor", org_pin("7"));
        lock.save(dir.path()).unwrap();

        let raw = fs::read_to_string(LockFile::get_path(dir.path())).unwrap();
        assert!(raw.contains("\"feed-snapshots\""), "{raw}");
        assert!(raw.contains("\"repo-snapshot\""), "{raw}");

        let loaded = LockFile::load(dir.path()).unwrap();
        assert_eq!(loaded.get_feed_snapshot("t", "acme"), Some(&org_pin("42")));
        assert_eq!(loaded.get_feed_snapshot("t", "vendor"), Some(&org_pin("7")));
        assert_eq!(loaded.get_feed_snapshot("t", "other"), None);
        assert_eq!(loaded.get_feed_snapshot("u", "acme"), None);
        assert_eq!(loaded.get_repo_snapshot("t"), Some(&snapshot("DISTRO")));
    }

    /// A CLI that predates the map reads a lock with no pin unchanged, and one
    /// that meets a pin refuses it with its own version error instead of
    /// reading past the pin and tracking the feed head.
    #[test]
    fn a_pinned_lock_is_written_as_version_9_and_an_unpinned_one_as_8() {
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::new();
        lock.set_repo_snapshot("t", snapshot("DISTRO"));
        lock.set_feeds("t", vec![feed("acme")]);
        lock.set_locked_version("t", &SysrootType::Rootfs, "curl", "8.0.0-r0");
        lock.save(dir.path()).unwrap();
        assert_eq!(on_disk_version(dir.path()), 8);

        let mut pinned = LockFile::load(dir.path()).unwrap();
        pinned.set_feed_snapshot("t", "acme", org_pin("42"));
        pinned.save(dir.path()).unwrap();
        assert_eq!(on_disk_version(dir.path()), 9);

        // The pin leaves, and so does the reason for the newer version.
        let mut cleared = LockFile::load(dir.path()).unwrap();
        cleared.clear_all("t");
        cleared.save_replacing(dir.path()).unwrap();
        assert_eq!(on_disk_version(dir.path()), 8);
    }

    #[test]
    fn a_v8_lockfile_loads_as_the_current_version() {
        let dir = tempfile::tempdir().unwrap();
        let write = |v: u32| {
            fs::write(
                LockFile::get_path(dir.path()),
                format!(
                    r#"{{"version": {v}, "distro_release": "2026", "targets": {{"t": {{"rootfs": {{"pkg": "1.0-r0"}}}}}}}}"#
                ),
            )
            .unwrap();
        };
        write(8);
        assert_eq!(LockFile::load(dir.path()).unwrap().version, 9);
        write(9);
        assert_eq!(LockFile::load(dir.path()).unwrap().version, 9);
        write(10);
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("Lock file version 10 is newer than supported version 9"),
            "{err}"
        );
    }

    /// `testdata/v8-real.lock` was written by the released 1.2.0 CLI for a
    /// project with an `org:` feed.
    #[test]
    fn a_v8_lock_from_the_released_cli_loads_and_takes_its_first_feed_pin() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            LockFile::get_path(dir.path()),
            include_str!("testdata/v8-real.lock"),
        )
        .unwrap();
        let target = "qemux86-64";
        let mut lock = LockFile::load(dir.path()).expect("a v8 lockfile must load");
        assert_eq!(lock.get_feed_snapshot(target, "acme"), None);
        let urls: Vec<&str> = lock
            .get_feeds(target)
            .iter()
            .map(|f| f.url.as_str())
            .collect();
        assert_eq!(
            urls,
            [
                "https://repo.avocadolinux.org/2026/edge/snapshots/234",
                "connect://0190a0b1-0000-7000-8000-00000000c0de/2026/orgs/0190a0b1-0000-7000-8000-00000000c0de/main/target/qemux86-64",
            ]
        );

        lock.set_feed_snapshot(target, "acme", org_pin("42"));
        lock.save(dir.path()).unwrap();
        assert_eq!(on_disk_version(dir.path()), 9);

        let after = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            after.get_feed_snapshot(target, "acme"),
            Some(&org_pin("42"))
        );
        let distro = after
            .get_repo_snapshot(target)
            .expect("the distro pin survives");
        assert_eq!(
            (
                distro.release.as_str(),
                distro.channel.as_str(),
                distro.snapshot.as_str()
            ),
            ("2026", "edge", "234")
        );
        assert_eq!(
            after.get_feeds(target),
            lock.get_feeds(target),
            "the feeds record survives"
        );
    }

    /// What avocado-cli 1.2.0 does with a lock file, frozen: it supports
    /// version 8, refuses a higher one before reading anything else, and ignores
    /// keys it does not know.
    fn released_1_2_0_reads(content: &str) -> std::result::Result<u32, String> {
        #[derive(serde::Deserialize)]
        struct Frozen {
            version: u32,
            #[allow(dead_code)]
            targets: HashMap<String, serde_json::Value>,
        }
        let lock: Frozen = serde_json::from_str(content).map_err(|e| e.to_string())?;
        if lock.version > 8 {
            return Err(format!(
                "Lock file version {} is newer than supported version 8. Please upgrade avocado-cli.",
                lock.version
            ));
        }
        Ok(lock.version)
    }

    #[test]
    fn the_released_reader_refuses_a_pinned_lock_and_parses_an_unpinned_one() {
        let dir = tempfile::tempdir().unwrap();
        let read = || fs::read_to_string(LockFile::get_path(dir.path())).unwrap();

        let mut unpinned = LockFile::new();
        unpinned.set_repo_snapshot("t", snapshot("DISTRO"));
        unpinned.set_feeds("t", vec![feed("acme")]);
        unpinned.set_locked_version("t", &SysrootType::Rootfs, "curl", "8.0.0-r0");
        unpinned.save(dir.path()).unwrap();
        assert!(!read().contains("feed-snapshots"), "{}", read());
        assert_eq!(released_1_2_0_reads(&read()), Ok(8));

        let mut pinned = LockFile::load(dir.path()).unwrap();
        pinned.set_feed_snapshot("t", "acme", org_pin("42"));
        pinned.save(dir.path()).unwrap();
        assert_eq!(
            released_1_2_0_reads(&read()),
            Err(
                "Lock file version 9 is newer than supported version 8. Please upgrade avocado-cli."
                    .to_string()
            )
        );
    }

    #[test]
    fn a_save_keeps_another_writers_feed_pin() {
        let dir = tempfile::tempdir().unwrap();
        let target = "t";
        let mut initial = LockFile::new();
        initial.set_locked_version(target, &SysrootType::Rootfs, "curl", "8.0.0-r0");
        initial.save(dir.path()).unwrap();

        let mut stale = LockFile::load(dir.path()).unwrap();
        let mut newer = LockFile::load(dir.path()).unwrap();
        newer.set_feed_snapshot(target, "acme", org_pin("42"));
        newer.save(dir.path()).unwrap();

        stale.set_locked_version(target, &SysrootType::Rootfs, "zlib", "1.3-r0");
        stale.save(dir.path()).unwrap();

        let on_disk = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            on_disk.get_feed_snapshot(target, "acme"),
            Some(&org_pin("42"))
        );
        assert_eq!(
            on_disk
                .get_locked_version(target, &SysrootType::Rootfs, "zlib")
                .map(|v| v.as_str()),
            Some("1.3-r0")
        );

        // A writer that moved the pin wins over the disk value.
        let mut repin = LockFile::load(dir.path()).unwrap();
        repin.set_feed_snapshot(target, "acme", org_pin("43"));
        repin.save(dir.path()).unwrap();
        let on_disk = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            on_disk.get_feed_snapshot(target, "acme"),
            Some(&org_pin("43"))
        );
    }

    #[test]
    fn clearing_a_target_drops_its_feed_pins_and_unlock_can_reach_them() {
        let mut lock = LockFile::new();
        lock.set_feed_snapshot("t", "acme", org_pin("42"));
        lock.set_feed_snapshot("u", "acme", org_pin("9"));
        assert!(
            !lock.is_empty(),
            "a pin is an entry, so unlock must not stop"
        );

        lock.clear_all("t");
        assert_eq!(lock.get_feed_snapshot("t", "acme"), None);
        assert_eq!(lock.get_feed_snapshot("u", "acme"), Some(&org_pin("9")));

        lock.clear_all("u");
        assert!(lock.is_empty());
    }

    /// `ext fetch` prunes a stale source with `clear_extension_source`; the
    /// save must not read the source back from disk.
    #[test]
    fn cleared_extension_source_stays_cleared() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let source = ExtensionSourceLock {
            source_type: "package".to_string(),
            package: Some("ext-a".to_string()),
            version: Some("1.0".to_string()),
            implied: false,
        };

        let mut initial = LockFile::new();
        initial.set_extension_source(target, "ext-a", source);
        initial.save(temp_dir.path()).unwrap();

        let mut fetch = LockFile::load(temp_dir.path()).unwrap();
        fetch.clear_extension_source(target, "ext-a");
        fetch.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert!(on_disk.get_extension_source(target, "ext-a").is_none());
    }

    /// A writer with no release keeps the recorded one. A writer with a
    /// release it did not change keeps a newer release from disk.
    #[test]
    fn distro_release_keeps_disk_value_unless_changed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";

        let mut initial = LockFile::new();
        initial.distro_release = Some("2024".to_string());
        initial.save(temp_dir.path()).unwrap();

        let mut no_release = LockFile::load(temp_dir.path()).unwrap();
        no_release.distro_release = None;
        no_release.set_locked_version(target, &SysrootType::Rootfs, "curl", "8.0.0-r0");
        no_release.save(temp_dir.path()).unwrap();
        assert_eq!(
            LockFile::load(temp_dir.path())
                .unwrap()
                .distro_release
                .as_deref(),
            Some("2024")
        );

        let mut stale = LockFile::load(temp_dir.path()).unwrap();
        let mut newer = LockFile::load(temp_dir.path()).unwrap();
        newer.distro_release = Some("2026".to_string());
        newer.save(temp_dir.path()).unwrap();
        stale.set_locked_version(target, &SysrootType::Rootfs, "jq", "1.7-r0");
        stale.save(temp_dir.path()).unwrap();
        assert_eq!(
            LockFile::load(temp_dir.path())
                .unwrap()
                .distro_release
                .as_deref(),
            Some("2026")
        );
    }

    /// The base after a save is this instance's own content, not the merged
    /// result. A merged base would hold task B's newer value, so task A's
    /// older in-memory value would count as a change and win the next save.
    #[test]
    fn base_after_save_is_own_content_not_merged_result() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_x = runtime_ext("dev", "ext-x");
        let ext_y = runtime_ext("dev", "ext-y");
        let ext_z = runtime_ext("dev", "ext-z");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(target, &ext_x, versions(&[("pkg-x", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_b.update_sysroot_versions(target, &ext_x, versions(&[("pkg-x", "2.0")]));
        task_b.save(temp_dir.path()).unwrap();

        task_a.update_sysroot_versions(target, &ext_y, versions(&[("pkg-y", "1.0")]));
        task_a.save(temp_dir.path()).unwrap();
        task_a.update_sysroot_versions(target, &ext_z, versions(&[("pkg-z", "1.0")]));
        task_a.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_x, "pkg-x"),
            Some(&"2.0".to_string()),
            "task A's second save reverted task B's value"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_z, "pkg-z"),
            Some(&"1.0".to_string())
        );
    }

    /// A save resets the cleared flags. After the clear is on disk, a second
    /// save of the same instance follows the three-way rule for rootfs and
    /// keeps a sibling's rootfs change.
    #[test]
    fn second_save_after_clear_rootfs_keeps_sibling_rootfs_change() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";

        let mut initial = LockFile::new();
        initial.set_locked_version(target, &SysrootType::Rootfs, "old-kmod", "1.0");
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        task_a.clear_rootfs(target);
        task_a.save(temp_dir.path()).unwrap();
        assert_eq!(
            LockFile::load(temp_dir.path()).unwrap().get_locked_version(
                target,
                &SysrootType::Rootfs,
                "old-kmod"
            ),
            None
        );

        let mut sibling = LockFile::load(temp_dir.path()).unwrap();
        sibling.set_locked_version(target, &SysrootType::Rootfs, "curl", "8.0.0-r0");
        sibling.save(temp_dir.path()).unwrap();

        task_a.set_locked_version(target, &SysrootType::TargetSysroot, "gcc", "13.0");
        task_a.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &SysrootType::Rootfs, "curl"),
            Some(&"8.0.0-r0".to_string()),
            "the second save ignored the disk copy of rootfs again"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &SysrootType::Rootfs, "old-kmod"),
            None
        );
    }

    /// A target-sysroot cleaned on a kernel pin change stays clean on save: the
    /// old kernel's packages (kernel-devsrc-<old kver>) must not come back from
    /// the disk copy, even for a lock that was not loaded from it.
    #[test]
    fn cleared_target_sysroot_is_not_remerged_from_disk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "jetson-agx-thor";
        let ts = SysrootType::TargetSysroot;

        let mut initial = LockFile::new();
        initial.set_locked_version(
            target,
            &ts,
            "kernel-devsrc-6.18.52-yocto-standard",
            "6.18.52-r0",
        );
        initial.save(temp_dir.path()).unwrap();

        let mut task = LockFile::new();
        task.clear_target_sysroot(target);
        task.set_locked_version(target, &ts, "kernel-devsrc-6.8.12-l4t", "6.8.12-r0");
        task.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ts, "kernel-devsrc-6.18.52-yocto-standard"),
            None,
            "the old kernel's package came back from disk"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ts, "kernel-devsrc-6.8.12-l4t"),
            Some(&"6.8.12-r0".to_string())
        );
    }

    /// A package removed from one extension stays removed: the removing
    /// task's own save must not read it back from disk, and a sibling's later
    /// save must not restore it from a snapshot taken before the removal.
    #[test]
    fn removed_package_stays_removed_after_sibling_save() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut initial = LockFile::new();
        initial.update_sysroot_versions(
            target,
            &ext_a,
            versions(&[("pkg-a", "1.0"), ("pkg-old", "1.0")]),
        );
        initial.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "1.0")]));
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.remove_packages_from_sysroot(target, &ext_a, &["pkg-old".to_string()]);
        task_a.save(temp_dir.path()).unwrap();
        let after_a = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            after_a.get_locked_version(target, &ext_a, "pkg-old"),
            None,
            "the removing task's own save read the package back from disk"
        );

        task_b.update_sysroot_versions(target, &ext_b, versions(&[("pkg-b", "2.0")]));
        task_b.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-old"),
            None,
            "task B's save restored a package task A removed"
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_a, "pkg-a"),
            Some(&"1.0".to_string())
        );
        assert_eq!(
            on_disk.get_locked_version(target, &ext_b, "pkg-b"),
            Some(&"2.0".to_string())
        );
    }

    /// The kernel pin of a sibling sysroot follows the same rule as its
    /// packages.
    #[test]
    fn stale_snapshot_save_keeps_sibling_kernel_pin() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "qemux86-64";
        let ext_a = runtime_ext("dev", "ext-a");
        let ext_b = runtime_ext("dev", "ext-b");

        let mut initial = LockFile::new();
        initial.set_kernel_version(target, &ext_a, "6.6.1");
        initial.set_kernel_version(target, &ext_b, "6.6.1");
        initial.save(temp_dir.path()).unwrap();

        let mut task_a = LockFile::load(temp_dir.path()).unwrap();
        let mut task_b = LockFile::load(temp_dir.path()).unwrap();

        task_a.set_kernel_version(target, &ext_a, "6.6.2");
        task_a.save(temp_dir.path()).unwrap();
        task_b.set_kernel_version(target, &ext_b, "6.6.2");
        task_b.save(temp_dir.path()).unwrap();

        let on_disk = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            on_disk.get_kernel_version(target, &ext_a),
            Some(&"6.6.2".to_string())
        );
        assert_eq!(
            on_disk.get_kernel_version(target, &ext_b),
            Some(&"6.6.2".to_string())
        );
    }

    fn providers_of(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(name, provs)| {
                (
                    name.to_string(),
                    provs.iter().map(|p| p.to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn whatprovides_query_marks_each_name_and_uses_whatprovides() {
        let cfg = SysrootType::Sdk("x86_64".to_string()).get_rpm_query_config();
        let cmd = cfg.build_provides_query_command(&["foo".to_string(), "bar".to_string()]);
        assert_eq!(cmd.matches("--whatprovides").count(), 2, "{cmd}");
        assert!(cmd.contains("printf '%s\\n' '@@ foo'"), "{cmd}");
        assert!(cmd.contains("printf '%s\\n' '@@ bar'"), "{cmd}");
        assert!(cmd.contains("'foo' || true"), "{cmd}");
        assert!(cmd.contains("'bar' || true"), "{cmd}");
        assert!(
            cmd.contains("--qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\\n'"),
            "{cmd}"
        );
        assert!(!cmd.contains("--root"), "{cmd}");
    }

    #[test]
    fn whatprovides_installroot_query_sets_root() {
        let cfg = SysrootType::Rootfs.get_rpm_query_config();
        let cmd = cfg.build_provides_query_command(&["foo".to_string()]);
        assert!(
            cmd.contains("unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; "),
            "{cmd}"
        );
        assert!(
            cmd.contains("rpm -q --whatprovides --root=\"$AVOCADO_PREFIX/rootfs\""),
            "{cmd}"
        );
        assert!(cmd.ends_with(") || true"), "{cmd}");
    }

    #[test]
    fn whatprovides_query_single_quotes_names() {
        let cfg = SysrootType::Rootfs.get_rpm_query_config();
        let cmd = cfg.build_provides_query_command(&["a'b; touch /pwned".to_string()]);
        // The embedded quote is closed, escaped and reopened in both the
        // marker and the rpm argument, so the name never leaves the string.
        assert!(
            cmd.contains("printf '%s\\n' '@@ a'\\''b; touch /pwned'"),
            "{cmd}"
        );
        assert!(cmd.contains("'a'\\''b; touch /pwned' || true"), "{cmd}");
    }

    /// Runs the generated command under `sh` against a stand-in `rpm` that
    /// answers each query with one provider named after its last argument, then
    /// parses what it printed. A name carrying shell syntax must reach rpm as
    /// one literal argument and come back attributed to itself.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn whatprovides_query_runs_each_name_as_one_literal_argument() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let marker = dir.path().join("ran");
        let rpm = dir.path().join("rpm");
        std::fs::write(
            &rpm,
            "#!/bin/sh\nfor last; do :; done\n\
             echo \"provider-of-$(echo \"$last\" | tr -c 'A-Za-z0-9\\n' _) 1.0-r0.noarch\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&rpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let tricky = format!("a'b; touch {}", marker.display());
        let cmd = SysrootType::Sdk("x86_64".to_string())
            .get_rpm_query_config()
            .build_provides_query_command(&[tricky.clone(), "plain".to_string()]);
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("PATH", path)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);

        assert!(!marker.exists(), "the name ran as shell: {stdout}");
        let parsed = parse_provides_output(&stdout);
        assert_eq!(parsed.len(), 2, "{parsed:?}");
        assert_eq!(
            parsed.get("plain"),
            Some(&vec!["provider-of-plain 1.0-r0.noarch".to_string()])
        );
        assert_eq!(parsed.get(&tricky).map(Vec::len), Some(1), "{parsed:?}");
    }

    #[test]
    fn whatprovides_parse_attributes_providers_to_names() {
        let out =
            "[INFO] Running\n@@ libfoo\nlibfoo-impl 1.0-r0.x86_64\n@@ bar\nbar 2.0-r1.noarch\n";
        let parsed = parse_provides_output(out);
        assert_eq!(
            parsed,
            providers_of(&[
                ("libfoo", &["libfoo-impl 1.0-r0.x86_64"]),
                ("bar", &["bar 2.0-r1.noarch"]),
            ])
        );
    }

    #[test]
    fn whatprovides_no_provider_line_is_not_recorded() {
        let out =
            "@@ ghost\nno package provides ghost\n@@ real\nreal 1.0-r0.x86_64\nwarning: odd\n";
        let parsed = parse_provides_output(out);
        assert!(!parsed.contains_key("no"));
        assert!(!parsed.contains_key("ghost"));
        assert_eq!(parsed, providers_of(&[("real", &["real 1.0-r0.x86_64"])]));
    }

    #[test]
    fn whatprovides_two_providers_are_both_recorded() {
        let out = "@@ virt\na 1.0-r0.x86_64\nb 2.0-r0.x86_64\n";
        assert_eq!(
            parse_provides_output(out),
            providers_of(&[("virt", &["a 1.0-r0.x86_64", "b 2.0-r0.x86_64"])])
        );
    }

    #[test]
    fn whatprovides_provider_line_before_any_marker_is_ignored() {
        assert!(parse_provides_output("stray 1.0-r0.x86_64\n").is_empty());
    }

    #[test]
    fn whatprovides_provider_is_not_a_locked_package_name() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Rootfs;
        lock.update_sysroot_versions(
            "t",
            &sysroot,
            HashMap::from([("real".to_string(), "1.0-r0.x86_64".to_string())]),
        );
        lock.set_sysroot_providers(
            "t",
            &sysroot,
            providers_of(&[("virt", &["real 1.0-r0.x86_64"])]),
        );
        assert_eq!(
            lock.get_locked_package_names("t", &sysroot),
            HashSet::from(["real".to_string()])
        );
        assert_eq!(
            lock.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("virt", &["real 1.0-r0.x86_64"])]))
        );
    }

    #[test]
    fn whatprovides_unresolved_names_are_the_declared_ones_missing_from_versions() {
        let declared = vec![
            "real".to_string(),
            "kernel-module-*".to_string(),
            "virt".to_string(),
        ];
        let versions = HashMap::from([("real".to_string(), "1.0-r0.x86_64".to_string())]);
        assert_eq!(
            unresolved_declared_names(&declared, &versions),
            vec!["kernel-module-*".to_string(), "virt".to_string()]
        );
        assert!(unresolved_declared_names(&declared[..1], &versions).is_empty());
        assert_eq!(
            unresolved_declared_names(&declared[..2], &HashMap::new()),
            declared[..2].to_vec()
        );
    }

    #[test]
    fn whatprovides_apply_clears_the_entry_when_nothing_is_unresolved() {
        let sysroot = SysrootType::Rootfs;
        let mut lock = LockFile::new();
        lock.set_sysroot_providers(
            "t",
            &sysroot,
            providers_of(&[("virt", &["real 1.0-r0.x86_64"])]),
        );
        // Every declared name now resolves under its own name, so the entry
        // describes names that are no longer asked for.
        lock.apply_providers_query("t", &sysroot, &[], Some(HashMap::new()));
        assert_eq!(lock.get_sysroot_providers("t", &sysroot), None);
    }

    #[test]
    fn whatprovides_apply_keeps_the_entry_when_the_query_failed() {
        let sysroot = SysrootType::Rootfs;
        let recorded = providers_of(&[("virt", &["real 1.0-r0.x86_64"])]);
        let mut lock = LockFile::new();
        lock.set_sysroot_providers("t", &sysroot, recorded.clone());
        // `None` is "could not ask", which says nothing about what provides
        // the name, so the recorded answer stays.
        lock.apply_providers_query("t", &sysroot, &["virt".to_string()], None);
        assert_eq!(lock.get_sysroot_providers("t", &sysroot), Some(&recorded));
    }

    #[test]
    fn whatprovides_apply_replaces_the_entry_with_the_query_result() {
        let sysroot = SysrootType::Rootfs;
        let mut lock = LockFile::new();
        lock.set_sysroot_providers("t", &sysroot, providers_of(&[("old", &["x 1-r0.noarch"])]));
        lock.apply_providers_query(
            "t",
            &sysroot,
            &["virt".to_string()],
            Some(providers_of(&[("virt", &["real 1.0-r0.x86_64"])])),
        );
        assert_eq!(
            lock.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("virt", &["real 1.0-r0.x86_64"])]))
        );
    }

    #[test]
    fn whatprovides_apply_records_only_names_another_package_provides() {
        let sysroot = SysrootType::Rootfs;
        let mut lock = LockFile::new();
        // A version query that failed leaves every declared name unresolved,
        // and rpm then answers a plain package with itself. That is not a
        // Provides, so it must not land in the map.
        lock.apply_providers_query(
            "t",
            &sysroot,
            &["busybox".to_string(), "virt".to_string()],
            Some(providers_of(&[
                ("busybox", &["busybox 1.36-r0.x86_64"]),
                ("virt", &["busybox 1.36-r0.x86_64", "virt 2.0-r0.noarch"]),
            ])),
        );
        assert_eq!(
            lock.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("virt", &["busybox 1.36-r0.x86_64"])]))
        );
    }

    #[test]
    fn whatprovides_copied_across_lock_clones() {
        let sysroot = SysrootType::Rootfs;
        let mut clone = LockFile::new();
        clone.set_sysroot_providers(
            "t",
            &sysroot,
            providers_of(&[("virt", &["real 1.0-r0.x86_64"])]),
        );
        let mut final_lock = LockFile::new();
        final_lock.copy_sysroot_providers_from(&clone, "t", &sysroot);
        assert_eq!(
            final_lock.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("virt", &["real 1.0-r0.x86_64"])]))
        );

        // A clone with no entry clears a stale one rather than leaving it.
        let empty_clone = LockFile::new();
        final_lock.copy_sysroot_providers_from(&empty_clone, "t", &sysroot);
        assert_eq!(final_lock.get_sysroot_providers("t", &sysroot), None);

        // Another sysroot's entry is untouched.
        let other = SysrootType::Initramfs;
        final_lock.set_sysroot_providers("t", &other, providers_of(&[("v", &["p 1-r0.x86_64"])]));
        final_lock.copy_sysroot_providers_from(&empty_clone, "t", &sysroot);
        assert!(final_lock.get_sysroot_providers("t", &other).is_some());
    }

    #[test]
    fn whatprovides_lock_without_providers_round_trips_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::new();
        lock.update_sysroot_versions(
            "t",
            &SysrootType::Rootfs,
            HashMap::from([("real".to_string(), "1.0-r0.x86_64".to_string())]),
        );
        lock.save(dir.path()).unwrap();
        let path = LockFile::get_path(dir.path());
        let first = fs::read_to_string(&path).unwrap();
        assert!(!first.contains("providers"), "{first}");

        let mut loaded = LockFile::load(dir.path()).unwrap();
        assert_eq!(loaded.version, LOCKFILE_VERSION);
        loaded.save(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), first);
    }

    #[test]
    fn whatprovides_empty_map_removes_the_entry() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Rootfs;
        lock.set_sysroot_providers("t", &sysroot, providers_of(&[("v", &["a 1-r0.x"])]));
        lock.set_sysroot_providers("t", &sysroot, HashMap::new());
        assert!(lock.get_sysroot_providers("t", &sysroot).is_none());
        assert!(lock.targets["t"].providers.is_empty());
    }

    #[test]
    fn whatprovides_cleared_with_the_sysroot_packages() {
        let mut lock = LockFile::new();
        let rt_ext = runtime_ext("dev", "foo");
        lock.set_sysroot_providers("t", &rt_ext, providers_of(&[("v", &["a 1-r0.x"])]));
        lock.set_sysroot_providers(
            "t",
            &SysrootType::Rootfs,
            providers_of(&[("v", &["b 1-r0.x"])]),
        );

        lock.clear_sysroot_packages("t", &rt_ext);

        assert!(lock.get_sysroot_providers("t", &rt_ext).is_none());
        assert!(lock
            .get_sysroot_providers("t", &SysrootType::Rootfs)
            .is_some());
    }

    #[test]
    fn whatprovides_cleared_with_the_extension_and_runtime() {
        let p = || providers_of(&[("v", &["a 1-r0.x"])]);
        let mut lock = LockFile::new();
        let global_ext = SysrootType::Extension("foo".to_string());
        let other_ext = SysrootType::Extension("bar".to_string());
        let rt_foo = runtime_ext("dev", "foo");
        let rt_bar = runtime_ext("dev", "bar");
        let rt = SysrootType::Runtime("dev".to_string());
        let other_rt = SysrootType::Runtime("prod".to_string());
        let sdk = SysrootType::Sdk("x86_64".to_string());
        for s in [
            &global_ext,
            &other_ext,
            &rt_foo,
            &rt_bar,
            &rt,
            &other_rt,
            &sdk,
            &SysrootType::Rootfs,
            &SysrootType::Initramfs,
            &SysrootType::TargetSysroot,
        ] {
            lock.set_sysroot_providers("t", s, p());
        }

        lock.clear_extension("t", "foo");
        assert!(lock.get_sysroot_providers("t", &global_ext).is_none());
        assert!(lock.get_sysroot_providers("t", &rt_foo).is_none());
        assert!(lock.get_sysroot_providers("t", &other_ext).is_some());
        assert!(lock.get_sysroot_providers("t", &rt_bar).is_some());

        lock.clear_runtime("t", "dev");
        assert!(lock.get_sysroot_providers("t", &rt).is_none());
        assert!(lock.get_sysroot_providers("t", &rt_bar).is_none());
        assert!(lock.get_sysroot_providers("t", &other_rt).is_some());
        assert!(lock.get_sysroot_providers("t", &other_ext).is_some());

        lock.clear_all_runtimes("t");
        assert!(lock.get_sysroot_providers("t", &other_rt).is_none());
        assert!(lock.get_sysroot_providers("t", &other_ext).is_some());

        lock.clear_all_extensions("t");
        assert!(lock.get_sysroot_providers("t", &other_ext).is_none());
        assert!(lock.get_sysroot_providers("t", &sdk).is_some());

        lock.clear_sdk("t");
        assert!(lock.get_sysroot_providers("t", &sdk).is_none());
        for s in [
            &SysrootType::Rootfs,
            &SysrootType::Initramfs,
            &SysrootType::TargetSysroot,
        ] {
            assert!(lock.get_sysroot_providers("t", s).is_some());
        }

        lock.clear_rootfs("t");
        lock.clear_initramfs("t");
        lock.clear_target_sysroot("t");
        assert!(lock.targets["t"].providers.is_empty());
    }

    #[test]
    fn whatprovides_cleared_by_unlock() {
        let mut lock = LockFile::new();
        lock.set_sysroot_providers(
            "t",
            &SysrootType::Rootfs,
            providers_of(&[("v", &["a 1-r0.x"])]),
        );
        lock.set_sysroot_providers(
            "u",
            &SysrootType::Rootfs,
            providers_of(&[("v", &["a 1-r0.x"])]),
        );

        lock.clear_all("t");

        assert!(lock.targets["t"].providers.is_empty());
        assert!(lock
            .get_sysroot_providers("u", &SysrootType::Rootfs)
            .is_some());
    }

    #[test]
    fn whatprovides_dropped_with_a_removed_package() {
        let mut lock = LockFile::new();
        let sysroot = SysrootType::Rootfs;
        lock.update_sysroot_versions(
            "t",
            &sysroot,
            HashMap::from([("real".to_string(), "1-r0.x".to_string())]),
        );
        lock.set_sysroot_providers(
            "t",
            &sysroot,
            providers_of(&[("v", &["real 1-r0.x"]), ("w", &["real 1-r0.x"])]),
        );

        lock.remove_packages_from_sysroot("t", &sysroot, &["v".to_string()]);

        assert_eq!(
            lock.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("w", &["real 1-r0.x"])]))
        );
    }

    #[test]
    fn whatprovides_lock_with_only_providers_is_not_empty() {
        let mut lock = LockFile::new();
        lock.set_sysroot_providers(
            "t",
            &runtime_ext("dev", "foo"),
            providers_of(&[("v", &["a 1-r0.x"])]),
        );
        assert!(!lock.is_empty());
        lock.clear_extension("t", "foo");
        assert!(lock.is_empty());
    }

    #[test]
    fn whatprovides_survives_merge_with_disk() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = SysrootType::Rootfs;
        let mut initial = LockFile::new();
        initial.update_sysroot_versions(
            "t",
            &sysroot,
            HashMap::from([("real".to_string(), "1-r0.x".to_string())]),
        );
        initial.save(dir.path()).unwrap();

        let mut writer_a = LockFile::load(dir.path()).unwrap();
        let mut writer_b = LockFile::load(dir.path()).unwrap();
        writer_a.set_sysroot_providers("t", &sysroot, providers_of(&[("v", &["real 1-r0.x"])]));
        writer_a.save(dir.path()).unwrap();
        writer_b.set_locked_version("t", &sysroot, "real", "2-r0.x");
        writer_b.save(dir.path()).unwrap();

        let on_disk = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            on_disk.get_sysroot_providers("t", &sysroot),
            Some(&providers_of(&[("v", &["real 1-r0.x"])]))
        );
        assert_eq!(
            on_disk.get_locked_version("t", &sysroot, "real"),
            Some(&"2-r0.x".to_string())
        );
    }

    #[test]
    fn whatprovides_cleared_section_ignores_disk_providers() {
        let mut on_disk = LockFile::new();
        for s in [
            SysrootType::Rootfs,
            SysrootType::Initramfs,
            SysrootType::TargetSysroot,
        ] {
            on_disk.set_sysroot_providers("t", &s, providers_of(&[("stale", &["old 1-r0.x"])]));
        }
        on_disk.set_sysroot_providers(
            "t",
            &SysrootType::Extension("e".to_string()),
            providers_of(&[("keep", &["k 1-r0.x"])]),
        );

        // A lock that was never loaded has no base, so removal-by-absence
        // cannot drop the disk entries; only the cleared flag can.
        let mut mine = LockFile::new();
        mine.clear_rootfs("t");
        mine.clear_initramfs("t");
        mine.clear_target_sysroot("t");
        mine.set_sysroot_providers(
            "t",
            &SysrootType::Initramfs,
            providers_of(&[("fresh", &["new 1-r0.x"])]),
        );

        let merged = mine.merge_with(on_disk);

        assert!(merged
            .get_sysroot_providers("t", &SysrootType::Rootfs)
            .is_none());
        assert!(merged
            .get_sysroot_providers("t", &SysrootType::TargetSysroot)
            .is_none());
        assert_eq!(
            merged.get_sysroot_providers("t", &SysrootType::Initramfs),
            Some(&providers_of(&[("fresh", &["new 1-r0.x"])]))
        );
        assert!(merged
            .get_sysroot_providers("t", &SysrootType::Extension("e".to_string()))
            .is_some());
    }
}
