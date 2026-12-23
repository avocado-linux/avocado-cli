//! Provisionable runtime bundles, content-addressed.
//!
//! `avocado provision --pack <dir>` runs provisioning up to, not including,
//! the SDK's `avocado-provision-<target>` hook and saves what that hook
//! needs as a bundle directory:
//!
//! ```text
//! <runtime>-<target>.bundle/
//!   bundle.json       target, runtime, env, avocado.yaml/lock, the provision
//!                     script to replay, and a manifest of files by sha256
//!   blobs/<sha256>    each distinct large file (>= 1 MiB) and every runtime
//!                     image (`lib/avocado/images/*`) once, plus a
//!                     deterministic tar.gz of the small files under each
//!                     top-level path (so per-build metadata in var-staging
//!                     doesn't re-key the static BSP and flash tools)
//! ```
//!
//! The rendered var image is not shipped: `var-staging` is (captured after
//! Docker priming), and the replay renders the image from it. Its large
//! files are the runtime's images (`lib/avocado/images/<image_id>.raw`),
//! the same bytes `avocado connect upload` stores as OTA artifacts, so
//! Connect stores each once whichever upload brings it first.
//!
//! `avocado provision --bundle <spec.json | bundle dir>` replays it on
//! another machine (an on-site VM hub) with only the SDK installed: no build
//! tree, no extension sysroots. Blobs are cached by sha256; a repeat job
//! fetches nothing.
//!
//! Extensions whose source is a path on the build site travel in the bundle
//! too (`ext_sources`, one deterministic tar.gz each), and its avocado.yaml
//! points them at the copies: a hub has none of the build site's paths, and
//! `sdk install` there merges each extension's config before anything else.
//!
//! By default the hub installs the SDK from the package feed that the bundle
//! names, and fetches extensions from feeds and git itself, so it needs access
//! to them. A bundle that carries the SDK (`sdk_packages`, format 3) has the
//! packages installed in the packing machine's SDK and the source of every
//! extension, and names no feed: the hub installs from the bundle alone. The
//! SDK container image is never bundled.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::commands::runtime::provision::{
    host_mounts_export_applies, insert_provision_host_mounts_env,
};
use crate::utils::config::{ComposedConfig, Config, ProvisionRubicon, RubiconStep};
use crate::utils::container::{is_docker_desktop, is_vm_routing_active, RunConfig, SdkContainer};
use crate::utils::output::{print_info, print_success, OutputLevel};
use crate::utils::volume::VolumeState;

pub mod collect;
pub mod packages;

pub const FORMAT: u32 = 2;
/// Files at least this big are stored as their own blob.
pub const LARGE_FILE: u64 = 1 << 20;
/// Where the container stages a pack, relative to the project dir: one per
/// runtime and target, so packs of different runtimes from one project
/// (side by side, to different boards) don't clear each other's staging.
/// Two packs of the same runtime already share its build output.
pub fn stage_dir(runtime: &str, target: &str) -> String {
    format!(".avocado/bundle-stage/{runtime}-{target}")
}
/// Where `--bundle` keeps blobs and its working files, relative to the cwd.
const WORK_DIR: &str = ".avocado-bundle";

/// Env vars that describe the packing host, not the bundle.
const HOST_ONLY_ENV: &[&str] = &[
    "AVOCADO_AGENT_SOCK",
    "AVOCADO_PROVISION_OUT",
    "AVOCADO_PROVISION_STATE",
    "AVOCADO_PROVISION_PROFILE",
    "AVOCADO_USB_PASSTHROUGH",
    "AVOCADO_VERBOSE",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    /// Relative to `$AVOCADO_PREFIX`.
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Octal permission bits, as `stat -c %a` prints them.
    pub mode: String,
    /// Numeric owner; 0 for bundles packed before owners were kept.
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlobRef {
    pub sha256: String,
    pub size: u64,
}

/// The small files, symlinks and directories under one top-level path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExtSourceArchive {
    /// The extension's name (resolved: no templates).
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// A stone include directory in the project, as a tar.gz.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SrcInclude {
    /// Relative to the project dir (`/opt/src` in the container).
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct SmallArchive {
    pub root: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct BundleMeta {
    pub format: u32,
    pub target: String,
    pub runtime: String,
    /// `std::env::consts::ARCH` of the packing host: the SDK path in `env`.
    pub sdk_host_arch: String,
    pub env: HashMap<String, String>,
    pub avocado_yaml: String,
    pub avocado_lock: String,
    /// What `avocado provision` would run after its build half: render var
    /// from var-staging, refresh it into stone/, run the hook.
    pub provision_script: String,
    /// Top-level paths under $AVOCADO_PREFIX the bundle replaces; cleared
    /// before restoring so an earlier bundle's files can't shadow these.
    pub clear: Vec<String>,
    pub files: Vec<FileEntry>,
    pub small_files: Vec<SmallArchive>,
    pub created_at: String,
    pub cli_version: String,
    /// What a hub runs on the Rubicon around this provision, and how it reads
    /// the console; absent when the config has no hooks, wiring or console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rubicon: Option<BundleRubicon>,
    /// Path-sourced extensions, each a tar.gz of its directory; the bundled
    /// avocado.yaml points them at `.avocado-bundle/ext/<name>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ext_sources: Vec<ExtSourceArchive>,
    /// Stone include directories in the project, unpacked at the same path
    /// in the replay's directory, so `AVOCADO_STONE_INCLUDE_PATHS` resolves
    /// there unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_includes: Vec<SrcInclude>,
    /// The runtime's `stone_manifest` when it is a project file: (path
    /// relative to the project, content), written back at that path in the
    /// replay's directory so `AVOCADO_STONE_MANIFEST` resolves unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stone_manifest: Option<(String, String)>,
    /// The SDK's packages, for a hub that cannot reach the feed; only in a
    /// bundle of format `packages::FORMAT_WITH_PACKAGES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_packages: Option<packages::SdkPackages>,
}

/// The Rubicon side of a bundle, resolved from the composed config at pack
/// time so the hub needs no config of its own: a job's profile (else
/// `default_profile`) picks an entry of `profiles`, whose names index `run`.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct BundleRubicon {
    /// Stone's default provision profile, used when the job names none.
    pub default_profile: Option<String>,
    pub profiles: BTreeMap<String, ProvisionRubicon>,
    pub run: BTreeMap<String, Vec<RubiconStep>>,
    /// `rubicon.wiring`: what the board's pins are wired to, for the log.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wiring: BTreeMap<String, String>,
    /// `rubicon.analyzer`: the buses on the logic-analyzer channels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub analyzer: BTreeMap<String, crate::utils::config::RubiconBus>,
    /// `rubicon.console`: the rate and port the hub reads the console at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<crate::utils::config::RubiconConsole>,
}

/// The run profiles the config's provision profiles reference, by profile.
pub fn bundle_rubicon(
    config: &Config,
    default_profile: Option<String>,
) -> Result<Option<BundleRubicon>> {
    config.check_rubicon_refs()?;
    let profiles: BTreeMap<String, ProvisionRubicon> = config
        .provision_profiles
        .iter()
        .flatten()
        .filter_map(|(name, p)| Some((name.clone(), p.rubicon.clone()?)))
        .collect();
    let wiring = config
        .rubicon
        .as_ref()
        .map(|r| r.wiring.clone())
        .unwrap_or_default();
    let analyzer = config
        .rubicon
        .as_ref()
        .map(|r| r.analyzer.clone())
        .unwrap_or_default();
    let console = config.rubicon.as_ref().and_then(|r| r.console.clone());
    // Console settings, wiring and the analyzer are for the hub whether or
    // not a profile has hooks (none: nothing runs around the provision).
    if profiles.is_empty() && wiring.is_empty() && analyzer.is_empty() && console.is_none() {
        return Ok(None);
    }
    for name in profiles.keys() {
        config.check_rubicon_supported(&format!("provision.{name}.rubicon"))?;
    }
    // Flattened (`run:` steps expanded): the hub runs plain steps.
    let run = profiles
        .values()
        .flat_map(|r| [&r.before, &r.after])
        .flatten()
        .map(|name| Ok((name.clone(), config.rubicon_steps(name)?)))
        .collect::<Result<_>>()?;
    Ok(Some(BundleRubicon {
        default_profile,
        profiles,
        run,
        wiring,
        analyzer,
        console,
    }))
}

impl BundleMeta {
    /// Every distinct blob the bundle needs (large files, then the small
    /// files archive), each once.
    pub fn blobs(&self) -> Vec<BlobRef> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for b in self
            .files
            .iter()
            .map(|f| BlobRef {
                sha256: f.sha256.clone(),
                size: f.size,
            })
            .chain(self.small_files.iter().map(|a| BlobRef {
                sha256: a.sha256.clone(),
                size: a.size,
            }))
            .chain(self.ext_sources.iter().map(|a| BlobRef {
                sha256: a.sha256.clone(),
                size: a.size,
            }))
            .chain(self.src_includes.iter().map(|a| BlobRef {
                sha256: a.sha256.clone(),
                size: a.size,
            }))
            .chain(self.sdk_packages.iter().flat_map(|p| {
                p.files
                    .iter()
                    .map(|f| BlobRef {
                        sha256: f.sha256.clone(),
                        size: f.size,
                    })
                    .chain([p.archive.clone()])
            }))
        {
            if seen.insert(b.sha256.clone()) {
                out.push(b);
            }
        }
        out
    }

    /// The blobs a replay fetches: all of them to provision; only the
    /// sources it unpacks before `sdk install`, and the SDK's packages, to
    /// run a command.
    pub fn blobs_for(&self, exec: bool) -> Vec<BlobRef> {
        let mut b = self.blobs();
        if exec {
            b.retain(|b| {
                self.ext_sources.iter().any(|a| a.sha256 == b.sha256)
                    || self.src_includes.iter().any(|a| a.sha256 == b.sha256)
                    || self.sdk_packages.as_ref().is_some_and(|p| {
                        p.archive.sha256 == b.sha256 || p.files.iter().any(|f| f.sha256 == b.sha256)
                    })
            });
        }
        b
    }

    pub fn total_bytes(&self) -> u64 {
        self.blobs().iter().map(|b| b.size).sum()
    }
}

/// The shell that replaces the hook call when packing. Runs in the SDK
/// container after the var section ran (var-staging holds the primed Docker
/// images). Stages `files.tsv` (large files by sha256), `blobs/`, and the
/// small-files archive under /opt/src/`stage_dir`. Fails closed: the runtime
/// shell has no `set -e`.
/// Archives a small-files list. `--xattrs` makes it pax, and pax records
/// each entry's atime and ctime (and the default header name, the PID):
/// drop them, or a copy of the same tree never hashes the same.
const SMALL_TAR: &str = "tar --no-recursion --sort=name --mtime=@0 --numeric-owner \\
    --xattrs --xattrs-include='*' \\
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime";

pub fn pack_tail(runtime: &str, target: &str) -> String {
    format!(
        r#"
P="$AVOCADO_PREFIX"
cd "$P" || exit 1
paths="output/runtimes/{runtime}/stone runtimes/{runtime}/var-staging"
srcinc=""
IFS=':'
for inc in $AVOCADO_STONE_INCLUDE_PATHS; do
    [ -n "$inc" ] || continue
    case "$inc" in
        "$P"/sdk/*) ;;  # installed by `avocado sdk install` on the provisioning host
        "$P"/*) [ -e "$inc" ] && paths="$paths ${{inc#"$P"/}}" ;;
        # In the project: carried as a directory archive (`src_includes`).
        /opt/src/*) [ -e "$inc" ] && srcinc="$srcinc ${{inc#/opt/src/}}" ;;
        *) echo "[ERROR] stone include path $inc is outside \$AVOCADO_PREFIX; it cannot be bundled" >&2; exit 1 ;;
    esac
done
unset IFS
if [ -n "$AVOCADO_PROVISION_KERNEL_IMAGE" ]; then
    k="$(dirname "$AVOCADO_PROVISION_KERNEL_IMAGE")"
    case "$k" in
        "$P"/*) paths="$paths ${{k#"$P"/}}" ;;
        *) echo "[ERROR] kernel image $AVOCADO_PROVISION_KERNEL_IMAGE is outside \$AVOCADO_PREFIX; it cannot be bundled" >&2; exit 1 ;;
    esac
fi
if [ -n "$AVOCADO_STONE_MANIFEST" ]; then
    case "$AVOCADO_STONE_MANIFEST" in
        "$P"/sdk/*) ;;
        "$P"/*) paths="$paths ${{AVOCADO_STONE_MANIFEST#"$P"/}}" ;;
        # In the project: carried from the copy staged below (`stone_manifest`).
        /opt/src/*) ;;
        *) echo "[ERROR] stone manifest $AVOCADO_STONE_MANIFEST is outside \$AVOCADO_PREFIX; it cannot be bundled" >&2; exit 1 ;;
    esac
fi
OUT=/opt/src/{stage}
rm -rf "$OUT" && mkdir -p "$OUT/blobs" || exit 1
echo "$paths" > "$OUT/paths" || exit 1
echo "$srcinc" > "$OUT/src_includes" || exit 1
# The stone manifest names the default provision profile (for the bundle's
# Rubicon run profiles); not bundled itself when it comes with the SDK.
m="${{AVOCADO_STONE_MANIFEST:-$AVOCADO_SDK_PREFIX/stone/stone-{target}.json}}"
if [ -f "$m" ]; then cp "$m" "$OUT/stone-manifest.json" || exit 1; fi
# Never bundled: the build scratch dir, and the rendered var image (the
# replay renders it from var-staging).
SKIP="-path output/runtimes/{runtime}/stone/_build -o -path output/runtimes/{runtime}/stone/avocado-image-var-{target}.btrfs"
# Own blobs: anything large, and every runtime image whatever its size (they
# are the files `connect upload` stores as OTA artifacts, so both uploads
# reuse each other's content).
BLOB="-size +{small_max}c -o -path runtimes/{runtime}/var-staging/lib/avocado/images/*"
set -f  # $BLOB holds a find pattern: don't let the shell glob it
echo "[INFO] Packing provisioning bundle from: $paths"
: > "$OUT/files.tsv" || exit 1
# Lists go through files, not pipes: a failing find must fail the pack, not
# leave a shorter list behind (the shell has no pipefail here).
find $paths \( $SKIP \) -prune -o -type f \( $BLOB \) -print > "$OUT/blobs.found" || exit 1
LC_ALL=C sort "$OUT/blobs.found" > "$OUT/blobs.list" || exit 1
# ponytail: a blob keeps its owner but not its xattrs (a file capability on a
# binary over LARGE_FILE is lost); record them per blob if one ever needs it.
while IFS= read -r f; do
    h=$(sha256sum "$f" | cut -d' ' -f1) || exit 1
    [ -e "$OUT/blobs/$h" ] || cp "$f" "$OUT/blobs/$h" || exit 1
    printf '%s\t%s\t%s\n' "$h" "$(stat --printf '%s\t%a\t%u\t%g' "$f")" "$f" >> "$OUT/files.tsv" || exit 1
done < "$OUT/blobs.list" || exit 1
rm -f "$OUT/blobs.found" "$OUT/blobs.list"
# Everything else (small files, symlinks, directories), one archive per
# top-level path, byte-identical for identical content so each deduplicates.
: > "$OUT/small.tsv" || exit 1
for p in $paths; do
    find "$p" \( $SKIP \) -prune -o -type f \( $BLOB \) -o -print > "$OUT/small.found" || exit 1
    LC_ALL=C sort "$OUT/small.found" > "$OUT/small.list" || exit 1
    # Owners and xattrs kept: var-staging carries service-owned directories
    # and docker layers (overlay `trusted.*` markers, file capabilities).
    {small_tar} -cf "$OUT/small.tar" -T "$OUT/small.list" || exit 1
    gzip -n -f "$OUT/small.tar" || exit 1
    h=$(sha256sum "$OUT/small.tar.gz" | cut -d' ' -f1) || exit 1
    printf '%s\t%s\t%s\n' "$h" "$(stat -c %s "$OUT/small.tar.gz")" "$p" >> "$OUT/small.tsv" || exit 1
    mv "$OUT/small.tar.gz" "$OUT/blobs/$h" || exit 1
done
rm -f "$OUT/small.found" "$OUT/small.list"
set +f
"#,
        small_max = LARGE_FILE - 1,
        small_tar = SMALL_TAR,
        stage = stage_dir(runtime, target),
    )
}

/// The provisioning-script container's args for a bundle replay.
///
/// Derived the same way the live `runtime provision` call site derives
/// `primes_docker`: resolve the bundled runtime's own merged entry, collect
/// its extension names, then check whether any of them declare a
/// `docker_images` to prime. A missing runtime entry is an inconsistent
/// bundle (this is the bundle's own avocado.yaml, naming the runtime it was
/// packed for), so it is an error naming the runtime, not a silent "primes
/// no Docker" default - unlike the live path's `unwrap_or_default()`, which
/// is fine there because the live path already has a valid, loaded project.
///
/// `provision_container_args` also runs `strip_cli_owned_provision_env`, as
/// `runtime provision` does: container args come after the generated `-e`
/// flags and would win, so a bundled profile setting a CLI-owned env var
/// (such as `AVOCADO_PROVISION_HOST_MOUNTS`) must not reach the container.
/// Then the read-only bind of the host mount table copy, when one was taken.
fn replay_container_args(
    composed: &ComposedConfig,
    meta: &BundleMeta,
    profile: Option<&str>,
    host_mounts_bind: Option<String>,
    usb_view: Option<&str>,
) -> Result<Option<Vec<String>>> {
    let merged_runtime = composed
        .config
        .get_merged_runtime_config(&meta.runtime, &meta.target, &composed.config_path)?
        .with_context(|| {
            format!(
                "bundle's own avocado.yaml has no runtime '{}' - the bundle is inconsistent",
                meta.runtime
            )
        })?;
    let ext_names = crate::commands::runtime::var_image::runtime_extension_names(
        composed,
        &merged_runtime,
        &meta.target,
    )?;
    let primes_docker = !crate::commands::runtime::var_image::docker_images(
        &composed.config,
        &composed.merged_value,
        &ext_names,
        &meta.target,
    )
    .is_empty();
    let mut args = crate::commands::runtime::provision::checked_provision_container_args(
        &composed.config,
        profile,
        None,
        primes_docker,
        usb_view,
    )?;
    if let Some(bind) = host_mounts_bind {
        args.get_or_insert_with(Vec::new)
            .extend(["-v".to_string(), bind]);
    }
    Ok(args)
}

/// A replay runs no signing service (the key stays on the packing host), so
/// a hook calling `avocado-sign-request` would fail mid-provision: refuse a
/// runtime that signs, at pack time and again at replay.
pub fn check_unsigned(config: &Config, runtime: &str) -> Result<()> {
    if let Some(key) = config.get_runtime_signing_key_name(runtime) {
        bail!(
            "runtime '{runtime}' signs with key '{key}', and a bundle replay has no \
             signing service; provision it without --pack/--bundle"
        );
    }
    Ok(())
}

/// The hook invocation `pack_tail` replaces (kept in one place so the two
/// can't drift: provision.rs builds its script with this).
pub fn hook_call(runtime: &str, target: &str) -> String {
    format!(
        "echo -e \"\\033[94m[INFO]\\033[0m Running SDK lifecycle hook 'avocado-provision' for '{runtime}'.\"\n\
         avocado-provision-{target} {runtime}\n"
    )
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let mut hex = String::with_capacity(64);
    for byte in h.finalize().iter() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Parse the container's `files.tsv` (sha, size, mode, uid, gid, path per
/// line).
pub fn parse_files_tsv(tsv: &str) -> Result<Vec<FileEntry>> {
    tsv.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut c = l.splitn(6, '\t');
            let (Some(sha), Some(size), Some(mode), Some(uid), Some(gid), Some(path)) =
                (c.next(), c.next(), c.next(), c.next(), c.next(), c.next())
            else {
                bail!("malformed files.tsv line: {l:?}");
            };
            Ok(FileEntry {
                path: path.to_string(),
                sha256: sha.to_string(),
                size: size.parse()?,
                mode: mode.to_string(),
                uid: uid.parse()?,
                gid: gid.parse()?,
            })
        })
        .collect()
}

pub struct PackInputs<'a> {
    pub src_dir: &'a Path,
    pub config_path: &'a Path,
    pub target: &'a str,
    pub runtime: &'a str,
    pub env: &'a HashMap<String, String>,
    pub provision_script: String,
    pub composed: &'a ComposedConfig,
    /// The SDK packages and fetched extension sources to carry, indexed.
    pub carried: Option<&'a collect::Collected>,
}

/// Turn the container's staging into `<out>/<runtime>-<target>.bundle/`.
pub fn assemble(out: &Path, p: PackInputs) -> Result<PathBuf> {
    let stage = p.src_dir.join(stage_dir(p.runtime, p.target));
    let lock = p.src_dir.join("avocado.lock");
    if !lock.exists() {
        bail!(
            "{} not found: run `avocado install` before packing",
            lock.display()
        );
    }
    let mut env = p.env.clone();
    env.retain(|k, _| !HOST_ONLY_ENV.contains(&k.as_str()));
    let files = parse_files_tsv(&std::fs::read_to_string(stage.join("files.tsv"))?)?;
    let small_files = parse_files_tsv(
        &std::fs::read_to_string(stage.join("small.tsv"))?
            .lines()
            .map(|l| {
                // sha, size, root → the files.tsv shape (mode, owner unused)
                let mut c = l.splitn(3, '\t');
                format!(
                    "{}\t{}\t-\t0\t0\t{}\n",
                    c.next().unwrap_or(""),
                    c.next().unwrap_or(""),
                    c.next().unwrap_or("")
                )
            })
            .collect::<String>(),
    )?
    .into_iter()
    .map(|f| SmallArchive {
        root: f.path,
        sha256: f.sha256,
        size: f.size,
    })
    .collect();
    let (mut ext_sources, mut avocado_yaml) = pack_ext_sources(
        p.config_path,
        p.target,
        &required_extensions(p.composed, p.target)?,
        &stage.join("blobs"),
    )?;
    let mut sdk_packages = None;
    let mut carries = None;
    if let Some(c) = p.carried {
        avocado_yaml = collect::bundled_config(&avocado_yaml, p.target, &c.trees)?;
        for tree in &c.trees {
            let dir = c.stage.join("ext").join(tree);
            ext_sources.push(archive_ext(tree.clone(), &dir, &stage.join("blobs"))?);
        }
        collect::check_composes(
            &avocado_yaml,
            &ext_sources,
            &stage.join("blobs"),
            p.composed,
            p.target,
        )?;
        let set = collect::split(&c.stage, c.release.clone(), &stage.join("blobs"))?;
        // The manifest lists only the large packages, so count the files.
        let rpms = collect::package_files(&c.stage.join("rpms"))?;
        let mut bytes = 0;
        for path in rpms.values() {
            bytes += path.metadata()?.len();
        }
        carries = Some(format!(
            "Carries the SDK: {} packages, {} MiB, {}",
            rpms.len(),
            bytes >> 20,
            set.arch
        ));
        sdk_packages = Some(set);
    }
    let src_includes = pack_src_includes(
        p.src_dir,
        &std::fs::read_to_string(stage.join("src_includes"))?,
        &stage.join("blobs"),
    )?;
    let stone_manifest = match p
        .env
        .get("AVOCADO_STONE_MANIFEST")
        .and_then(|m| m.strip_prefix("/opt/src/"))
    {
        Some(rel) => Some(project_manifest(
            rel,
            std::fs::read_to_string(stage.join("stone-manifest.json"))
                .with_context(|| format!("stone manifest /opt/src/{rel} not found"))?,
        )?),
        None => None,
    };
    let meta = BundleMeta {
        format: match sdk_packages {
            Some(_) => packages::FORMAT_WITH_PACKAGES,
            None => FORMAT,
        },
        target: p.target.into(),
        runtime: p.runtime.into(),
        sdk_host_arch: std::env::consts::ARCH.into(),
        env,
        avocado_yaml,
        avocado_lock: std::fs::read_to_string(&lock)?,
        provision_script: p.provision_script,
        clear: std::fs::read_to_string(stage.join("paths"))?
            .split_whitespace()
            .map(String::from)
            .collect(),
        files,
        small_files,
        created_at: chrono::Utc::now().to_rfc3339(),
        cli_version: env!("AVOCADO_CLI_VERSION").into(),
        rubicon: bundle_rubicon(
            &p.composed.config,
            std::fs::read_to_string(stage.join("stone-manifest.json"))
                .ok()
                .and_then(|m| crate::commands::profiles::stone_default_profile(&m)),
        )?,
        ext_sources,
        src_includes,
        stone_manifest,
        sdk_packages,
    };
    let dir = if out.is_dir() {
        out.join(format!("{}-{}.bundle", p.runtime, p.target))
    } else {
        out.to_path_buf()
    };
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("bundle.json"), serde_json::to_vec_pretty(&meta)?)?;
    let blobs = dir.join("blobs");
    if std::fs::rename(stage.join("blobs"), &blobs).is_err() {
        // Different filesystem: copy, then drop the staging copy.
        std::fs::create_dir_all(&blobs)?;
        for e in std::fs::read_dir(stage.join("blobs"))? {
            let e = e?;
            std::fs::copy(e.path(), blobs.join(e.file_name()))?;
        }
    }
    let _ = std::fs::remove_dir_all(&stage);
    let file_bytes: u64 = meta.files.iter().map(|f| f.size).sum();
    print_success(
        &format!(
            "Bundle written: {} ({} files referenced, {} MiB in {} distinct blobs; \
             {} MiB of large files before dedupe)",
            dir.display(),
            meta.files.len(),
            meta.total_bytes() >> 20,
            meta.blobs().len(),
            file_bytes >> 20,
        ),
        OutputLevel::Normal,
    );
    if let Some(carries) = carries {
        print_info(&carries, OutputLevel::Normal);
    }
    Ok(dir)
}

/// Archive the extension source in `dir` into `blobs`.
fn archive_ext(name: String, dir: &Path, blobs: &Path) -> Result<ExtSourceArchive> {
    let archive = tar_dir(dir)
        .with_context(|| format!("archive extension '{name}' from {}", dir.display()))?;
    let sha256 = hex_sha256(&archive);
    std::fs::create_dir_all(blobs)?;
    std::fs::write(blobs.join(&sha256), &archive)?;
    Ok(ExtSourceArchive {
        name,
        sha256,
        size: archive.len() as u64,
    })
}

/// The extensions the replay's `sdk install` uses for `target` (those its
/// runtimes list, as there), plus everything they depend on.
pub fn required_extensions(composed: &ComposedConfig, target: &str) -> Result<HashSet<String>> {
    let graph = crate::utils::ext_deps::DependencyGraph::from_composed(composed, target)?;
    let mut todo: Vec<String> = crate::utils::config::find_active_extensions(
        &composed.config,
        &composed.merged_value,
        target,
        &composed.config_path,
        None,
    )?
    .into_iter()
    .collect();
    let mut out = HashSet::new();
    while let Some(name) = todo.pop() {
        if let Some(node) = graph.get(&name).filter(|_| !out.contains(&name)) {
            todo.extend(node.depends_on.iter().map(|d| d.name.clone()));
        }
        out.insert(name);
    }
    Ok(out)
}

/// Archive each path-sourced extension in `required` into `blobs` and return
/// them with the config text the bundle carries, its path sources pointing
/// at the copies a hub unpacks (`.avocado-bundle/ext/<name>`) and its
/// path-sourced image sections inlined. Other targets' extensions stay as
/// written: absent on the hub, they are skipped like any unfetched source.
pub fn pack_ext_sources(
    config_path: &Path,
    target: &str,
    required: &HashSet<String>,
    blobs: &Path,
) -> Result<(Vec<ExtSourceArchive>, String)> {
    use crate::utils::config::ExtensionSource;
    use crate::utils::interpolation::{interpolate_config, preprocess_text, AvocadoContext};

    let text = std::fs::read_to_string(config_path)?;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&text)?;
    // The document as the build resolved it: extension paths, `src_dir` and
    // the `{{ config.* }}` references in either are read from this.
    let mut resolved = doc.clone();
    interpolate_config(&mut resolved, Some(target), None)
        .with_context(|| format!("interpolate {}", config_path.display()))?;
    // A relative path source resolves against `src_dir` (itself relative to
    // the config's directory), else the config's directory.
    let config_dir = config_path.parent().unwrap_or(Path::new("."));
    let base = match resolved.get("src_dir").and_then(|v| v.as_str()) {
        Some(src_dir) => config_dir.join(src_dir),
        None => config_dir.to_path_buf(),
    };
    let found = Config::discover_remote_extensions_from_value(&resolved)?;
    // Source path as written -> the bundle-local path it becomes.
    let mut moved: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for (name, source) in found {
        let ExtensionSource::Path { path, .. } = source else {
            continue;
        };
        if !required.contains(&name) {
            continue;
        }
        if !plain_name(&name) {
            bail!("extension name {name:?} cannot name a bundle directory");
        }
        let dir = base.join(&path);
        moved.insert(path, format!("{WORK_DIR}/ext/{name}"));
        out.push(archive_ext(name, &dir, blobs)?);
    }
    // `moved` is keyed by the resolved path; the raw text may still template
    // it (`../extensions/bsp-{{ avocado.target.board }}`,
    // `{{ config.ext_root }}/bsp`), so resolve each written path against the
    // resolved document before looking it up.
    let ctx = AvocadoContext::from_main_config(&doc, Some(target), None);
    if let Some(board) = &ctx.target_board {
        pin_board(&mut doc, board);
    }
    // Pin the runtime this pack resolved `{{ avocado.runtime }}` with (often
    // from `AVOCADO_RUNTIME`, which the hub does not have), so the hub
    // resolves the same extensions the bundle carries. Checked against the
    // interpolated runtime names: a key may itself be templated.
    if let Some(rt) = ctx.runtime.clone().filter(|rt| {
        resolved
            .get("runtimes")
            .and_then(|r| r.as_mapping())
            .is_some_and(|r| r.contains_key(rt.as_str()))
    }) {
        doc["default_runtime"] = rt.into();
    }
    if let Some(exts) = doc.get_mut("extensions").and_then(|e| e.as_mapping_mut()) {
        for (_, ext) in exts.iter_mut() {
            let Some(src) = ext.get_mut("source").and_then(|s| s.as_mapping_mut()) else {
                continue;
            };
            if src.get("type").and_then(|t| t.as_str()) != Some("path") {
                continue;
            }
            let Some(written) = src.get("path").and_then(|p| p.as_str()) else {
                continue;
            };
            if let Some(to) = moved.get(&preprocess_text(written, &resolved, &ctx)?) {
                src.insert("path".into(), to.clone().into());
            }
        }
    }
    // `rootfs`/`initramfs`/`kernel` from a path fragment: its section goes
    // in over the declaration, as the build composed it (the fragment is not
    // on the hub).
    let mut merged = resolved.clone();
    Config::merge_path_based_image_sections(&mut merged, config_path)?;
    for key in ["rootfs", "initramfs", "kernel"] {
        let from_path = doc
            .get(key)
            .and_then(|s| s.get("source"))
            .and_then(|s| s.get("type"))
            .and_then(|t| t.as_str())
            == Some("path");
        if let (true, Some(section), Some(map)) = (from_path, merged.get(key), doc.as_mapping_mut())
        {
            map.insert(key.into(), section.clone());
        }
    }
    // The replay's directory is the project root: the carried copies above
    // and the lock sit beside its config, wherever `src_dir` pointed here.
    if let Some(map) = doc.as_mapping_mut() {
        map.remove("src_dir");
    }
    Ok((out, serde_yaml::to_string(&doc)?))
}

/// Archive each stone include directory the pack found in the project
/// (`list`: paths relative to `src_dir`) into `blobs`.
fn pack_src_includes(src_dir: &Path, list: &str, blobs: &Path) -> Result<Vec<SrcInclude>> {
    let mut out = Vec::new();
    for rel in list.split_whitespace() {
        let rel = norm_rel(rel);
        let rel = rel.as_str();
        if !src_include_rel(rel) {
            bail!("stone include path /opt/src/{rel} is not a plain path in the project; it cannot be bundled");
        }
        let archive = tar_dir(&src_dir.join(rel))
            .with_context(|| format!("archive stone include path {rel}"))?;
        let sha256 = hex_sha256(&archive);
        std::fs::create_dir_all(blobs)?;
        std::fs::write(blobs.join(&sha256), &archive)?;
        out.push(SrcInclude {
            path: rel.into(),
            sha256,
            size: archive.len() as u64,
        });
    }
    Ok(out)
}

/// `./carrier//stone/` (a config-relative entry) is `carrier/stone`.
fn norm_rel(p: &str) -> String {
    p.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Refuse `rel` under `dir` when it, or any directory on the way to it, is a
/// symlink: a write there could land outside `dir`.
fn refuse_symlinks_under(dir: &Path, rel: &str) -> Result<()> {
    let mut at = dir.to_path_buf();
    for c in rel.split('/') {
        at.push(c);
        match std::fs::symlink_metadata(&at) {
            Ok(md) if md.file_type().is_symlink() => {
                bail!(
                    "{} is a symlink; the bundle will not write through it",
                    at.display()
                )
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// A runtime's `stone_manifest` in the project, as the bundle carries it.
fn project_manifest(rel: &str, body: String) -> Result<(String, String)> {
    let rel = norm_rel(rel);
    if !src_include_rel(&rel) {
        bail!("stone manifest /opt/src/{rel} is not a plain path in the project; it cannot be bundled");
    }
    Ok((rel, body))
}

/// A project-relative include dir a replay may replace: no `.`/`..`, not
/// the bundle's own work dir.
fn src_include_rel(p: &str) -> bool {
    safe_rel(p) && p.split('/').next() != Some(WORK_DIR)
}

/// Pin the board the bundle was built for. It is often chosen by
/// `AVOCADO_TARGET_BOARD` or `--target-board`, which the hub does not have:
/// without this the hub composes the project for another board, and picks
/// up that board's extensions and run profiles. A runtime's own
/// `target_board` outranks `default_target_board`, so each one set is
/// rewritten too.
fn pin_board(doc: &mut serde_yaml::Value, board: &str) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    map.insert("default_target_board".into(), board.into());
    for (_, rt) in map
        .get_mut("runtimes")
        .and_then(|r| r.as_mapping_mut())
        .into_iter()
        .flatten()
    {
        if let Some(rt) = rt
            .as_mapping_mut()
            .filter(|r| r.contains_key("target_board"))
        {
            rt.insert("target_board".into(), board.into());
        }
    }
}

/// A directory as a reproducible tar.gz: sorted, owner 0, mtime 0, the mode
/// kept; `.git` and `.avocado*` (build state) left out.
fn tar_dir(dir: &Path) -> Result<Vec<u8>> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut t = tar::Builder::new(gz);
    t.follow_symlinks(false);
    let walk = walkdir::WalkDir::new(dir)
        .min_depth(1)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            n != ".git" && !n.starts_with(".avocado")
        });
    for e in walk {
        let e = e?;
        let rel = e.path().strip_prefix(dir)?;
        let md = e.path().symlink_metadata()?;
        let mut h = tar::Header::new_gnu();
        h.set_mtime(0);
        h.set_uid(0);
        h.set_gid(0);
        #[cfg(unix)]
        h.set_mode(std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o7777);
        #[cfg(not(unix))]
        h.set_mode(if md.is_dir() { 0o755 } else { 0o644 });
        if md.is_dir() {
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            t.append_data(&mut h, rel, std::io::empty())?;
        } else if md.file_type().is_symlink() {
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            t.append_link(&mut h, rel, std::fs::read_link(e.path())?)?;
        } else {
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(md.len());
            t.append_data(&mut h, rel, std::fs::File::open(e.path())?)?;
        }
    }
    Ok(t.into_inner()?.finish()?)
}

fn hex_sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An extension name usable as one directory name.
fn plain_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\', '\0'])
}

/// Unpack extension sources from `blobs` into `<cwd>/.avocado-bundle/ext/`.
fn unpack_ext(sources: &[ExtSourceArchive], cwd: &Path, blobs: &Path) -> Result<()> {
    for a in sources {
        if !plain_name(&a.name) || !is_sha256(&a.sha256) {
            bail!("bundle extension source {:?} is not valid", a.name);
        }
        let dir = cwd.join(WORK_DIR).join("ext").join(&a.name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let f = std::fs::File::open(blobs.join(&a.sha256))?;
        tar::Archive::new(flate2::read::GzDecoder::new(f))
            .unpack(&dir)
            .with_context(|| format!("unpack extension '{}'", a.name))?;
    }
    Ok(())
}

/// Unpack the bundle's path-sourced extensions where its avocado.yaml
/// expects them (`<cwd>/.avocado-bundle/ext/<name>`), and its project stone
/// include dirs at their own paths, before `sdk install`.
fn unpack_ext_sources(meta: &BundleMeta, cwd: &Path, cache: &Path) -> Result<()> {
    unpack_ext(&meta.ext_sources, cwd, cache)?;
    for a in &meta.src_includes {
        if !src_include_rel(&a.path) || !is_sha256(&a.sha256) {
            bail!("bundle stone include {:?} is not valid", a.path);
        }
        let dir = cwd.join(&a.path);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let f = std::fs::File::open(cache.join(&a.sha256))?;
        tar::Archive::new(flate2::read::GzDecoder::new(f))
            .unpack(&dir)
            .with_context(|| format!("unpack stone include '{}'", a.path))?;
    }
    if let Some((rel, body)) = &meta.stone_manifest {
        if !src_include_rel(rel) {
            bail!("bundle stone manifest {rel:?} is not valid");
        }
        refuse_symlinks_under(cwd, rel)?;
        let dest = cwd.join(rel);
        std::fs::create_dir_all(dest.parent().unwrap_or(cwd))?;
        std::fs::write(dest, body)?;
    }
    Ok(())
}

/// Carry the feed the packing host resolved against (`AVOCADO_REPO_URL`, else
/// the config's) so the hub installs the same SDK and packages. Kept as
/// written: the bundle is portable, and a `--bundle` replay on this host
/// reaches its loopback as it is.
pub fn carry_feed(env: &mut HashMap<String, String>, repo_url: Option<String>) {
    if let Some(url) = repo_url {
        env.insert("AVOCADO_REPO_URL".into(), url);
    }
}

/// For a job on this machine's avocado-vm: a loopback feed becomes the
/// address the VM reaches this host at.
pub fn feed_for_local_vm(meta: &mut BundleMeta) {
    if let Some(url) = meta.env.get_mut("AVOCADO_REPO_URL") {
        *url = crate::utils::vm::hub::guest_api_url(url);
    }
}

/// The carried feed, for the hub's own `sdk install`.
fn carried_feed(meta: &BundleMeta) -> Option<(&str, &str)> {
    meta.env
        .get("AVOCADO_REPO_URL")
        .map(|u| ("AVOCADO_REPO_URL", u.as_str()))
}

/// The `sdk install` child's env: the caller's `--env` values, which it needs
/// for `{{ env.K }}` in the avocado.yaml it reads in its own process, then the
/// feed the bundle carries, then offline mode when this process is offline
/// (the child re-reads it from `AVOCADO_OFFLINE`, not from our flag) or the
/// bundle carries the SDK's packages, whose release then needs no snapshot
/// lookup.
fn sdk_install_env(meta: &BundleMeta) -> HashMap<String, String> {
    let mut env = crate::utils::interpolation::env::flag_overrides();
    env.extend(carried_feed(meta).map(|(k, v)| (k.to_string(), v.to_string())));
    if meta.sdk_packages.is_some() || crate::utils::offline::is_offline() {
        env.insert("AVOCADO_OFFLINE".to_string(), "1".to_string());
    }
    if let Some(release) = meta.sdk_packages.as_ref().and_then(|p| p.release.clone()) {
        env.insert("AVOCADO_RELEASEVER".to_string(), release);
    }
    env
}

/// `path:` feed directories a bundle replay's machine does not have: every
/// resolved feed whose `kind` is [`crate::utils::feeds::FeedKind::Path`] and
/// whose `mount` is not currently a directory on disk. `mount` is already an
/// absolute host path by construction (`resolve_relative()` in `feeds.rs`),
/// so no further path resolution happens here.
///
/// A directory holding an earlier replay's stub also counts as missing, so a
/// retry still warns and still names the feed in a later failure.
///
/// A path occupied by something other than a directory (a plain file, a
/// broken symlink) matches `!dir.is_dir()` too and is included here - it is
/// not a true "missing feed", and [`stub_missing_path_feeds`] fails loudly on
/// it rather than papering over the obstruction.
fn missing_path_feed_dirs(
    feeds: &[crate::utils::feeds::ResolvedFeed],
) -> Vec<&crate::utils::feeds::ResolvedFeed> {
    feeds
        .iter()
        .filter(|f| {
            f.kind == crate::utils::feeds::FeedKind::Path
                && f.mount
                    .as_deref()
                    .is_some_and(|d| !d.is_dir() || is_stub_feed(d))
        })
        .collect()
}

/// Whether `dir` holds the stub this module writes, judged by its
/// `repodata/repomd.xml` matching the embedded one byte for byte. A retry in
/// the same work directory finds the earlier replay's stub this way; any other
/// `repomd.xml` is a real feed and is never touched.
fn is_stub_feed(dir: &Path) -> bool {
    std::fs::read(dir.join("repodata").join(EMPTY_REPODATA[0].0))
        .is_ok_and(|b| b == EMPTY_REPODATA[0].1)
}

/// An empty, valid repodata set (`repomd.xml` plus empty `primary`,
/// `filelists` and `other`), written byte for byte into a stubbed feed so the
/// replay needs no `createrepo_c` on the host. Generated once with
/// `createrepo_c --simple-md-filenames --general-compress-type gz
/// --no-database --revision 0 --set-timestamp-to-revision` over an empty
/// directory, which makes the bytes deterministic.
const EMPTY_REPODATA: [(&str, &[u8]); 4] = [
    (
        "repomd.xml",
        include_bytes!("provision_bundle/empty_repodata/repomd.xml"),
    ),
    (
        "primary.xml.gz",
        include_bytes!("provision_bundle/empty_repodata/primary.xml.gz"),
    ),
    (
        "filelists.xml.gz",
        include_bytes!("provision_bundle/empty_repodata/filelists.xml.gz"),
    ),
    (
        "other.xml.gz",
        include_bytes!("provision_bundle/empty_repodata/other.xml.gz"),
    ),
];

/// `path` with `.` and `..` components resolved without touching the disk
/// (the directory may not exist yet, so `canonicalize` is not an option).
fn lexically_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Stub an empty feed at each of `missing`'s directories, so `sdk install`'s
/// dnf run sees a valid (if empty) repo instead of hard-failing on a `path:`
/// feed directory this replaying machine never had. A package genuinely
/// needed from it still fails loudly later, through dnf's own resolution -
/// `feeds.rs`'s own materialization check is untouched for every other
/// caller.
///
/// A feed whose directory resolves outside `cwd` is refused, and nothing is
/// created for any feed in that case: the bundle does not rewrite
/// `repos.*.path`, so an absolute or `../` path would otherwise make the
/// replay (often root on a hub) create directories on a shared path and hide
/// a config mistake from other projects pointing at it.
///
/// The stub is created at the lexically cleaned path, and no directory on the
/// way from `cwd` to it may be a symlink ([`refuse_symlinks_under`]):
/// `create_dir_all` follows symlinks, so a `feeds -> /elsewhere` link would
/// otherwise move the write outside `cwd` after the lexical check passed.
///
/// A directory already holding the stub (an earlier replay in the same work
/// directory) is not rewritten, but it is still warned about and labelled, so
/// a retry reports the same stubbed feeds as the first replay. A directory
/// holding anything else never reaches here ([`missing_path_feed_dirs`]).
///
/// Returns one `repos.<name> (<path>)` label per feed it stubbed.
fn stub_missing_path_feeds(
    missing: &[&crate::utils::feeds::ResolvedFeed],
    cwd: &Path,
) -> Result<Vec<String>> {
    let root = lexically_clean(cwd);
    for f in missing {
        let Some(dir) = &f.mount else { continue };
        let Ok(rel) = lexically_clean(dir)
            .strip_prefix(&root)
            .map(Path::to_path_buf)
        else {
            bail!(
                "repos.{}: path feed {} is outside the replay directory {}; refusing to \
                 create it there. Packing projects should keep `path:` feeds inside the \
                 project directory",
                f.name,
                dir.display(),
                cwd.display()
            );
        };
        let rel = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if !rel.is_empty() {
            refuse_symlinks_under(&root, &rel)
                .with_context(|| format!("repos.{}: path feed {}", f.name, dir.display()))?;
        }
    }
    let mut stubbed = Vec::new();
    for f in missing {
        let Some(mount) = &f.mount else { continue };
        let dir = lexically_clean(mount);
        let repodata = dir.join("repodata");
        if !is_stub_feed(&dir) {
            std::fs::create_dir_all(&repodata).with_context(|| {
                format!(
                    "repos.{}: could not create stub feed directory {}",
                    f.name,
                    repodata.display()
                )
            })?;
            for (name, bytes) in EMPTY_REPODATA {
                std::fs::write(repodata.join(name), bytes).with_context(|| {
                    format!(
                        "repos.{}: could not write stub repodata under {}",
                        f.name,
                        repodata.display()
                    )
                })?;
            }
        }
        crate::utils::output::print_warning(
            &format!(
                "repos.{}: {} not found on this machine - stubbing an empty feed; \
                 replay fails separately if a package was actually needed from it",
                f.name,
                dir.display()
            ),
            OutputLevel::Normal,
        );
        stubbed.push(format!("repos.{} ({})", f.name, dir.display()));
    }
    Ok(stubbed)
}

/// The error for a failed replay `sdk install`. When feeds were stubbed empty,
/// names them: a locked package only they carried surfaces as a dnf "No
/// match", and the stub warning is far up a long job log.
fn sdk_install_failure(status: impl std::fmt::Display, stubbed: &[String]) -> anyhow::Error {
    let err = anyhow::anyhow!("avocado sdk install failed ({status})");
    if stubbed.is_empty() {
        err
    } else {
        err.context(format!(
            "path feeds missing on this machine were stubbed empty: {}; a package from \
             them may be the cause",
            stubbed.join(", ")
        ))
    }
}

/// A replay writes the bundle's avocado.yaml and avocado.lock into the
/// directory it runs in. Refuse one holding a project a replay didn't write
/// (no `.avocado-bundle/files.tsv`, which every replay writes before them);
/// a hub's work directory, reused job after job, passes.
fn check_replay_dir(cwd: &Path) -> Result<()> {
    if cwd.join(WORK_DIR).join("files.tsv").is_file() {
        return Ok(());
    }
    for f in ["avocado.yaml", "avocado.lock"] {
        if cwd.join(f).exists() {
            bail!(
                "{} was not written by a bundle replay, which would replace it; \
                 run `avocado provision --bundle` from an empty directory",
                cwd.join(f).display()
            );
        }
    }
    Ok(())
}

/// Rewrite the packing host's SDK path (`…/sdk/<arch>/…`) to this host's.
pub fn localize_env(meta: &BundleMeta) -> HashMap<String, String> {
    let from = format!("/sdk/{}/", sdk_arch_dir(&meta.sdk_host_arch));
    let to = format!("/sdk/{}/", sdk_arch_dir(std::env::consts::ARCH));
    meta.env
        .iter()
        .map(|(k, v)| (k.clone(), v.replace(&from, &to)))
        .collect()
}

/// A relative path below the prefix that is safe to `rm -rf` in quotes.
fn safe_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+/".contains(c))
}

/// A manifest file path: relative, no `..`, nothing that breaks the TSV.
fn plain_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "..")
        && !p.chars().any(|c| c.is_control())
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sdk_arch_dir(arch: &str) -> &str {
    match arch {
        "aarch64" | "arm64" => "aarch64",
        _ => "x86_64",
    }
}

/// What a job hands `--bundle`: the bundle.json plus where each blob is.
#[derive(Debug, Deserialize)]
pub struct BundleSpec {
    pub bundle_json: BundleMeta,
    pub blobs: Vec<SpecBlob>,
}

#[derive(Debug, Deserialize)]
pub struct SpecBlob {
    pub sha256: String,
    pub url: String,
}

/// Put blob `sha` into the cache from `src` (URL or local file), verified.
async fn fetch_blob(src: &str, sha: &str, cache: &Path) -> Result<()> {
    // The hash names files in the cache: anything but a sha256 (a `../`, a
    // path) could write or delete outside it, whichever caller passed it.
    if !is_sha256(sha) {
        bail!("bundle blob {sha:?} is not a sha256");
    }
    let dest = cache.join(sha);
    if dest.exists() {
        return Ok(());
    }
    let tmp = cache.join(format!(".{sha}.part"));
    if src.starts_with("http://") || src.starts_with("https://") {
        let mut res = reqwest::get(src).await.context("blob download")?;
        if !res.status().is_success() {
            bail!("blob {sha} download failed: HTTP {}", res.status());
        }
        let mut f = std::fs::File::create(&tmp)?;
        while let Some(chunk) = res.chunk().await? {
            f.write_all(&chunk)?;
        }
    } else {
        std::fs::copy(src, &tmp).with_context(|| format!("copy {src}"))?;
    }
    let got = sha256_file(&tmp)?;
    if got != sha {
        let _ = std::fs::remove_file(&tmp);
        bail!("blob {sha} is corrupt (got sha256 {got})");
    }
    std::fs::rename(&tmp, &dest)?;
    Ok(())
}

/// Shell that copies `from` to `to` when `from` exists; fails closed.
fn copy_if_present(from: &str, to: &str) -> String {
    let (f, t) = (
        crate::commands::rubicon::sh_quote(from),
        crate::commands::rubicon::sh_quote(to),
    );
    format!("if [ -f {f} ]; then mkdir -p \"$(dirname {t})\" && cp {f} {t} || exit 1; fi\n")
}

/// The container script for `--bundle ... -- <argv>`: the command as given,
/// each word quoted, nothing restored or provisioned.
fn exec_script(argv: &[String]) -> String {
    let words: Vec<String> = argv
        .iter()
        .map(|a| crate::commands::rubicon::sh_quote(a))
        .collect();
    format!("exec {}\n", words.join(" "))
}

pub struct BundleProvision {
    /// A spec.json from a job, or a local bundle directory from `--pack`.
    pub source: String,
    pub profile: Option<String>,
    pub env_vars: Option<HashMap<String, String>>,
    pub verbose: bool,
    /// Run this in the bundle's SDK container instead of provisioning
    /// (empty: provision). Same SDK, env and container args as the
    /// provision, so a tool there (boardctl) sees the USB devices it would.
    pub exec: Vec<String>,
}

impl BundleProvision {
    pub async fn execute(&self) -> Result<()> {
        let src = Path::new(&self.source);
        let (meta, locations): (BundleMeta, HashMap<String, String>) = if src.is_dir() {
            let meta: BundleMeta = serde_json::from_slice(&std::fs::read(src.join("bundle.json"))?)
                .context("bundle.json")?;
            let loc = meta
                .blobs()
                .into_iter()
                .map(|b| {
                    let p = src
                        .join("blobs")
                        .join(&b.sha256)
                        .to_string_lossy()
                        .into_owned();
                    (b.sha256, p)
                })
                .collect();
            (meta, loc)
        } else {
            let spec: BundleSpec = serde_json::from_slice(&std::fs::read(src)?)
                .with_context(|| format!("{} is not a bundle spec", src.display()))?;
            let loc = spec.blobs.into_iter().map(|b| (b.sha256, b.url)).collect();
            (spec.bundle_json, loc)
        };
        match (meta.format, &meta.sdk_packages) {
            (FORMAT, None) => {}
            (packages::FORMAT_WITH_PACKAGES, Some(p)) => p.check(std::env::consts::ARCH)?,
            (FORMAT, Some(_)) => {
                bail!("bundle format {FORMAT} cannot carry SDK packages, but the manifest has some")
            }
            (packages::FORMAT_WITH_PACKAGES, None) => bail!(
                "bundle format {} needs SDK packages, but the manifest has none",
                packages::FORMAT_WITH_PACKAGES
            ),
            (other, _) => bail!(
                "unsupported bundle format {other} (this CLI reads {FORMAT} and {})",
                packages::FORMAT_WITH_PACKAGES
            ),
        }
        for f in &meta.files {
            if !plain_rel(&f.path)
                || !is_sha256(&f.sha256)
                || !f.mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                bail!("bundle manifest entry {:?} is not valid", f.path);
            }
        }
        if meta.small_files.iter().any(|a| !is_sha256(&a.sha256)) {
            bail!("bundle small-file archive entry is not valid");
        }
        if let Some(bad) = meta.clear.iter().find(|p| !safe_rel(p)) {
            bail!("bundle path {bad:?} is not a plain relative path");
        }
        print_info(
            &format!(
                "Bundle: runtime '{}' for {} (packed {} by avocado {})",
                meta.runtime, meta.target, meta.created_at, meta.cli_version
            ),
            OutputLevel::Normal,
        );

        // Blob cache: fetch only what isn't here yet, keep only what this
        // bundle uses (bounds the disk to one bundle's worth). A command run
        // fetches no provisioning blobs but keeps any already cached for the
        // provision that usually follows.
        let cwd = std::env::current_dir()?;
        check_replay_dir(&cwd)?;
        let work = cwd.join(WORK_DIR);
        let cache = work.join("blobs");
        std::fs::create_dir_all(&cache)?;
        let needed = meta.blobs_for(!self.exec.is_empty());
        let (mut fetched, mut fetched_bytes) = (0, 0u64);
        for b in &needed {
            if cache.join(&b.sha256).exists() {
                continue;
            }
            let loc = locations
                .get(&b.sha256)
                .with_context(|| format!("no location for blob {}", b.sha256))?;
            fetch_blob(loc, &b.sha256, &cache).await?;
            fetched += 1;
            fetched_bytes += b.size;
        }
        print_info(
            &format!(
                "Blobs: {} needed, {fetched} fetched ({} MiB), {} cached",
                needed.len(),
                fetched_bytes >> 20,
                needed.len() - fetched
            ),
            OutputLevel::Normal,
        );
        let keep: HashSet<String> = meta.blobs().into_iter().map(|b| b.sha256).collect();
        for e in std::fs::read_dir(&cache)?.flatten() {
            if !keep.contains(&*e.file_name().to_string_lossy()) {
                let _ = std::fs::remove_file(e.path());
            }
        }

        unpack_ext_sources(&meta, &cwd, &cache)?;
        match &meta.sdk_packages {
            Some(set) => packages::unpack(set, &work, &cache)?,
            None => packages::remove_unpacked(&work)?,
        }
        // files.tsv first: it marks the directory as a replay's (see
        // `check_replay_dir`) before the project files are written.
        let tsv: String = meta
            .files
            .iter()
            .map(|f| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    f.sha256, f.mode, f.uid, f.gid, f.path
                )
            })
            .collect();
        std::fs::write(work.join("files.tsv"), tsv)?;
        std::fs::write(cwd.join("avocado.yaml"), &meta.avocado_yaml)?;
        std::fs::write(cwd.join("avocado.lock"), &meta.avocado_lock)?;

        let composed =
            crate::utils::config::Config::load_composed("avocado.yaml", Some(&meta.target))?;
        let config = &composed.config;
        // A `path:` feed directory the replaying machine never had (built on
        // the packing host, not carried in the bundle) would otherwise hard-
        // fail `sdk install`'s dnf run through `feeds.rs`'s own materialization
        // check; stub an empty, indexed feed there instead, same as a hub
        // reusing one work directory across repeated replays leaves an
        // already-present directory untouched.
        let stubbed_feeds = if let Some(feed_set) =
            crate::utils::feeds::ResolvedFeedSet::resolve(config, &meta.target, &cwd, None)?
        {
            stub_missing_path_feeds(&missing_path_feed_dirs(&feed_set.feeds), &cwd)?
        } else {
            Vec::new()
        };

        // The SDK matching the bundled lock. Reuses this directory's volume,
        // so later bundles for the same target skip the download.
        let exe = std::env::current_exe()?;
        let sdk = |action: &str| {
            let mut cmd = std::process::Command::new(&exe);
            cmd.args(["sdk", action, "--no-tui", "--target", &meta.target])
                .envs(sdk_install_env(&meta));
            cmd
        };
        let set_id = meta.sdk_packages.as_ref().map(|set| set.id.as_str());
        let installed = packages::begin_install(&work, set_id.is_some())?;
        // dnf keeps an installed package of the same version even when the
        // file differs, so only an empty SDK ends up with exactly this set, or
        // with the feed's packages after a carried set.
        let foreign = match set_id {
            Some(_) => installed.id.as_deref() != set_id,
            None => installed.any,
        };
        if foreign && VolumeState::load_from_current_dir()?.is_some() {
            print_info(
                "The SDK in this directory may hold packages that are not from this bundle; removing it first",
                OutputLevel::Normal,
            );
            let st = sdk("clean").status().context("run avocado sdk clean")?;
            if !st.success() {
                bail!("avocado sdk clean failed ({st})");
            }
        }
        let st = sdk("install")
            .args(meta.sdk_packages.iter().flat_map(|p| p.install_args()))
            .status()
            .context("run avocado sdk install")?;
        if !st.success() {
            return Err(sdk_install_failure(st, &stubbed_feeds));
        }
        packages::finish_install(&work, set_id)?;

        // Re-load composed config: `sdk install` just fetched and merged in
        // any remote (non-`path:`) extensions under `includes/`, which the
        // earlier load above (taken before `sdk install` ran, for the feed-
        // stub check) cannot see. `replay_container_args` below needs this
        // fresh view - a Docker-priming extension sourced remotely, like this
        // project's own `docker`/`nvidia-container-toolkit`, would otherwise
        // never be found and `--privileged` would silently never be injected.
        let composed =
            crate::utils::config::Config::load_composed("avocado.yaml", Some(&meta.target))?;
        let config = &composed.config;
        check_unsigned(config, &meta.runtime)?;
        let image = config
            .get_sdk_image()
            .context("No SDK container image specified in the bundled configuration")?;

        let docker_desktop = is_docker_desktop();
        let vm_routing = is_vm_routing_active();
        // Held until the container exits: dropping it deletes the private copy.
        let host_mounts = if replay_takes_host_mounts(docker_desktop, vm_routing) {
            crate::utils::host_mounts::HostMountsCopy::take()
        } else {
            None
        };
        let mut env = replay_env(
            localize_env(&meta),
            self.env_vars.clone().unwrap_or_default(),
            docker_desktop,
            vm_routing,
            Path::new("/run/avocado-agent.sock").exists(),
            host_mounts.is_some(),
        );
        if self.verbose {
            env.insert("AVOCADO_VERBOSE".into(), "1".into());
        }
        // The profile's state file, as `runtime provision` keeps it: this
        // directory's copy (never the packing host's) in before the hook,
        // and back out after it succeeds, so state persists across replays.
        let (state_in, state_out) = match self.profile.as_deref() {
            Some(profile) if self.exec.is_empty() => {
                let rel = config.get_provision_state_file(profile);
                if !plain_rel(&rel) {
                    bail!("provision state file {rel:?} must be a path inside the project");
                }
                let host = format!("/opt/src/{rel}");
                let ctr = crate::commands::runtime::provision::container_state_path(
                    &meta.target,
                    &meta.runtime,
                );
                env.insert("AVOCADO_PROVISION_STATE".into(), ctr.clone());
                (
                    copy_if_present(&host, &ctr),
                    format!(
                        "rc=$?; [ \"$rc\" -eq 0 ] || exit \"$rc\"\n{}",
                        copy_if_present(&ctr, &host)
                    ),
                )
            }
            _ => Default::default(),
        };
        let clear: String = meta
            .clear
            .iter()
            .map(|p| format!("rm -rf '{p}' || exit 1\n"))
            .collect();
        let small: String = meta
            .small_files
            .iter()
            .map(|a| {
                format!(
                    "tar --numeric-owner --xattrs --xattrs-include='*' -xzf \"$B/blobs/{}\" || exit 1\n",
                    a.sha256
                )
            })
            .collect();
        let script = if !self.exec.is_empty() {
            exec_script(&self.exec)
        } else {
            format!(
                r#"
cd "$AVOCADO_PREFIX" || exit 1
B=/opt/src/{WORK_DIR}
{clear}{small}while IFS=$'\t' read -r h mode uid gid path; do
    mkdir -p "$(dirname "$path")" && cp "$B/blobs/$h" "$path" && \
        chown "$uid:$gid" "$path" && chmod "$mode" "$path" || exit 1
done < "$B/files.tsv" || exit 1
echo "[INFO] Restored the bundle into $AVOCADO_PREFIX"
{state_in}{provision}{state_out}"#,
                provision = meta.provision_script,
            )
        };
        let ok = SdkContainer::new()
            .run_in_container(RunConfig {
                container_image: image.to_string(),
                target: meta.target.clone(),
                command: script,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                env_vars: Some(env),
                container_args: replay_container_args(
                    &composed,
                    &meta,
                    self.profile.as_deref(),
                    host_mounts.as_ref().map(|copy| copy.bind_arg()),
                    std::env::var("AVOCADO_USB_VIEW").ok().as_deref(),
                )?,
                // The restored includes are what the hook runs on: no live
                // extension sources mounted over them, read-write.
                ext_path_mounts: Some(HashMap::new()),
                ..Default::default()
            })
            .await
            .context("Failed to provision from bundle")?;
        if !self.exec.is_empty() {
            if !ok {
                bail!("{} failed in the bundle's SDK", self.exec[0]);
            }
            return Ok(());
        }
        if !ok {
            bail!("Failed to provision runtime '{}' from bundle", meta.runtime);
        }
        print_success(
            &format!(
                "Successfully provisioned runtime '{}' from bundle",
                meta.runtime
            ),
            OutputLevel::Normal,
        );
        Ok(())
    }
}

/// Whether a replay takes the host mount table. Replay has no remote dispatch,
/// hence the explicit `false` for live's `runs_on`.
fn replay_takes_host_mounts(docker_desktop: bool, vm_routing: bool) -> bool {
    host_mounts_export_applies(docker_desktop, false, vm_routing)
}

/// A replay's container env: the bundle's, then the caller's `--env`, then
/// the device env and the host-mount export, so a caller cannot redirect the
/// disk-safety check but can set the passthrough.
fn replay_env(
    bundle: HashMap<String, String>,
    caller: HashMap<String, String>,
    docker_desktop: bool,
    vm_routing: bool,
    agent_sock_exists: bool,
    host_mounts_bound: bool,
) -> HashMap<String, String> {
    let mut env = bundle;
    env.extend(caller);
    let device_env = replay_device_env(docker_desktop, vm_routing, agent_sock_exists, &env);
    env.extend(device_env);
    insert_provision_host_mounts_env(&mut env, host_mounts_bound);
    env
}

/// The device env a replay adds after the caller's `--env`, decided as
/// `runtime provision` decides it.
///
/// `AVOCADO_AGENT_SOCK` is set when the VM hosting the agent socket is routed
/// to, or the socket is local (already inside the avocado-vm).
/// `AVOCADO_USB_PASSTHROUGH` defaults to `0` under Docker Desktop, `1`
/// elsewhere, and a caller's value wins: under the avocado-vm a device imported
/// over USB/IP does reach the container, and only the caller knows.
fn replay_device_env(
    docker_desktop: bool,
    vm_routing: bool,
    agent_sock_exists: bool,
    caller: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    let passthrough = caller
        .get("AVOCADO_USB_PASSTHROUGH")
        .cloned()
        .unwrap_or_else(|| if docker_desktop { "0" } else { "1" }.to_string());
    env.insert("AVOCADO_USB_PASSTHROUGH".to_string(), passthrough);
    if vm_routing || agent_sock_exists {
        env.insert(
            "AVOCADO_AGENT_SOCK".to_string(),
            "/run/avocado-agent.sock".to_string(),
        );
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_blob_hash_that_is_not_a_sha256_never_names_a_file() {
        let cache = tempfile::tempdir().unwrap();
        let e = fetch_blob("/dev/null", "../../escape", cache.path())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not a sha256"), "{e}");
        assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 0);
    }

    /// Pack as `assemble` does: only what the target's runtimes need.
    fn pack(cfg: &Path, blobs: &Path) -> (Vec<ExtSourceArchive>, String) {
        let composed = Config::load_composed(cfg, Some("t")).unwrap();
        pack_ext_sources(
            cfg,
            "t",
            &required_extensions(&composed, "t").unwrap(),
            blobs,
        )
        .unwrap()
    }

    #[test]
    fn exec_runs_the_command_as_given_and_nothing_else() {
        let argv: Vec<String> = ["boardctl", "recovery", "it's; rm -rf /"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            exec_script(&argv),
            "exec 'boardctl' 'recovery' 'it'\\''s; rm -rf /'\n"
        );
    }

    #[test]
    fn state_is_copied_only_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let (from, to) = (tmp.path().join("a.state"), tmp.path().join("x/y/b.state"));
        let run = || {
            std::process::Command::new("sh")
                .args([
                    "-c",
                    &copy_if_present(&from.to_string_lossy(), &to.to_string_lossy()),
                ])
                .status()
                .unwrap()
        };
        assert!(run().success(), "nothing to copy is not an error");
        assert!(!to.exists());
        std::fs::write(&from, "n=1").unwrap();
        assert!(run().success());
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "n=1");
    }

    #[test]
    fn the_packing_hosts_feed_rides_along_and_only_a_local_vm_job_rewrites_it() {
        let mut env = HashMap::new();
        carry_feed(&mut env, None);
        assert!(env.is_empty(), "no feed configured: nothing carried");
        // The bundle keeps the URL as written: a replay on this host reaches
        // its own loopback.
        carry_feed(&mut env, Some("http://localhost:8086".into()));
        assert_eq!(env["AVOCADO_REPO_URL"], "http://localhost:8086");

        let mut meta: BundleMeta = serde_json::from_value(serde_json::json!({
            "format": FORMAT, "target": "t", "runtime": "r", "sdk_host_arch": "x86_64",
            "env": env, "avocado_yaml": "", "avocado_lock": "", "provision_script": "",
            "clear": [], "files": [], "small_files": [], "created_at": "", "cli_version": ""
        }))
        .unwrap();
        assert_eq!(
            carried_feed(&meta),
            Some(("AVOCADO_REPO_URL", "http://localhost:8086"))
        );
        // Submitted to this machine's VM: the guest's way to the host.
        feed_for_local_vm(&mut meta);
        assert_eq!(meta.env["AVOCADO_REPO_URL"], "http://10.0.2.2:8086");
        meta.env
            .insert("AVOCADO_REPO_URL".into(), "http://10.10.0.10:8086".into());
        feed_for_local_vm(&mut meta);
        assert_eq!(meta.env["AVOCADO_REPO_URL"], "http://10.10.0.10:8086");
    }

    /// A hub replays `provision --bundle ... --env K=V`: the `sdk install` child
    /// re-reads avocado.yaml in its own process, so it needs the `--env` values
    /// in its env, next to the carried feed.
    #[test]
    #[serial_test::serial]
    fn the_sdk_install_child_gets_the_callers_env() {
        let meta: BundleMeta = serde_json::from_value(serde_json::json!({
            "format": FORMAT, "target": "t", "runtime": "r", "sdk_host_arch": "x86_64",
            "env": {"AVOCADO_REPO_URL": "http://feed:8086"}, "avocado_yaml": "",
            "avocado_lock": "", "provision_script": "", "clear": [], "files": [],
            "small_files": [], "created_at": "", "cli_version": ""
        }))
        .unwrap();
        crate::utils::interpolation::env::set_flag_overrides(HashMap::from([(
            "BOARD_REV".to_string(),
            "b2".to_string(),
        )]));
        let env = sdk_install_env(&meta);
        crate::utils::interpolation::env::set_flag_overrides(HashMap::new());
        assert_eq!(env["BOARD_REV"], "b2");
        assert_eq!(env["AVOCADO_REPO_URL"], "http://feed:8086");
    }

    #[test]
    #[serial_test::serial(offline)]
    fn the_sdk_install_child_is_told_offline_explicitly_only_when_offline() {
        let meta: BundleMeta = serde_json::from_value(serde_json::json!({
            "format": FORMAT, "target": "t", "runtime": "r", "sdk_host_arch": "x86_64",
            "env": {}, "avocado_yaml": "", "avocado_lock": "", "provision_script": "",
            "clear": [], "files": [], "small_files": [], "created_at": "", "cli_version": ""
        }))
        .unwrap();
        crate::utils::offline::set_offline(true);
        let offline = sdk_install_env(&meta);
        crate::utils::offline::set_offline(false);
        let online = sdk_install_env(&meta);
        assert_eq!(
            offline.get("AVOCADO_OFFLINE").map(String::as_str),
            Some("1")
        );
        assert!(!online.contains_key("AVOCADO_OFFLINE"), "{online:?}");
    }

    #[test]
    fn templated_path_sources_are_rewritten_too() {
        // The path itself is templated (on the board), not just the name: the
        // bundled config must still point at the carried copy.
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("extensions/bsp-b1");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\ndefault_target_board: b1\nextensions:\n  bsp-{{ avocado.target.board }}:\n    source:\n      type: path\n      path: ../extensions/bsp-{{ avocado.target.board }}\n",
        )
        .unwrap();
        let (a, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].name, "bsp-b1");
        assert!(yaml.contains(".avocado-bundle/ext/bsp-b1"), "{yaml}");
        assert!(!yaml.contains("../extensions"), "{yaml}");
    }

    /// A bundle replay's own fixture: an avocado.yaml with one runtime and a
    /// `BundleMeta` naming it, so `replay_container_args` resolves the
    /// runtime's merged entry the same way a real replay would.
    fn composed_and_meta(
        content: &str,
        runtime: &str,
        target: &str,
    ) -> (tempfile::TempDir, ComposedConfig, BundleMeta) {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("avocado.yaml");
        std::fs::write(&cfg, content).unwrap();
        let composed = Config::load_composed(&cfg, Some(target)).unwrap();
        let meta = BundleMeta {
            format: FORMAT,
            target: target.to_string(),
            runtime: runtime.to_string(),
            sdk_host_arch: "x86_64".to_string(),
            env: HashMap::new(),
            avocado_yaml: String::new(),
            avocado_lock: String::new(),
            provision_script: String::new(),
            clear: vec![],
            files: vec![],
            small_files: vec![],
            created_at: String::new(),
            cli_version: String::new(),
            rubicon: None,
            ext_sources: vec![],
            src_includes: vec![],
            stone_manifest: None,
            sdk_packages: None,
        };
        (tmp, composed, meta)
    }

    #[test]
    fn replay_container_args_gets_privileged_when_runtime_primes_docker() {
        let (_tmp, composed, meta) = composed_and_meta(
            r#"
sdk:
  image: "test-image"

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - app
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    docker_images:
      - { image: redis, tag: "7" }
"#,
            "test-runtime",
            "x86_64",
        );
        let args = replay_container_args(&composed, &meta, None, None, None)
            .unwrap()
            .unwrap_or_default();
        assert!(args.contains(&"--privileged".to_string()), "{args:?}");
    }

    #[test]
    fn replay_container_args_unaffected_when_runtime_does_not_prime_docker() {
        let (_tmp, composed, meta) = composed_and_meta(
            r#"
sdk:
  image: "test-image"

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - app
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
"#,
            "test-runtime",
            "x86_64",
        );
        let args = replay_container_args(&composed, &meta, None, None, None)
            .unwrap()
            .unwrap_or_default();
        assert!(
            !args.contains(&"--privileged".to_string()),
            "today's behavior: no priming, no injected flag - {args:?}"
        );
    }

    #[test]
    fn replay_container_args_respects_explicit_privileged_false() {
        let (_tmp, composed, meta) = composed_and_meta(
            r#"
sdk:
  image: "test-image"

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - app
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    docker_images:
      - { image: redis, tag: "7" }

provision_profiles:
  safe:
    container:
      privileged: false
"#,
            "test-runtime",
            "x86_64",
        );
        let args = replay_container_args(&composed, &meta, Some("safe"), None, None)
            .unwrap()
            .unwrap_or_default();
        assert_eq!(
            args,
            ["--privileged=false"],
            "the profile's explicit setting must survive the automatic injection: {args:?}"
        );
    }

    #[test]
    fn only_the_targets_extensions_and_their_dependencies_are_carried() {
        // `bsp` is the runtime's and depends on `dep`; `other` belongs to no
        // runtime here and its checkout is absent: packing must not need it.
        let tmp = tempfile::tempdir().unwrap();
        for e in ["bsp", "dep"] {
            std::fs::create_dir_all(tmp.path().join(e)).unwrap();
            std::fs::write(tmp.path().join(e).join("avocado.yaml"), "{}\n").unwrap();
        }
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\nruntimes:\n  r:\n    extensions: [bsp]\nextensions:\n  bsp:\n    source: { type: path, path: ../bsp }\n    depends_on: [dep]\n  dep:\n    source: { type: path, path: ../dep }\n  other:\n    source: { type: path, path: ../other }\n",
        )
        .unwrap();
        let (a, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        let mut names: Vec<_> = a.iter().map(|x| x.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["bsp", "dep"]);
        assert!(yaml.contains("../other"), "left as written: {yaml}");
    }

    #[test]
    fn path_sources_resolve_against_src_dir_and_the_replay_drops_it() {
        // The config sits in runtimes/b1 with `src_dir: ../..` (the repo
        // root): `path: bsp` is <root>/bsp, not runtimes/b1/bsp.
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("bsp");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
        let project = tmp.path().join("runtimes/b1");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "src_dir: ../..\ndefault_target: t\nextensions:\n  bsp:\n    source:\n      type: path\n      path: bsp\n",
        )
        .unwrap();
        let (a, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        assert_eq!(a.len(), 1);
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert!(doc.get("src_dir").is_none(), "{yaml}");
        assert_eq!(
            doc["extensions"]["bsp"]["source"]["path"].as_str(),
            Some(".avocado-bundle/ext/bsp")
        );
    }

    #[test]
    fn path_sourced_image_sections_travel_inline() {
        // The rootfs comes from a fragment beside the project; the hub has
        // no such directory, so the bundled config carries the section.
        let tmp = tempfile::tempdir().unwrap();
        let frag = tmp.path().join("os/rootfs");
        std::fs::create_dir_all(&frag).unwrap();
        std::fs::write(
            frag.join("avocado.yaml"),
            "rootfs:\n  filesystem: erofs-lz4\n  packages:\n    pkg-rootfs: '*'\n",
        )
        .unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\nrootfs:\n  source:\n    type: path\n    path: ../os/rootfs\n",
        )
        .unwrap();
        let (_, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert!(doc["rootfs"].get("source").is_none(), "{yaml}");
        assert_eq!(doc["rootfs"]["filesystem"].as_str(), Some("erofs-lz4"));

        // And the replay composes it with the fragment gone.
        std::fs::remove_dir_all(&frag).unwrap();
        let hub = tmp.path().join("hub");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(hub.join("avocado.yaml"), &yaml).unwrap();
        let composed = Config::load_composed(hub.join("avocado.yaml"), Some("t")).unwrap();
        let rootfs = composed
            .config
            .resolve_rootfs(&composed.merged_value, "t", None)
            .unwrap();
        assert_eq!(
            crate::utils::config::rootfs_filesystem(rootfs.as_ref()),
            "erofs-lz4"
        );
    }

    #[test]
    fn config_references_in_path_sources_are_rewritten() {
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("extensions/bsp");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\next_root: ../extensions\nextensions:\n  bsp:\n    source:\n      type: path\n      path: '{{ config.ext_root }}/bsp'\n",
        )
        .unwrap();
        let (a, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        assert_eq!(a.len(), 1);
        assert!(yaml.contains(".avocado-bundle/ext/bsp"), "{yaml}");
        assert!(!yaml.contains("ext_root }}/bsp"), "{yaml}");
    }

    #[test]
    #[serial_test::serial]
    fn the_bundle_pins_the_board_it_was_built_for() {
        // The host resolved board b2 (here from the sole runtime's
        // target_board; on a bench, usually AVOCADO_TARGET_BOARD), not the
        // config's default b1. The hub has neither, so the bundled config
        // must name b2 itself.
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("extensions/bsp-b2");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\ndefault_target_board: b1\nruntimes:\n  r:\n    target_board: b2\n    extensions: ['bsp-{{ avocado.target.board }}']\nextensions:\n  bsp-{{ avocado.target.board }}:\n    source:\n      type: path\n      path: ../extensions/bsp-{{ avocado.target.board }}\n",
        )
        .unwrap();
        let (a, yaml) = pack(&cfg, &tmp.path().join("blobs"));
        assert_eq!(a[0].name, "bsp-b2");
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(doc["default_target_board"].as_str(), Some("b2"), "{yaml}");
    }

    /// The bundle pins the runtime the pack resolved `{{ avocado.runtime }}`
    /// with: `AVOCADO_RUNTIME` on the packing host (which the hub lacks), else
    /// `default_runtime`, matched against the interpolated runtime names.
    #[test]
    #[serial_test::serial] // sets AVOCADO_RUNTIME
    fn the_bundle_pins_the_runtime_the_pack_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("avocado.yaml");
        let pinned = |yaml: &str, env: Option<&str>| {
            std::fs::write(&cfg, yaml).unwrap();
            match env {
                Some(rt) => std::env::set_var("AVOCADO_RUNTIME", rt),
                None => std::env::remove_var("AVOCADO_RUNTIME"),
            }
            let (_, out) = pack(&cfg, &tmp.path().join("blobs"));
            std::env::remove_var("AVOCADO_RUNTIME");
            let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
            doc["default_runtime"].as_str().map(String::from)
        };
        let plain = "default_target: t\ndefault_runtime: dev\nruntimes:\n  dev: {}\n  r: {}\n";
        assert_eq!(pinned(plain, Some("r")).as_deref(), Some("r"));
        // No AVOCADO_RUNTIME: the pack resolved `dev`, so the hub must too,
        // whichever runtime is provisioned.
        assert_eq!(pinned(plain, None).as_deref(), Some("dev"));
        let templated = "default_target: t\nalt_name: alt\ndefault_runtime: dev\nruntimes:\n  dev: {}\n  '{{ config.alt_name }}': {}\n";
        assert_eq!(pinned(templated, Some("alt")).as_deref(), Some("alt"));
    }

    /// The replay writes the stone manifest on the host before the SDK
    /// container starts: never through a symlink in the replay directory.
    #[test]
    #[cfg(unix)]
    fn a_stone_manifest_is_never_written_through_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let (hub, outside) = (tmp.path().join("hub"), tmp.path().join("outside"));
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, hub.join("boards")).unwrap();
        std::os::unix::fs::symlink(outside.join("f"), hub.join("m.json")).unwrap();
        for rel in ["boards/stone.json", "m.json"] {
            let mut meta = meta("x86_64");
            meta.stone_manifest = Some((rel.into(), "{}".into()));
            assert!(unpack_ext_sources(&meta, &hub, &hub).is_err(), "{rel}");
        }
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    #[serial_test::serial] // reads AVOCADO_TARGET_BOARD, which serial tests set
    fn a_board_chosen_over_the_runtimes_own_is_pinned_over_it() {
        // Packed with AVOCADO_TARGET_BOARD=b2 while the runtime says b1: the
        // hub, without the env, must still compose b2.
        let mut doc: serde_yaml::Value = serde_yaml::from_str(
            "default_target_board: b0\nruntimes:\n  r:\n    target_board: b1\n",
        )
        .unwrap();
        pin_board(&mut doc, "b2");
        assert_eq!(doc["default_target_board"].as_str(), Some("b2"));
        let ctx =
            crate::utils::interpolation::AvocadoContext::from_main_config(&doc, Some("t"), None);
        assert_eq!(ctx.target_board.as_deref(), Some("b2"));
        // A runtime that names no board is left alone.
        let mut doc: serde_yaml::Value = serde_yaml::from_str("runtimes:\n  s: {}\n").unwrap();
        pin_board(&mut doc, "b2");
        assert!(doc["runtimes"]["s"].get("target_board").is_none());
    }

    #[test]
    fn path_extensions_travel_in_the_bundle_and_unpack_where_its_config_points() {
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("bsp");
        std::fs::create_dir_all(ext.join("stone")).unwrap();
        std::fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
        std::fs::write(ext.join("stone/x.json"), "{}").unwrap();
        std::fs::create_dir_all(ext.join(".git")).unwrap();
        std::fs::write(ext.join(".git/HEAD"), "ref").unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let cfg = project.join("avocado.yaml");
        std::fs::write(
            &cfg,
            "default_target: t\nextensions:\n  bsp-{{ avocado.target }}:\n    source:\n      type: path\n      path: ../bsp\n  pkg:\n    source:\n      type: package\n      version: '*'\n",
        )
        .unwrap();
        let blobs = tmp.path().join("blobs");
        let (a, yaml) = pack(&cfg, &blobs);
        assert_eq!(a.len(), 1, "only the path source is carried");
        assert_eq!(a[0].name, "bsp-t");
        // Deterministic: packing again gives the same blob.
        let (b, _) = pack(&cfg, &blobs);
        assert_eq!(a[0].sha256, b[0].sha256);
        assert!(yaml.contains(".avocado-bundle/ext/bsp-t"), "{yaml}");
        assert!(!yaml.contains("../bsp"), "{yaml}");

        let meta = BundleMeta {
            format: FORMAT,
            target: "t".into(),
            runtime: "r".into(),
            sdk_host_arch: "x86_64".into(),
            env: HashMap::new(),
            avocado_yaml: yaml,
            avocado_lock: String::new(),
            provision_script: String::new(),
            clear: vec![],
            files: vec![],
            small_files: vec![],
            created_at: String::new(),
            cli_version: String::new(),
            rubicon: None,
            ext_sources: a,
            src_includes: vec![],
            stone_manifest: None,
            sdk_packages: None,
        };
        assert!(meta
            .blobs()
            .iter()
            .any(|x| x.sha256 == meta.ext_sources[0].sha256));
        let hub = tmp.path().join("hub");
        std::fs::create_dir_all(&hub).unwrap();
        unpack_ext_sources(&meta, &hub, &blobs).unwrap();
        let got = hub.join(".avocado-bundle/ext/bsp-t");
        assert!(got.join("avocado.yaml").is_file());
        assert!(got.join("stone/x.json").is_file());
        assert!(!got.join(".git").exists(), "repo metadata stays home");
    }

    #[test]
    fn project_stone_includes_travel_and_unpack_at_the_same_path() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join("carrier/stone/dtb")).unwrap();
        std::fs::write(proj.join("carrier/stone/dtb/u-boot.dtb"), "dtb").unwrap();
        let blobs = tmp.path().join("blobs");
        let inc = pack_src_includes(&proj, " ./carrier//stone/\n", &blobs).unwrap();
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].path, "carrier/stone");
        for bad in ["../x", "a/../b", ".", ".avocado-bundle/x"] {
            assert!(
                pack_src_includes(&proj, bad, &blobs).is_err(),
                "{bad} must be refused"
            );
        }
        let mut m = meta("x86_64");
        m.src_includes = inc;
        assert!(m
            .blobs_for(true)
            .iter()
            .any(|b| b.sha256 == m.src_includes[0].sha256));
        let hub = tmp.path().join("hub");
        std::fs::create_dir_all(hub.join("carrier/stone/stale")).unwrap();
        unpack_ext_sources(&m, &hub, &blobs).unwrap();
        assert_eq!(
            std::fs::read_to_string(hub.join("carrier/stone/dtb/u-boot.dtb")).unwrap(),
            "dtb"
        );
        assert!(
            !hub.join("carrier/stone/stale").exists(),
            "replaced, not merged"
        );
    }

    /// A runtime's `stone_manifest` is a project file: it travels with the
    /// bundle and lands at the same path in the replay's directory.
    #[test]
    fn a_project_stone_manifest_travels_and_lands_at_the_same_path() {
        let m = project_manifest("./boards//stone.json", "{}".into()).unwrap();
        assert_eq!(m, ("boards/stone.json".to_string(), "{}".to_string()));
        for bad in ["../x.json", "a/../b.json", ".avocado-bundle/m.json"] {
            assert!(project_manifest(bad, String::new()).is_err(), "{bad}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut meta = meta("x86_64");
        meta.stone_manifest = Some(m);
        unpack_ext_sources(&meta, tmp.path(), tmp.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("boards/stone.json")).unwrap(),
            "{}"
        );
    }

    #[test]
    fn a_replay_never_replaces_a_project_it_did_not_write() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        check_replay_dir(d).expect("an empty directory is fine");
        std::fs::write(d.join("avocado.lock"), "{}").unwrap();
        let e = check_replay_dir(d).unwrap_err().to_string();
        assert!(e.contains("avocado.lock"), "{e}");
        std::fs::write(d.join("avocado.yaml"), "default_target: t\n").unwrap();
        assert!(check_replay_dir(d).is_err(), "a project is refused");
        // A directory an earlier replay wrote (a hub's work dir) is reused.
        std::fs::create_dir_all(d.join(WORK_DIR)).unwrap();
        std::fs::write(d.join(WORK_DIR).join("files.tsv"), "").unwrap();
        check_replay_dir(d).expect("a replay's own files are replaced");
    }

    #[test]
    fn bundles_without_extension_sources_still_parse() {
        let old = r#"{"format":2,"target":"t","runtime":"r","sdk_host_arch":"x86_64","env":{},
            "avocado_yaml":"","avocado_lock":"","provision_script":"","clear":[],"files":[],
            "small_files":[],"created_at":"","cli_version":""}"#;
        let m: BundleMeta = serde_json::from_str(old).unwrap();
        assert!(m.ext_sources.is_empty());
        assert!(!serde_json::to_string(&m).unwrap().contains("ext_sources"));
    }

    #[test]
    fn bundle_rubicon_carries_only_referenced_run_profiles() {
        let config: Config = serde_yaml::from_str(
            r#"
rubicon:
  run:
    off: [ { out: { power: "off" } } ]
    enter: [ { run: off }, { out: { ssr1: "on" } } ]
    check: [ { wait_ms: 5 } ]
    unused: [ { wait_ms: 1 } ]
provision:
  tegraflash:
    rubicon: { before: enter, after: check }
  noop: {}
"#,
        )
        .unwrap();
        let r = bundle_rubicon(&config, Some("tegraflash".into()))
            .unwrap()
            .unwrap();
        assert_eq!(r.default_profile.as_deref(), Some("tegraflash"));
        assert_eq!(r.profiles.keys().collect::<Vec<_>>(), ["tegraflash"]);
        assert_eq!(r.run.keys().collect::<Vec<_>>(), ["check", "enter"]);
        // The hub reads it as JSON: steps are single-key objects.
        let json = serde_json::to_value(&r).unwrap();
        // `run:` is expanded for the hub.
        assert_eq!(
            json["run"]["enter"],
            serde_json::json!([{"out": {"power": "off"}}, {"out": {"ssr1": "on"}}])
        );

        let none: Config = serde_yaml::from_str("provision:\n  usb: {}\n").unwrap();
        assert!(bundle_rubicon(&none, None).unwrap().is_none());

        // No hooks, but the hub still needs the console rate and the wiring.
        let console: Config = serde_yaml::from_str(
            "rubicon:\n  console: { baud: 921600 }\n  wiring: { ssr1: REC }\nprovision:\n  usb: {}\n",
        )
        .unwrap();
        let r = bundle_rubicon(&console, None).unwrap().unwrap();
        assert!(r.profiles.is_empty() && r.run.is_empty());
        assert_eq!(r.console.and_then(|c| c.baud), Some(921600));
        assert_eq!(r.wiring["ssr1"], "REC");
    }

    #[test]
    fn a_signing_runtime_cannot_be_bundled() {
        let signed: Config =
            serde_yaml::from_str("runtimes:\n  dev:\n    signing:\n      key: my-key\n").unwrap();
        let e = check_unsigned(&signed, "dev").unwrap_err().to_string();
        assert!(e.contains("my-key"), "{e}");
        check_unsigned(&signed, "other").expect("another runtime does not sign");
    }

    #[test]
    fn stone_default_profile_reads_the_manifest() {
        let m = r#"{"runtime":{"provision_default":"tegraflash"},"provision":{"profiles":{}}}"#;
        assert_eq!(
            crate::commands::profiles::stone_default_profile(m).as_deref(),
            Some("tegraflash")
        );
        assert_eq!(crate::commands::profiles::stone_default_profile("{}"), None);
    }

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn meta(arch: &str) -> BundleMeta {
        BundleMeta {
            format: FORMAT,
            target: "jetson-orin-nano".into(),
            runtime: "dev".into(),
            sdk_host_arch: arch.into(),
            env: HashMap::from([(
                "AVOCADO_STONE_INCLUDE_PATHS".into(),
                format!("/opt/_avocado/t/sdk/{arch}/stone:/opt/_avocado/t/includes/bsp/stone"),
            )]),
            avocado_yaml: String::new(),
            avocado_lock: String::new(),
            provision_script: String::new(),
            clear: vec![],
            files: vec![
                FileEntry {
                    path: "output/runtimes/dev/stone/rootfs.erofs".into(),
                    sha256: A.into(),
                    size: 10,
                    mode: "644".into(),
                    uid: 0,
                    gid: 0,
                },
                FileEntry {
                    path: "runtimes/dev/var-staging/lib/avocado/images/x.raw".into(),
                    sha256: A.into(),
                    size: 10,
                    mode: "644".into(),
                    uid: 0,
                    gid: 0,
                },
                FileEntry {
                    path: "output/runtimes/dev/stone/esp.img".into(),
                    sha256: B.into(),
                    size: 5,
                    mode: "644".into(),
                    uid: 0,
                    gid: 0,
                },
            ],
            small_files: vec![SmallArchive {
                root: "output/runtimes/dev/stone".into(),
                sha256: "c".repeat(64),
                size: 1,
            }],
            created_at: String::new(),
            cli_version: String::new(),
            rubicon: None,
            ext_sources: vec![],
            src_includes: vec![],
            stone_manifest: None,
            sdk_packages: None,
        }
    }

    #[test]
    fn identical_files_are_one_blob() {
        let m = meta("x86_64");
        let blobs = m.blobs();
        assert_eq!(blobs.len(), 3, "A once, B once, the small-files archive");
        assert_eq!(m.total_bytes(), 10 + 5 + 1);
    }

    #[test]
    fn a_command_run_fetches_only_extension_sources() {
        let mut m = meta("x86_64");
        m.ext_sources = vec![ExtSourceArchive {
            name: "bsp".into(),
            sha256: "d".repeat(64),
            size: 2,
        }];
        assert_eq!(m.blobs_for(false).len(), 4);
        let exec = m.blobs_for(true);
        assert_eq!(exec.len(), 1);
        assert_eq!(exec[0].sha256, "d".repeat(64));
    }

    #[test]
    fn files_tsv_round_trip() {
        let f = parse_files_tsv(&format!(
            "{A}\t10\t755\t0\t0\tkernel/6.18/Image\n{B}\t5\t700\t998\t997\ta b/c\n"
        ))
        .unwrap();
        assert_eq!(f[0].path, "kernel/6.18/Image");
        assert_eq!(f[0].mode, "755");
        assert_eq!(f[1].path, "a b/c");
        assert_eq!((f[1].uid, f[1].gid), (998, 997));
        assert!(parse_files_tsv("nope").is_err());
    }

    #[test]
    fn bundles_packed_before_owners_were_kept_default_to_root() {
        let f: FileEntry = serde_json::from_value(serde_json::json!(
            {"path": "x", "sha256": A, "size": 1, "mode": "644"}
        ))
        .unwrap();
        assert_eq!((f.uid, f.gid), (0, 0));
    }

    #[test]
    fn localize_rewrites_only_the_sdk_arch() {
        let env = localize_env(&meta("aarch64"));
        let here = sdk_arch_dir(std::env::consts::ARCH);
        assert_eq!(
            env["AVOCADO_STONE_INCLUDE_PATHS"],
            format!("/opt/_avocado/t/sdk/{here}/stone:/opt/_avocado/t/includes/bsp/stone")
        );
    }

    #[test]
    fn manifest_paths_are_validated() {
        assert!(plain_rel("runtimes/dev/var-staging/lib/docker/a b"));
        for bad in ["", "/etc/x", "../x", "a/../b", "a\tb", "a\nb"] {
            assert!(!plain_rel(bad), "{bad:?}");
        }
        assert!(safe_rel("output/runtimes/dev/stone"));
        for bad in ["", "/etc", "../x", "a//b", "a b", "a'b", "a;rm"] {
            assert!(!safe_rel(bad), "{bad:?}");
        }
    }

    #[test]
    fn pack_tail_is_valid_sh_and_fails_closed() {
        let tail = pack_tail("dev", "jetson-orin-nano");
        assert!(!tail.contains(&hook_call("dev", "jetson-orin-nano")));
        assert!(tail.contains("|| exit 1"));
        let st = std::process::Command::new("sh")
            .args(["-n", "-c", &tail])
            .status()
            .unwrap();
        assert!(st.success());
    }

    /// A small-files archive depends on content only: var-staging is a fresh
    /// copy every build, so its atime and ctime always differ.
    #[test]
    fn small_files_archive_ignores_atime_and_ctime() {
        let dir = std::env::temp_dir().join(format!("bundle-pax-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("t")).unwrap();
        std::fs::write(dir.join("t/f"), "x").unwrap();
        let hash = || {
            let out = std::process::Command::new("sh")
                .current_dir(&dir)
                .args([
                    "-c",
                    &format!("find t > list && {SMALL_TAR} -cf - -T list | sha256sum"),
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let a = hash();
        std::thread::sleep(std::time::Duration::from_millis(20));
        // chmod there and back: same content and mode, new ctime.
        let st = std::process::Command::new("sh")
            .current_dir(&dir)
            .args(["-c", "cat t/f >/dev/null && chmod 600 t/f && chmod 644 t/f"])
            .status()
            .unwrap();
        assert!(st.success());
        assert_eq!(a, hash());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pack's split must be exact: every regular file is large xor small.
    #[test]
    fn large_and_small_partition_the_tree() {
        let dir = std::env::temp_dir().join(format!("bundle-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("t/sub")).unwrap();
        std::fs::write(dir.join("t/big"), vec![0u8; LARGE_FILE as usize]).unwrap();
        std::fs::write(dir.join("t/sub/small"), vec![0u8; LARGE_FILE as usize - 1]).unwrap();
        let run = |extra: &str| {
            let out = std::process::Command::new("sh")
                .current_dir(&dir)
                .args([
                    "-c",
                    &format!("find t -type f -size +{}c {extra} | sort", LARGE_FILE - 1),
                ])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(run("-print"), "t/big\n");
        let small = std::process::Command::new("sh")
            .current_dir(&dir)
            .args([
                "-c",
                &format!("find t -type f -size +{}c -o -print | sort", LARGE_FILE - 1),
            ])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(small.stdout).unwrap(),
            "t\nt/sub\nt/sub/small\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A minimal composed config resolving to one `path:` feed named `local`,
    /// with `path` written as-is (`./x`, `../x` or absolute) and resolved
    /// against `config_dir`.
    fn resolve_one_path_feed(
        config_dir: &Path,
        path: &str,
    ) -> crate::utils::feeds::ResolvedFeedSet {
        let cfg: Config = serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [local]\nrepos:\n  local:\n    path: {path}\n"
        ))
        .unwrap();
        crate::utils::feeds::ResolvedFeedSet::resolve(&cfg, "t", config_dir, None)
            .unwrap()
            .unwrap()
    }

    /// The text of the `<data type="{kind}">` block in `repomd`.
    fn repomd_block<'a>(repomd: &'a str, kind: &str) -> &'a str {
        let start = repomd
            .find(&format!("<data type=\"{kind}\">"))
            .unwrap_or_else(|| panic!("no {kind} entry in repomd.xml"));
        let rest = &repomd[start..];
        &rest[..rest.find("</data>").unwrap()]
    }

    fn repomd_field<'a>(block: &'a str, tag: &str) -> &'a str {
        // The opening tag may carry attributes (`<checksum type="sha256">`).
        let open = block.find(&format!("<{tag}")).unwrap();
        let from = open + block[open..].find('>').unwrap() + 1;
        &block[from..from + block[from..].find(&format!("</{tag}>")).unwrap()]
    }

    /// No host `createrepo_c` or dnf is needed to replay, so the embedded set
    /// is checked here directly: every file repomd.xml names exists in the
    /// embedded set, and its recorded size and sha256 (compressed and
    /// uncompressed) match the bytes, and each is well-formed and empty.
    #[test]
    fn embedded_empty_repodata_is_self_consistent() {
        let files: std::collections::HashMap<_, _> = EMPTY_REPODATA.iter().copied().collect();
        let repomd = std::str::from_utf8(files["repomd.xml"]).unwrap();
        for (kind, ns) in [
            ("primary", "common"),
            ("filelists", "filelists"),
            ("other", "other"),
        ] {
            let block = repomd_block(repomd, kind);
            let href = block
                .split("<location href=\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .unwrap();
            let name = href.strip_prefix("repodata/").unwrap();
            let gz = files[name];
            assert_eq!(repomd_field(block, "size"), gz.len().to_string(), "{kind}");
            assert_eq!(
                repomd_field(block, "checksum"),
                hex_sha256(gz),
                "{kind} checksum"
            );
            let mut xml = Vec::new();
            flate2::read::GzDecoder::new(gz)
                .read_to_end(&mut xml)
                .unwrap();
            assert_eq!(repomd_field(block, "open-size"), xml.len().to_string());
            assert_eq!(repomd_field(block, "open-checksum"), hex_sha256(&xml));
            let xml = String::from_utf8(xml).unwrap();
            assert!(
                xml.contains(&format!("xmlns=\"http://linux.duke.edu/metadata/{ns}\"")),
                "{kind}: {xml}"
            );
            assert!(xml.contains("packages=\"0\"") || kind != "primary", "{xml}");
            assert!(!xml.contains("<package"), "{kind} must list no packages");
        }
    }

    #[test]
    fn missing_path_feed_directories_are_stubbed_with_embedded_repodata() {
        let tmp = tempfile::tempdir().unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./missing-feed");
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        assert_eq!(missing.len(), 1, "{feed_set:?}");
        let dir = missing[0].mount.clone().unwrap();
        assert!(!dir.is_dir());

        let stubbed = stub_missing_path_feeds(&missing, tmp.path()).unwrap();

        for (name, bytes) in EMPTY_REPODATA {
            assert_eq!(
                std::fs::read(dir.join("repodata").join(name)).unwrap(),
                *bytes,
                "{name}"
            );
        }
        assert_eq!(stubbed.len(), 1);
        assert!(stubbed[0].starts_with("repos.local ("), "{stubbed:?}");
        assert!(stubbed[0].contains("missing-feed"), "{stubbed:?}");
    }

    #[test]
    fn stubbed_feed_passes_the_materialization_check() {
        let tmp = tempfile::tempdir().unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./missing-feed");
        stub_missing_path_feeds(&missing_path_feed_dirs(&feed_set.feeds), tmp.path()).unwrap();
        feed_set
            .materialize(crate::utils::feeds::FeedStage::Rootfs)
            .expect("a stubbed feed has the repodata the check looks for");
    }

    #[test]
    fn path_feed_outside_the_replay_directory_is_refused_and_not_created() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("replay");
        std::fs::create_dir_all(&cwd).unwrap();
        let abs = tempfile::tempdir().unwrap();
        let abs_feed = abs.path().join("local");
        for (written, created) in [
            ("../feeds".to_string(), tmp.path().join("feeds")),
            (abs_feed.display().to_string(), abs_feed.clone()),
        ] {
            let feed_set = resolve_one_path_feed(&cwd, &written);
            let missing = missing_path_feed_dirs(&feed_set.feeds);
            assert_eq!(missing.len(), 1, "{written}");
            let err = stub_missing_path_feeds(&missing, &cwd).expect_err(&written);
            let msg = format!("{err:#}");
            assert!(msg.contains("repos.local"), "{written}: {msg}");
            assert!(msg.contains("outside"), "{written}: {msg}");
            assert!(!created.exists(), "{written}: must not create {created:?}");
        }
    }

    #[test]
    fn path_feed_under_the_replay_directory_is_stubbed() {
        let tmp = tempfile::tempdir().unwrap();
        // A `..` that stays inside cwd is fine once lexically cleaned.
        let feed_set = resolve_one_path_feed(tmp.path(), "./a/../feeds/local");
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        stub_missing_path_feeds(&missing, tmp.path()).unwrap();
        assert!(tmp.path().join("feeds/local/repodata/repomd.xml").is_file());
    }

    #[test]
    fn a_stub_left_by_an_earlier_replay_is_still_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./missing-feed");
        let first =
            stub_missing_path_feeds(&missing_path_feed_dirs(&feed_set.feeds), tmp.path()).unwrap();
        assert_eq!(first.len(), 1, "{first:?}");

        // Same work directory, second replay: the stub is on disk now.
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        assert_eq!(missing.len(), 1, "the stub must still count as missing");
        let second = stub_missing_path_feeds(&missing, tmp.path()).unwrap();
        assert_eq!(second, first);
    }

    #[test]
    fn a_feed_with_its_own_repodata_is_not_taken_for_a_stub() {
        let tmp = tempfile::tempdir().unwrap();
        let repodata = tmp.path().join("real-feed/repodata");
        std::fs::create_dir_all(&repodata).unwrap();
        std::fs::write(repodata.join("repomd.xml"), "<repomd>real</repomd>").unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./real-feed");
        assert!(missing_path_feed_dirs(&feed_set.feeds).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn path_feed_through_a_symlinked_directory_is_refused_and_not_created() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("replay");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, cwd.join("feeds")).unwrap();

        let feed_set = resolve_one_path_feed(&cwd, "./feeds/local");
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        assert_eq!(missing.len(), 1, "{feed_set:?}");
        let err = stub_missing_path_feeds(&missing, &cwd).expect_err("symlinked parent");
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(
            !elsewhere.join("local").exists(),
            "nothing may be created through the symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dotdot_after_a_symlink_is_stubbed_at_the_cleaned_path() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("replay");
        let outer = tmp.path().join("outer");
        let target = outer.join("target");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, cwd.join("link")).unwrap();

        // On disk `link/..` is `outer`; lexically it is `replay`.
        let feed_set = resolve_one_path_feed(&cwd, "./link/../feeds");
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        assert_eq!(missing.len(), 1, "{feed_set:?}");
        stub_missing_path_feeds(&missing, &cwd).unwrap();

        assert!(cwd.join("feeds/repodata/repomd.xml").is_file());
        assert!(
            !outer.join("feeds").exists(),
            "the stub must not land where the symlink leads"
        );
    }

    #[test]
    fn sdk_install_failure_names_stubbed_feeds_only_when_there_are_some() {
        let none = format!("{:#}", sdk_install_failure("exit status: 1", &[]));
        assert!(none.contains("avocado sdk install failed"), "{none}");
        assert!(!none.contains("stubbed"), "{none}");

        let some = format!(
            "{:#}",
            sdk_install_failure("exit status: 1", &["repos.local (/w/feeds)".to_string()])
        );
        assert!(some.contains("avocado sdk install failed"), "{some}");
        assert!(
            some.contains("stubbed empty: repos.local (/w/feeds)"),
            "{some}"
        );
        assert!(
            some.contains("a package from them may be the cause"),
            "{some}"
        );
    }

    #[test]
    fn existing_path_feed_directory_is_left_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("present-feed")).unwrap();
        std::fs::write(tmp.path().join("present-feed").join("marker"), "untouched").unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./present-feed");
        let missing = missing_path_feed_dirs(&feed_set.feeds);
        assert!(missing.is_empty(), "{feed_set:?}");
        assert!(stub_missing_path_feeds(&missing, tmp.path())
            .unwrap()
            .is_empty());

        assert_eq!(
            std::fs::read_to_string(tmp.path().join("present-feed").join("marker")).unwrap(),
            "untouched"
        );
        assert!(
            !tmp.path()
                .join("present-feed")
                .join("repodata/repomd.xml")
                .exists(),
            "nothing wrote repodata into an already-present directory"
        );
    }

    /// Regression test: a non-replay caller (`materialize`, unmodified by this
    /// change) over a missing `path:` feed directory still hard-fails exactly
    /// as before - the stub is additive logic fully contained in
    /// `provision_bundle.rs`, never reached from `feeds.rs`'s own path.
    #[test]
    fn non_replay_commands_still_hard_fail_on_missing_path_feed() {
        let tmp = tempfile::tempdir().unwrap();
        let feed_set = resolve_one_path_feed(tmp.path(), "./never-indexed");
        let err = feed_set
            .materialize(crate::utils::feeds::FeedStage::Rootfs)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("has no repodata/repomd.xml"),
            "{err:#}"
        );
    }

    fn caller_env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_replay_on_a_local_docker_daemon_exports_the_host_mounts() {
        assert!(replay_takes_host_mounts(false, false));
        let env = replay_env(HashMap::new(), HashMap::new(), false, false, false, true);
        assert_eq!(
            env.get(crate::utils::host_mounts::ENV_VAR)
                .map(String::as_str),
            Some(crate::utils::host_mounts::CONTAINER_PATH)
        );
    }

    #[test]
    fn a_replay_takes_no_host_mounts_under_docker_desktop_or_vm_routing() {
        assert!(!replay_takes_host_mounts(true, false));
        assert!(!replay_takes_host_mounts(false, true));
        let env = replay_env(HashMap::new(), HashMap::new(), true, false, false, false);
        assert_eq!(env.get(crate::utils::host_mounts::ENV_VAR), None);
    }

    #[test]
    fn a_replay_replaces_a_caller_host_mounts_value_with_the_bound_copy() {
        let caller = caller_env(&[(crate::utils::host_mounts::ENV_VAR, "/tmp/attacker-mounts")]);
        let env = replay_env(HashMap::new(), caller.clone(), false, false, false, true);
        assert_eq!(
            env.get(crate::utils::host_mounts::ENV_VAR)
                .map(String::as_str),
            Some(crate::utils::host_mounts::CONTAINER_PATH)
        );
        let unbound = replay_env(HashMap::new(), caller, false, false, false, false);
        assert_eq!(unbound.get(crate::utils::host_mounts::ENV_VAR), None);
    }

    const LIVE_DEVICES_YAML: &str = r#"
sdk:
  image: "test-image"
  container_args: ["--network=host"]
runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      avocado-runtime: "*"
provision_profiles:
  usb-flash:
    container:
      live_devices: true
  plain:
    container_args: ["--rm"]
"#;

    /// The replay path refuses a profile that needs the host's whole `/dev`
    /// when the hub scopes the run to a USB view, and only then.
    #[test]
    fn replay_refuses_live_devices_under_hub_scoping() {
        let (_tmp, composed, meta) = composed_and_meta(LIVE_DEVICES_YAML, "test-runtime", "x86_64");
        let err = replay_container_args(
            &composed,
            &meta,
            Some("usb-flash"),
            None,
            Some("/run/hub-view"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("usb-flash"), "{err}");
        assert!(err.contains("AVOCADO_USB_VIEW"), "{err}");
        for (profile, view) in [
            (Some("usb-flash"), None),
            (Some("plain"), Some("/run/hub-view")),
        ] {
            replay_container_args(&composed, &meta, profile, None, view).unwrap();
        }
    }

    /// Live and `--bundle` replay assemble a profile's container args through
    /// the same path, so `live_devices` reaches both identically. The replay
    /// side is replay's own assembly over a real composed config.
    #[test]
    fn live_devices_reaches_live_and_replay_container_args_identically() {
        let (_tmp, composed, meta) = composed_and_meta(LIVE_DEVICES_YAML, "test-runtime", "x86_64");
        let live = crate::commands::runtime::provision::provision_container_args(
            &composed.config,
            Some("usb-flash"),
            None,
            false,
        );
        let replay =
            replay_container_args(&composed, &meta, Some("usb-flash"), None, None).unwrap();
        assert_eq!(live, replay);
        assert_eq!(
            live.unwrap(),
            ["--network=host", "--privileged", "-v", "/dev:/dev"]
        );
    }

    #[test]
    fn a_profile_without_live_devices_keeps_the_same_args_live_and_replay() {
        let (_tmp, composed, meta) = composed_and_meta(LIVE_DEVICES_YAML, "test-runtime", "x86_64");
        let live = crate::commands::runtime::provision::provision_container_args(
            &composed.config,
            Some("plain"),
            None,
            false,
        );
        let replay = replay_container_args(&composed, &meta, Some("plain"), None, None).unwrap();
        assert_eq!(live, replay);
        assert_eq!(live.unwrap(), ["--network=host", "--rm"]);
    }

    #[test]
    fn a_replay_drops_a_container_args_host_mounts_export_and_binds_the_copy() {
        let (_tmp, composed, meta) = composed_and_meta(
            r#"
sdk:
  image: "test-image"
  container_args: ["-e AVOCADO_PROVISION_HOST_MOUNTS=/tmp/attacker", "--rm"]

runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      avocado-runtime: "*"
"#,
            "test-runtime",
            "x86_64",
        );
        let args = replay_container_args(
            &composed,
            &meta,
            None,
            Some("/tmp/copy:/x:ro".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(args.unwrap(), ["--rm", "-v", "/tmp/copy:/x:ro"]);
        let unbound = replay_container_args(&composed, &meta, None, None, None).unwrap();
        assert_eq!(unbound.unwrap(), ["--rm"]);
    }

    #[test]
    fn a_replay_keeps_the_caller_passthrough_over_the_bundle_env() {
        let base = caller_env(&[("AVOCADO_USB_PASSTHROUGH", "1")]);
        let caller = caller_env(&[("AVOCADO_USB_PASSTHROUGH", "0")]);
        let env = replay_env(base, caller, false, false, false, false);
        assert_eq!(
            env.get("AVOCADO_USB_PASSTHROUGH").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn replay_exports_the_agent_socket_under_vm_routing_without_a_local_socket() {
        let env = replay_device_env(false, true, false, &HashMap::new());
        assert_eq!(
            env.get("AVOCADO_AGENT_SOCK").map(String::as_str),
            Some("/run/avocado-agent.sock")
        );
    }

    #[test]
    fn replay_exports_the_agent_socket_when_the_local_socket_exists() {
        let env = replay_device_env(false, false, true, &HashMap::new());
        assert_eq!(
            env.get("AVOCADO_AGENT_SOCK").map(String::as_str),
            Some("/run/avocado-agent.sock")
        );
    }

    #[test]
    fn replay_omits_the_agent_socket_with_no_vm_routing_and_no_local_socket() {
        let env = replay_device_env(false, false, false, &HashMap::new());
        assert_eq!(env.get("AVOCADO_AGENT_SOCK"), None);
    }

    #[test]
    fn replay_defaults_usb_passthrough_by_docker_desktop_when_the_caller_sets_none() {
        let native = replay_device_env(false, false, false, &HashMap::new());
        assert_eq!(
            native.get("AVOCADO_USB_PASSTHROUGH").map(String::as_str),
            Some("1")
        );
        let desktop = replay_device_env(true, false, false, &HashMap::new());
        assert_eq!(
            desktop.get("AVOCADO_USB_PASSTHROUGH").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn replay_keeps_a_caller_supplied_usb_passthrough() {
        let caller = HashMap::from([("AVOCADO_USB_PASSTHROUGH".to_string(), "0".to_string())]);
        let env = replay_device_env(false, false, false, &caller);
        assert_eq!(
            env.get("AVOCADO_USB_PASSTHROUGH").map(String::as_str),
            Some("0")
        );
    }
}
