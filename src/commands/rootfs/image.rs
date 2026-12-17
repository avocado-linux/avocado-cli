//! Rootfs image build command and shared build script generation.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::commands::sbom::generate::stage_kab_sboms;
use crate::utils::{
    config::{
        get_ext_image_args, get_ext_image_type, get_ext_image_verity, get_post_install,
        rootfs_filesystem, Config,
    },
    container::{RunConfig, SdkContainer},
    host_copy::copy_volume_path_to_host,
    kab_wrap::generate_kab_wrap_script,
    output::{print_error, print_info, print_success, OutputLevel},
    permissions::{mapping_from_map, render_users_groups_script},
    runs_on::RunsOnContext,
    target::resolve_target_required,
};

/// Namespace UUID for deterministic OS build ID generation (shared with runtime build).
pub const NAMESPACE_UUID: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

/// Revision of what the rootfs build script writes into the image, hashed into
/// the rootfs image stamp. Bump it when a change to the script alters the image
/// bytes without touching any config input, so a cached image built by the old
/// script is rebuilt instead of reused. 1: `AVOCADO_RUNTIME_VERSION` is no
/// longer stamped into os-release.
pub const ROOTFS_IMAGE_FORMAT_REVISION: u32 = 1;

/// Removes every non-directory under `$ROOTFS_WORK/boot`, keeping the
/// directory tree (mountpoints). See `DEFAULT_ROOTFS_POST_INSTALL`.
///
/// `-H` follows `/boot` itself when it is a symlink to a directory (as the
/// old `boot/*` glob did), but only to a directory below `$ROOTFS_WORK`: an
/// absolute link resolves in the build container, not the image, and is
/// refused. Only a missing `/boot` is tolerated; a refusal or `find` failure
/// exits the build script, whether or not `set -e` is in effect there.
pub const BOOT_STRIP_KEEP_DIRS: &str = "[ ! -d \"$ROOTFS_WORK/boot\" ] || \
case \"$(cd -P \"$ROOTFS_WORK/boot\" && pwd -P)\" in \
\"$(cd -P \"$ROOTFS_WORK\" && pwd -P)\"/?*) find -H \"$ROOTFS_WORK/boot\" -mindepth 1 ! -type d -delete ;; \
*) echo \"/boot leads outside the rootfs; not stripping it\" >&2; false ;; esac || exit 1";

/// Default post-install commands for the rootfs build. Run on the work
/// directory (`$ROOTFS_WORK`) after package install + overlay, before
/// the identity stamp and `mkfs.erofs`. These mirror what Yocto's
/// `ROOTFS_POSTPROCESS_COMMAND` + `image.bbclass` would do, in the
/// minimum form needed for a bootable avocado rootfs.
///
/// Used as a fallback only when the user does NOT define `pre_install`
/// or `post_install` in the rootfs config. If the user defines either,
/// they take full control and this default list is skipped entirely.
pub const DEFAULT_ROOTFS_POST_INSTALL: &[&str] = &[
    // usrmerge symlinks (Yocto image class does this, not any RPM package).
    "ln -sfn usr/bin \"$ROOTFS_WORK/bin\"",
    "ln -sfn usr/sbin \"$ROOTFS_WORK/sbin\"",
    "ln -sfn usr/lib \"$ROOTFS_WORK/lib\"",
    // Strip dirs that Yocto's avocado-image-rootfs.bb also stripped.
    "rm -rf \"$ROOTFS_WORK/media\" \"$ROOTFS_WORK/mnt\" \"$ROOTFS_WORK/srv\"",
    // Strip what packages put under /boot (kernel images, DTBs: they ship
    // outside the rootfs), but keep its directories: they are mountpoints
    // packages rely on (e.g. /boot/efi for a Jetson's boot-efi.mount), and a
    // read-only rootfs cannot create one at boot.
    BOOT_STRIP_KEEP_DIRS,
    "mkdir -p \"$ROOTFS_WORK/opt\"",
    // Empty /etc/machine-id for stateless systemd on read-only rootfs.
    "touch \"$ROOTFS_WORK/etc/machine-id\"",
    // systemd preset-all (matches image.bbclass systemd_preset_all).
    "if [ -e \"$ROOTFS_WORK/usr/lib/systemd/systemd\" ]; then \
\"$AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/systemctl\" --root=\"$ROOTFS_WORK\" \
--preset-mode=enable-only preset-all 2>/dev/null || true; \
echo \"Applied systemd presets\"; fi",
    // ld.so.cache generation (matches Yocto ldconfig-native).
    "/usr/sbin/ldconfig -r \"$ROOTFS_WORK\" -c new -X 2>/dev/null || true",
    "echo \"Generated ld.so.cache\"",
];

/// Render a list of user-supplied shell commands as an indented block,
/// preceded by a one-line "Running … hooks" echo for log clarity. Empty
/// input returns an empty string so the surrounding script stays clean.
pub fn render_hook_block(name: &str, hooks: &[String]) -> String {
    if hooks.is_empty() {
        return String::new();
    }
    let header = format!(
        "    echo \"Running {} hooks ({} command(s))...\"",
        name,
        hooks.len()
    );
    let body = hooks
        .iter()
        .map(|h| format!("    {h}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("{header}\n{body}")
}

/// Resolve a user-provided `post_install` script path into the shell
/// command(s) to splice into the build script.
///
/// - `Some(path)` → emit one guarded `bash /opt/src/<path>` invocation.
///   Defaults are skipped — the script takes full responsibility for
///   all post-install transformations. Mirrors the pattern upstream's
///   runtime `post_build` uses.
/// - `None` → fall back to `defaults`.
pub fn resolve_install_hooks(post_install_script: Option<&str>, defaults: &[&str]) -> Vec<String> {
    match post_install_script {
        Some(path) => vec![format!(
            "if [ -f '/opt/src/{path}' ]; then \
echo 'Running post_install script: {path}'; \
bash '/opt/src/{path}'; \
else \
echo 'post_install script /opt/src/{path} not found.'; \
exit 1; \
fi"
        )],
        None => defaults.iter().map(|s| s.to_string()).collect(),
    }
}

/// Build-time state: removed from the work copy before imaging *and* pruned
/// from the build-id tree hash. One list drives both — [`render_build_state_purge`]
/// emits the `rm -rf`, [`render_build_id_block`] the `find -prune`. They were
/// maintained separately and drifted: the prunes covered all of `./var/cache`
/// and `./var/log` while the purge removed only `var/cache/dnf`, so anything a
/// project shipped under those paths (an `overlay:` seed, a `post_install`
/// cache) reached the image without reaching the hash — the bytes moved, the
/// id did not, and no OTA was ever offered.
///
/// A path belongs here iff its bytes are build-varying for an unchanged
/// project *and* nothing on target reads it:
/// - `var/lib/rpm`: the rpmdb sqlite embeds INSTALLTIME/INSTALLTID per package
///   — exactly why package identity is hashed from the NEVRA set (`PKG_HASH`),
///   not these bytes.
/// - `var/lib/dnf`: `history.sqlite` moves on every install transaction. With
///   id = f(tree) that would be an OTA on every build — the opposite failure
///   mode, and the worse one.
/// - `var/cache/dnf`: generated repodata and solvfiles.
/// - `var/cache/ldconfig`: `aux-cache` stores per-library `dev`/`ino`/`ctime`
///   (glibc `aux_cache_file_entry`), and the work copy is `cp -a`'d fresh each
///   build, so its inodes — and its bytes — differ every time. The loader reads
///   `/etc/ld.so.cache`, which is content-derived; that stays in the image and
///   in the hash.
///
/// `var/log` is deliberately absent. By default it is a symlink to
/// `volatile/log`, so there is nothing to purge and the symlink entry hashes
/// deterministically; a `post_install` that replaces it with a real directory
/// ships whatever it writes there, and that content hashes too — which is the
/// point. dnf never writes logs into an installroot either: only cachedir and
/// persistdir get `prepend_installroot` (dnf/cli/cli.py).
pub const BUILD_STATE_PATHS: &[&str] = &[
    "var/lib/rpm",
    "var/lib/dnf",
    "var/cache/dnf",
    "var/cache/ldconfig",
];

/// The space-separated, quoted `rm -rf` argument list that strips
/// [`BUILD_STATE_PATHS`] from the work copy named by `work_var`.
pub fn render_build_state_purge(work_var: &str) -> String {
    BUILD_STATE_PATHS
        .iter()
        .map(|p| format!("\"${work_var}/{p}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The differences between the rootfs and initramfs build-id derivations, fed to
/// [`render_build_id_block`].
pub struct BuildIdSpec<'a> {
    /// Namespace UUID for the uuid5 derivation.
    pub namespace_uuid: &'a str,
    /// Shell variable naming the assembled work dir (e.g. `ROOTFS_WORK`).
    pub work_var: &'a str,
    /// Shell variable naming the sysroot holding the rpmdb (e.g. `ROOTFS_SYSROOT`).
    pub sysroot_var: &'a str,
    /// Extra `rpm` args to locate the db. Both specs pass
    /// `--dbpath /var/lib/rpm`: the rpmdb is at `/var/lib/rpm` under each
    /// sysroot, and the SDK default `%_dbpath` would miss it (query 0 packages)
    /// and leave a stray rpmdb in the sysroot.
    pub rpm_args: &'a str,
    /// Shell variable to assign the derived id (e.g. `OS_BUILD_ID`).
    pub id_var: &'a str,
    /// Work-relative identity files to canonicalize before hashing (strip any
    /// AVOCADO_* fields a prior build injected), e.g. `usr/lib/os-release`.
    pub identity_files: &'a [&'a str],
    /// Whether the tree hash covers uid/gid. Set iff the image format for this
    /// spec records ownership: `mkfs.erofs --all-root` flattens it to root, so
    /// the rootfs must not hash it (the id would move while the image did not);
    /// `cpio -H newc` stores uid/gid in every header and `--reproducible` does
    /// not touch them, so the initramfs must.
    pub hash_ownership: bool,
}

/// Render the shell that derives a deterministic build id into `spec.id_var`.
///
/// The id is `uuid5(namespace, "$PKG_HASH:$TREE_HASH")`:
/// - `PKG_HASH` is the sorted NEVRA set — a stable package identity that does
///   not depend on the nondeterministic rpmdb *bytes* (so a version-only bump
///   with an identical file payload still moves the id).
/// - `TREE_HASH` is a content hash of the assembled work tree, so *any*
///   rootfs-affecting change — `permissions:`, `post_install`, `overlay:`,
///   anything future — moves the id and therefore OTAs. It hashes exactly what
///   the image carries: sorted path, type, mode, symlink target, and file
///   content, plus uid/gid when `spec.hash_ownership` is set. It excludes what
///   the image build normalizes away and what is fs-dependent (directory
///   sizes), so it can't churn on noise the image doesn't hold.
///   [`BUILD_STATE_PATHS`] are excluded.
///
///   What gets normalized away is per-consumer, so the two specs differ. Each
///   image flattens mtimes by its own means — `mkfs.erofs -T` on the rootfs,
///   the `touch -h -d` pass on the initramfs — but only erofs flattens
///   ownership (`--all-root`). cpio records uid/gid, so the initramfs hashes it
///   and the rootfs does not.
///
/// Must be invoked AFTER the permissions and post_install steps and BEFORE the
/// os-release identity lines are appended: the derivation strips `AVOCADO_*`
/// from the identity files first, so the hash can't depend on a prior build's
/// id (self-reference) or the possibly-unpinned runtime version.
pub fn render_build_id_block(spec: &BuildIdSpec) -> String {
    let BuildIdSpec {
        namespace_uuid,
        work_var,
        sysroot_var,
        rpm_args,
        id_var,
        identity_files,
        hash_ownership,
    } = *spec;

    // Strip any AVOCADO_* fields a prior build injected into the identity files
    // (the work copy inherits them from the sysroot) so the tree hash is stable.
    let strip = identity_files
        .iter()
        .map(|f| {
            format!(
                "    if [ -f \"${work_var}/{f}\" ]; then\n        \
                 sed -i '/^AVOCADO_OS_BUILD_ID=/d;/^AVOCADO_RUNTIME_NAME=/d;/^AVOCADO_RUNTIME_VERSION=/d' \"${work_var}/{f}\"\n    fi"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let prune = BUILD_STATE_PATHS
        .iter()
        .map(|p| format!("-path ./{p}"))
        .collect::<Vec<_>>()
        .join(" -o ");

    // Numeric ids, not %u/%g: the archive header stores numbers, and the name
    // lookup would resolve against whatever passwd the SDK happens to ship.
    let owner = if hash_ownership { "%U %G " } else { "" };

    format!(
        r#"    # Canonicalize the identity files before hashing (see render_build_id_block).
{strip}

    # Deterministic package identity from the NEVRA set — independent of the
    # rpmdb *bytes*, which embed install timestamps (hence var/lib/rpm is pruned
    # from the tree hash below). LC_ALL=C so collation can't reorder it.
    PKG_NEVRA=$(rpm {rpm_args} -qa --queryformat '%{{NEVRA}}\n' --root "${sysroot_var}" | LC_ALL=C sort)
    PKG_HASH=$(echo "$PKG_NEVRA" | sha256sum | awk '{{print $1}}')

    # Content hash of the assembled work tree: the id must move iff the image
    # bytes move. Hash only what the image carries — sorted path, type, mode,
    # symlink target, file content, and uid/gid where the image format keeps it
    # — excluding what the image build normalizes out (mtime, and ownership on
    # the erofs side) or what is fs-dependent (directory sizes). %m is the octal
    # mode, %l the symlink target (empty for non-links).
    BUILD_ID_META=$(cd "${work_var}" && find . \( {prune} \) -prune -o -printf '%y %m {owner}%P\t%l\n' | LC_ALL=C sort)
    BUILD_ID_CONTENT=$(cd "${work_var}" && find . \( {prune} \) -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum)
    TREE_HASH=$(printf '%s\n%s\n' "$BUILD_ID_META" "$BUILD_ID_CONTENT" | sha256sum | awk '{{print $1}}')

    {id_var}=$(python3 -c "import uuid; print(uuid.uuid5(uuid.UUID('{namespace_uuid}'), '$PKG_HASH:$TREE_HASH'))")"#
    )
}

/// Shell that records the listed variables — those that are set — as
/// `export NAME=value` lines in `<output_expr>.exports`, next to the image they
/// describe. A later build that finds the image current sources this file
/// instead of rebuilding, so everything downstream of the image section sees
/// the same variables it would have after a real build. Unset variables are
/// omitted (a rootfs without verity has no root hash), so consumers that test
/// with `-n` behave identically on both paths.
pub fn render_exports_file(output_expr: &str, vars: &[&str]) -> String {
    let list = vars.join(" ");
    format!(
        r#"    : > "{output_expr}.exports"
    for _v in {list}; do
        if [ -n "${{!_v+x}}" ]; then printf 'export %s=%q\n' "$_v" "${{!_v}}" >> "{output_expr}.exports"; fi
    done"#
    )
}

/// Wrap an image build section in a reuse gate. When `reuse` is true — the
/// host found the section's stamp current for every input, including the
/// install step's content digest — and the image and a non-empty `.exports`
/// file exist, the section is replaced by sourcing the exports; otherwise the full
/// section runs. The existence checks are in the container, where the files
/// are: a current stamp whose image is gone must still rebuild.
///
/// `var` names the gate variable (`ROOTFS_IMAGE_REUSE`), bound rather than
/// inlined so the rendered text cannot collide with other `if [ "0" = "1" ]`
/// gates the script already carries.
///
/// `sidecars` are further files the section writes that downstream steps
/// need (the rootfs os-release copy, and the dm-verity tree and root hash when
/// verity is on). Each must exist and be
/// non-empty, or the section rebuilds: a current stamp with a deleted or
/// half-written tree must never ship without it.
pub fn gate_image_section(
    section: &str,
    output_expr: &str,
    var: &str,
    label: &str,
    reuse: bool,
    sidecars: &[&str],
) -> String {
    let flag = if reuse { "1" } else { "0" };
    let sidecar_checks: String = sidecars
        .iter()
        .map(|p| format!(" && [ -s \"{p}\" ]"))
        .collect();
    format!(
        r#"
{var}="{flag}"
if [ "${var}" = "1" ] && [ -f "{output_expr}" ] && [ -s "{output_expr}.exports" ]{sidecar_checks}; then
    echo "{label} image is up to date; reusing {output_expr}"
    . "{output_expr}.exports"
else
{section}
fi"#
    )
}

/// Shell path of the rootfs dm-verity hash tree and root hash, without the
/// `.verity` / `.roothash` suffix. One spelling for the section that writes
/// them and the reuse gate that requires them.
const ROOTFS_VERITY_BASE: &str = "$OUTPUT_DIR/rootfs-verity/avocado-image-rootfs-$TARGET_ARCH";

/// Suffix of the rootfs image's own os-release copy, beside the image as
/// `<image>.os-release` (the same way `.exports` sits beside it). One
/// spelling for the section that writes it and the reuse gate that requires it.
///
/// `stone bundle --os-release` and the manifest's `os_bundle.os_build_id`
/// must point at the image that ships. The shared sysroot cannot tell them that:
/// every runtime images it, so it only knows the last one built.
const ROOTFS_OS_RELEASE_SUFFIX: &str = ".os-release";

/// Shell path of the os-release sidecar for the image at `output_expr`.
pub fn rootfs_os_release_sidecar(output_expr: &str) -> String {
    format!("{output_expr}{ROOTFS_OS_RELEASE_SUFFIX}")
}

/// Every file the rootfs section must leave behind for the image at
/// `output_expr` to be reused: its os-release sidecar always, and the
/// dm-verity tree and root hash when verity is on. A missing os-release
/// sidecar forces a rebuild, which is also how an image from a CLI that did
/// not write one gets its sidecar.
pub fn rootfs_image_sidecars(output_expr: &str, verity: bool) -> Vec<String> {
    let mut sidecars = vec![rootfs_os_release_sidecar(output_expr)];
    sidecars.extend(rootfs_verity_sidecars(verity));
    sidecars
}

/// The dm-verity tree and root hash when verity is on, nothing otherwise.
pub fn rootfs_verity_sidecars(verity: bool) -> Vec<String> {
    if verity {
        vec![
            format!("{ROOTFS_VERITY_BASE}.verity"),
            format!("{ROOTFS_VERITY_BASE}.roothash"),
        ]
    } else {
        Vec::new()
    }
}

/// Generate the shell script fragment that builds a rootfs image from the shared sysroot.
///
/// The generated script expects these shell variables to be set:
/// - `$AVOCADO_PREFIX` — SDK prefix (container volume)
/// - `$AVOCADO_SDK_PREFIX` — SDK tools prefix
/// - `$OUTPUT_DIR` — directory for output image
/// - `$TARGET_ARCH` — target architecture string
/// - `$RUNTIME_NAME` — runtime name (for os-release injection)
/// - `$RUNTIME_VERSION` — runtime version (for the kab wrap; not stamped into os-release)
///
/// Exports on success:
/// - `$AVOCADO_ROOTFS_IMAGE` — path to built image
/// - `$AVOCADO_ROOTFS_FILESYSTEM` — filesystem format used
/// - `$AVOCADO_OS_BUILD_ID` — deterministic build ID
/// - `$AVOCADO_ROOTFS_OS_RELEASE`: the image's own os-release, a copy kept
///   beside the image (see [`rootfs_os_release_sidecar`])
///
/// `post_install` is a project-relative script path (resolved against
/// `/opt/src` inside the SDK container). When set, the build splices
/// one guarded `bash /opt/src/<path>` invocation in place of the
/// default post-install commands. When `None`, the defaults run
/// (usrmerge symlinks, /mnt /media /srv cleanup, /etc/machine-id,
/// systemd preset, ld.so.cache — see `DEFAULT_ROOTFS_POST_INSTALL`).
///
/// Identity stamping (build_id + os-release injection) and `mkfs.erofs`
/// are always run as internal mechanics.
pub fn generate_rootfs_build_script(
    namespace_uuid: &str,
    rootfs_filesystem: &str,
    post_install: Option<&str>,
    permissions_section: &str,
    verity: bool,
) -> String {
    let post = resolve_install_hooks(post_install, DEFAULT_ROOTFS_POST_INSTALL);
    let post_install_block = render_hook_block("post_install", &post);
    // rootfs.image.verity: dm-verity hash tree over the finished rootfs image.
    // The tree and root hash go to $OUTPUT_DIR/rootfs-verity, a directory this
    // section owns and stone searches ahead of $OUTPUT_DIR (runtime build).
    // Never beside the image: $OUTPUT_DIR is the runtime's dnf install root,
    // where a machine whose stone manifest names the hash image installs a
    // zero placeholder (avocado-img-bootfiles) under that very name. Written
    // there, a tree overwrote the package's file; removed there for verity
    // off, it took the placeholder too, and every verity-off build of such a
    // machine failed in stone.
    // Same producer as extensions (fixed zero salt, reproducible root hash),
    // but the consumer is different: the kernel mounts the rootfs from
    // root=/dev/mapper/root set up by systemd-veritysetup-generator from the
    // cmdline, so the hash tree must be a block device of its own (a per-slot
    // hash partition the stone manifest fills from the .verity image) and the
    // root hash must reach the cmdline from inside the signed FIT - the FIT
    // assembly step in the runtime build picks AVOCADO_ROOTFS_ROOTHASH up.
    let verity_step = if verity {
        format!(
            r#"
    echo "Computing dm-verity hash tree for the rootfs..."
    rm -rf "$OUTPUT_DIR/rootfs-verity"
    mkdir -p "$OUTPUT_DIR/rootfs-verity"
    ROOTFS_VERITY_BASE="{ROOTFS_VERITY_BASE}"
    ROOTFS_VERITY="$ROOTFS_VERITY_BASE.verity"
    ROOTFS_ROOTHASH_FILE="$ROOTFS_VERITY_BASE.roothash"
    veritysetup format \
        --salt=0000000000000000000000000000000000000000000000000000000000000000 \
        --uuid=00000000-0000-0000-0000-000000000000 \
        --root-hash-file="$ROOTFS_ROOTHASH_FILE" "$ROOTFS_OUTPUT" "$ROOTFS_VERITY" > /dev/null \
        || {{ echo "ERROR: veritysetup format failed on $ROOTFS_OUTPUT" >&2; exit 1; }}
    # This block runs without set -e in the runtime build: an empty root hash
    # here would mean no root_hash in the manifest, no avocado,roothash in the
    # FIT, and a device booting unverified with verity: true in config.
    AVOCADO_ROOTFS_ROOTHASH="$(cat "$ROOTFS_ROOTHASH_FILE" 2>/dev/null)"
    [ -n "$AVOCADO_ROOTFS_ROOTHASH" ] || {{ echo "ERROR: veritysetup produced no root hash for $ROOTFS_OUTPUT" >&2; exit 1; }}
    export AVOCADO_ROOTFS_ROOTHASH
    export AVOCADO_ROOTFS_VERITY="$ROOTFS_VERITY"
    echo "rootfs dm-verity root hash: $AVOCADO_ROOTFS_ROOTHASH"
"#
        )
    } else {
        // Verity off: drop a tree from an earlier verity-on build, so stone
        // falls through to the placeholder avocado-img-bootfiles installed.
        r#"
    rm -rf "$OUTPUT_DIR/rootfs-verity"
    mkdir -p "$OUTPUT_DIR/rootfs-verity"
"#
        .to_string()
    };
    format!(
        r#"
# Build rootfs image from shared sysroot.
# These vars are `export`ed so the post_install script (which we invoke
# as a child `bash` process) inherits them.
export ROOTFS_SYSROOT="$AVOCADO_PREFIX/rootfs"
if [ -d "$ROOTFS_SYSROOT/usr" ]; then
    echo "Building rootfs image from packages..."

    # Work on a copy so we don't mutate the shared sysroot used for extension priming
    export ROOTFS_WORK="${{ROOTFS_WORK_DIR:-$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/rootfs-work}}"
    # Standalone rootfs builds (no runtime build before this) leave the
    # parent runtimes/$RUNTIME_NAME dir uncreated; ensure it exists.
    mkdir -p "$(dirname "$ROOTFS_WORK")"
    rm -rf "$ROOTFS_WORK"
    # --reflink=auto: a CoW clone where the filesystem supports one (btrfs, xfs),
    # a plain copy elsewhere. The work copy is mutated below, so it must not be
    # a hardlink; reflink gives the isolation of a copy without paying for one.
    cp -a --reflink=auto "$ROOTFS_SYSROOT" "$ROOTFS_WORK"

    # A fully-installed sysroot always ships /etc/passwd. If it is absent
    # the build volume is half-populated or stale (e.g. a prior install
    # was interrupted, or the project dir was deleted without `avocado
    # clean`). Fail here with an actionable message rather than letting
    # the user-creation step below emit a cryptic
    # `grep: .../etc/passwd: No such file`.
    if [ ! -f "$ROOTFS_WORK/etc/passwd" ]; then
        echo "ERROR: rootfs staging at $ROOTFS_WORK is missing /etc/passwd. The build volume looks half-populated or stale." >&2
        echo "Reset the build state with 'avocado clean' and 'avocado prune', then re-run 'avocado install' and 'avocado build'." >&2
        exit 1
    fi
{permissions_section}

{post_install_block}

    # Purge build-time state from the work copy before imaging. The paths come
    # from BUILD_STATE_PATHS — the same list the build-id tree hash prunes — so
    # the two can never disagree about what ships.
    #
    # Runs BEFORE the build-id derivation so the tree hash covers exactly what
    # ships: this state is both nondeterministic and absent from the image, so
    # it must be gone before the id is taken.
    #
    # dnf installs into the sysroot leave ~13MB of state behind (measured on a
    # qemux86-64 rootfs: 2.0M rpmdb, 6.4M var/cache/dnf). Nothing on target
    # consumes it — there is no runtime package manager — and it is what keeps
    # the image from being reproducible: the rpmdb records INSTALLTIME and
    # INSTALLTID per package, var/lib/dnf/history.sqlite records the
    # transaction, and var/cache/dnf holds generated repodata plus solvfiles.
    # While those are in the tree, two installs of the same package set never
    # produce identical image bytes.
    #
    # ldconfig's aux-cache is on the list for the same reason: post_install
    # runs ldconfig, which caches per-library dev/ino/ctime under
    # var/cache/ldconfig, and the work copy is cp -a'd fresh every build so
    # those inodes never repeat. /etc/ld.so.cache is the file the loader reads;
    # it is content-derived, so it stays in the image and in the hash.
    #
    # var/log is deliberately on neither list. By default it is a symlink to
    # volatile/log, so there is nothing to remove and the symlink entry hashes
    # deterministically; a post_install that turns it into a real directory
    # ships what it writes there, and that content hashes too. dnf never writes
    # logs into an installroot anyway: only cachedir and persistdir get
    # prepend_installroot (dnf/cli/cli.py), so its logs land in the SDK prefix.
    #
    # Removing all of this is necessary for a reproducible image but not
    # sufficient: the archive's own mtime handling is a separate problem, and
    # the removal itself restamps the directories it empties. That is #199's
    # half, not this one's.
    #
    # Runs after post_install so state left by a hook's own dnf call is caught
    # too. Safe for identity and for extension priming: the build ID above
    # queries $ROOTFS_SYSROOT, and the installroot seeding in `ext install` /
    # `runtime install` copies from $AVOCADO_PREFIX/rootfs — all the pristine
    # sysroot, never this work copy.
    echo "Purging package-manager state from rootfs image"
    rm -rf {purge_paths}

{build_id_block}

    # Inject identity into the work copy's os-release, which the image ships.
    # The work copy was canonicalized (AVOCADO_* stripped) during id derivation,
    # so these appends land in a clean file. The shared sysroot is not written:
    # every runtime images it, so an id there belongs to whichever runtime built
    # last. Consumers read the sidecar copied out below.
    #
    # The runtime version is not stamped. It changes on every build, so a
    # stamped version makes each freshly built image differ from the last, and
    # an update that only changed an extension would ship a new OS bundle.
    echo "AVOCADO_OS_BUILD_ID=$OS_BUILD_ID" >> "$ROOTFS_WORK/usr/lib/os-release"
    echo "AVOCADO_RUNTIME_NAME=$RUNTIME_NAME" >> "$ROOTFS_WORK/usr/lib/os-release"

    # Build rootfs image using configured filesystem format
    ROOTFS_FS="{rootfs_filesystem}"
    ROOTFS_OUTPUT="$OUTPUT_DIR/avocado-image-rootfs-$TARGET_ARCH.$ROOTFS_FS"
    ROOTFS_OS_RELEASE="$ROOTFS_OUTPUT{os_release_suffix}"
    # mkfs overwrites the image in place. Empty the files that describe the
    # previous image first, so a build that stops part way can never leave a
    # new image beside the old id: the reuse gate requires a non-empty
    # os-release sidecar. Emptied, not removed: $OUTPUT_DIR is the runtime's
    # dnf install root, and nothing is deleted from its top level.
    : > "$ROOTFS_OUTPUT.exports"
    : > "$ROOTFS_OS_RELEASE"
    echo "Building rootfs image: $ROOTFS_FS"
    case "$ROOTFS_FS" in
        erofs-zst)
            mkfs.erofs \
                -T "${{SOURCE_DATE_EPOCH:-0}}" \
                -U 00000000-0000-0000-0000-000000000000 \
                ${{AVOCADO_EROFS_BLOCK_SIZE:+-b "$AVOCADO_EROFS_BLOCK_SIZE"}} \
                -x -1 \
                --all-root \
                -z zstd \
                "$ROOTFS_OUTPUT" \
                "$ROOTFS_WORK"
            ;;
        erofs-lz4)
            mkfs.erofs \
                -T "${{SOURCE_DATE_EPOCH:-0}}" \
                -U 00000000-0000-0000-0000-000000000000 \
                ${{AVOCADO_EROFS_BLOCK_SIZE:+-b "$AVOCADO_EROFS_BLOCK_SIZE"}} \
                -x -1 \
                --all-root \
                -z lz4hc \
                "$ROOTFS_OUTPUT" \
                "$ROOTFS_WORK"
            ;;
        *)
            echo "ERROR: unsupported rootfs filesystem format: $ROOTFS_FS"
            exit 1
            ;;
    esac

    export AVOCADO_ROOTFS_IMAGE="$ROOTFS_OUTPUT"
    export AVOCADO_ROOTFS_OS_RELEASE="$ROOTFS_OS_RELEASE"
{verity_step}    export AVOCADO_ROOTFS_FILESYSTEM="$ROOTFS_FS"
    export AVOCADO_OS_BUILD_ID="$OS_BUILD_ID"
{exports_file}

    # Keep the image's own os-release beside it, for `stone bundle
    # --os-release` and the manifest's os_build_id. The reuse gate requires
    # this file to be non-empty, so it is written last, after the verity tree
    # and .exports: a build that stops before this line leaves it empty, and
    # the next build images again instead of reusing a half-finished set.
    cp -f "$ROOTFS_WORK/usr/lib/os-release" "$ROOTFS_OS_RELEASE" \
        || {{ echo "ERROR: could not copy the rootfs os-release to $ROOTFS_OS_RELEASE" >&2; exit 1; }}
    rm -rf "$ROOTFS_WORK"
    echo "Built rootfs: $ROOTFS_OUTPUT (AVOCADO_OS_BUILD_ID=$OS_BUILD_ID)"
else
    echo "No rootfs sysroot found — skipping rootfs image build."
fi"#,
        rootfs_filesystem = rootfs_filesystem,
        post_install_block = post_install_block,
        verity_step = verity_step,
        os_release_suffix = ROOTFS_OS_RELEASE_SUFFIX,
        exports_file = render_exports_file(
            "$ROOTFS_OUTPUT",
            &[
                "AVOCADO_ROOTFS_IMAGE",
                "AVOCADO_ROOTFS_OS_RELEASE",
                "AVOCADO_ROOTFS_FILESYSTEM",
                "AVOCADO_OS_BUILD_ID",
                "AVOCADO_ROOTFS_ROOTHASH",
                "AVOCADO_ROOTFS_VERITY",
            ],
        ),
        permissions_section = permissions_section,
        purge_paths = render_build_state_purge("ROOTFS_WORK"),
        build_id_block = render_build_id_block(&BuildIdSpec {
            namespace_uuid,
            work_var: "ROOTFS_WORK",
            sysroot_var: "ROOTFS_SYSROOT",
            rpm_args: "--dbpath /var/lib/rpm",
            id_var: "OS_BUILD_ID",
            identity_files: &["usr/lib/os-release"],
            // mkfs.erofs --all-root flattens ownership to root, so hashing it
            // would move the id for an image whose bytes are unchanged.
            hash_ownership: false,
        }),
    )
}

/// What `rootfs image` builds, all read from one resolved rootfs.
struct RootfsImagePlan {
    filesystem: String,
    build_section: String,
    image_type: String,
    image_args: Option<String>,
}

/// Resolved on the composed value so path-based rootfs sources
/// (merge_path_based_image_sections) are preserved.
fn plan_rootfs_image(
    config: &Config,
    composed: &serde_yaml::Value,
    target: &str,
) -> Result<RootfsImagePlan> {
    let rootfs = config.resolve_rootfs(composed, target, None)?;
    let node = rootfs.as_ref().map(|r| &r.node);
    let filesystem = rootfs_filesystem(rootfs.as_ref());
    let permissions_section = rootfs
        .as_ref()
        .and_then(|r| config.resolve_image_permissions(&r.config))
        .map(|p| {
            let users = mapping_from_map(p.users.as_ref());
            let groups = mapping_from_map(p.groups.as_ref());
            render_users_groups_script(users.as_ref(), groups.as_ref(), "$ROOTFS_WORK/etc", None)
        })
        .unwrap_or_default();
    let build_section = generate_rootfs_build_script(
        NAMESPACE_UUID,
        &filesystem,
        get_post_install(node).as_deref(),
        &permissions_section,
        node.map(get_ext_image_verity)
            .transpose()
            .context("rootfs")?
            .unwrap_or(false),
    );
    Ok(RootfsImagePlan {
        filesystem,
        build_section,
        image_type: node
            .and_then(get_ext_image_type)
            .unwrap_or_else(|| "raw".to_string()),
        image_args: node.and_then(get_ext_image_args),
    })
}

/// Implementation of the 'rootfs image' command.
pub struct RootfsImageCommand {
    config_path: String,
    verbose: bool,
    target: Option<String>,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
    sdk_arch: Option<String>,
    runs_on: Option<String>,
    nfs_port: Option<u16>,
    out_dir: Option<String>,
}

impl RootfsImageCommand {
    pub fn new(
        config_path: String,
        verbose: bool,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            config_path,
            verbose,
            target,
            container_args,
            dnf_args,
            sdk_arch: None,
            runs_on: None,
            nfs_port: None,
            out_dir: None,
        }
    }

    pub fn with_sdk_arch(mut self, sdk_arch: Option<String>) -> Self {
        self.sdk_arch = sdk_arch;
        self
    }

    pub fn with_runs_on(mut self, runs_on: Option<String>, nfs_port: Option<u16>) -> Self {
        self.runs_on = runs_on;
        self.nfs_port = nfs_port;
        self
    }

    pub fn with_output_dir(mut self, out_dir: Option<String>) -> Self {
        self.out_dir = out_dir;
        self
    }

    pub async fn execute(&self) -> Result<()> {
        let composed = Arc::new(
            Config::load_composed(&self.config_path, self.target.as_deref()).with_context(
                || format!("Failed to load composed config from {}", self.config_path),
            )?,
        );
        let config = &composed.config;
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());
        let container_image = config
            .get_sdk_image()
            .context("No SDK container image specified in configuration")?;
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();

        let container_helper =
            SdkContainer::from_config(&self.config_path, config)?.verbose(self.verbose);

        let mut runs_on_context: Option<RunsOnContext> = if let Some(ref runs_on) = self.runs_on {
            Some(
                container_helper
                    .create_runs_on_context(runs_on, self.nfs_port, container_image, self.verbose)
                    .await?,
            )
        } else {
            None
        };

        print_info("Building rootfs image.", OutputLevel::Normal);

        let RootfsImagePlan {
            filesystem: rootfs_filesystem,
            build_section,
            image_type,
            image_args,
        } = plan_rootfs_image(config, &composed.merged_value, &target_arch)?;

        // If the avocado.yaml asks for a kab-wrapped rootfs, validate the
        // keyset on the host, append the wrap step to the script, and
        // bind-mount the keyset into the container at /tmp/kab.keyset.
        // Same plumbing as runtime/build.rs.
        let wrap_kab = image_type == "kab";

        let kab_keyset_host_path: Option<String> = if wrap_kab {
            let p = std::env::var("KAB_KEYSET_FILE").map_err(|_| {
                anyhow::anyhow!(
                    "rootfs.image.type is `kab` but KAB_KEYSET_FILE is not set. \
                     Set it to the path of your KAB signing keyset."
                )
            })?;
            if !std::path::Path::new(&p).is_file() {
                return Err(anyhow::anyhow!(
                    "KAB_KEYSET_FILE points to '{}' but the file does not exist.",
                    p
                ));
            }
            Some(p)
        } else {
            None
        };

        let wrap_section = if wrap_kab {
            let args = image_args
                .as_deref()
                .context("rootfs.image.type is `kab` but rootfs.image.args is missing")?;
            stage_kab_sboms(
                &container_helper,
                &self.config_path,
                &composed,
                &target_arch,
                self.container_args.clone(),
                self.sdk_arch.clone(),
                &[("rootfs", format!("/{target_arch}/rootfs"))],
            )
            .await?;
            generate_kab_wrap_script("rootfs", "AVOCADO_ROOTFS_IMAGE", args, "$RUNTIME_VERSION")
        } else {
            String::new()
        };

        // Always produce inside the SDK volume; the user-facing --out
        // is treated as a host destination and gets `docker cp`'d to
        // after the container exits. This lets standalone callers see
        // the artifact on the host rather than leaving it stranded in
        // the container's overlay (the prior behavior).
        let internal_output_dir = "$AVOCADO_PREFIX/output/images";

        // After the rootfs build, expose AVOCADO_OS_VERSION_ID so kab
        // args can interpolate it (e.g. `-v "$AVOCADO_OS_VERSION_ID"`).
        // Runtime build does the same exact thing — keep the recipe
        // identical so callers can use the same args either way.
        let script = format!(
            r#"set -euo pipefail
export TARGET_ARCH="{target_arch}"
export RUNTIME_NAME="${{AVOCADO_RUNTIME_NAME:-standalone}}"
export RUNTIME_VERSION="${{AVOCADO_RUNTIME_VERSION:-0.0.0}}"
export OUTPUT_DIR="{internal_output_dir}"
mkdir -p "$OUTPUT_DIR"
{build_section}
AVOCADO_OS_VERSION_ID=""
if [ -f "$AVOCADO_PREFIX/rootfs/usr/lib/os-release" ]; then
    AVOCADO_OS_VERSION_ID=$(grep '^VERSION_ID=' "$AVOCADO_PREFIX/rootfs/usr/lib/os-release" \
        | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")
fi
export AVOCADO_OS_VERSION_ID
{wrap_section}
"#
        );

        let mut env_vars: HashMap<String, String> = HashMap::new();
        if wrap_kab {
            env_vars.insert("KAB_KEYSET_FILE".to_string(), "/tmp/kab.keyset".to_string());
        }
        // Reproducibility stamp for `mkfs.erofs -T` in the build script above.
        crate::utils::container::inject_source_date_epoch(&mut env_vars, config.source_date_epoch);

        // Bind-mount the keyset into the container as a single -v arg
        // appended to whatever the user / config already has.
        let container_args_with_keyset = if let Some(ref host_path) = kab_keyset_host_path {
            let mut args = merged_container_args.clone().unwrap_or_default();
            args.push("-v".to_string());
            args.push(format!("{host_path}:/tmp/kab.keyset:ro"));
            Some(args)
        } else {
            merged_container_args.clone()
        };

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: script,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.clone(),
            repo_release: repo_release.clone(),
            container_args: container_args_with_keyset,
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            env_vars: if env_vars.is_empty() {
                None
            } else {
                Some(env_vars)
            },
            ..Default::default()
        };

        let result = if let Some(ref context) = runs_on_context {
            container_helper
                .run_in_container_with_context(&run_config, context)
                .await
        } else {
            container_helper.run_in_container(run_config).await
        };

        // Teardown runs_on context
        if let Some(ref mut context) = runs_on_context {
            if let Err(e) = context.teardown().await {
                print_error(
                    &format!("Warning: Failed to cleanup remote resources: {e}"),
                    OutputLevel::Normal,
                );
            }
        }

        let success = result?;
        if !success {
            return Err(anyhow::anyhow!("Failed to build rootfs image."));
        }

        // Copy outputs to host if --out was given. The SDK volume is
        // shared with `avocado ext image` & friends — same naming.
        if let Some(ref out_dir) = self.out_dir {
            let cwd = std::env::current_dir().context("Failed to get current directory")?;
            let volume_manager =
                crate::utils::volume::VolumeManager::new("docker".to_string(), self.verbose);
            let volume_state = volume_manager
                .get_or_create_volume(&cwd)
                .await
                .context("Failed to resolve SDK volume for host copy")?;
            let volume_name = &volume_state.volume_name;

            let host_dir = if out_dir.starts_with('/') {
                PathBuf::from(out_dir)
            } else {
                cwd.join(out_dir)
            };
            std::fs::create_dir_all(&host_dir)
                .with_context(|| format!("Failed to mkdir -p {}", host_dir.display()))?;

            // Filenames are deterministic from filesystem + target.
            // The volume layout is /opt/_avocado/<target>/output/images/...
            // ($AVOCADO_PREFIX = /opt/_avocado/<target>).
            //
            // When the kab wrap is configured, the kab is the final
            // artifact — the raw fs image is just an intermediate that
            // stays inside the volume. Only copy the kab in that case.
            let raw_filename = format!("avocado-image-rootfs-{target_arch}.{rootfs_filesystem}");
            let (host_filename, container_path) = if wrap_kab {
                let kab_filename = format!("{raw_filename}.kab");
                (
                    kab_filename.clone(),
                    format!("/opt/_avocado/{target_arch}/output/images/{kab_filename}"),
                )
            } else {
                (
                    raw_filename.clone(),
                    format!("/opt/_avocado/{target_arch}/output/images/{raw_filename}"),
                )
            };
            copy_volume_path_to_host(
                &container_helper.container_tool,
                volume_name,
                container_image,
                &container_path,
                &host_dir.join(&host_filename),
            )
            .await
            .with_context(|| format!("Failed to copy {host_filename} to host"))?;
            print_info(
                &format!("Copied {} to {}", host_filename, host_dir.display()),
                OutputLevel::Normal,
            );
        }

        print_success("Built rootfs image.", OutputLevel::Normal);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The /boot strip removes files and links but keeps directories, so a
    /// package-owned mountpoint such as /boot/efi survives into the image.
    #[cfg(unix)]
    #[test]
    fn boot_strip_keeps_mountpoint_directories() {
        let root = tempfile::tempdir().unwrap();
        let boot = root.path().join("boot");
        std::fs::create_dir_all(boot.join("efi")).unwrap();
        std::fs::create_dir_all(boot.join("extlinux")).unwrap();
        std::fs::write(boot.join("Image-6.18.52"), b"k").unwrap();
        std::fs::write(boot.join("extlinux/extlinux.conf"), b"c").unwrap();
        std::os::unix::fs::symlink("Image-6.18.52", boot.join("Image")).unwrap();

        assert!(std::process::Command::new("sh")
            .arg("-c")
            .arg(BOOT_STRIP_KEEP_DIRS)
            .env("ROOTFS_WORK", root.path())
            .status()
            .unwrap()
            .success());

        assert!(boot.join("efi").is_dir());
        assert!(boot.join("extlinux").is_dir());
        assert!(!boot.join("Image-6.18.52").exists());
        assert!(!boot.join("extlinux/extlinux.conf").exists());
        assert!(std::fs::symlink_metadata(boot.join("Image")).is_err());
    }

    /// A rootfs without /boot is not an error.
    #[cfg(unix)]
    #[test]
    fn boot_strip_tolerates_missing_boot() {
        let root = tempfile::tempdir().unwrap();
        assert!(std::process::Command::new("sh")
            .arg("-c")
            .arg(BOOT_STRIP_KEEP_DIRS)
            .env("ROOTFS_WORK", root.path())
            .status()
            .unwrap()
            .success());
    }

    /// A /boot that is a symlink to a directory is stripped through the link.
    #[cfg(unix)]
    #[test]
    fn boot_strip_follows_a_symlinked_boot() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(real.join("efi")).unwrap();
        std::fs::write(real.join("Image"), b"k").unwrap();
        std::os::unix::fs::symlink("real", root.path().join("boot")).unwrap();

        assert!(std::process::Command::new("sh")
            .arg("-c")
            .arg(BOOT_STRIP_KEEP_DIRS)
            .env("ROOTFS_WORK", root.path())
            .status()
            .unwrap()
            .success());

        assert!(!real.join("Image").exists());
        assert!(real.join("efi").is_dir());
    }

    /// A /boot that leads out of the rootfs (an absolute link resolves in the
    /// build container) is refused, and nothing out there is deleted.
    #[cfg(unix)]
    #[test]
    fn boot_strip_refuses_a_boot_outside_the_rootfs() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"k").unwrap();
        std::fs::create_dir(outside.path().join(".git")).unwrap();
        std::fs::write(outside.path().join(".git/HEAD"), b"h").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("boot")).unwrap();

        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{BOOT_STRIP_KEEP_DIRS}\necho next-hook"))
            .env("ROOTFS_WORK", root.path())
            .output()
            .unwrap();

        // Even without `set -e`, the refusal stops the script.
        assert!(!status.status.success());
        assert!(!String::from_utf8_lossy(&status.stdout).contains("next-hook"));
        assert!(outside.path().join("keep").exists());
        assert!(outside.path().join(".git/HEAD").exists());
    }

    /// A strip that cannot delete fails the hook instead of imaging the kernel.
    /// Linux only: BSD find (macOS) exits 0 on a delete it was denied, while
    /// the build runs GNU find in the SDK container.
    #[cfg(target_os = "linux")]
    #[test]
    fn boot_strip_fails_when_find_fails() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let sub = root.path().join("boot/extlinux");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("extlinux.conf"), b"c").unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();

        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{BOOT_STRIP_KEEP_DIRS}\necho next-hook"))
            .env("ROOTFS_WORK", root.path())
            .output()
            .unwrap();
        let blocked = sub.join("extlinux.conf").exists();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();

        // root ignores directory write bits; only judge a delete that failed.
        // Even without `set -e`, the failure stops the script.
        if blocked {
            assert!(!status.status.success());
            assert!(!String::from_utf8_lossy(&status.stdout).contains("next-hook"));
        }
    }

    /// `rootfs image` reads the filesystem, hook, permissions and `image:`
    /// settings from one node: the selected entry with its overrides.
    #[test]
    fn rootfs_image_plan_reads_one_resolved_entry() {
        let yaml = "rootfs:\n  custom:\n    filesystem: erofs-zst\n    post_install: entry.sh\n    permissions:\n      users:\n        appuser: {uid: 1000}\n    image: {type: kab, args: '-z entry'}\n    target-qemux86-64:\n      image: {args: '-z board'}\n  target-qemux86-64:\n    post_install: board.sh\n";
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let config: Config = serde_yaml::from_value(parsed.clone()).unwrap();
        let plan = plan_rootfs_image(&config, &parsed, "qemux86-64").unwrap();
        assert_eq!(plan.filesystem, "erofs-zst");
        assert_eq!(plan.image_type, "kab");
        assert_eq!(plan.image_args.as_deref(), Some("-z board"));
        assert!(plan.build_section.contains("post_install script: board.sh"));
        assert!(plan.build_section.contains("appuser"));
        let other = plan_rootfs_image(&config, &parsed, "qemuarm64").unwrap();
        assert_eq!(other.image_args.as_deref(), Some("-z entry"));
        assert!(other
            .build_section
            .contains("post_install script: entry.sh"));
    }

    /// `.exports` records exactly the variables that are set, as sourceable
    /// `export` lines, so a reused image replays what a full build exported
    /// and nothing else.
    #[cfg(unix)]
    #[test]
    fn exports_file_records_set_variables_only() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("image.erofs");
        let script = format!(
            "A_IMG=/x/y.erofs; A_HASH='with space'; unset A_ROOTHASH\n{}\n",
            render_exports_file(
                &out.display().to_string(),
                &["A_IMG", "A_HASH", "A_ROOTHASH"]
            )
        );
        assert!(std::process::Command::new("bash")
            .arg("-c")
            .arg(&script)
            .status()
            .unwrap()
            .success());
        let exports = std::fs::read_to_string(format!("{}.exports", out.display())).unwrap();
        assert!(exports.contains("export A_IMG=/x/y.erofs\n"));
        assert!(
            exports.contains("export A_HASH=with\\ space\n"),
            "{exports}"
        );
        assert!(!exports.contains("A_ROOTHASH"), "unset var omitted");
        // Round-trips through `source`.
        let back = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                ". \"{}.exports\"; printf '%s|%s' \"$A_IMG\" \"$A_HASH\"",
                out.display()
            ))
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(back.stdout).unwrap(),
            "/x/y.erofs|with space"
        );
    }

    /// The gate replaces the section only when armed AND the image and its
    /// exports both exist; any other state runs the full section. Exercised
    /// under bash so the shell shape is what's tested.
    #[cfg(unix)]
    #[test]
    fn image_gate_reuses_only_with_image_and_exports_present() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("img.erofs");
        let run = |reuse: bool| {
            let script = gate_image_section(
                "    echo FULL-SECTION",
                &out.display().to_string(),
                "ROOTFS_IMAGE_REUSE",
                "rootfs",
                reuse,
                &[],
            );
            let o = std::process::Command::new("bash")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            String::from_utf8(o.stdout).unwrap()
        };
        assert!(
            run(true).contains("FULL-SECTION"),
            "no image yet: full build"
        );
        std::fs::write(&out, "x").unwrap();
        assert!(
            run(true).contains("FULL-SECTION"),
            "image but no exports: full build"
        );
        std::fs::write(format!("{}.exports", out.display()), "export Y=1\n").unwrap();
        let reused = run(true);
        assert!(reused.contains("up to date; reusing") && !reused.contains("FULL-SECTION"));
        assert!(run(false).contains("FULL-SECTION"), "not armed: full build");

        // Text shape: a bound variable, never a bare literal that could collide
        // with the script's other `if [ "0" = "1" ]` gates.
        let s = gate_image_section("x", "/o", "ROOTFS_IMAGE_REUSE", "rootfs", true, &[]);
        assert!(
            s.contains("ROOTFS_IMAGE_REUSE=\"1\"")
                && s.contains("if [ \"$ROOTFS_IMAGE_REUSE\" = \"1\" ]")
        );
    }

    /// A current image whose required sidecar is missing, empty or only one of
    /// two present must rebuild: a reused rootfs with verity on and no hash
    /// tree would reach stone without its hash image.
    #[cfg(unix)]
    #[test]
    fn image_gate_rebuilds_when_a_sidecar_is_missing_or_empty() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("img.erofs");
        let tree = dir.path().join("img.verity");
        let hash = dir.path().join("img.roothash");
        std::fs::write(&out, "x").unwrap();
        std::fs::write(format!("{}.exports", out.display()), "export Y=1\n").unwrap();
        let (tree_s, hash_s) = (tree.display().to_string(), hash.display().to_string());
        let run = || {
            let script = gate_image_section(
                "    echo FULL-SECTION",
                &out.display().to_string(),
                "ROOTFS_IMAGE_REUSE",
                "rootfs",
                true,
                &[&tree_s, &hash_s],
            );
            let o = std::process::Command::new("bash")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            String::from_utf8(o.stdout).unwrap()
        };
        assert!(run().contains("FULL-SECTION"), "no tree, no hash: rebuild");
        std::fs::write(&tree, "t").unwrap();
        assert!(run().contains("FULL-SECTION"), "tree without hash: rebuild");
        std::fs::write(&hash, "").unwrap();
        assert!(run().contains("FULL-SECTION"), "empty root hash: rebuild");
        std::fs::write(&hash, "abc").unwrap();
        assert!(!run().contains("FULL-SECTION"), "both present: reuse");
        std::fs::remove_file(&tree).unwrap();
        assert!(run().contains("FULL-SECTION"), "tree deleted: rebuild");
    }

    /// The gate requires exactly the files the verity step writes.
    #[test]
    fn rootfs_verity_sidecars_match_the_verity_step() {
        assert!(rootfs_verity_sidecars(false).is_empty());
        let script = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", true);
        assert!(script.contains(&format!("ROOTFS_VERITY_BASE=\"{ROOTFS_VERITY_BASE}\"")));
        assert!(script.contains("ROOTFS_VERITY=\"$ROOTFS_VERITY_BASE.verity\""));
        assert!(script.contains("ROOTFS_ROOTHASH_FILE=\"$ROOTFS_VERITY_BASE.roothash\""));
        assert_eq!(
            rootfs_verity_sidecars(true),
            [
                format!("{ROOTFS_VERITY_BASE}.verity"),
                format!("{ROOTFS_VERITY_BASE}.roothash")
            ]
        );
    }

    #[test]
    fn test_rootfs_verity_step_is_opt_in_and_exports_root_hash() {
        let with = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", true);
        assert!(with.contains("veritysetup format"));
        assert!(with.contains("export AVOCADO_ROOTFS_ROOTHASH"));
        // The tree is computed over the final image, so it must come after mkfs
        // and after AVOCADO_ROOTFS_IMAGE is set.
        assert!(
            with.find("veritysetup format").unwrap()
                > with.find("export AVOCADO_ROOTFS_IMAGE").unwrap()
        );
        let without = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", false);
        assert!(!without.contains("veritysetup"));
        // The tree lives in a directory the build owns, never beside the image
        // in the runtime's install root, where the BSP's placeholder of the
        // same name lives: verity off must not remove it.
        assert!(with.contains("ROOTFS_VERITY_BASE=\"$OUTPUT_DIR/rootfs-verity/"));
        for script in [&with, &without] {
            assert!(script.contains("rm -rf \"$OUTPUT_DIR/rootfs-verity\""));
            assert!(
                !script.contains("${ROOTFS_OUTPUT%.*}.verity"),
                "the hash tree must not be written or removed beside the rootfs image"
            );
        }
        for script in [&with, &without] {
            let ok = std::process::Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(script)
                .status()
                .map(|s| s.success())
                .unwrap_or(true);
            assert!(ok, "generated rootfs script must be valid shell");
        }
    }

    #[test]
    fn test_rootfs_script_reads_source_date_epoch_from_the_env() {
        // The other half of `inject_source_date_epoch`. Injection and
        // consumption have to agree on the variable name, and a mismatch in
        // either half fails silently — the script just falls back to 0 and the
        // configured stamp is quietly ignored, which is the bug this pairing
        // exists to fix. Pin the name on this side too.
        let script = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", false);
        // Counted, not just `contains`. Both mkfs branches (erofs-zst and
        // erofs-lz4) are emitted unconditionally, so a `contains` check passes
        // even if one branch loses the flag — asserting the count is what
        // actually catches that.
        assert_eq!(
            script.matches(r#"-T "${SOURCE_DATE_EPOCH:-0}""#).count(),
            2,
            "both mkfs.erofs branches must take their timestamp from $SOURCE_DATE_EPOCH"
        );
    }

    /// A kernel with pages larger than 4 KiB (the Raspberry Pi 5's 16 KiB) only
    /// reads compressed erofs inodes whose block size matches its page size on
    /// some kernels (6.6 does not), so the target's SDK exports the size it
    /// needs and both mkfs.erofs branches must pass it through when set.
    #[test]
    fn test_rootfs_image_takes_erofs_block_size_from_sdk() {
        let script = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", false);
        assert_eq!(
            script
                .matches(r#"${AVOCADO_EROFS_BLOCK_SIZE:+-b "$AVOCADO_EROFS_BLOCK_SIZE"}"#)
                .count(),
            2,
            "both mkfs.erofs branches must take the SDK's erofs block size"
        );
    }

    /// The rest of the rootfs reproducibility contract. Nothing pinned these,
    /// and each silently reintroduces per-build variance if dropped: the image
    /// UUID would be randomized, and ownership would come from whoever ran the
    /// build rather than being normalized to root.
    #[test]
    fn test_rootfs_image_reproducibility_flags_are_pinned() {
        let script = generate_rootfs_build_script(NAMESPACE_UUID, "erofs-lz4", None, "", false);

        assert_eq!(
            script
                .matches("-U 00000000-0000-0000-0000-000000000000")
                .count(),
            2,
            "both mkfs.erofs branches must pin the image UUID"
        );
        assert_eq!(
            script.matches("--all-root").count(),
            2,
            "both mkfs.erofs branches must normalize ownership to root"
        );
    }

    #[test]
    fn test_rootfs_script_guards_against_half_populated_sysroot() {
        // A stale or interrupted build volume can leave the sysroot with
        // /usr present but /etc/passwd missing, which used to surface as
        // a cryptic `grep: .../etc/passwd: No such file` from the
        // user-creation step. The generated script must instead fail
        // fast with an actionable message pointing at `avocado clean`.
        let script = generate_rootfs_build_script(
            "00000000-0000-0000-0000-000000000000",
            "erofs-lz4",
            None,
            "# permissions placeholder\n",
            false,
        );

        assert!(
            script.contains("$ROOTFS_WORK/etc/passwd"),
            "script must check for the base rootfs /etc/passwd before user creation"
        );
        assert!(
            script.contains("avocado clean"),
            "script must tell the user to run `avocado clean` on a stale volume"
        );
        assert!(
            script.contains("avocado prune"),
            "script must also point at `avocado prune`, since clean alone does not \
             clear abandoned volumes that can shadow a build"
        );
    }

    #[test]
    fn test_rootfs_purges_package_manager_state_before_imaging() {
        // Regression: ~13MB of dnf/rpm bookkeeping was being imaged into the
        // rootfs. Nothing on target consumes it, and it blocked reproducible
        // images — the rpmdb stamps INSTALLTIME/INSTALLTID per package and
        // var/cache/dnf holds generated repodata, so the same package set
        // produced different image bytes on every install.
        let script = generate_rootfs_build_script(
            "00000000-0000-0000-0000-000000000000",
            "erofs-lz4",
            None,
            "",
            false,
        );

        for path in BUILD_STATE_PATHS {
            assert!(
                script.contains(&format!("\"$ROOTFS_WORK/{path}\"")),
                "{path} must be purged from the work copy before imaging"
            );
        }

        // The purge only helps if it runs before the image is built.
        let purge_at = script
            .find("Purging package-manager state")
            .expect("purge step present");
        let mkfs_at = script.find("mkfs.erofs").expect("mkfs step present");
        assert!(purge_at < mkfs_at, "purge must precede mkfs");

        // And before the build-id derivation, so the tree hash covers exactly
        // what ships rather than dnf/rpm state that is about to be deleted.
        let tree_at = script.find("TREE_HASH=").expect("tree hash present");
        assert!(
            purge_at < tree_at,
            "purge must precede the build-id tree hash"
        );

        // dnf never writes its logs into an installroot (logdir is not
        // prefixed by prepend_installroot), so a log purge here would be a
        // no-op that reads as coverage. Pin its absence.
        assert!(
            !script.contains("var/log/dnf.log"),
            "the script must not claim to purge dnf logs that are never staged"
        );
    }

    #[test]
    fn test_rootfs_passwd_guard_hint_does_not_force_install() {
        // `avocado install -f` erases every extension sysroot, so the hint must
        // send the user through `avocado clean` and a plain `avocado install`.
        let script = rootfs_script();
        assert!(script.contains(
            "Reset the build state with 'avocado clean' and 'avocado prune', \
             then re-run 'avocado install' and 'avocado build'."
        ));
        assert!(!script.contains("install -f"));
    }

    #[test]
    fn test_rootfs_passwd_guard_precedes_permissions_section() {
        // The guard only helps if it runs before the user-creation
        // (permissions) step it protects.
        let marker = "# PERMISSIONS_MARKER_FOR_TEST";
        let script = generate_rootfs_build_script(
            "00000000-0000-0000-0000-000000000000",
            "erofs-lz4",
            None,
            marker,
            false,
        );

        let guard_pos = script
            .find("$ROOTFS_WORK/etc/passwd")
            .expect("guard present");
        let perms_pos = script.find(marker).expect("permissions section present");
        assert!(
            guard_pos < perms_pos,
            "the /etc/passwd guard must run before the permissions/user-creation section"
        );
    }

    fn rootfs_script() -> String {
        generate_rootfs_build_script(
            "00000000-0000-0000-0000-000000000000",
            "erofs-lz4",
            None,
            "",
            false,
        )
    }

    #[test]
    fn test_build_id_is_pkg_hash_plus_tree_hash() {
        // The id folds a content hash of the assembled work tree in beside the
        // NEVRA package hash, so any rootfs-affecting change moves it.
        let s = rootfs_script();
        assert!(s.contains("PKG_HASH="), "package identity retained");
        assert!(s.contains("TREE_HASH="), "work-tree content hash present");
        assert!(
            s.contains("uuid.uuid5(uuid.UUID('00000000-0000-0000-0000-000000000000'), '$PKG_HASH:$TREE_HASH')"),
            "id must derive from both the package hash and the tree hash"
        );
    }

    #[test]
    fn test_tree_hash_prunes_nondeterministic_paths_and_excludes_metadata() {
        // The rpmdb (install timestamps), dnf caches and ldconfig's aux-cache
        // would churn the id every build, so none may feed the hash. What is
        // left is what erofs carries: type, mode (%m), path (%P) and symlink
        // target (%l).
        let s = rootfs_script();
        for path in BUILD_STATE_PATHS {
            assert!(
                s.contains(&format!("-path ./{path}")),
                "tree hash must prune {path}"
            );
        }
        assert!(
            s.contains(r"-printf '%y %m %P\t%l\n'"),
            "hash covers type/mode/path/link"
        );
        // Mtime is out because `mkfs.erofs -T` overwrites it, ownership because
        // `--all-root` flattens it: hashing either would move the id for an
        // image whose bytes are identical. This is a *rootfs* argument, not a
        // general one — see test_ownership_is_hashed_iff_the_image_records_it.
        //
        // Scoped to the directive list, not the whole script: prose that names
        // a directive would otherwise read as a use of it.
        assert_eq!(s.matches("-printf '").count(), 1, "one directive list");
        let directive = s.split("-printf '").nth(1).unwrap();
        for meta in ["%T", "%u", "%U", "%g", "%G"] {
            assert!(
                !directive.split('\'').next().unwrap().contains(meta),
                "tree hash must not depend on {meta}"
            );
        }
    }

    /// The purge and the tree-hash prunes must name exactly the same paths. Maintained as two hand-written lists they drifted — `./var/cache`
    /// and `./var/log` were pruned wholesale while only `var/cache/dnf` was
    /// purged — so anything a project shipped under those paths reached the
    /// image without reaching the hash. The bytes moved, the id did not, and
    /// the OTA pipeline (which compares ids) never offered the update.
    #[test]
    fn test_purge_and_tree_hash_prunes_name_the_same_paths() {
        let s = rootfs_script();

        // Pinned as whole expressions, so a future hand-edit that hardcodes
        // either call site instead of using BUILD_STATE_PATHS fails here.
        let prunes = BUILD_STATE_PATHS
            .iter()
            .map(|p| format!("-path ./{p}"))
            .collect::<Vec<_>>()
            .join(" -o ");
        assert!(
            s.contains(&format!("find . \\( {prunes} \\) -prune")),
            "the tree hash must prune exactly BUILD_STATE_PATHS"
        );

        let purge = BUILD_STATE_PATHS
            .iter()
            .map(|p| format!("\"$ROOTFS_WORK/{p}\""))
            .collect::<Vec<_>>()
            .join(" ");
        // The trailing newline is load-bearing: unanchored, a purge that
        // appended an extra path still matched this prefix, and a superset
        // purge deletes shipped content instead of hiding it from the hash.
        assert!(
            s.contains(&format!("rm -rf {purge}\n")),
            "the purge must remove exactly BUILD_STATE_PATHS"
        );
    }

    /// The other half of that invariant: only build-time state may be pruned. A
    /// wholesale `var/cache` or `var/log` prune hides project-shipped content
    /// (an `overlay:` seed file, a `post_install`-populated cache) from the id.
    #[test]
    fn test_tree_hash_does_not_prune_shipped_var_content() {
        assert!(
            !BUILD_STATE_PATHS.contains(&"var/cache"),
            "pruning all of var/cache hides shipped content from the build id"
        );
        assert!(
            !BUILD_STATE_PATHS.contains(&"var/log"),
            "pruning all of var/log hides shipped content from the build id"
        );
        // var/log defaults to a symlink to volatile/log, so there is nothing
        // under it to purge; when a hook makes it a real directory its content
        // ships and must hash.
        assert!(
            !BUILD_STATE_PATHS.iter().any(|p| p.starts_with("var/log")),
            "purging var/log would delete hook-written logs that ship in the image"
        );
    }

    /// Every runtime images the one shared sysroot, so an id written there
    /// belongs to whichever runtime built last. The build must not write it.
    #[test]
    fn test_rootfs_build_does_not_write_the_shared_sysroot() {
        let s = rootfs_script();
        assert!(
            !s.contains(r#">> "$ROOTFS_SYSROOT"#),
            "nothing is appended to the sysroot"
        );
        assert!(
            !s.lines()
                .any(|l| l.contains("sed -i") && l.contains("$ROOTFS_SYSROOT")),
            "nothing is edited in the sysroot"
        );
    }

    fn mkfs_pos(s: &str) -> usize {
        s.find("mkfs.erofs").expect("mkfs present")
    }

    /// The image's own os-release is copied out after the identity is
    /// appended and before the work copy is removed, exported, and recorded
    /// in `.exports` so a reused image replays it.
    #[test]
    fn test_rootfs_os_release_sidecar_is_written_and_exported() {
        let s = rootfs_script();
        let append = s
            .find(r#"echo "AVOCADO_RUNTIME_NAME=$RUNTIME_NAME" >>"#)
            .expect("identity append present");
        let sidecar = format!(r#"ROOTFS_OS_RELEASE="$ROOTFS_OUTPUT{ROOTFS_OS_RELEASE_SUFFIX}""#);
        let set = s.find(&sidecar).expect("sidecar path set");
        let copy = s
            .find(r#"cp -f "$ROOTFS_WORK/usr/lib/os-release" "$ROOTFS_OS_RELEASE""#)
            .expect("sidecar copy present");
        let rm_work = s
            .rfind(r#"rm -rf "$ROOTFS_WORK""#)
            .expect("work copy removed after imaging");
        assert!(
            append < set && set < copy && copy < rm_work,
            "order must be: append identity -> copy sidecar -> remove work copy"
        );
        // The previous image's id files go before mkfs overwrites the image,
        // so a build that stops part way leaves nothing for the gate to reuse.
        let clear = s
            .find(r#": > "$ROOTFS_OS_RELEASE""#)
            .expect("old id file emptied");
        assert!(s.find(r#": > "$ROOTFS_OUTPUT.exports""#).unwrap() < mkfs_pos(&s));
        let mkfs = s.find("mkfs.erofs").expect("mkfs present");
        assert!(
            set < clear && clear < mkfs,
            "old id files must go before mkfs"
        );
        let export = s
            .find(r#"export AVOCADO_ROOTFS_OS_RELEASE="$ROOTFS_OS_RELEASE""#)
            .expect("sidecar exported");
        let exports_file = s.rfind(r#": > "$ROOTFS_OUTPUT.exports""#).unwrap();
        assert!(export < exports_file);
        assert!(
            s.contains(" AVOCADO_ROOTFS_OS_RELEASE "),
            "listed in .exports"
        );
        // The sidecar is the gate's proof that the section finished, so it
        // is written after everything else the gate replays: .exports, and
        // the verity tree when verity is on.
        assert!(
            exports_file < copy,
            "sidecar must be written after .exports"
        );
        let v = generate_rootfs_build_script(
            "00000000-0000-0000-0000-000000000000",
            "erofs-lz4",
            None,
            "",
            true,
        );
        let v_copy = v
            .find(r#"cp -f "$ROOTFS_WORK/usr/lib/os-release" "$ROOTFS_OS_RELEASE""#)
            .unwrap();
        assert!(v.find("veritysetup format").unwrap() < v_copy);
        assert!(v.rfind(r#": > "$ROOTFS_OUTPUT.exports""#).unwrap() < v_copy);
    }

    /// The reuse gate requires the os-release sidecar with or without verity,
    /// spelled the same way the section writes it.
    #[test]
    fn rootfs_image_sidecars_always_include_the_os_release() {
        let out = "$OUTPUT_DIR/avocado-image-rootfs-$TARGET_ARCH.erofs-lz4";
        let os_release = format!("{out}.os-release");
        assert_eq!(rootfs_os_release_sidecar(out), os_release);
        assert_eq!(rootfs_image_sidecars(out, false), [os_release.as_str()]);
        let with = rootfs_image_sidecars(out, true);
        assert_eq!(with[0], os_release);
        assert_eq!(with[1..], rootfs_verity_sidecars(true)[..]);
    }

    /// A reused image with no os-release sidecar (an image from a CLI that did
    /// not write one) must rebuild, so the bundle never falls back to a file
    /// that does not describe it.
    #[cfg(unix)]
    #[test]
    fn image_gate_rebuilds_without_the_os_release_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("img.erofs-lz4");
        let out_s = out.display().to_string();
        std::fs::write(&out, "x").unwrap();
        std::fs::write(format!("{out_s}.exports"), "export Y=1\n").unwrap();
        let sidecars = rootfs_image_sidecars(&out_s, false);
        let run = || {
            let script = gate_image_section(
                "    echo FULL-SECTION",
                &out_s,
                "ROOTFS_IMAGE_REUSE",
                "rootfs",
                true,
                &sidecars.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            let o = std::process::Command::new("bash")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            String::from_utf8(o.stdout).unwrap()
        };
        assert!(run().contains("FULL-SECTION"), "no sidecar: rebuild");
        std::fs::write(&sidecars[0], "AVOCADO_OS_BUILD_ID=abc\n").unwrap();
        assert!(!run().contains("FULL-SECTION"), "sidecar present: reuse");
        // A build that stopped after emptying .exports: the image and the
        // sidecar are there, but nothing would set the image's id.
        std::fs::write(format!("{out_s}.exports"), "").unwrap();
        assert!(run().contains("FULL-SECTION"), "empty .exports: rebuild");
    }

    #[test]
    fn test_build_id_computed_before_identity_is_injected() {
        // Taking the hash after the os-release identity append would make the id
        // depend on itself (and on the possibly-unpinned runtime version), so the
        // derivation — including the strip that canonicalizes os-release — must
        // finish before anything is appended.
        let s = rootfs_script();
        let strip = s
            .find("sed -i '/^AVOCADO_OS_BUILD_ID=/d")
            .expect("identity strip present");
        let tree = s.find("TREE_HASH=").expect("tree hash present");
        let derive = s
            .find("OS_BUILD_ID=$(python3")
            .expect("id derivation present");
        let append = s
            .find(r#"echo "AVOCADO_OS_BUILD_ID=$OS_BUILD_ID" >>"#)
            .expect("identity append present");
        assert!(
            strip < tree && tree < derive && derive < append,
            "order must be: strip identity -> tree hash -> derive id -> append identity"
        );
    }

    /// The shipped os-release carries the OS build id and the runtime name, not
    /// the runtime version. The version changes on every build, so stamping it
    /// makes every freshly built rootfs image, and with it the OS bundle, differ
    /// from the last one although the OS is the same. avocadoctl compares the
    /// bundle hash, so it then writes the other slot and reboots the device for
    /// an update that only changed an extension.
    #[test]
    fn test_rootfs_os_release_identity_has_no_runtime_version() {
        let s = rootfs_script();
        assert!(
            s.contains(r#"echo "AVOCADO_OS_BUILD_ID=$OS_BUILD_ID" >>"#),
            "the OS build id is still stamped"
        );
        assert!(
            s.contains(r#"echo "AVOCADO_RUNTIME_NAME=$RUNTIME_NAME" >>"#),
            "the runtime name is still stamped"
        );
        assert!(
            !s.contains(r#"echo "AVOCADO_RUNTIME_VERSION="#),
            "the per-build runtime version must not be written into the rootfs image"
        );
    }

    #[test]
    fn test_render_build_id_block_shape() {
        // Direct contract check on the shared helper both images use.
        let block = render_build_id_block(&BuildIdSpec {
            namespace_uuid: "11111111-1111-1111-1111-111111111111",
            work_var: "WK",
            sysroot_var: "SR",
            rpm_args: "--dbpath /var/lib/rpm",
            id_var: "MY_ID",
            identity_files: &["usr/lib/os-release"],
            hash_ownership: false,
        });
        assert!(block.contains(r#"[ -f "$WK/usr/lib/os-release" ]"#));
        assert!(block.contains(r#"--root "$SR""#));
        assert!(block.contains(r#"rpm --dbpath /var/lib/rpm -qa"#));
        assert!(block.contains(r#"cd "$WK" && find ."#));
        assert!(block.contains("MY_ID=$(python3"));
        assert!(block.contains("'$PKG_HASH:$TREE_HASH'"));
    }

    /// `hash_ownership` is the only thing that may vary the directive list, and
    /// it must vary it by exactly `%U %G` — numeric, because that is what a cpio
    /// header stores; `%u`/`%g` would resolve names against the SDK's passwd.
    #[test]
    fn test_hash_ownership_toggles_exactly_the_uid_gid_directives() {
        let render = |hash_ownership| {
            render_build_id_block(&BuildIdSpec {
                namespace_uuid: "11111111-1111-1111-1111-111111111111",
                work_var: "WK",
                sysroot_var: "SR",
                rpm_args: "",
                id_var: "MY_ID",
                identity_files: &[],
                hash_ownership,
            })
        };
        let off = render(false);
        let on = render(true);
        assert!(off.contains(r"-printf '%y %m %P\t%l\n'"));
        assert!(on.contains(r"-printf '%y %m %U %G %P\t%l\n'"));
        assert_eq!(
            off,
            on.replace("%y %m %U %G %P", "%y %m %P"),
            "the flag may change the printf directives and nothing else"
        );
    }
}
