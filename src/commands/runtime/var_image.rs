//! The two halves of what used to be the tail of `runtime build`.
//!
//! Josh's rule for the split: **anything an OTA requires belongs at the tail of
//! `runtime build`; anything only provisioning consumes belongs at the start of
//! `provision`.** The first cut of this module moved all of it to provision,
//! which broke OTA on UKI platforms — the platform build hook *is* the kernel
//! and initramfs there, and `os-bundle.aos` is the OTA payload rather than a
//! provisioning artifact. Hardware-verified: `deploy` reported success, shipped
//! the extensions, and left the board on its old kernel.
//!
//! So:
//!
//! - [`render_ota_tail`] runs at the end of the build script: the stone include
//!   paths, device-tree overlays, the `avocado-build-<target>` hook, `stone
//!   bundle`, the `os_bundle` manifest patch and the re-sign after it. All of
//!   that produces or names OTA payload. It renders into the build script, so it
//!   inherits `RUNTIME_NAME`, `TARGET_ARCH`, `OUTPUT_DIR`, `VAR_DIR`,
//!   `AVOCADO_MANIFEST_PATH` and `sign_amf` from it.
//! - [`render_var_image`] runs at the start of `provision`: Docker priming and
//!   the var image. Nothing but `provision` reads either. It runs standalone, so
//!   it emits its own preamble.
//!
//! Both halves take the same [`VarImageContext`], which is deliberate: it is the
//! set of things a portable provisioning bundle has to carry, so a later
//! `avocado provision --bundle <path>` sources the context from a bundle rather
//! than a project.

use anyhow::Result;

use crate::utils::config::Config;

/// Everything the provisioning tail needs that is not derivable inside the
/// container. Each field is here because the rendered script reads it; a
/// portable bundle has to carry an equivalent of every one.
pub struct VarImageContext<'a> {
    pub runtime_name: &'a str,
    pub target_arch: &'a str,
    pub config: &'a Config,
    pub parsed: &'a serde_yaml::Value,
    pub merged_runtime: &'a serde_yaml::Value,
    /// Extensions in this runtime, by configuration name
    /// ([`runtime_extension_names`]): the Docker priming section and the
    /// subvolume resolution both look up per-extension config with them.
    pub ext_list: &'a [String],
}

/// Shared context unpacking and config-derived sections for both halves.
struct Rendered {
    docker_section: String,
    subvol_mkdir_section: String,
    mkfs_flags: String,
    global_compress_flag: String,
    compression_probe: String,
    post_creation_section: String,
    device_tree_overlay_section: String,
    var_luks_room: &'static str,
    keep_initial_os_rollback: &'static str,
}

/// `runtimes.<r>.var.initial_os_rollback`: whether the provisioned var image carries
/// the OS bundle (default true). Anything but a boolean is an error, not a
/// silent default.
fn keep_initial_os_rollback(merged_runtime: &serde_yaml::Value) -> Result<bool> {
    match merged_runtime
        .get("var")
        .and_then(|v| v.get("initial_os_rollback"))
    {
        None => Ok(true),
        Some(serde_yaml::Value::Bool(b)) => Ok(*b),
        Some(other) => {
            anyhow::bail!("var.initial_os_rollback must be true or false, got {other:?}")
        }
    }
}

/// The images [`render_var_image`] primes: every `docker_images` entry of the
/// runtime's extensions, each resolved for `target` (its `target-<name>:`
/// block applied) the way `ext build` resolves it.
pub fn docker_images(
    config: &Config,
    parsed: &serde_yaml::Value,
    ext_list: &[impl AsRef<str>],
    target: &str,
) -> Vec<crate::utils::config::DockerImageRef> {
    ext_list
        .iter()
        .flat_map(|ext_name| {
            crate::commands::ext::resolve_remote_ext_config(
                config,
                parsed,
                ext_name.as_ref(),
                target,
            )
            .map(|ext| crate::utils::config::get_docker_images(&ext))
            .unwrap_or_default()
        })
        .collect()
}

/// The runtime's extensions by configuration name (their key under
/// `extensions:`): the `extensions` list with `depends_on` expanded, as
/// `runtime build` resolves it, then any deprecated
/// `packages.<p>.extensions` entries. `AVOCADO_EXT_LIST` carries versioned
/// identifiers (`app-1.0.0`), which match no configuration key.
pub fn runtime_extension_names(
    composed: &crate::utils::config::ComposedConfig,
    merged_runtime: &serde_yaml::Value,
    target_arch: &str,
) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if let Some(seq) = merged_runtime
        .get("extensions")
        .and_then(|e| e.as_sequence())
    {
        let authored: Vec<String> = seq
            .iter()
            .filter_map(crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry)
            .map(|spec| crate::utils::interpolation::interpolate_name(&spec.name, target_arch))
            .collect();
        let graph = crate::utils::ext_deps::DependencyGraph::from_composed(composed, target_arch)?;
        names.extend(
            graph
                .resolve_runtime_list(&authored)?
                .into_iter()
                .map(|entry| entry.name),
        );
    }
    if let Some(packages) = merged_runtime.get("packages").and_then(|p| p.as_mapping()) {
        names.extend(
            packages
                .values()
                .filter_map(|spec| spec.get("extensions")?.as_str())
                .map(str::to_string),
        );
    }
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(name.clone()));
    Ok(names)
}

fn prepare(ctx: &VarImageContext) -> Result<Rendered> {
    let VarImageContext {
        runtime_name,
        target_arch,
        config,
        parsed,
        merged_runtime,
        ext_list,
    } = *ctx;

    let ext_list: Vec<&str> = ext_list.iter().map(|s| s.as_str()).collect();

    let device_tree_overlay_section = {
        let parsed = crate::utils::device_tree_overlay::with_boot_settings_for_target(
            config,
            parsed,
            target_arch,
        );
        let overlays =
            crate::utils::device_tree_overlay::collect_for_runtime(merged_runtime, &parsed)?;
        let boot_config =
            crate::utils::device_tree_overlay::collect_boot_config(merged_runtime, &parsed)?;
        crate::utils::device_tree_overlay::render_build_section(&overlays, &boot_config)?
    };

    let (resolved_subvolumes, _subvol_warnings) =
        crate::utils::config::resolve_subvolumes(&ext_list, parsed, merged_runtime)?;
    let has_ro_subvolumes = resolved_subvolumes.iter().any(|s| !s.writable);
    let subvol_flags: Vec<String> = resolved_subvolumes
        .iter()
        .map(|s| format!("    --subvol rw:{}", s.path))
        .collect();
    let mkfs_flags = subvol_flags.join(" \\\n");
    // mkfs.btrfs rejects a --subvol with no source directory, and build stages
    // only the subvolumes of the extensions the runtime lists by plain name.
    let subvol_mkdir_section = resolved_subvolumes
        .iter()
        .map(|s| format!("mkdir -p \"$VAR_DIR/{}\"", s.path))
        .collect::<Vec<_>>()
        .join("\n");

    let global_compress_flag = {
        // Use the runtime-level var.compression as a global --compress flag
        let var_compression = merged_runtime
            .get("var")
            .and_then(|v| v.get("compression"))
            .and_then(|v| v.as_str());
        match var_compression {
            Some(c) if c != "no" => {
                format!("    --compress {}", crate::utils::shell::shell_escape(c))
            }
            _ => String::new(),
        }
    };

    // The SDK's mkfs.btrfs may lack an algorithm the config names (zstd needs
    // build-time support), and the real run fails only after docker priming.
    // Probing a throwaway image first makes that failure cost nothing.
    let compression_probe = match merged_runtime
        .get("var")
        .and_then(|v| v.get("compression"))
        .and_then(|v| v.as_str())
    {
        Some(c) if c != "no" => {
            // The value is project config, so it is quoted for both places it
            // lands: one argument to mkfs, and text inside a double-quoted echo.
            let arg = crate::utils::shell::shell_escape(c);
            let shown = crate::utils::shell::shell_escape_double_quoted(c);
            format!(
                r#"
_COMPRESS_PROBE_DIR=$(mktemp -d)
mkdir "$_COMPRESS_PROBE_DIR/src"
: > "$_COMPRESS_PROBE_DIR/probe.img"
if ! _COMPRESS_PROBE_OUT=$(mkfs.btrfs -r "$_COMPRESS_PROBE_DIR/src" --compress {arg} -f "$_COMPRESS_PROBE_DIR/probe.img" 2>&1); then
    echo "ERROR: var.compression '{shown}' for runtime '$RUNTIME_NAME' is not supported by this SDK's mkfs.btrfs: $_COMPRESS_PROBE_OUT. Set var.compression to an algorithm this SDK's mkfs.btrfs supports, or to 'no'." >&2
    rm -r "$_COMPRESS_PROBE_DIR"
    exit 1
fi
rm -r "$_COMPRESS_PROBE_DIR"
"#
            )
        }
        _ => String::new(),
    };

    let needs_post_creation = has_ro_subvolumes
        || resolved_subvolumes
            .iter()
            .any(|s| s.nodatacow || s.quota.is_some() || s.compression.is_some());

    let post_creation_section = if needs_post_creation {
        let mut commands = vec![
            "# Post-creation: apply per-subvolume properties via loop mount".to_string(),
            "echo \"Applying subvolume properties...\"".to_string(),
            "LOOP_DEV=$(losetup --find --show \"$VAR_IMAGE\")".to_string(),
            "mkdir -p /tmp/btrfs-var-setup".to_string(),
            "mount -t btrfs \"$LOOP_DEV\" /tmp/btrfs-var-setup".to_string(),
        ];

        // nodatacow via chattr +C (requires e2fsprogs in SDK)
        for s in &resolved_subvolumes {
            if s.nodatacow {
                commands.push(format!("chattr +C /tmp/btrfs-var-setup/{}", s.path));
                commands.push(format!("echo \"  {}: nodatacow\"", s.path));
            }
        }

        // Per-subvolume compression properties
        // Skip subvolumes with nodatacow -- NOCOW and compression are mutually
        // exclusive on btrfs (COW is required for transparent compression).
        for s in &resolved_subvolumes {
            if s.nodatacow {
                continue;
            }
            if let Some(ref comp) = s.compression {
                if comp != "no" {
                    // The value can be the runtime's `var.compression`, which
                    // is project config: quote it for the argument and the echo.
                    commands.push(format!(
                        "btrfs property set /tmp/btrfs-var-setup/{} compression {}",
                        s.path,
                        crate::utils::shell::shell_escape(comp)
                    ));
                    commands.push(format!(
                        "echo \"  {}: compression={}\"",
                        s.path,
                        crate::utils::shell::shell_escape_double_quoted(comp)
                    ));
                }
            }
        }

        // Quotas
        let has_quotas = resolved_subvolumes.iter().any(|s| s.quota.is_some());
        if has_quotas {
            commands.push("btrfs quota enable /tmp/btrfs-var-setup".to_string());
            for s in &resolved_subvolumes {
                if let Some(ref quota) = s.quota {
                    if quota != "none" {
                        commands.push(format!(
                            "btrfs qgroup limit {} /tmp/btrfs-var-setup/{}",
                            quota, s.path
                        ));
                        commands.push(format!("echo \"  {}: quota={}\"", s.path, quota));
                    }
                }
            }
        }

        // Flip read-only subvolumes to ro (created as rw so properties could be set first)
        for s in &resolved_subvolumes {
            if !s.writable {
                commands.push(format!(
                    "btrfs property set /tmp/btrfs-var-setup/{} ro true",
                    s.path
                ));
                commands.push(format!("echo \"  {}: read-only\"", s.path));
            }
        }

        commands.push("umount /tmp/btrfs-var-setup".to_string());
        commands.push("losetup -d \"$LOOP_DEV\"".to_string());
        commands.join("\n")
    } else {
        String::new()
    };

    let docker_section = {
        let docker_images = docker_images(config, parsed, &ext_list, target_arch);
        if docker_images.is_empty() {
            "# No Docker images to prime".to_string()
        } else {
            let pull_commands: Vec<String> = docker_images
                .iter()
                .map(|img| {
                    format!(
                        r#"docker --host unix:///tmp/avocado-dockerd.sock pull --platform "linux/$DOCKER_ARCH" "{image}:{tag}"
echo "  Primed: {image}:{tag}""#,
                        image = img.image,
                        tag = img.tag
                    )
                })
                .collect();

            format!(
                r#"# Prime Docker image cache on var partition
echo "Priming Docker images on var partition..."
mkdir -p "$VAR_DIR/lib/docker"

# Verify dockerd is available
if ! command -v dockerd >/dev/null 2>&1; then
echo "ERROR: dockerd not found in SDK container. Docker image priming requires dockerd, containerd, runc, and docker CLI."
exit 1
fi

# Map target arch to Docker platform
# Use OECORE_TARGET_ARCH (CPU arch like x86_64/aarch64) from SDK environment
DOCKER_TARGET_ARCH="${{OECORE_TARGET_ARCH:-$TARGET_ARCH}}"
case "$DOCKER_TARGET_ARCH" in
aarch64) DOCKER_ARCH="arm64" ;;
x86_64) DOCKER_ARCH="amd64" ;;
*) echo "WARNING: Unknown target architecture '$DOCKER_TARGET_ARCH' for Docker platform mapping, defaulting to amd64"; DOCKER_ARCH="amd64" ;;
esac

# The SDK container may have the host's /sys bind-mounted (-v /sys:/sys),
# and --privileged gives write access even without that flag.
# Make the /sys/fs/cgroup mount private so the inner dockerd's mount
# events do not propagate to the host.  A bind+private mount preserves
# the existing cgroup controllers (required by dockerd) while isolating
# mount propagation.
_AVOCADO_CGROUP_PRIVATE=0
if mount --bind /sys/fs/cgroup /sys/fs/cgroup 2>/dev/null \
   && mount --make-private /sys/fs/cgroup 2>/dev/null; then
_AVOCADO_CGROUP_PRIVATE=1
else
echo "WARNING: Could not make /sys/fs/cgroup private — inner dockerd may leave stale cgroup entries on the host."
fi

# When the SDK container uses --network=host the inner dockerd shares the
# host network namespace and may delete the host's docker0 bridge on exit.
# Save its address now so we can restore it if needed.
_DOCKER0_ADDR=""
if ip link show docker0 >/dev/null 2>&1; then
_DOCKER0_ADDR=$(ip -4 addr show docker0 2>/dev/null | awk '/inet /{{print $2}}' | head -1)
fi

_avocado_docker_cleanup() {{
kill $DOCKERD_PID 2>/dev/null || true
wait $DOCKERD_PID 2>/dev/null || true
rm -f /tmp/avocado-dockerd.sock /tmp/avocado-dockerd.pid /tmp/avocado-dockerd.log
[ "$_AVOCADO_CGROUP_PRIVATE" = "1" ] && umount /sys/fs/cgroup 2>/dev/null || true
# Restore docker0 if the inner dockerd removed it from the host network namespace
if [ -n "$_DOCKER0_ADDR" ] && ! ip link show docker0 >/dev/null 2>&1; then
    echo "NOTE: inner dockerd removed host docker0 — restoring."
    ip link add name docker0 type bridge 2>/dev/null || true
    ip addr add "$_DOCKER0_ADDR" dev docker0 2>/dev/null || true
    ip link set docker0 up 2>/dev/null || true
fi
}}
trap _avocado_docker_cleanup EXIT

# Start temporary dockerd with data-root pointing at var staging.
# cgroupdriver=cgroupfs avoids systemd-cgroup interaction inside the container.
dockerd --data-root "$VAR_DIR/lib/docker" \
--host unix:///tmp/avocado-dockerd.sock \
--exec-opt native.cgroupdriver=cgroupfs \
--iptables=false --ip-masq=false \
--bridge=none \
--exec-root /tmp/avocado-dockerd \
--pidfile /tmp/avocado-dockerd.pid \
>/tmp/avocado-dockerd.log 2>&1 &
DOCKERD_PID=$!

# Wait for dockerd to be ready
echo "Waiting for temporary dockerd..."
for i in $(seq 1 30); do
if docker --host unix:///tmp/avocado-dockerd.sock info >/dev/null 2>&1; then
    break
fi
if ! kill -0 $DOCKERD_PID 2>/dev/null; then
    echo "ERROR: dockerd exited unexpectedly. Check /tmp/avocado-dockerd.log"
    cat /tmp/avocado-dockerd.log
    exit 1
fi
sleep 1
done

if ! docker --host unix:///tmp/avocado-dockerd.sock info >/dev/null 2>&1; then
echo "ERROR: dockerd failed to start within 30 seconds"
cat /tmp/avocado-dockerd.log
exit 1
fi

echo "Pulling Docker images for platform linux/$DOCKER_ARCH..."
{pull_commands}

trap - EXIT
_avocado_docker_cleanup
echo "Docker image priming complete.""#,
                pull_commands = pull_commands.join("\n")
            )
        }
    };

    let var_encrypt = |target: &str| {
        config
            .var_encrypt_runtimes(Some(parsed), target)
            .iter()
            .any(|n| n == runtime_name)
    };

    Ok(Rendered {
        docker_section,
        subvol_mkdir_section,
        mkfs_flags,
        global_compress_flag: if global_compress_flag.is_empty() {
            String::new()
        } else {
            format!("{global_compress_flag} \\\n")
        },
        compression_probe,
        post_creation_section,
        device_tree_overlay_section,
        var_luks_room: if var_encrypt(target_arch) { "1" } else { "0" },
        keep_initial_os_rollback: if keep_initial_os_rollback(merged_runtime)? {
            "1"
        } else {
            "0"
        },
    })
}

/// Python helper spliced into the OTA tail: writes a copy of the stone manifest
/// whose `update.health` is the stone manifest's own health plus the runtime's
/// (`AVOCADO_RUNTIME_HEALTH`, the JSON the runtime manifest also carries, so
/// the OS trial and the runtime trial judge the same conditions). Stone's own
/// units and commands keep their order and come first, then the runtime's not
/// already listed; `network` is `default-route` when either asks; settle and
/// deadline take the larger value, a value stone omits counting as its
/// default. Refuses, before stone runs, a union over 16 units or 16 commands.
/// Writes nothing when the variable is unset or empty, so a runtime without
/// health bundles the stone manifest as it is, nor when the stone manifest has
/// no `update`: that board takes no OS updates, so there is no OS trial to
/// configure, and stone refuses an `update` holding only `health`. Brace-free
/// on purpose, like [`LINK_OR_COPY_PY`].
pub(crate) const HEALTH_MERGE_PY: &str = r#"def merge_health(stone, rt, runtime, default_settle, default_deadline):
    update = stone["update"]
    base = update.get("health")
    if not isinstance(base, dict):
        base = dict()
    health = dict(base)
    for key in ("units", "commands"):
        merged = list(base.get(key) or [])
        for item in rt.get(key) or []:
            if item not in merged:
                merged.append(item)
        if len(merged) > 16:
            sys.stderr.write("ERROR: runtime '" + runtime + "': the stone manifest's health and the runtime's health together list " + str(len(merged)) + " " + key + ", at most 16 are allowed.\n")
            raise SystemExit(1)
        if merged or key in base:
            health[key] = merged
    if base.get("network") == "default-route" or rt.get("network") == "default-route":
        health["network"] = "default-route"
    elif "network" in base or "network" in rt:
        health["network"] = base.get("network", rt.get("network"))
    health["settle_seconds"] = max(base.get("settle_seconds", default_settle), rt.get("settle_seconds", default_settle))
    health["deadline_seconds"] = max(base.get("deadline_seconds", default_deadline), rt.get("deadline_seconds", default_deadline))
    update["health"] = health
    return stone

def merge_health_file(src, dst, runtime, default_settle, default_deadline):
    raw = os.environ.get("AVOCADO_RUNTIME_HEALTH", "")
    if not raw:
        return
    try:
        with open(src, "r") as f:
            stone = json.load(f)
    except ValueError as e:
        sys.stderr.write("ERROR: runtime '" + runtime + "': the stone manifest " + src + " is not valid JSON: " + str(e) + "\n")
        raise SystemExit(1)
    if not isinstance(stone.get("update"), dict):
        return
    merged = merge_health(stone, json.loads(raw), runtime, default_settle, default_deadline)
    with open(dst, "w") as f:
        json.dump(merged, f, indent=2)
        f.write("\n")
"#;

/// The OTA half: everything an over-the-air update needs, rendered into the tail
/// of the build script.
///
/// Emits no preamble — it is spliced into `create_build_script`, which has
/// already defined every variable it reads and the `sign_amf` helper it calls.
/// That coupling is why this belongs in the build script rather than being run
/// separately: `stone bundle` resolves its inputs out of the runtime directory
/// the build just populated.
pub fn render_ota_tail(ctx: &VarImageContext) -> Result<String> {
    let r = prepare(ctx)?;
    Ok(format!(
        r#"
# stone requires a size for the `var` partition because every platform manifest
# declares it `expand: "true"` with no size — that is exactly what
# `--partition-size` overrides, and stone fails hard without it
# ("partition 'var' omits size; no --partition-size override was supplied").
#
# The var image itself is provisioning-only and does not exist yet, so this is
# the *declared* size, derived from the staged tree with the same headroom the
# image would carry. Its accuracy does not matter to what consumes this bundle:
# the bundle is OTA payload, an OTA never repartitions, and the partition is
# `expand: "true"` so its physical size is settled at provision time. Verified
# that no provisioning script reads the bundle — `avocado-provision-<target>`
# and the UFS flow both inject raw images. If a provision-from-bundle path is
# ever added, this becomes a real number and must come from the var image.
STONE_VAR_STAGED=$(du -sb "$VAR_DIR" 2>/dev/null | awk '{{print $1}}')
STONE_VAR_STAGED=${{STONE_VAR_STAGED:-0}}
# btrfs metadata measured at ~10% over the staged tree; round up generously
# rather than under-declare, plus the LUKS headroom when var is encrypted.
STONE_VAR_SIZE=$(( STONE_VAR_STAGED + STONE_VAR_STAGED / 5 + 67108864 ))

# Build OS bundle (.aos) — needs rootfs + initramfs + kernel + var (all built above)
STONE_MANIFEST="${{AVOCADO_STONE_MANIFEST:-$AVOCADO_SDK_PREFIX/stone/stone-$TARGET_ARCH.json}}"
STONE_INPUT_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME"
# NOT $OUTPUT_DIR. `$AVOCADO_PREFIX/output/runtimes/<rt>` and
# `$AVOCADO_PREFIX/runtimes/<rt>` are two different trees: the former is where
# the SDK's stone tooling looks (`$AVOCADO_STONE_DATA_DIR`), where the
# device-tree overlay staging goes, and where provision keeps its state. A
# review flagged these as duplicating `OUTPUT_DIR` and "easy to drift"; they are
# not a duplicate, and repointing them left `provision` unpacking a stale
# bootfiles tarball from the old location — which flashed an old GPT and old
# firmware alongside a new system image. Caught on hardware, not here.
STONE_BUILD_DIR="$AVOCADO_PREFIX/output/runtimes/$RUNTIME_NAME/stone"
# Clean previous stone build artifacts to prevent stale image reuse
rm -rf "$STONE_BUILD_DIR"
export STONE_BUILD_DIR
STONE_AOS_OUTPUT="$AVOCADO_PREFIX/output/runtimes/$RUNTIME_NAME/os-bundle.aos"
export STONE_AOS_OUTPUT

# Build include path flags from AVOCADO_STONE_INCLUDE_PATHS
STONE_INCLUDE_FLAGS=""
if [ -n "${{AVOCADO_STONE_INCLUDE_PATHS:-}}" ]; then
    # Colon-separated, matching the `avocado-build-<target>` hooks. Splitting on
    # whitespace here instead made this reader and those disagree about any
    # value holding more than one path.
    #
    # A path containing a space still does not survive: the flags collapse into
    # one scalar that the stone call below expands unquoted. Carrying them as an
    # array would fix that, here and in the overlay prepend that rewrites this
    # variable -- worth doing, and not what this change is.
    _avocado_ifs=$IFS
    IFS=':'
    for path in $AVOCADO_STONE_INCLUDE_PATHS; do
        [ -n "$path" ] || continue
        STONE_INCLUDE_FLAGS="$STONE_INCLUDE_FLAGS -i $path"
    done
    IFS=$_avocado_ifs
fi
STONE_INCLUDE_FLAGS="$STONE_INCLUDE_FLAGS -i $STONE_INPUT_DIR"
# Also search the SDK's stone dir. A BSP's stone-<arch>.json references boot
# artifacts it does not build here - u-boot.bin, bootfiles/ - and the runtime
# input dir only ever holds what this build produced (rootfs, kernel, initramfs,
# var), so a manifest naming any of them fails resolution with "not found in any
# input directory".
#
# This is the consumer half of a two-part change and is inert without the
# other: today meta-avocado's avocado-sdk-target installs only the stone JSON
# into this directory, so nothing new resolves from it yet. It is the right
# half to land regardless - stone resolves first-match-wins across -i dirs, so
# an empty extra input changes no current behaviour - but the finalize failure
# it targets stays until the BSP recipe stages those artifacts here.
STONE_INCLUDE_FLAGS="$STONE_INCLUDE_FLAGS -i $AVOCADO_SDK_PREFIX/stone"

# stone copies AVOCADO_OS_BUILD_ID from --os-release into bundle.json
# verify.expected, and the device rolls the update back after the reboot if the
# booted rootfs has a different id. So the file must be the os-release of the
# image this bundle ships: the copy the rootfs section keeps beside the image
# (AVOCADO_ROOTFS_OS_RELEASE, replayed from .exports when the image is reused).
# The shared sysroot is never read for the id: every runtime images it, so it
# cannot tell which runtime's image this is.
#
# stone gets no initramfs os-release, so the bundle has no verify_initramfs
# block. Turning that boot-time check on is a separate change that needs
# device testing.
STONE_OS_RELEASE="${{AVOCADO_ROOTFS_OS_RELEASE:-}}"

# Guard, before stone: the os-release given to stone must hold the id the
# rootfs image was built with. It runs before the platform build hook, so a
# mismatch stops the build before the hook writes anything.
if [ -n "${{AVOCADO_OS_BUILD_ID:-}}" ]; then
    STONE_OS_RELEASE_ID=$(grep '^AVOCADO_OS_BUILD_ID=' "$STONE_OS_RELEASE" 2>/dev/null | head -n 1 | cut -d= -f2-) \
        || STONE_OS_RELEASE_ID=""
    if [ "$STONE_OS_RELEASE_ID" != "$AVOCADO_OS_BUILD_ID" ]; then
        # The bundle from an earlier build is for an image this build replaced.
        rm -f "$STONE_AOS_OUTPUT"
        echo "ERROR: the os-release for the OS bundle ('$STONE_OS_RELEASE') has AVOCADO_OS_BUILD_ID='$STONE_OS_RELEASE_ID', but the rootfs image of runtime '$RUNTIME_NAME' has '$AVOCADO_OS_BUILD_ID'. A device would roll this update back after the reboot. Rebuild the images with 'avocado --no-stamps build'." >&2
        exit 1
    fi
fi

STONE_OVERLAY_FLAG=""
{device_tree_overlay_section}
# Platform build hook. A BSP uses this to stage artifacts the manifest
# references but the generic pipeline cannot build, because they are specific to
# the SoC rather than to Avocado -- on Tegra, the Android boot image that backs
# the kernel A/B partitions, which has to wrap whichever kernel this project
# pinned and so cannot be built in Yocto either. Runs before stone bundle so
# whatever it writes into the runtime input dir resolves as an input.
#
# Optional: absent or a no-op on every target that needs nothing extra. Invoked
# by absolute path with the SDK's bin on PATH because the hook shells out to
# nativesdk tools (jq, mkbootimg) that are not otherwise on PATH here.
# Declare the var partition for the build hook.
#
# The hook runs `stone validate` and `stone create` over the WHOLE manifest, and
# every platform manifest names a `var` image -- but this PR moved the real var
# image to `provision`, so at this point the file does not exist and validation
# stops:
#
#   [ERROR] Validation failed. 1 file(s) not found:
#     device: rootdisk, image: var
#
# A derived manifest with `var` removed does not work: the partition is
# `expand: "true"` with no `size`, stone still needs a size, and the hook passes
# no --partition-size of its own, so the layout could differ between
# `stone create` and `stone provision`.
#
# A sparse placeholder at the declared size lets the hook resolve the partition
# and set its size, while the costly work -- docker priming, subvolumes,
# mkfs.btrfs -- stays in provision. `provision` overwrites this file with the
# real image before stone reads it for content (see create_provision_script).
#
# The -f guard matters: a `provision` in the same project leaves a real var
# image at this path, and truncating it back to sparse zeros would put an
# unmountable /var on the device.
STONE_VAR_PLACEHOLDER="$STONE_INPUT_DIR/avocado-image-var-$TARGET_ARCH.btrfs"
if [ ! -f "$STONE_VAR_PLACEHOLDER" ]; then
    mkdir -p "$STONE_INPUT_DIR"
    truncate -s "$STONE_VAR_SIZE" "$STONE_VAR_PLACEHOLDER"
fi

AVOCADO_BUILD_HOOK="$AVOCADO_SDK_PREFIX/usr/bin/avocado-build-$TARGET_ARCH"
if [ -x "$AVOCADO_BUILD_HOOK" ]; then
    echo -e "\033[94m[INFO]\033[0m Running SDK lifecycle hook 'avocado-build' for '$RUNTIME_NAME'."
    PATH="$AVOCADO_SDK_PREFIX/usr/bin:$PATH" "$AVOCADO_BUILD_HOOK" "$RUNTIME_NAME"
fi

# A runtime that declares `health` gets a copy of the stone manifest whose
# update.health also carries it, so the OS trial checks the same conditions as
# the runtime trial. The copy lives in the (just cleared) stone build dir, never
# over $STONE_MANIFEST, which is the SDK's own file or the project's source and
# is the same input on every build. A union over the limit stops the build here.
# Without runtime health, or on a board whose manifest has no update section,
# no copy is written and the manifest is bundled exactly as it is.
if [ -n "${{AVOCADO_RUNTIME_HEALTH:-}}" ]; then
    STONE_HEALTH_MANIFEST="$STONE_BUILD_DIR/stone-manifest.health.json"
    mkdir -p "$STONE_BUILD_DIR"
    python3 - "$STONE_MANIFEST" "$STONE_HEALTH_MANIFEST" "$RUNTIME_NAME" << 'HEALTHEOF' || exit 1
import json, os, sys
{health_merge}
merge_health_file(sys.argv[1], sys.argv[2], sys.argv[3], {health_default_settle}, {health_default_deadline})
HEALTHEOF
    if [ -f "$STONE_HEALTH_MANIFEST" ]; then
        STONE_MANIFEST="$STONE_HEALTH_MANIFEST"
    else
        echo -e "\033[94m[INFO]\033[0m The stone manifest has no update section, so the health of runtime '$RUNTIME_NAME' is not in the OS bundle: health goes into the runtime manifest only."
    fi
fi

echo -e "\033[94m[INFO]\033[0m Running stone bundle."
echo -e "  Manifest:  $STONE_MANIFEST"
echo -e "  Output:    $STONE_AOS_OUTPUT"
echo -e "  Build dir: $STONE_BUILD_DIR"

stone bundle \
    --os-release "$STONE_OS_RELEASE" \
    -m "$STONE_MANIFEST" \
    $STONE_INCLUDE_FLAGS \
    $STONE_OVERLAY_FLAG \
    --partition-size "var=$STONE_VAR_SIZE" \
    -o "$STONE_AOS_OUTPUT" \
    --build-dir "$STONE_BUILD_DIR"

# Guard, after stone: the bundle must expect the id of the rootfs it ships. The
# bad bundle is removed, so nothing can deploy or upload it.
if [ -n "${{AVOCADO_OS_BUILD_ID:-}}" ] && [ -f "$STONE_AOS_OUTPUT" ]; then
    STONE_VERIFY_ID=$(python3 -c 'import json, sys; print((json.load(open(sys.argv[1])).get("verify") or {{}}).get("expected", ""))' "$STONE_BUILD_DIR/bundle.json" 2>/dev/null) \
        || STONE_VERIFY_ID=""
    if [ "$STONE_VERIFY_ID" != "$AVOCADO_OS_BUILD_ID" ]; then
        rm -f "$STONE_AOS_OUTPUT"
        echo "ERROR: the OS bundle for runtime '$RUNTIME_NAME' expects AVOCADO_OS_BUILD_ID='$STONE_VERIFY_ID' (verify.expected in $STONE_BUILD_DIR/bundle.json), but its rootfs image has '$AVOCADO_OS_BUILD_ID'. A device would roll this update back after the reboot. The bundle was removed." >&2
        exit 1
    fi
fi

# Patch manifest in var-staging to add os_bundle reference (for connect upload)
# The btrfs image for provisioning doesn't need os_bundle — initial flash doesn't OTA.
# Connect upload reads from var-staging directly, so it sees this update.
python3 << 'PYEOF'
{link_or_copy}
import json, hashlib, uuid, os, shutil

aos_path = os.environ.get("STONE_AOS_OUTPUT", "")
if not (aos_path and os.path.isfile(aos_path)):
    print("No .aos file found, skipping os_bundle manifest patch.")
    exit(0)

namespace = uuid.UUID(os.environ["AVOCADO_NS_UUID"])
images_dir = os.environ["AVOCADO_IMAGES_DIR"]
manifest_path = os.environ["AVOCADO_MANIFEST_PATH"]

# Streaming SHA256 — see HASH_CHUNK rationale in the manifest builder
# above. .aos bundles routinely exceed available RAM on builders.
HASH_CHUNK = 1024 * 1024
aos_h = hashlib.sha256()
with open(aos_path, "rb") as f:
    for chunk in iter(lambda: f.read(HASH_CHUNK), b""):
        aos_h.update(chunk)
aos_sha256 = aos_h.hexdigest()
aos_image_id = str(uuid.uuid5(namespace, aos_sha256))
dest = os.path.join(images_dir, aos_image_id + ".raw")
link_or_copy(aos_path, dest)
print("  OS bundle: os-bundle.aos -> " + aos_image_id + ".raw")

with open(manifest_path, "r") as f:
    manifest = json.load(f)
# Both ids come from the image sections that built (or reused) the images this
# bundle ships, never from the shared sysroots.
os_build_id = os.environ.get("AVOCADO_OS_BUILD_ID")
initramfs_build_id = os.environ.get("AVOCADO_INITRAMFS_BUILD_ID")

os_bundle = dict(image_id=aos_image_id, sha256=aos_sha256)
if os_build_id:
    os_bundle["os_build_id"] = os_build_id
if initramfs_build_id:
    os_bundle["initramfs_build_id"] = initramfs_build_id
# stone archives bundle.json unchanged as the first entry, so the digest of the
# file is the digest of the entry a streaming update authenticates against.
bundle_json_path = os.path.join(os.environ.get("STONE_BUILD_DIR", ""), "bundle.json")
if os.path.isfile(bundle_json_path):
    bj_h = hashlib.sha256()
    with open(bundle_json_path, "rb") as f:
        for chunk in iter(lambda: f.read(HASH_CHUNK), b""):
            bj_h.update(chunk)
    os_bundle["bundle_json_sha256"] = bj_h.hexdigest()
else:
    print("WARNING: no bundle.json found at " + bundle_json_path + "; streaming updates of the runtime will be refused.")
manifest["os_bundle"] = os_bundle
with open(manifest_path, "w") as f:
    json.dump(manifest, f, indent=2)
print("Patched manifest with os_bundle reference.")

# Clean up stale os_bundle images
current_image_files = set()
for ext in manifest.get("extensions", []):
    current_image_files.add(ext["image_id"] + ".raw")
for key in ("rootfs", "initramfs", "kernel"):
    block = manifest.get(key)
    if block:
        sfx = ".kab" if block.get("image_type") == "kab" else ".raw"
        current_image_files.add(block["image_id"] + sfx)
current_image_files.add(aos_image_id + ".raw")
for fname in os.listdir(images_dir):
    if fname.endswith(".raw") and fname not in current_image_files:
        os.remove(os.path.join(images_dir, fname))
        print("  Removed stale image: " + fname)
PYEOF

# Re-sign the var-staging manifest after the os_bundle patch — the
# earlier pre-mkfs.btrfs signature is now invalid for this mutated
# content. The btrfs image flashed onto fresh devices already carries
# the pre-patch signature; this second signature covers the
# var-staging manifest that OTA upload / Studio publishing consumes.
sign_amf "$AVOCADO_MANIFEST_PATH"
"#,
        device_tree_overlay_section = r.device_tree_overlay_section,
        link_or_copy = crate::commands::runtime::build::LINK_OR_COPY_PY,
        health_merge = HEALTH_MERGE_PY,
        health_default_settle = crate::utils::config::HEALTH_DEFAULT_SETTLE_SECONDS,
        health_default_deadline = crate::utils::config::HEALTH_DEFAULT_DEADLINE_SECONDS,
    ))
}

/// The provisioning half: Docker priming and the var image.
///
/// Runs standalone from `provision`, so it emits its own preamble and resolves
/// the manifest the build produced.
pub fn render_var_image(ctx: &VarImageContext) -> Result<String> {
    render(ctx, true)
}

/// The same rendering without Docker priming: for replaying a provisionable
/// bundle, whose `var-staging` was captured after priming (so it already
/// holds the images, and the replaying host needs no registry access).
pub fn render_var_image_from_staging(ctx: &VarImageContext) -> Result<String> {
    render(ctx, false)
}

fn render(ctx: &VarImageContext, prime_docker: bool) -> Result<String> {
    let VarImageContext {
        runtime_name,
        target_arch,
        ..
    } = *ctx;
    let mut r = prepare(ctx)?;
    if !prime_docker {
        r.docker_section = "# Docker images: primed when the bundle was packed".to_string();
    }
    Ok(format!(
        r#"
# --- provisioning tail: var image and OS bundle -------------------------
# Rendered by `avocado provision`, ahead of the stone hook. `avocado build`
# does not produce any of this.
RUNTIME_NAME="{runtime_name}"
TARGET_ARCH="{target_arch}"
export OUTPUT_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME"
VAR_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging"
export AVOCADO_IMAGES_DIR="$VAR_DIR/lib/avocado/images"
export AVOCADO_NS_UUID="{namespace_uuid}"
{compression_probe}

# Resolve the manifest this build produced. `provision` does not know the
# BUILD_ID that names its directory, so it resolves it the way the hash
# collection does: the `active` symlink, with a search as a fallback.
ACTIVE_LINK="$VAR_DIR/lib/avocado/active"
MANIFEST_FILE=""
if [ -L "$ACTIVE_LINK" ]; then
    MANIFEST_FILE="$VAR_DIR/lib/avocado/$(readlink "$ACTIVE_LINK")/manifest.json"
fi
if [ -z "$MANIFEST_FILE" ] || [ ! -f "$MANIFEST_FILE" ]; then
    MANIFEST_FILE=$(find "$VAR_DIR/lib/avocado/runtimes" -name manifest.json -type f 2>/dev/null | head -n 1)
fi
if [ -z "$MANIFEST_FILE" ] || [ ! -f "$MANIFEST_FILE" ]; then
    echo "ERROR: no manifest under $VAR_DIR/lib/avocado/runtimes/ — run \`avocado build\` first" >&2
    exit 1
fi
export AVOCADO_MANIFEST_PATH="$MANIFEST_FILE"
{docker_section}

# The build linked the OS bundle into var-staging for Connect upload. In the
# var image it is what `runtime activate` uses to roll the device back to
# this OS after an OS update. `var.initial_os_rollback: false` leaves it out (it is the
# size of the rootfs, initramfs and kernel again); the signed manifest still
# names it, so that rollback then fails with the bundle not found.
OS_BUNDLE_ID=$(python3 -c 'import json, sys; print((json.load(open(sys.argv[1])).get("os_bundle") or {{}}).get("image_id", ""))' "$MANIFEST_FILE")
# A provision stopped before it put the bundle back left it beside the var
# image, named by its image id: put it back. Any other is from an older bundle.
if [ -n "$OS_BUNDLE_ID" ] && [ -f "$OUTPUT_DIR/$OS_BUNDLE_ID.aside.raw" ] && [ ! -f "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw" ]; then
    mv "$OUTPUT_DIR/$OS_BUNDLE_ID.aside.raw" "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw" || exit 1
fi
rm -f "$OUTPUT_DIR"/*.aside.raw
OS_BUNDLE_ASIDE=""
_PROGRESS_PID=""
# However the var image step ends (a failed mkfs.btrfs, Ctrl-C): stop the
# progress reporter, which would otherwise wait forever for an image that was
# never written, and put the bundle back. The docker section's EXIT trap is
# cleared before this point.
_avocado_var_cleanup() {{
    [ -n "$_PROGRESS_PID" ] && kill "$_PROGRESS_PID" 2>/dev/null
    if [ -n "$OS_BUNDLE_ASIDE" ] && [ -f "$OS_BUNDLE_ASIDE" ]; then
        mv "$OS_BUNDLE_ASIDE" "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw"
    fi
}}
trap _avocado_var_cleanup EXIT
if [ "{keep_initial_os_rollback}" = "0" ] && [ -n "$OS_BUNDLE_ID" ] && [ -f "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw" ]; then
    OS_BUNDLE_ASIDE="$OUTPUT_DIR/$OS_BUNDLE_ID.aside.raw"
    mv "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw" "$OS_BUNDLE_ASIDE" || exit 1
fi

{subvol_mkdir_section}

VAR_IMAGE="$OUTPUT_DIR/avocado-image-var-$TARGET_ARCH.btrfs"
# mkfs.btrfs writes into an existing file without shrinking it, so a var
# image left by an earlier, larger provision would keep that size. Truncate
# rather than remove: mkfs.btrfs stats the target for zoned support first and
# prints "ERROR: zoned: unable to stat" when it does not exist yet.
: > "$VAR_IMAGE"
VAR_INPUT_SIZE=$(du -sb "$VAR_DIR" 2>/dev/null | awk '{{print $1}}')
VAR_INPUT_MB=$(( VAR_INPUT_SIZE / 1048576 ))
echo "Building var image (${{VAR_INPUT_MB}}MB source)..."

# Background progress reporter — prints size and estimated % every 5s
(
    while [ ! -f "$VAR_IMAGE" ]; do sleep 1; done
    while kill -0 $$ 2>/dev/null; do
        CUR=$(stat -c%s "$VAR_IMAGE" 2>/dev/null || echo 0)
        CUR_MB=$(( CUR / 1048576 ))
        if [ "$VAR_INPUT_SIZE" -gt 0 ] 2>/dev/null; then
            PCT=$(( CUR * 100 / VAR_INPUT_SIZE ))
            [ "$PCT" -gt 99 ] && PCT=99
            printf "\r  var image: %dMB written (~%d%%)" "$CUR_MB" "$PCT"
        else
            printf "\r  var image: %dMB written" "$CUR_MB"
        fi
        sleep 5
    done
) &
_PROGRESS_PID=$!

mkfs.btrfs -r "$VAR_DIR" \
{mkfs_flags} \
{global_compress_flag}    -f "$VAR_IMAGE"

# var.encrypt: the first boot converts this filesystem to LUKS2 in place, which
# needs 32 MiB in front of the data (cryptsetup reencrypt --reduce-device-size)
# that cryptsetup-var obtains by shrinking the filesystem. `mkfs.btrfs -r`
# packs its chunks to the content, so a tight image has nothing to shrink into;
# rebuild it at the tight size plus 64 MiB so the room is inside the filesystem
# the runtime declared it needs. The partition stays exactly the image size.
if [ "{var_luks_room}" = "1" ]; then
    VAR_TIGHT_SIZE=$(stat -c%s "$VAR_IMAGE")
    mkfs.btrfs -r "$VAR_DIR" \
{mkfs_flags} \
{global_compress_flag}    -b $(( VAR_TIGHT_SIZE + 67108864 )) -f "$VAR_IMAGE"
fi

kill $_PROGRESS_PID 2>/dev/null; wait $_PROGRESS_PID 2>/dev/null || true
if [ -n "$OS_BUNDLE_ASIDE" ]; then
    mv "$OS_BUNDLE_ASIDE" "$AVOCADO_IMAGES_DIR/$OS_BUNDLE_ID.raw" || exit 1
fi
trap - EXIT

{post_creation_section}
FINAL_SIZE=$(stat -c%s "$VAR_IMAGE" 2>/dev/null || echo 0)
FINAL_MB=$(( FINAL_SIZE / 1048576 ))
echo ""
echo "Built var image: ${{FINAL_MB}}MB"
"#,
        runtime_name = runtime_name,
        target_arch = target_arch,
        namespace_uuid = crate::commands::rootfs::image::NAMESPACE_UUID,
        docker_section = r.docker_section,
        subvol_mkdir_section = r.subvol_mkdir_section,
        mkfs_flags = r.mkfs_flags,
        global_compress_flag = r.global_compress_flag,
        compression_probe = r.compression_probe,
        post_creation_section = r.post_creation_section,
        var_luks_room = r.var_luks_room,
        keep_initial_os_rollback = r.keep_initial_os_rollback,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const BASE: &str = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
"#;

    fn ctx_for<'a>(
        config: &'a Config,
        parsed: &'a serde_yaml::Value,
        merged: &'a serde_yaml::Value,
        exts: &'a [String],
    ) -> VarImageContext<'a> {
        VarImageContext {
            runtime_name: "test-runtime",
            target_arch: "x86_64",
            config,
            parsed,
            merged_runtime: merged,
            ext_list: exts,
        }
    }

    fn render_both(content: &str, exts: &[String]) -> (String, String) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, content).unwrap();
        let config = Config::load(path.to_str().unwrap()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(content).unwrap();
        let merged = config
            .get_merged_runtime_config("test-runtime", "x86_64", path.to_str().unwrap())
            .unwrap()
            .unwrap_or_default();
        let ctx = ctx_for(&config, &parsed, &merged, exts);
        (
            render_var_image(&ctx).unwrap(),
            render_ota_tail(&ctx).unwrap(),
        )
    }

    fn var_half(content: &str) -> String {
        render_both(content, &[]).0
    }
    fn ota_half(content: &str) -> String {
        render_both(content, &[]).1
    }

    /// The split itself, which is the whole point of this module: what an OTA
    /// needs is in the build tail, what only provisioning consumes is not.
    /// Getting this backwards is not a build failure — it is a `deploy` that
    /// reports success and leaves the device on its old OS.
    #[test]
    fn the_halves_split_ota_payload_from_provisioning_work() {
        let (var, ota) = render_both(BASE, &[]);

        // OTA payload: the platform build hook (on UKI platforms this *is* the
        // kernel and initramfs), the bundle, and the manifest patch that names
        // it. None of this may live in the provisioning half.
        for needle in [
            "$AVOCADO_SDK_PREFIX/usr/bin/avocado-build-$TARGET_ARCH",
            "stone bundle",
            // The patch; the var half only reads the key to leave the bundle out.
            "os_bundle = dict(",
            "sign_amf \"$AVOCADO_MANIFEST_PATH\"",
        ] {
            assert!(ota.contains(needle), "OTA half must contain {needle}");
            assert!(
                !var.contains(needle),
                "provisioning half must not contain {needle}"
            );
        }

        // Provisioning-only: the var image and the Docker priming that fills it.
        for needle in ["mkfs.btrfs -r \"$VAR_DIR\"", "VAR_IMAGE="] {
            assert!(var.contains(needle), "var half must contain {needle}");
            assert!(!ota.contains(needle), "OTA half must not contain {needle}");
        }
    }

    /// `stone bundle` fails hard without a var partition size, because every
    /// platform manifest declares `var` as `expand: "true"` with no size — the
    /// exact case `--partition-size` exists to override. The var image does not
    /// exist at build time, so the size is declared from the staged tree.
    #[test]
    fn the_bundle_declares_a_var_partition_size_without_a_var_image() {
        let ota = ota_half(BASE);
        assert!(ota.contains("--partition-size \"var=$STONE_VAR_SIZE\""));
        assert!(
            ota.contains("du -sb \"$VAR_DIR\""),
            "the size comes from the staged tree, not from an image that does not exist yet"
        );
        assert!(
            !ota.contains("$FINAL_SIZE"),
            "FINAL_SIZE is a property of the built var image and is not available here"
        );
    }

    /// `$AVOCADO_PREFIX/output/runtimes/<rt>` and `$AVOCADO_PREFIX/runtimes/<rt>`
    /// are two different trees and stone's are in the first one. The SDK's stone
    /// tooling reads that tree (`$AVOCADO_STONE_DATA_DIR`), the device-tree
    /// overlay staging writes there, and `provision` keeps its state there.
    ///
    /// This exists because a review read them as duplicating `OUTPUT_DIR` and I
    /// repointed them without checking. `provision` then unpacked a *stale*
    /// bootfiles tarball still sitting at the old path and flashed an old GPT
    /// and old firmware alongside a newly built system image — a board that
    /// booted to initrd emergency for a reason nowhere near the symptom. It
    /// cost hardware debugging time, so it is pinned.
    #[test]
    fn stone_writes_into_the_tree_the_sdk_reads_not_output_dir() {
        let ota = ota_half(BASE);
        assert!(ota
            .contains(r#"STONE_BUILD_DIR="$AVOCADO_PREFIX/output/runtimes/$RUNTIME_NAME/stone""#));
        assert!(ota.contains(
            r#"STONE_AOS_OUTPUT="$AVOCADO_PREFIX/output/runtimes/$RUNTIME_NAME/os-bundle.aos""#
        ));
        assert!(
            !ota.contains(r#"STONE_BUILD_DIR="$OUTPUT_DIR"#),
            "OUTPUT_DIR is a different tree; stone's data dir is not under it"
        );
        assert!(
            !ota.contains(r#"STONE_AOS_OUTPUT="$OUTPUT_DIR"#),
            "OUTPUT_DIR is a different tree; the bundle is not under it"
        );
    }

    /// The provisioning half runs standalone, so it must define everything it
    /// reads that the entrypoint prologue does not supply. A bundle carries no
    /// build script.
    #[test]
    fn the_var_half_is_self_contained() {
        let var = var_half(BASE);
        for v in [
            "RUNTIME_NAME=",
            "TARGET_ARCH=",
            "export OUTPUT_DIR=",
            "VAR_DIR=",
            "export AVOCADO_MANIFEST_PATH=",
        ] {
            assert!(var.contains(v), "var half must define {v}");
        }
        // Paths must match what `build` actually wrote, not what looks plausible.
        assert!(var.contains(r#"VAR_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging""#));
        assert!(var.contains(r#"ACTIVE_LINK="$VAR_DIR/lib/avocado/active""#));
        assert!(!var.contains("$AVOCADO_PREFIX/output"), "no such directory");
    }

    /// The OTA half is spliced into the build script and deliberately inherits
    /// its variables and its `sign_amf` helper, so it must NOT redeclare them —
    /// a second `RUNTIME_NAME=` would shadow the build's own.
    #[test]
    fn the_ota_half_inherits_the_build_script_and_redeclares_nothing() {
        let ota = ota_half(BASE);
        for v in ["RUNTIME_NAME=", "TARGET_ARCH=", "VAR_DIR=", "sign_amf()"] {
            assert!(
                !ota.contains(v),
                "the OTA half inherits {v} from the build script"
            );
        }
    }

    /// var.encrypt leaves room for the LUKS header to be added in place on first
    /// boot; a plaintext runtime keeps the tight image.
    #[test]
    fn var_encrypt_leaves_room_for_the_luks_header() {
        let on = BASE.to_string() + "    var:\n      encrypt: true\n";
        let s = var_half(&on);
        assert!(
            s.contains("if [ \"1\" = \"1\" ]; then"),
            "second mkfs pass is armed"
        );
        assert!(s.contains("-b $(( VAR_TIGHT_SIZE + 67108864 ))"));

        let off = on.replace("encrypt: true", "encrypt: false");
        assert!(
            var_half(&off).contains("if [ \"0\" = \"1\" ]; then"),
            "plaintext runtime keeps the tight image"
        );
    }

    /// Device-tree overlays feed `stone --overlay`, so they belong to the OTA
    /// half with the bundle.
    #[test]
    fn device_tree_overlays_reach_stone() {
        let none = ota_half(BASE);
        // No overlays declared: the section still clears the staging directory
        // (a previous build's overlays must not reach this image) but stages,
        // compiles and delivers nothing.
        assert!(none.contains("rm -rf \"$DTBO_STAGING\""));
        assert!(!none.contains("avocado-dtc-overlay"));
        assert!(!none.contains("device-tree-overlay-deliver"));
        assert!(none.contains("STONE_OVERLAY_FLAG=\"\""));

        let with = BASE.to_string()
            + r#"    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
    device_tree_overlays:
      - name: my-spi
        src: overlays/my-spi.dtso
"#;
        let ota = render_both(&with, &["test-ext".to_string()]).1;
        assert!(ota.contains("device-tree overlays"));
        assert!(ota.contains("device-tree-overlay-deliver"));
        assert!(ota.contains("STONE_OVERLAY_FLAG=\"--overlay $DTO_FRAGMENT\""));
    }

    /// A runtime that declares only `boot_config` and stock overlays has
    /// nothing to compile, but the BSP hook still has to run or the settings
    /// never reach the boot medium.
    #[test]
    fn boot_config_without_any_overlay_source_still_reaches_the_hook() {
        let with = BASE.to_string()
            + r#"    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
    boot_config:
      - dtparam=i2c_arm=on
      - usb_max_current_enable=1
    device_tree_overlays:
      - name: disable-bt
"#;
        let ota = render_both(&with, &["test-ext".to_string()]).1;
        assert!(ota.contains("device-tree-overlay-deliver"));
        assert!(!ota.contains("avocado-dtc-overlay --name"));
        assert!(ota.contains("\"dtparam=i2c_arm=on\""));
        assert!(ota.contains("\"usb_max_current_enable=1\""));
        assert!(ota.contains("\"stock\": true"));
        assert!(ota.contains("STONE_OVERLAY_FLAG=\"--overlay $DTO_FRAGMENT\""));
    }

    /// Both halves must parse. Cutting one script into two is exactly how an
    /// unbalanced `if` or a stranded heredoc ships.
    #[test]
    fn the_ota_half_declares_a_var_placeholder_before_the_build_hook() {
        // render_both returns (var, ota) -- the OTA tail is .1
        let (_var, ota) = render_both("", &[]);

        let placeholder = ota
            .find("STONE_VAR_PLACEHOLDER=")
            .expect("OTA tail must declare a var placeholder");
        let hook = ota
            .find("AVOCADO_BUILD_HOOK=")
            .expect("OTA tail must invoke the platform build hook");

        // Order is the point: the hook runs `stone validate` over a manifest
        // that names `var`, so the file has to exist before it runs.
        assert!(
            placeholder < hook,
            "the var placeholder must be created BEFORE the build hook"
        );

        // The path must be the one `provision` later overwrites with the real
        // image. If these drift, the device gets a sparse file full of zeros.
        assert!(ota.contains(
            r#"STONE_VAR_PLACEHOLDER="$STONE_INPUT_DIR/avocado-image-var-$TARGET_ARCH.btrfs""#
        ));

        // Sparse, at the size stone bundle is already told about.
        assert!(ota.contains(r#"truncate -s "$STONE_VAR_SIZE" "$STONE_VAR_PLACEHOLDER""#));

        // Guarded on absence: a provision in the same project leaves a REAL
        // var image here, and truncating it back would unmount /var on boot.
        assert!(ota.contains(r#"if [ ! -f "$STONE_VAR_PLACEHOLDER" ]; then"#));
    }

    /// The bundle and the manifest take the build id from the image they
    /// ship, never from a shared sysroot: every runtime images the sysroot, so
    /// it only knows the runtime that built last.
    #[test]
    fn the_ota_tail_takes_the_build_id_from_the_image_not_the_sysroot() {
        let ota = ota_half(BASE);
        for needle in [
            "rootfs/usr/lib/os-release",
            "$AVOCADO_PREFIX/initramfs",
            "--os-release-initrd",
            "STONE_INITRD_FLAG",
        ] {
            assert!(!ota.contains(needle), "OTA tail must not use {needle}");
        }
        assert!(ota.contains(r#"STONE_OS_RELEASE="${AVOCADO_ROOTFS_OS_RELEASE:-}""#));
        assert!(ota.contains(r#"--os-release "$STONE_OS_RELEASE""#));
        assert!(ota.contains(r#"os_build_id = os.environ.get("AVOCADO_OS_BUILD_ID")"#));
        assert!(
            ota.contains(r#"initramfs_build_id = os.environ.get("AVOCADO_INITRAMFS_BUILD_ID")"#)
        );

        // Guard before the platform hook and stone, then stone, guard after,
        // then the manifest patch.
        let pre = ota.find("STONE_OS_RELEASE_ID=").expect("pre-bundle guard");
        let hook = ota.find("AVOCADO_BUILD_HOOK=").expect("platform hook");
        let stone = ota.find("\nstone bundle ").expect("stone bundle");
        let post = ota.find("STONE_VERIFY_ID=").expect("post-bundle guard");
        let patch = ota.find("python3 << 'PYEOF'").expect("manifest patch");
        assert!(pre < hook && hook < stone && stone < post && post < patch);
    }

    /// Run the tail from the os-release choice through both guards under
    /// bash, with `stone` replaced by a function that writes bundle.json the
    /// way stone does (verify.expected from the first AVOCADO_OS_BUILD_ID in
    /// --os-release), or with `$FAKE_STONE_ID` when set.
    #[cfg(unix)]
    #[test]
    fn the_bundle_guards_stop_a_build_id_mismatch() {
        let ota = ota_half(BASE);
        // The guard before stone and the stone part, without the platform
        // hook and var placeholder that sit between them.
        let guard_start = ota.find("STONE_OS_RELEASE=").unwrap();
        let guard_end = ota.find("STONE_OVERLAY_FLAG=\"\"").unwrap();
        let stone_start = ota.find("\nstone bundle ").unwrap();
        let end = ota.find("# Patch manifest in var-staging").unwrap();
        let section = format!(
            "{}\n{}",
            &ota[guard_start..guard_end],
            &ota[stone_start..end]
        );
        let fake_stone = r#"
stone() {
    local osr="" out="" bdir=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --os-release) osr="$2"; shift 2 ;;
            -o) out="$2"; shift 2 ;;
            --build-dir) bdir="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    [ -f "$osr" ] || { echo "stone: no os-release" >&2; return 1; }
    local id
    id=$(grep '^AVOCADO_OS_BUILD_ID=' "$osr" | head -n 1 | cut -d= -f2-)
    id="${FAKE_STONE_ID:-$id}"
    mkdir -p "$bdir"
    if [ -n "$id" ]; then
        printf '{"verify": {"expected": "%s"}}' "$id" > "$bdir/bundle.json"
    else
        printf '{}' > "$bdir/bundle.json"
    fi
    echo bundle > "$out"
    echo STONE-RAN
}
"#;
        let run = |os_release: Option<&str>, build_id: Option<&str>, fake: Option<&str>| {
            let dir = TempDir::new().unwrap();
            let osr = dir.path().join("img.erofs-lz4.os-release");
            if let Some(content) = os_release {
                std::fs::write(&osr, content).unwrap();
            }
            // A bundle from an earlier build: a failed guard must not leave it.
            let aos = dir.path().join("os-bundle.aos");
            std::fs::write(&aos, "old bundle").unwrap();
            let mut cmd = std::process::Command::new("bash");
            cmd.arg("-c")
                .arg(format!("{fake_stone}\n{section}\necho TAIL-DONE"))
                .env("RUNTIME_NAME", "dev")
                .env("STONE_BUILD_DIR", dir.path().join("stone"))
                .env("STONE_AOS_OUTPUT", &aos)
                .env("AVOCADO_ROOTFS_OS_RELEASE", &osr)
                .env_remove("AVOCADO_OS_BUILD_ID")
                .env_remove("FAKE_STONE_ID");
            if let Some(id) = build_id {
                cmd.env("AVOCADO_OS_BUILD_ID", id);
            }
            if let Some(id) = fake {
                cmd.env("FAKE_STONE_ID", id);
            }
            let o = cmd.output().unwrap();
            (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).to_string(),
                String::from_utf8_lossy(&o.stderr).to_string(),
                aos.exists(),
            )
        };

        let image = "ID=avocado\nAVOCADO_OS_BUILD_ID=aaa\nAVOCADO_RUNTIME_NAME=dev\n";

        let (code, out, err, aos) = run(Some(image), Some("aaa"), None);
        assert_eq!(code, Some(0), "{err}");
        assert!(out.contains("STONE-RAN") && out.contains("TAIL-DONE") && aos);

        // The os-release is from another build: stopped before stone runs.
        let other = "ID=avocado\nAVOCADO_OS_BUILD_ID=bbb\n";
        let (code, out, err, aos) = run(Some(other), Some("aaa"), None);
        assert_eq!(code, Some(1));
        assert!(!out.contains("STONE-RAN") && !aos);
        assert!(err.contains("ERROR:") && err.contains("'bbb'") && err.contains("'aaa'"));

        // No os-release beside the image: stopped, never a silent fallback.
        let (code, out, err, aos) = run(None, Some("aaa"), None);
        assert_eq!(code, Some(1));
        assert!(!out.contains("STONE-RAN") && !aos && err.contains("ERROR:"));

        // stone wrote a different verify.expected: the bundle is removed.
        let (code, out, err, aos) = run(Some(image), Some("aaa"), Some("ccc"));
        assert_eq!(code, Some(1));
        assert!(out.contains("STONE-RAN") && !aos);
        assert!(err.contains("ERROR:") && err.contains("'ccc'"));

        // No rootfs id at all (no rootfs sysroot): nothing to compare.
        let (code, out, err, _) = run(Some("ID=avocado\n"), None, None);
        assert_eq!(code, Some(0), "{err}");
        assert!(out.contains("TAIL-DONE"));
    }

    /// The var image carries the OS bundle (the factory rollback) unless the
    /// runtime sets `var.initial_os_rollback: false`; either way var-staging still has
    /// it afterwards for Connect upload, and a stale image is not reused.
    #[cfg(unix)]
    #[test]
    fn the_var_image_carries_the_initial_os_rollback_unless_the_runtime_opts_out() {
        assert_eq!(packed_images(BASE), "aos1.raw\next1.raw");
        assert_eq!(packed_images(&opted_out()), "ext1.raw");
    }

    /// A failed mkfs.btrfs (or Ctrl-C) still puts the bundle back, and a bundle a
    /// killed provision left aside is put back by the next one.
    #[cfg(unix)]
    #[test]
    fn the_os_bundle_is_never_left_aside() {
        assert_eq!(run_var_half(&var_half(&opted_out()), true, false), None);
        assert_eq!(
            run_var_half(&var_half(BASE), false, true).as_deref(),
            Some("aos1.raw\next1.raw")
        );
    }

    #[cfg(unix)]
    fn opted_out() -> String {
        format!("{BASE}    var:\n      initial_os_rollback: false\n")
    }

    #[test]
    fn var_initial_os_rollback_must_be_a_boolean() {
        let v: serde_yaml::Value =
            serde_yaml::from_str("var:\n  initial_os_rollback: \"no\"\n").unwrap();
        assert!(keep_initial_os_rollback(&v).is_err());
    }

    #[cfg(unix)]
    fn packed_images(config: &str) -> String {
        run_var_half(&var_half(config), false, false).expect("mkfs ran")
    }

    /// Runs the var half `script` under `set -e` (as provision does) against a
    /// stand-in mkfs.btrfs, which fails when `mkfs_fails`; returns the images it
    /// packed. `left_aside`: a killed provision left the bundle beside the image.
    #[cfg(unix)]
    fn run_var_half(script: &str, mkfs_fails: bool, left_aside: bool) -> Option<String> {
        let dir = TempDir::new().unwrap();
        let prefix = dir.path();
        let lib = prefix.join("runtimes/test-runtime/var-staging/lib/avocado");
        std::fs::create_dir_all(lib.join("images")).unwrap();
        std::fs::create_dir_all(lib.join("runtimes/b1")).unwrap();
        std::os::unix::fs::symlink("runtimes/b1", lib.join("active")).unwrap();
        std::fs::write(
            lib.join("runtimes/b1/manifest.json"),
            r#"{"os_bundle": {"image_id": "aos1", "sha256": "x"}}"#,
        )
        .unwrap();
        let out_dir = prefix.join("runtimes/test-runtime");
        if left_aside {
            std::fs::write(out_dir.join("aos1.aside.raw"), "bundle").unwrap();
            std::fs::write(out_dir.join("aos0.aside.raw"), "older bundle").unwrap();
        } else {
            std::fs::write(lib.join("images/aos1.raw"), "bundle").unwrap();
        }
        std::fs::write(lib.join("images/ext1.raw"), "ext").unwrap();
        // mkfs.btrfs stand-in: record what it would pack, write the image.
        // Like mkfs.btrfs, it rejects a --subvol whose source directory is
        // missing under -r.
        let bin = prefix.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let mkfs = bin.join("mkfs.btrfs");
        std::fs::write(
            &mkfs,
            "#!/bin/sh\nls \"$AVOCADO_IMAGES_DIR\" > \"$OUTPUT_DIR/packed\"\n\
             root=\n\
             while [ $# -gt 1 ]; do\n\
             case \"$1\" in\n\
             -r) root=$2 ;;\n\
             --subvol) [ -d \"$root/${2#*:}\" ] || { echo \"ERROR: subvolume path does not exist: ${2#*:}\" >&2; exit 1; } ;;\n\
             esac\n\
             shift\n\
             done\n\
             [ -e \"$1\" ] || { echo 'ERROR: zoned: unable to stat' >&2; exit 1; }\n\
             echo img >> \"$1\"\n",
        )
        .unwrap();
        if mkfs_fails {
            std::fs::write(&mkfs, "#!/bin/sh\nexit 1\n").unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mkfs, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A larger image from an earlier provision must not keep its size.
        let image = prefix.join("runtimes/test-runtime/avocado-image-var-x86_64.btrfs");
        std::fs::write(&image, vec![0u8; 4096]).unwrap();
        let script_path = prefix.join("var.sh");
        std::fs::write(&script_path, script).unwrap();
        let out = std::process::Command::new("bash")
            .arg("-e")
            .arg(&script_path)
            .env("AVOCADO_PREFIX", prefix)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            !mkfs_fails,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(lib.join("images/aos1.raw"))
                .ok()
                .as_deref(),
            Some("bundle"),
            "bundle not put back"
        );
        let aside: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".aside.raw"))
            .collect();
        assert!(aside.is_empty(), "left aside: {aside:?}");
        if mkfs_fails {
            return None;
        }
        let packed = std::fs::read_to_string(out_dir.join("packed")).unwrap();
        // Like mkfs.btrfs, the stand-in writes into whatever file is there.
        assert_eq!(
            std::fs::metadata(&image).unwrap().len(),
            4,
            "stale image reused"
        );
        Some(packed.trim().to_string())
    }

    #[test]
    fn both_halves_are_valid_bash() {
        let dir = TempDir::new().unwrap();
        let encrypted = BASE.to_string() + "    var:\n      encrypt: true\n";
        for (name, script) in [
            ("var", var_half(BASE)),
            ("var-encrypted", var_half(&encrypted)),
            ("ota", ota_half(BASE)),
        ] {
            let p = dir.path().join(format!("{name}.sh"));
            std::fs::write(&p, &script).unwrap();
            let out = std::process::Command::new("bash")
                .arg("-n")
                .arg(&p)
                .output()
                .expect("bash -n");
            assert!(
                out.status.success(),
                "{name} is not valid bash: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// The var image from a real runtime declaration, with the extension list
    /// provision passes. It used to pass the versioned `AVOCADO_EXT_LIST` ids,
    /// which match no configuration key, so nothing was primed.
    fn var_from_declaration(content: &str) -> (Vec<String>, String) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, content).unwrap();
        let path = path.to_str().unwrap();
        let composed = Config::load_composed(path, Some("x86_64")).unwrap();
        let merged = composed
            .config
            .get_merged_runtime_config("test-runtime", "x86_64", path)
            .unwrap()
            .unwrap_or_default();
        let names = runtime_extension_names(&composed, &merged, "x86_64").unwrap();
        let ctx = ctx_for(&composed.config, &composed.merged_value, &merged, &names);
        let var = render_var_image(&ctx).unwrap();
        (names, var)
    }

    #[test]
    fn a_runtime_extensions_list_primes_and_lays_out_its_extensions() {
        let (names, var) = var_from_declaration(&format!(
            r#"{BASE}    extensions:
      - app
      - tools: {{ enabled: false }}
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    depends_on:
      - base
    docker_images:
      - {{ image: redis, tag: "7" }}
    subvolumes:
      lib/app: true
  tools:
    version: "1.0.0"
  base:
    version: "1.0.0"
    docker_images:
      - {{ image: nginx, tag: "1" }}
"#
        ));
        // The order `runtime build` ships: a dependency follows its dependent.
        assert_eq!(names, ["app", "base", "tools"]);
        assert!(var.contains("Primed: redis:7"));
        assert!(
            var.contains("Primed: nginx:1"),
            "a depends_on extension ships too"
        );
        assert!(var.contains("--subvol rw:lib/app"));
    }

    #[test]
    fn a_deprecated_packages_extension_primes_its_docker_images() {
        let (names, var) = var_from_declaration(&format!(
            r#"{BASE}    packages:
      avocado-runtime: "*"
      app:
        extensions: app
        vsn: "1.0.0"

extensions:
  app:
    version: "1.0.0"
    docker_images:
      - {{ image: redis, tag: "7" }}
"#
        ));
        assert_eq!(names, ["app"]);
        assert!(var.contains("Primed: redis:7"));
    }

    /// `runtime build` stages directories only for the plain-string entries it
    /// lists, so a dependency's or a map-form entry's subvolume has no source
    /// directory until the var half makes it; mkfs.btrfs rejects a `--subvol`
    /// whose directory is missing.
    #[cfg(unix)]
    #[test]
    fn the_var_half_makes_the_directories_of_every_resolved_subvolume() {
        let (names, var) = var_from_declaration(&format!(
            r#"{BASE}    extensions:
      - app
      - tools: {{ enabled: false }}
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    depends_on:
      - base
  base:
    version: "1.0.0"
    subvolumes:
      lib/base: true
  tools:
    version: "1.0.0"
    subvolumes:
      lib/tools: true
"#
        ));
        assert_eq!(names, ["app", "base", "tools"]);
        assert!(var.contains("--subvol rw:lib/base"));
        assert!(var.contains("--subvol rw:lib/tools"));
        assert_eq!(
            run_var_half(&var, false, false).as_deref(),
            Some("aos1.raw\next1.raw")
        );
    }

    /// An extension's `target-<name>:` block applies before images are
    /// collected: priming and the provision container's `--privileged` both
    /// read [`docker_images`], so a target-only declaration reaches both and a
    /// sibling target's reaches neither.
    #[test]
    fn target_specific_docker_images_are_primed() {
        let content = format!(
            r#"{BASE}    extensions:
      - app
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    target-x86_64:
      docker_images:
        - {{ image: redis, tag: "7" }}
    target-aarch64:
      docker_images:
        - {{ image: arm-only, tag: "1" }}
"#
        );
        let (names, var) = var_from_declaration(&content);
        assert!(var.contains("Primed: redis:7"));
        assert!(!var.contains("arm-only"));

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, &content).unwrap();
        let composed = Config::load_composed(path.to_str().unwrap(), Some("x86_64")).unwrap();
        let images = docker_images(&composed.config, &composed.merged_value, &names, "x86_64");
        assert_eq!(
            images.iter().map(|i| i.image.as_str()).collect::<Vec<_>>(),
            ["redis"]
        );
    }

    fn with_compression(value: &str) -> String {
        format!("{BASE}    var:\n      compression: '{value}'\n")
    }

    /// Runs the var half under `set -e` against a `mkfs.btrfs` that refuses
    /// zstd, with TMPDIR confined so leftover scratch directories show.
    /// Returns (succeeded, stderr, var image length, scratch entries left).
    #[cfg(unix)]
    fn run_var_half_without_zstd(script: &str) -> (bool, String, u64, usize) {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let prefix = dir.path();
        let lib = prefix.join("runtimes/test-runtime/var-staging/lib/avocado");
        std::fs::create_dir_all(lib.join("images")).unwrap();
        std::fs::create_dir_all(lib.join("runtimes/b1")).unwrap();
        std::os::unix::fs::symlink("runtimes/b1", lib.join("active")).unwrap();
        std::fs::write(
            lib.join("runtimes/b1/manifest.json"),
            r#"{"os_bundle": {"image_id": "aos1", "sha256": "x"}}"#,
        )
        .unwrap();
        std::fs::write(lib.join("images/aos1.raw"), "bundle").unwrap();
        let bin = prefix.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let mkfs = bin.join("mkfs.btrfs");
        std::fs::write(
            &mkfs,
            "#!/bin/sh\nprev=\n\
             for a in \"$@\"; do\n\
             if [ \"$prev\" = --compress ]; then\n\
             case \"$a\" in zstd|zstd:*) echo 'ERROR: zstd support not compiled in'; exit 1 ;; esac\n\
             fi\n\
             prev=$a\n\
             done\n\
             for a in \"$@\"; do last=$a; done\n\
             echo img >> \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&mkfs, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A var.compression always adds the loop-mount post-creation step.
        for tool in ["losetup", "mount", "umount", "btrfs"] {
            let path = bin.join(tool);
            std::fs::write(&path, "#!/bin/sh\necho /dev/loop0\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tmp = prefix.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let image = prefix.join("runtimes/test-runtime/avocado-image-var-x86_64.btrfs");
        std::fs::write(&image, vec![0u8; 4096]).unwrap();
        let script_path = prefix.join("var.sh");
        std::fs::write(&script_path, script).unwrap();
        let out = std::process::Command::new("bash")
            .arg("-e")
            .arg(&script_path)
            .env("AVOCADO_PREFIX", prefix)
            .env("TMPDIR", &tmp)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            std::fs::metadata(&image).unwrap().len(),
            std::fs::read_dir(&tmp).unwrap().count(),
        )
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn var_compression_probe_unsupported_value_fails_before_docker_and_image() {
        let (ok, stderr, image_len, _) =
            run_var_half_without_zstd(&var_half(&with_compression("zstd:3")));
        assert!(!ok, "script must fail");
        assert!(stderr.contains("var.compression 'zstd:3'"), "{stderr}");
        assert!(
            stderr.contains("ERROR: zstd support not compiled in"),
            "{stderr}"
        );
        assert_eq!(image_len, 4096, "the var image was rewritten");

        let (_, var) = var_from_declaration(&format!(
            r#"{BASE}    var:
      compression: 'zstd:3'
    extensions:
      - app
    packages:
      avocado-runtime: "*"

extensions:
  app:
    version: "1.0.0"
    docker_images:
      - {{ image: redis, tag: "7" }}
"#
        ));
        let check = var.find("var.compression '").expect("check rendered");
        let docker = var.find("dockerd").expect("docker section rendered");
        assert!(check < docker, "check must precede the docker section");
    }

    /// The value comes from the project's config, which a user may have taken
    /// from someone else. It reaches mkfs as one argument and is echoed as text;
    /// a command substitution inside it must run in neither place.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn var_compression_probe_never_runs_the_configured_value_as_shell() {
        let marker_dir = TempDir::new().unwrap();
        let marker = marker_dir.path().join("ran");
        let value = format!("zstd:3$(touch {})", marker.display());
        let (ok, stderr, _, _) = run_var_half_without_zstd(&var_half(&with_compression(&value)));
        assert!(!ok, "the stand-in mkfs refuses a zstd value");
        assert!(!marker.exists(), "the config value ran as shell: {stderr}");
        assert!(
            stderr.contains(&format!("var.compression '{value}'")),
            "the error must show the value as written: {stderr}"
        );
    }

    /// The probe passes a value the stand-in accepts, so this reaches the real
    /// image step: the same command substitution must not run there either.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn var_compression_image_step_never_runs_the_configured_value_as_shell() {
        let marker_dir = TempDir::new().unwrap();
        let marker = marker_dir.path().join("ran");
        let value = format!("lzo$(touch {})", marker.display());
        let (ok, stderr, image_len, _) =
            run_var_half_without_zstd(&var_half(&with_compression(&value)));
        assert!(ok, "{stderr}");
        assert_eq!(image_len, 4, "the real var image step did not run");
        assert!(!marker.exists(), "the config value ran as shell");
    }

    #[test]
    fn var_compression_probe_off_renders_no_check() {
        for content in [BASE.to_string(), with_compression("no")] {
            assert!(!var_half(&content).contains("var.compression '"));
        }
        assert!(var_half(&with_compression("zstd")).contains("var.compression 'zstd'"));
    }

    #[test]
    fn var_compression_probe_covers_the_from_staging_render() {
        let content = with_compression("zstd");
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, &content).unwrap();
        let config = Config::load(path.to_str().unwrap()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&content).unwrap();
        let merged = config
            .get_merged_runtime_config("test-runtime", "x86_64", path.to_str().unwrap())
            .unwrap()
            .unwrap_or_default();
        let script =
            render_var_image_from_staging(&ctx_for(&config, &parsed, &merged, &[])).unwrap();
        assert!(script.contains("var.compression 'zstd'"));
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn var_compression_probe_supported_value_continues_and_cleans_up() {
        let (ok, stderr, image_len, scratch_left) =
            run_var_half_without_zstd(&var_half(&with_compression("lzo")));
        assert!(ok, "{stderr}");
        assert_eq!(image_len, 4, "the real var image step did not run");
        assert_eq!(scratch_left, 0, "scratch directory left behind");
    }

    /// Runs the `os_bundle` manifest-patch heredoc of the OTA tail against a
    /// scratch tree; returns the patched manifest and the heredoc's stdout.
    /// `bundle_json`: contents for `$STONE_BUILD_DIR/bundle.json`, if any;
    /// `aos`: whether the `.aos` output exists.
    #[cfg(unix)]
    fn run_manifest_patch(bundle_json: Option<&[u8]>, aos: bool) -> (serde_json::Value, String) {
        let script = ota_half(BASE);
        let marker = script.find("os_bundle = dict(").expect("patch present");
        let start_tag = "python3 << 'PYEOF'\n";
        let start = script[..marker].rfind(start_tag).expect("heredoc start") + start_tag.len();
        let end = start + script[start..].find("\nPYEOF").expect("heredoc end");
        let py = &script[start..end];

        let dir = TempDir::new().unwrap();
        let build_dir = dir.path().join("stone");
        std::fs::create_dir_all(&build_dir).unwrap();
        if let Some(b) = bundle_json {
            std::fs::write(build_dir.join("bundle.json"), b).unwrap();
        }
        let aos_path = dir.path().join("os-bundle.aos");
        if aos {
            std::fs::write(&aos_path, "bundle bytes").unwrap();
        }
        let images = dir.path().join("images");
        std::fs::create_dir_all(&images).unwrap();
        let manifest = dir.path().join("manifest.json");
        std::fs::write(&manifest, r#"{"extensions": []}"#).unwrap();

        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg(py)
            .env("STONE_AOS_OUTPUT", &aos_path)
            .env("STONE_BUILD_DIR", &build_dir)
            .env("AVOCADO_NS_UUID", "6ba7b810-9dad-11d1-80b4-00c04fd430c8")
            .env("AVOCADO_IMAGES_DIR", &images)
            .env("AVOCADO_MANIFEST_PATH", &manifest)
            .output()
            .expect("python3 runs");
        assert!(
            out.status.success(),
            "heredoc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let patched = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        (patched, String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[cfg(unix)]
    #[test]
    fn bundle_json_sha256_manifest_patch() {
        use sha2::{Digest, Sha256};
        let bytes = br#"{"verify": {"expected": "abc"}}"#;
        let (m, _) = run_manifest_patch(Some(bytes), true);
        assert_eq!(
            m["os_bundle"]["bundle_json_sha256"],
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn bundle_json_sha256_omitted_with_warning_when_bundle_json_is_missing() {
        let (m, stdout) = run_manifest_patch(None, true);
        assert!(m["os_bundle"].get("image_id").is_some());
        assert!(m["os_bundle"].get("bundle_json_sha256").is_none());
        assert!(
            stdout.contains("streaming updates of the runtime will be refused"),
            "stdout: {stdout}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bundle_json_sha256_absent_without_an_os_bundle() {
        let (m, _) = run_manifest_patch(Some(b"{}"), false);
        assert!(m.get("os_bundle").is_none());
        assert!(!m.to_string().contains("bundle_json_sha256"));
    }

    /// What the merge helper left behind.
    struct HealthMerge {
        code: Option<i32>,
        stderr: String,
        /// The merged manifest the helper wrote, `None` when it wrote nothing.
        merged: Option<serde_json::Value>,
        /// The source manifest's bytes after the run.
        source_after: String,
    }

    /// Run the health merge helper the way the build tail does: the runtime's
    /// health in `AVOCADO_RUNTIME_HEALTH`, the stone manifest as the source and
    /// a path beside it as the destination.
    fn run_health_merge(stone: &str, runtime_health: Option<&str>, runtime: &str) -> HealthMerge {
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("stone.json");
        let dst = dir.path().join("stone-manifest.health.json");
        std::fs::write(&src, stone).unwrap();
        let script = format!(
            "import json, os, sys\n{HEALTH_MERGE_PY}\n\
             merge_health_file(sys.argv[1], sys.argv[2], sys.argv[3], {}, {})\n",
            crate::utils::config::HEALTH_DEFAULT_SETTLE_SECONDS,
            crate::utils::config::HEALTH_DEFAULT_DEADLINE_SECONDS,
        );
        let mut cmd = std::process::Command::new("python3");
        cmd.arg("-c")
            .arg(&script)
            .arg(&src)
            .arg(&dst)
            .arg(runtime)
            .env_remove("AVOCADO_RUNTIME_HEALTH");
        if let Some(v) = runtime_health {
            cmd.env("AVOCADO_RUNTIME_HEALTH", v);
        }
        let out = cmd.output().expect("python3 on PATH");
        HealthMerge {
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            merged: std::fs::read(&dst)
                .ok()
                .map(|b| serde_json::from_slice(&b).unwrap()),
            source_after: std::fs::read_to_string(&src).unwrap(),
        }
    }

    fn runtime_health(units: &[&str], commands: &[&str], deadline: u32) -> String {
        serde_json::json!({
            "units": units,
            "commands": commands,
            "network": "none",
            "settle_seconds": 10,
            "deadline_seconds": deadline,
        })
        .to_string()
    }

    #[test]
    fn health_merge_non_json_stone_manifest_fails_naming_runtime_and_path_without_traceback() {
        let h = runtime_health(&["app.service"], &[], 600);
        let r = run_health_merge("update: {slots: [a, b]}\n", Some(&h), "prod");
        assert_eq!(r.code, Some(1), "{}", r.stderr);
        assert!(r.stderr.contains("runtime 'prod'"), "{}", r.stderr);
        assert!(r.stderr.contains("stone.json"), "{}", r.stderr);
        assert!(!r.stderr.contains("Traceback"), "{}", r.stderr);
        assert!(r.merged.is_none(), "nothing written for a bad manifest");
    }

    /// The `runtime` and `update` sections of meta-avocado's
    /// stone-qemuarm64.json, which declares an update and no health.
    const STONE_QEMUARM64: &str = r#"{
        "runtime": {"platform": "avocado-qemuarm64", "architecture": "arm64",
            "provision_default": "img", "update_strategy": "uboot-ab"},
        "update": {
            "slot_detection": {"type": "uboot-env", "var": "avocado_boot_slot"},
            "os_artifacts": {
                "boot": {"image_key": "boot", "slot_partitions": ["boot-a", "boot-b"]},
                "rootfs": {"image_key": "rootfs", "slot_partitions": ["rootfs-a", "rootfs-b"]}
            },
            "activate": {"type": "uboot-env", "set": {"avocado_boot_slot": "{inactive_slot}"}}
        }
    }"#;

    /// The `runtime` section of meta-avocado's stone-reterminal.json, a board
    /// with no `update` section.
    const STONE_RETERMINAL: &str = r#"{
        "runtime": {"platform": "avocado-reterminal", "architecture": "arm64",
            "provision_default": "img"}
    }"#;

    #[test]
    fn health_merge_leaves_a_manifest_without_an_update_section_alone() {
        let h = runtime_health(&["app.service"], &["true"], 600);
        let r = run_health_merge(STONE_RETERMINAL, Some(&h), "prod");
        assert_eq!(r.code, Some(0), "{}", r.stderr);
        assert_eq!(r.merged, None, "stone refuses an update of only health");
        assert_eq!(r.source_after, STONE_RETERMINAL);
    }

    #[test]
    fn health_merge_only_the_runtime_declares() {
        let h = runtime_health(&["app.service"], &["true"], 600);
        let r = run_health_merge(STONE_QEMUARM64, Some(&h), "prod");
        assert_eq!(r.code, Some(0), "{}", r.stderr);
        let merged = r.merged.expect("merged manifest written");
        assert_eq!(
            merged["update"]["health"],
            serde_json::json!({
                "units": ["app.service"],
                "commands": ["true"],
                "network": "none",
                "settle_seconds": 10,
                "deadline_seconds": 600,
            })
        );
        // Everything but the added health is what stone was given before.
        let mut rest = merged;
        rest["update"].as_object_mut().unwrap().remove("health");
        let source: serde_json::Value = serde_json::from_str(STONE_QEMUARM64).unwrap();
        assert_eq!(rest, source);
    }

    #[test]
    fn health_merge_both_declare_keeps_stone_units_first_and_takes_the_larger_deadline() {
        let stone = r#"{"update": {"health": {"units": ["avocado-conn.service"],
            "commands": ["stone-check"], "settle_seconds": 20, "deadline_seconds": 300}}}"#;
        let h = runtime_health(
            &["app.service", "avocado-conn.service"],
            &["app-check"],
            600,
        );
        let r = run_health_merge(stone, Some(&h), "prod");
        assert_eq!(r.code, Some(0), "{}", r.stderr);
        let merged = r.merged.unwrap();
        let health = &merged["update"]["health"];
        assert_eq!(
            health["units"],
            serde_json::json!(["avocado-conn.service", "app.service"])
        );
        assert_eq!(
            health["commands"],
            serde_json::json!(["stone-check", "app-check"])
        );
        assert_eq!(health["deadline_seconds"], 600);
        assert_eq!(health["settle_seconds"], 20);
    }

    #[test]
    fn health_merge_never_takes_the_smaller_deadline() {
        let stone = r#"{"update": {"health": {"units": ["a.service"], "deadline_seconds": 900}}}"#;
        let h = runtime_health(&["b.service"], &[], 600);
        let r = run_health_merge(stone, Some(&h), "prod");
        let merged = r.merged.unwrap();
        assert_eq!(merged["update"]["health"]["deadline_seconds"], 900);
    }

    #[test]
    fn health_merge_stone_omitting_a_value_counts_as_its_default() {
        // Stone's own effective deadline is the default; a smaller runtime
        // value must not lower it.
        let stone = r#"{"update": {"health": {"units": ["a.service"]}}}"#;
        let h = serde_json::json!({
            "units": ["b.service"], "commands": [], "network": "none",
            "settle_seconds": 1, "deadline_seconds": 100,
        })
        .to_string();
        let r = run_health_merge(stone, Some(&h), "prod");
        let merged = r.merged.unwrap();
        let health = &merged["update"]["health"];
        assert_eq!(
            health["deadline_seconds"],
            crate::utils::config::HEALTH_DEFAULT_DEADLINE_SECONDS
        );
        assert_eq!(
            health["settle_seconds"],
            crate::utils::config::HEALTH_DEFAULT_SETTLE_SECONDS
        );
    }

    #[test]
    fn health_merge_network_is_default_route_when_either_asks() {
        let h_none = runtime_health(&["b.service"], &[], 300);
        let stone = r#"{"update": {"health": {"network": "default-route"}}}"#;
        let r = run_health_merge(stone, Some(&h_none), "prod");
        assert_eq!(
            r.merged.unwrap()["update"]["health"]["network"],
            "default-route"
        );

        let h_route = serde_json::json!({
            "units": ["b.service"], "commands": [], "network": "default-route",
            "settle_seconds": 10, "deadline_seconds": 300,
        })
        .to_string();
        let stone = r#"{"update": {"health": {"network": "none"}}}"#;
        let r = run_health_merge(stone, Some(&h_route), "prod");
        assert_eq!(
            r.merged.unwrap()["update"]["health"]["network"],
            "default-route"
        );
    }

    #[test]
    fn health_merge_seventeen_commands_fail_naming_the_runtime_and_the_limit() {
        let stone_cmds: Vec<String> = (0..9).map(|i| format!("s{i}")).collect();
        let rt_cmds: Vec<String> = (0..8).map(|i| format!("r{i}")).collect();
        let stone = serde_json::json!({"update": {"health": {"commands": stone_cmds}}}).to_string();
        let rt_refs: Vec<&str> = rt_cmds.iter().map(String::as_str).collect();
        let h = runtime_health(&[], &rt_refs, 300);
        let r = run_health_merge(&stone, Some(&h), "prod");
        assert_eq!(r.code, Some(1));
        assert!(r.merged.is_none(), "nothing reaches stone");
        assert!(r.stderr.contains("'prod'"), "{}", r.stderr);
        assert!(r.stderr.contains("commands"), "{}", r.stderr);
        assert!(r.stderr.contains("16"), "{}", r.stderr);
    }

    #[test]
    fn health_merge_seventeen_units_fail_and_sixteen_pass() {
        let stone_units: Vec<String> = (0..9).map(|i| format!("s{i}.service")).collect();
        let stone = serde_json::json!({"update": {"health": {"units": stone_units}}}).to_string();
        let seven: Vec<String> = (0..7).map(|i| format!("r{i}.service")).collect();
        let seven: Vec<&str> = seven.iter().map(String::as_str).collect();
        let r = run_health_merge(&stone, Some(&runtime_health(&seven, &[], 300)), "prod");
        assert_eq!(r.code, Some(0), "{}", r.stderr);
        let merged = r.merged.unwrap();
        assert_eq!(
            merged["update"]["health"]["units"]
                .as_array()
                .unwrap()
                .len(),
            16
        );

        let eight: Vec<String> = (0..8).map(|i| format!("r{i}.service")).collect();
        let eight: Vec<&str> = eight.iter().map(String::as_str).collect();
        let r = run_health_merge(&stone, Some(&runtime_health(&eight, &[], 300)), "prod");
        assert_eq!(r.code, Some(1));
        assert!(r.merged.is_none());
        assert!(r.stderr.contains("'prod'") && r.stderr.contains("units"));
    }

    #[test]
    fn health_merge_without_runtime_health_writes_nothing_and_leaves_stone_as_is() {
        let stone = "{\"update\":{\"health\":{\"units\":[\"a.service\"]}}}\n";
        for env in [None, Some("")] {
            let r = run_health_merge(stone, env, "prod");
            assert_eq!(r.code, Some(0), "{}", r.stderr);
            assert!(r.merged.is_none(), "no merged copy without runtime health");
            assert_eq!(r.source_after, stone);
        }
    }

    #[test]
    fn health_merge_never_modifies_the_source_manifest() {
        let stone = "{\"update\": {\"health\": {\"units\": [\"a.service\"]}}}\n";
        let h = runtime_health(&["b.service"], &[], 300);
        let r = run_health_merge(stone, Some(&h), "prod");
        assert_eq!(r.source_after, stone);
    }

    #[test]
    fn health_merge_runs_before_stone_bundle_and_feeds_it_the_merged_copy() {
        let ota = ota_half(BASE);
        let clear = ota.find("rm -rf \"$STONE_BUILD_DIR\"").expect("clear");
        let merge = ota.find("stone-manifest.health.json").expect("merge dest");
        let stone = ota.find("\nstone bundle ").expect("stone bundle");
        assert!(clear < merge && merge < stone);
        assert!(ota.contains("AVOCADO_RUNTIME_HEALTH:-"));
        // The merged copy replaces the manifest stone is given, nothing else.
        let after_merge = &ota[merge..stone];
        assert!(after_merge.contains("STONE_MANIFEST=\"$STONE_HEALTH_MANIFEST\""));
    }

    /// Run the rendered merge block under bash: with runtime health the
    /// manifest handed to stone is the merged copy, a failed union exits the
    /// build before the line that would run stone, and without health the
    /// variable is left alone.
    #[cfg(unix)]
    #[test]
    fn health_merge_block_repoints_the_manifest_only_when_the_runtime_declares_health() {
        let ota = ota_half(BASE);
        let start = ota
            .find("if [ -n \"${AVOCADO_RUNTIME_HEALTH:-}\" ]")
            .unwrap();
        let end = ota
            .find("echo -e \"\\033[94m[INFO]\\033[0m Running stone bundle.\"")
            .unwrap();
        let block = &ota[start..end];
        let gated = r#"{"update": {"health": {"units": ["a.service"]}}}"#;
        let run = |stone: &str, health: Option<&str>| {
            let dir = TempDir::new().unwrap();
            let src = dir.path().join("stone.json");
            std::fs::write(&src, stone).unwrap();
            let mut cmd = std::process::Command::new("bash");
            cmd.arg("-c")
                .arg(format!("{block}\necho \"MANIFEST=$STONE_MANIFEST\"\n"))
                .env("STONE_MANIFEST", &src)
                .env("STONE_BUILD_DIR", dir.path().join("stone"))
                .env("RUNTIME_NAME", "prod")
                .env_remove("AVOCADO_RUNTIME_HEALTH");
            if let Some(h) = health {
                cmd.env("AVOCADO_RUNTIME_HEALTH", h);
            }
            let o = cmd.output().unwrap();
            (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).to_string(),
                dir,
                src,
            )
        };

        let (code, out, dir, src) = run(gated, Some(&runtime_health(&["b.service"], &[], 300)));
        assert_eq!(code, Some(0));
        let merged = dir.path().join("stone/stone-manifest.health.json");
        assert!(
            out.contains(&format!("MANIFEST={}", merged.display())),
            "{out}"
        );
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&merged).unwrap()).unwrap();
        assert_eq!(
            v["update"]["health"]["units"],
            serde_json::json!(["a.service", "b.service"])
        );
        assert!(std::fs::read_to_string(&src).unwrap().contains("a.service"));

        // No runtime health, or a board with no update section: the original.
        let h = runtime_health(&["b.service"], &[], 300);
        for (stone, health) in [(gated, None), (STONE_RETERMINAL, Some(h.as_str()))] {
            let (code, out, _dir, src) = run(stone, health);
            assert_eq!(code, Some(0));
            assert!(
                out.contains(&format!("MANIFEST={}", src.display())),
                "{out}"
            );
            // Declared health that misses the OS bundle is said in the output.
            assert_eq!(
                out.contains("health goes into the runtime manifest only"),
                health.is_some(),
                "{out}"
            );
        }

        let many: Vec<String> = (0..16).map(|i| format!("r{i}.service")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let (code, out, _dir, _src) = run(gated, Some(&runtime_health(&many, &[], 300)));
        assert_eq!(code, Some(1));
        assert!(
            !out.contains("MANIFEST="),
            "build stops before stone: {out}"
        );
    }
}
