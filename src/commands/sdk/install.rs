//! SDK install command implementation.

use crate::utils::feeds::FeedStage;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use crate::commands::rootfs::install::{
    detect_sysroot_package_removals, install_sysroot, kernel_pin_moved, SysrootInstallParams,
};
use crate::utils::{
    config::{find_active_compile_sections, find_active_extensions, ComposedConfig, Config},
    container::{normalize_sdk_arch, RunConfig, SdkContainer, TuiContext},
    kernel_resolver::{off_kernel_dnf_excludes, resolve_and_pin_kernel_version, ResolveParams},
    lockfile::{build_package_spec_with_lock, LockFile, SysrootType},
    output::{print_error, print_info, print_success, OutputLevel},
    prerequisites::read_stamps_batch,
    runs_on::RunsOnContext,
    stamps::{
        compute_compile_deps_input_hash, compute_sdk_input_hash,
        generate_write_sdk_stamp_script_dynamic_arch, generate_write_stamp_script, get_local_arch,
        Stamp, StampOutputs, StampRequirement,
    },
    target::validate_and_log_target,
    tui::{TaskId, TaskStatus, TuiGuard},
};

/// Data produced by the bootstrap phase, consumed by the parallel install phase.
/// Which slice of the parallel phase to run. Without stacks it is all of it; with stacks, the
/// phase is split along the config's structure so the slice every project on a target shares is
/// its own layer: `Base` = rootfs + initramfs + the platform's `avocado-sdk-*` SDK packages (the
/// sections nearly every project leaves at their defaults), `Project` = what the project adds on
/// top (other sdk.packages, extension SDK deps, compile deps / target-dev, the DT-overlay hook).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Part {
    All,
    Base,
    Project,
}

/// What the Base layer's rootfs and initramfs installs read: each sysroot's install-stamp
/// input hash (without lock pins, which the layer key carries separately so a re-run can
/// alias them). Shared with the stamp on purpose: a new install input added there reaches the
/// layer key too.
#[allow(clippy::too_many_arguments)]
fn base_layer_sysroot_inputs(
    config: &Config,
    parsed: &serde_yaml::Value,
    project_root: &std::path::Path,
    target: &str,
    target_board: Option<&str>,
    repo_url: Option<&str>,
    repo_release: Option<&str>,
    dnf_args: Option<&[String]>,
    lock_file: &LockFile,
) -> Result<serde_json::Value> {
    use crate::commands::rootfs::install::{
        compute_sysroot_install_inputs, sysroot_packages, SysrootStampContext,
    };
    let mut out = serde_json::Map::new();
    for sysroot in [SysrootType::Rootfs, SysrootType::Initramfs] {
        let packages = sysroot_packages(config, &sysroot, target, Some(parsed))
            .ok()
            .flatten()
            .unwrap_or_default();
        let inputs = compute_sysroot_install_inputs(
            &SysrootStampContext {
                sysroot_type: &sysroot,
                config,
                parsed,
                src_dir: project_root,
                target,
                target_board,
                repo_url,
                repo_release,
                dnf_args,
                lock_file,
            },
            &packages,
        )?;
        out.insert(sysroot.lock_key(), inputs.map(|i| i.config_hash).into());
    }
    Ok(serde_json::Value::Object(out))
}

/// The lock sections (by their lock-file names) a part's installs read and write: what its
/// layer key carries and what its layer records for projects that reuse it.
fn part_lock_sections(part: Part) -> &'static [&'static str] {
    match part {
        Part::Base => &["sdk", "rootfs", "initramfs", "kernel-versions", "kernels"],
        Part::Project | Part::All => &["sdk", "target-sysroot"],
    }
}

/// Lock sections a part shares with another part, narrowed to the packages it installs: Base
/// installs only the platform's `avocado-sdk-*` SDK packages, while the project's own SDK
/// packages (whose pins land in the same `sdk` section) belong to the Project part. Without
/// this, two projects on one platform with different `sdk.packages` would key different Base
/// layers once their locks fill in.
fn part_lock_narrow(part: Part) -> &'static [(&'static str, &'static str)] {
    match part {
        Part::Base => &[("sdk", "avocado-sdk-")],
        Part::Project | Part::All => &[],
    }
}

/// `sections` of a target's lock section as `part` keys and records them (see
/// [`part_lock_narrow`]).
fn part_lock(lock: &serde_json::Value, part: Part) -> serde_json::Value {
    let mut v = lock_sections(lock, part_lock_sections(part));
    for (section, prefix) in part_lock_narrow(part) {
        v[*section] = crate::utils::stacks::narrow_section(&v[*section], prefix);
    }
    v
}

/// What a part's layer records for the projects that reuse it: its lock sections, plus the
/// `providers` entries of the sysroots those sections hold (`rootfs`, `kernels/<v>`, ...), so a
/// project that reuses the layer gets the same lock as one that built it. Not part of the key:
/// providers follow from what was installed, which the key's own sections already pin.
fn layer_lock(saved: &serde_json::Value, part: Part) -> serde_json::Value {
    let sections = part_lock_sections(part);
    let mut v = part_lock(saved, part);
    let providers: serde_json::Map<String, serde_json::Value> = saved["providers"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| sections.contains(&k.split('/').next().unwrap_or("")))
        .map(|(k, p)| (k.clone(), p.clone()))
        .collect();
    if !providers.is_empty() {
        v["providers"] = serde_json::Value::Object(providers);
    }
    v
}

/// A target's lock section as the layer keys read it, without the target-sysroot's kernel pin:
/// the resolver pins it before the key is computed, but the lock only keeps it once a
/// target-sysroot installs, so a project without one would key differently on every re-run.
/// It is the rootfs kernel, which the Base key already carries.
fn key_lock(lock: &LockFile, target: &str) -> serde_json::Value {
    let mut v = serde_json::to_value(lock.targets.get(target)).unwrap_or_default();
    if let Some(kv) = v.get_mut("kernel-versions").and_then(|k| k.as_object_mut()) {
        kv.remove(&SysrootType::TargetSysroot.lock_key());
        if kv.is_empty() {
            v.as_object_mut().map(|o| o.remove("kernel-versions"));
        }
    }
    v
}

/// Just `sections` of a target's lock section, every one present (null when the lock has
/// none yet): the re-run aliases refresh exactly the sections a key names, so a section left
/// out on a first install would never reach the next run's key.
fn lock_sections(lock: &serde_json::Value, sections: &[&str]) -> serde_json::Value {
    serde_json::Value::Object(
        sections
            .iter()
            .map(|s| (s.to_string(), lock.get(*s).cloned().unwrap_or_default()))
            .collect(),
    )
}

/// Everything a Base or Project layer's installs read. Built in one place, so a test can
/// check that each input reaches the key.
struct PartKeyInputs<'a> {
    part: Part,
    releasever: Option<&'a str>,
    target: &'a str,
    sdk_deps: &'a Option<HashMap<String, serde_yaml::Value>>,
    ext_deps: &'a HashMap<String, HashMap<String, serde_yaml::Value>>,
    feeds_fingerprint: Option<&'a str>,
    feeds_config: &'a serde_yaml::Value,
    repo_url: Option<&'a str>,
    repo_release: Option<&'a str>,
    dnf_args: Option<&'a [String]>,
    no_weak_deps: bool,
    /// Extra `docker run` args: `-e`/`-v` can change what dnf installs.
    container_args: Option<&'a [String]>,
    /// The target's section of the lock file, as JSON.
    lock: &'a serde_json::Value,
    /// Base: the sysroots' install-stamp inputs (`base_layer_sysroot_inputs`).
    sysroots: Option<serde_json::Value>,
    /// Project: the target-dev install (package names, base package, kernel excludes).
    target_dev: Option<serde_json::Value>,
    target_dev_feeds: Option<&'a str>,
    /// Project: the compile-deps stamp hash (compile sections' packages, version pins
    /// included).
    compile_deps: Option<String>,
    provision_dto: bool,
    provision_dto_compiler: bool,
    /// `--no-stamps`: the Base install then writes no sysroot install stamps into its tree.
    no_stamps: bool,
}

fn part_layer_inputs(p: &PartKeyInputs) -> serde_json::Value {
    let mut v = crate::utils::stacks::base_inputs(p.releasever);
    v["target"] = p.target.into();
    v["sdk_deps"] = serde_json::to_value(p.sdk_deps).unwrap_or_default();
    v["feeds"] = serde_json::json!([p.feeds_fingerprint]);
    v["feeds_config"] = serde_json::to_value(p.feeds_config).unwrap_or_default();
    v["repo"] = serde_json::json!([p.repo_url, p.repo_release]);
    v["dnf_args"] = p.dnf_args.into();
    v["no_weak_deps"] = p.no_weak_deps.into();
    v["container_args"] = p.container_args.into();
    v["lock"] = part_lock(p.lock, p.part);
    let narrow = part_lock_narrow(p.part);
    if !narrow.is_empty() {
        // `next_keys` refreshes the lock sections from the saved lock: it narrows them the
        // same way.
        v["lock_narrow"] = narrow
            .iter()
            .map(|(s, p)| (s.to_string(), serde_json::Value::from(*p)))
            .collect();
    }
    match p.part {
        Part::Base => {
            v["step"] = "L1 target base".into();
            v["sysroots"] = p.sysroots.clone().unwrap_or_default();
            // A stamped and an unstamped install leave different trees: never one L1.
            v["no_stamps"] = p.no_stamps.into();
            v["writes"] = serde_json::json!(["rootfs", "initramfs"]);
        }
        Part::Project | Part::All => {
            v["step"] = "L2 project".into();
            v["ext_sdk_deps"] = serde_json::to_value(p.ext_deps).unwrap_or_default();
            v["target_dev"] = p.target_dev.clone().unwrap_or_default();
            v["target_dev_feeds"] = p.target_dev_feeds.into();
            v["compile_deps"] = p.compile_deps.clone().into();
            v["provision_dto"] = p.provision_dto.into();
            v["provision_dto_compiler"] = p.provision_dto_compiler.into();
            v["writes"] = if p.target_dev.is_some() {
                serde_json::json!(["target-sysroot"])
            } else {
                serde_json::json!([])
            };
        }
    }
    v
}

/// Everything the L0 (SDK bootstrap) layer's installs read.
struct L0KeyInputs<'a> {
    releasever: Option<&'a str>,
    target: &'a str,
    host_arch: &'a str,
    /// The SDK image's id (its name in tests).
    image_id: &'a str,
    repo_url: Option<&'a str>,
    repo_release: Option<&'a str>,
    feeds_fingerprint: Option<&'a str>,
    /// The target's section of the lock file, as JSON.
    lock: &'a serde_json::Value,
    sdk_target_pkg: &'a str,
    dnf_args: Option<&'a [String]>,
    no_weak_deps: bool,
    container_args: Option<&'a [String]>,
    /// sha256 of the repo CA the container appends to the SDK's trust bundle, if any.
    repo_ca: Option<String>,
}

/// The identity of the repo CA an install adds to the SDK's CA bundle: the same bytes
/// `inject_repo_tls_env` hands the container (`AVOCADO_REPO_CA_B64`, set directly or read
/// from the file `AVOCADO_REPO_CA` names).
fn repo_ca_identity() -> Option<String> {
    let mut env = std::collections::HashMap::new();
    crate::utils::container::inject_repo_tls_env(&mut env);
    env.remove("AVOCADO_REPO_CA_B64")
        .or_else(|| std::env::var("AVOCADO_REPO_CA_B64").ok())
        .filter(|b| !b.is_empty())
        .map(|b| {
            use sha2::Digest;
            crate::utils::signing_keys::hex::encode(&sha2::Sha256::digest(b.as_bytes()))
        })
}

/// L0's key inputs. Lock pins are in them, so a project pinned to other versions gets its own
/// layer.
fn l0_layer_inputs(p: &L0KeyInputs) -> serde_json::Value {
    const BOOTSTRAP: &str = "avocado-sdk-bootstrap";
    let pins = &p.lock["sdk"][p.host_arch];
    let mut v = crate::utils::stacks::base_inputs(p.releasever);
    v["step"] = "L0 sdk bootstrap".into();
    v["target"] = p.target.into();
    v["host_arch"] = p.host_arch.into();
    v["image"] = p.image_id.into();
    v["repo_url"] = p.repo_url.into();
    v["repo_release"] = p.repo_release.into();
    v["feeds"] = p.feeds_fingerprint.into();
    v["pins"] = serde_json::json!([pins[p.sdk_target_pkg], pins[BOOTSTRAP]]);
    v["pins_of"] = serde_json::json!([p.sdk_target_pkg, BOOTSTRAP]);
    v["dnf_args"] = p.dnf_args.into();
    v["no_weak_deps"] = p.no_weak_deps.into();
    v["container_args"] = p.container_args.into();
    // L0's first container appends it to the SDK's CA bundle, so the tree carries it.
    v["repo_ca"] = p.repo_ca.clone().into();
    v
}

struct BootstrapResult {
    /// Reloaded composed config (after fetching remote extensions)
    composed: ComposedConfig,
    /// Extension SDK dependencies filtered to active extensions
    extension_sdk_dependencies: HashMap<String, HashMap<String, serde_yaml::Value>>,
    /// SDK dependencies from the config
    sdk_dependencies: Option<HashMap<String, serde_yaml::Value>>,
    /// All SDK package names installed during bootstrap (to be extended by SDK packages phase)
    all_sdk_package_names: Vec<String>,
    /// SDK sysroot type with host architecture
    sdk_sysroot: SysrootType,
    /// Lock file (to be cloned for each parallel task)
    lock_file: LockFile,
    /// The L0 layer the view is on (stacks), the parent of L1.
    l0_key: Option<String>,
    /// Active extensions after config reload
    active_extensions: HashSet<String>,
    /// Resolved src_dir for lock file save path
    src_dir: PathBuf,
}

/// Implementation of the 'sdk install' command.
pub struct SdkInstallCommand {
    /// Path to configuration file
    pub config_path: String,
    /// Enable verbose output
    pub verbose: bool,
    /// Global target architecture
    pub target: Option<String>,
    /// Target board override for `{{ avocado.target.board }}`
    pub target_board: Option<String>,
    /// Additional arguments to pass to the container runtime
    pub container_args: Option<Vec<String>>,
    /// Additional arguments to pass to DNF commands
    pub dnf_args: Option<Vec<String>>,
    /// Disable stamp validation and writing
    pub no_stamps: bool,
    /// Remote host to run on (format: user@host)
    pub runs_on: Option<String>,
    /// NFS port for remote execution
    pub nfs_port: Option<u16>,
    /// SDK container architecture for cross-arch emulation
    pub sdk_arch: Option<String>,
    /// Runtime `avocado install -r` scoped this install to: only its
    /// extensions and compile sections are scanned (all target-relevant
    /// runtimes when unset)
    pub runtime: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
    pub tui_context: Option<TuiContext>,
}

/// Minimal offline `systemctl` for rootfs/initramfs scriptlets (enable,
/// disable, preset, mask). Installed into the SDK by `sdk install`.
const SYSTEMCTL_WRAPPER: &str = r#"#!/bin/bash
# Minimal offline systemctl for sysroot enable/disable/preset operations.
# Parses [Install] sections and creates symlinks directly — no running systemd needed.

ROOT=""
ACTION=""
UNITS=()
PRESET_MODE=""

# Parse arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --root=*) ROOT="${1#--root=}" ;;
        --root) shift; ROOT="$1" ;;
        --preset-mode=*) PRESET_MODE="${1#--preset-mode=}" ;;
        --no-block|--no-reload|--force|-f|--now) ;; # ignore
        enable|disable|preset|preset-all|mask|unmask|daemon-reload|restart|start|stop|reload|is-enabled)
            ACTION="$1" ;;
        -*) ;; # ignore unknown flags
        *) UNITS+=("$1") ;;
    esac
    shift
done

# Extension installs never enable units from a scriptlet: which services run is
# the runtime's choice (enable_services). OE's postinst passes --root=$D, so this
# has to come before --root is honoured.
if [ -n "$AVOCADO_EXT_INSTALLROOT" ] && [ "$AVOCADO_SYSROOT_SCRIPTS" != "1" ]; then
    exit 0
fi

# For rootfs/initramfs scriptlets, use AVOCADO_EXT_INSTALLROOT as root if --root not given
if [ "$AVOCADO_SYSROOT_SCRIPTS" = "1" ] && [ -z "$ROOT" ] && [ -n "$AVOCADO_EXT_INSTALLROOT" ]; then
    ROOT="$AVOCADO_EXT_INSTALLROOT"
fi

# Noop for actions we don't handle offline, or if no root is set
case "$ACTION" in
    enable|disable|preset|preset-all|mask|unmask) ;;
    *) exit 0 ;;
esac

[ -z "$ROOT" ] && exit 0

UNIT_DIR="$ROOT/usr/lib/systemd/system"
ETC_DIR="$ROOT/etc/systemd/system"

# Parse WantedBy/RequiredBy/Alias from a unit file's [Install] section
parse_install_section() {
    local unit_file="$1"
    local key="$2"
    [ -f "$unit_file" ] || return
    local in_install=false
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"  # strip comments
        line="${line#"${line%%[![:space:]]*}"}"  # trim leading whitespace
        [ -z "$line" ] && continue
        case "$line" in
            \[Install\]*) in_install=true; continue ;;
            \[*) in_install=false; continue ;;
        esac
        if $in_install; then
            case "$line" in
                ${key}=*)
                    local val="${line#*=}"
                    val="${val#"${val%%[![:space:]]*}"}"
                    echo "$val"
                    ;;
            esac
        fi
    done < "$unit_file"
}

# A bare template (getty@.service), not an instance (getty@tty1.service,
# worker@.blue.service).
is_template() {
    [ "${1#*@}" = ".${1##*.}" ]
}

# The unit file behind a name: its own file when one exists, else an instance
# (getty@tty1.service) is backed by its template (getty@.service).
unit_file_name() {
    if [ -f "$UNIT_DIR/$1" ]; then
        echo "$1"
        return
    fi
    case "$1" in
        *@*.*) echo "${1%%@*}@.${1##*.}" ;;
        *) echo "$1" ;;
    esac
}

# The names to enable for a unit. A bare template is never linked itself
# (systemd would run getty@.service as getty@getty): it becomes the instances
# a preset rule lists, else its DefaultInstance, else nothing - as systemctl
# does.
enable_names() {
    local unit="$1" unit_file="$2"
    shift 2
    if is_template "$unit"; then
        local inst instances="$*"
        [ -n "$instances" ] || instances="$(parse_install_section "$unit_file" "DefaultInstance")"
        for inst in $instances; do echo "${unit%%@*}@${inst}.${unit##*.}"; done
    else
        echo "$unit"
    fi
}

do_enable() {
    local unit="$1"
    shift
    local file_name
    file_name="$(unit_file_name "$unit")"
    local unit_file="$UNIT_DIR/$file_name"
    [ -f "$unit_file" ] || return 0

    local name
    for name in $(enable_names "$unit" "$unit_file" "$@"); do
        # Process WantedBy
        for target in $(parse_install_section "$unit_file" "WantedBy"); do
            local wants_dir="$ETC_DIR/${target}.wants"
            mkdir -p "$wants_dir"
            ln -sf "/usr/lib/systemd/system/$file_name" "$wants_dir/$name"
        done

        # Process RequiredBy
        for target in $(parse_install_section "$unit_file" "RequiredBy"); do
            local requires_dir="$ETC_DIR/${target}.requires"
            mkdir -p "$requires_dir"
            ln -sf "/usr/lib/systemd/system/$file_name" "$requires_dir/$name"
        done
    done

    # Process Alias
    for alias in $(parse_install_section "$unit_file" "Alias"); do
        ln -sf "/usr/lib/systemd/system/$file_name" "$ETC_DIR/$alias"
    done

    # Process Also (recursive enable)
    for also in $(parse_install_section "$unit_file" "Also"); do
        do_enable "$also"
    done
}

do_disable() {
    local unit="$1"
    local unit_file
    unit_file="$UNIT_DIR/$(unit_file_name "$unit")"
    [ -f "$unit_file" ] || return 0

    # Disabling a bare template disables every instance of it.
    local names="$unit"
    is_template "$unit" && names="$unit ${unit%%@*}@*.${unit##*.}"
    local name
    for target in $(parse_install_section "$unit_file" "WantedBy"); do
        for name in $names; do rm -f "$ETC_DIR/${target}.wants/"$name; done
    done
    for target in $(parse_install_section "$unit_file" "RequiredBy"); do
        for name in $names; do rm -f "$ETC_DIR/${target}.requires/"$name; done
    done
    for alias in $(parse_install_section "$unit_file" "Alias"); do
        rm -f "$ETC_DIR/$alias"
    done
}

do_mask() {
    local unit="$1"
    ln -sf /dev/null "$ETC_DIR/$unit"
}

do_unmask() {
    local unit="$1"
    local link="$ETC_DIR/$unit"
    [ -L "$link" ] && [ "$(readlink "$link")" = "/dev/null" ] && rm -f "$link"
}

# Load preset rules: returns lines like "enable <pattern>" or "disable <pattern>"
load_presets() {
    local preset_dirs=("$ROOT/etc/systemd/system-preset" "$ROOT/usr/lib/systemd/system-preset")
    # In initrd mode, also check initrd-preset
    if [ -f "$ROOT/etc/initrd-release" ]; then
        preset_dirs=("$ROOT/usr/lib/systemd/initrd-preset" "${preset_dirs[@]}")
    fi
    for dir in "${preset_dirs[@]}"; do
        [ -d "$dir" ] || continue
        # LC_ALL=C to match systemd's own C-collation ordering: preset rules are
        # first-match-wins, so this order decides which units end up enabled.
        for f in $(ls "$dir"/*.preset 2>/dev/null | LC_ALL=C sort); do
            while IFS= read -r line || [[ -n "$line" ]]; do
                line="${line%%#*}"
                line="${line#"${line%%[![:space:]]*}"}"
                [ -z "$line" ] && continue
                echo "$line"
            done < "$f"
        done
    done
}

# Prints the matching rule's action, then any instances it lists
# ("enable getty@.service tty1" -> "enable tty1"). An instance matches a rule
# that lists instances when its template matches and it is listed.
check_preset() {
    local unit="$1"
    local template="" instance=""
    if [[ "$unit" == *@*.* ]] && ! is_template "$unit"; then
        template="${unit%%@*}@.${unit##*.}"
        instance="${unit#*@}"
        instance="${instance%.*}"
    fi
    local rules
    rules=$(load_presets)
    while IFS= read -r rule; do
        local action pattern instances
        action="${rule%% *}"
        pattern="${rule#* }"
        pattern="${pattern#"${pattern%%[![:space:]]*}"}"
        [ -z "$pattern" ] && continue
        instances=""
        case "$pattern" in *[[:space:]]*) instances="${pattern#*[[:space:]]}"; pattern="${pattern%%[[:space:]]*}" ;; esac
        if [ -n "$instances" ] && [ -n "$template" ]; then
            # shellcheck disable=SC2254
            case "$template" in
                $pattern) case " $instances " in *" $instance "*) echo "$action"; return ;; esac ;;
            esac
            continue
        fi
        # fnmatch-style: check if unit matches pattern
        case "$unit" in
            $pattern) echo "$action $instances"; return ;;
        esac
    done <<< "$rules"
    # Default: enable
    echo "enable"
}

apply_preset() {
    local unit="$1" result action
    result=$(check_preset "$unit")
    action="${result%% *}"
    # shellcheck disable=SC2086
    if [ "$action" = "enable" ] && [ "$PRESET_MODE" != "disable-only" ]; then
        do_enable "$unit" ${result#"$action"}
    elif [ "$action" = "disable" ] && [ "$PRESET_MODE" != "enable-only" ]; then
        do_disable "$unit"
    fi
}

case "$ACTION" in
    enable)
        for unit in "${UNITS[@]}"; do do_enable "$unit"; done ;;
    disable)
        for unit in "${UNITS[@]}"; do do_disable "$unit"; done ;;
    mask)
        for unit in "${UNITS[@]}"; do do_mask "$unit"; done ;;
    unmask)
        for unit in "${UNITS[@]}"; do do_unmask "$unit"; done ;;
    preset)
        for unit in "${UNITS[@]}"; do apply_preset "$unit"; done ;;
    preset-all)
        if [ -d "$UNIT_DIR" ]; then
            for unit_file in "$UNIT_DIR"/*.service "$UNIT_DIR"/*.socket "$UNIT_DIR"/*.timer "$UNIT_DIR"/*.path "$UNIT_DIR"/*.target; do
                [ -f "$unit_file" ] || continue
                apply_preset "$(basename "$unit_file")"
            done
        fi ;;
esac
exit 0
"#;

/// Interpreter for target-package scriptlets (`%__sh`/`%__bash`).
const SCRIPTLET_SHELL: &str = r#"#!/bin/bash
# Shell wrapper for RPM scriptlets
# Set OPT=--opt to make Yocto scriptlets skip user/group management
# This is the proper way to tell Yocto scripts we're in a sysroot environment

# Set PATH to find our command wrappers first, but explicitly exclude the installroot
# Only include: wrapper bin, SDK utilities, and container system paths
export PATH="${AVOCADO_SDK_PREFIX}/ext-rpm-config-scripts/bin:${AVOCADO_SDK_PREFIX}/usr/bin:/usr/bin:/bin"

# Tell Yocto scriptlets we're in OPT mode (skip user/group creation)
export OPT="--opt"

exec ${AVOCADO_SDK_PREFIX}/usr/bin/bash "$@"
"#;

/// Environment assignments that give target-package scriptlets OE's
/// offline-install contract, for prefixing a no-chroot dnf invocation.
///
/// Scriptlets run outside a chroot (`RPM_NO_CHROOT_FOR_SCRIPTS`), and rpm runs
/// them with the interpreter the package names, so the environment has to be
/// set on the dnf command itself. An OE `pkg_postinst` finds its target root
/// through `$D`, as it does in an OE image build, which exports these same
/// variables; without them a postinst that writes to `$D/...` acts on the SDK
/// container instead of the sysroot being installed.
/// Shell that refuses to run target scriptlets against wrappers written by an
/// older CLI. The wrappers live in the SDK volume and only `sdk install`
/// rewrites them, so an install run straight after a CLI upgrade would
/// otherwise pair the new environment (`$D`) with old wrappers, e.g. a
/// `systemctl` that honours `--root=$D` inside an extension.
pub(crate) fn scriptlet_contract_check() -> String {
    format!(
        r#"if [ "$(cat "$AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/contract" 2>/dev/null)" != "{contract}" ]; then
    echo "[ERROR] The SDK's package scriptlet wrappers were set up by an older avocado. Run 'avocado sdk install' to refresh them." >&2
    exit 1
fi
"#,
        contract = crate::utils::stamps::SCRIPTLET_CONTRACT
    )
}

pub(crate) fn offline_scriptlet_env(installroot: &str) -> String {
    format!(
        "D={installroot} \\\nOFFLINE_ROOT={installroot} \\\nOPKG_OFFLINE_ROOT={installroot} \\\nIPKG_OFFLINE_ROOT={installroot} \\\nINTERCEPT_DIR=$AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/intercepts \\\n"
    )
}

/// OE's offline `depmodwrapper`, which kernel and module postinsts call as
/// `depmodwrapper -a -b <root> <kernel version> [<kernel package>]` when `$D`
/// is set. Same scope as the depmod wrapper: rootfs and initramfs installs.
const DEPMODWRAPPER: &str = r#"#!/bin/bash
[ "$AVOCADO_SYSROOT_SCRIPTS" = "1" ] || exit 0
ROOT=""
KVER=""
FLAGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        -b) shift; ROOT="$1" ;;
        -*) FLAGS+=("$1") ;;
        *) [ -z "$KVER" ] && KVER="$1" ;;
    esac
    shift
done
[ -n "$ROOT" ] && [ -n "$KVER" ] && [ -d "$ROOT/usr/lib/modules/$KVER" ] || exit 0
exec "${AVOCADO_DEPMOD:-/sbin/depmod}" "${FLAGS[@]}" -b "$ROOT" "$KVER"
"#;

/// `update-alternatives` for SDK host (nativesdk) package scriptlets.
///
/// nativesdk postinsts call `update-alternatives` with absolute SDK paths, so
/// their links already point into the SDK. opkg's `update-alternatives` keeps
/// its registry at `$OPKG_OFFLINE_ROOT/usr/lib/opkg/alternatives`, and with no
/// offline root that is the SDK container's own registry. The container image
/// registers the same names (uname, mkdir, mv, ...), so opkg moved the
/// container's `/usr/bin` links into the SDK, and the registry was lost with
/// the container. `$OPKG_OFFLINE_ROOT` cannot simply be the SDK prefix: opkg
/// prepends it to the link paths, which are already absolute. So run it
/// against a throwaway root that maps the SDK prefix onto itself and keeps
/// the registry in the SDK.
const SDK_HOST_UPDATE_ALTERNATIVES: &str = r#"#!/bin/bash
root=$(mktemp -d) || exit 1
trap 'rm -rf "$root"' EXIT
mkdir -p "$AVOCADO_SDK_PREFIX/usr/lib/opkg/alternatives" "$root/usr/lib/opkg" "$root$(dirname "$AVOCADO_SDK_PREFIX")"
ln -s "$AVOCADO_SDK_PREFIX/usr/lib/opkg/alternatives" "$root/usr/lib/opkg/alternatives"
ln -s "$AVOCADO_SDK_PREFIX" "$root$AVOCADO_SDK_PREFIX"
OPKG_OFFLINE_ROOT="$root" "$AVOCADO_SDK_PREFIX/usr/bin/update-alternatives" "$@"
"#;

/// Environment for a dnf invocation that installs or removes SDK host
/// (nativesdk) packages with their scriptlets, so those scriptlets reach
/// [`SDK_HOST_UPDATE_ALTERNATIVES`] first. `$D` stays unset: the packages
/// install in place at their real SDK paths, not into an install root.
pub(crate) fn sdk_host_scriptlet_env() -> &'static str {
    "PATH=$AVOCADO_SDK_PREFIX/sdk-host-scripts/bin:$PATH \\\n"
}

/// `$INTERCEPT_DIR/postinst_intercept` for target-package scriptlets.
const POSTINST_INTERCEPT: &str = r#"#!/bin/sh
# OE postinsts defer some work to an intercept when they run offline ($D set):
# font, icon and GIO caches, and the like. A sysroot or extension install has
# nothing to do for them, so every intercept succeeds without action.
exit 0
"#;

/// `extensions` plus everything they reach through `depends_on`. Each root
/// resolves on its own: an unfetched remote extension's edges are unknown
/// until the fetch, so a root whose closure meets one adds nothing yet, and
/// the other roots still expand.
fn with_depends_on(
    composed: &ComposedConfig,
    target: &str,
    mut extensions: HashSet<String>,
) -> HashSet<String> {
    let Ok(graph) = crate::utils::ext_deps::DependencyGraph::from_composed(composed, target) else {
        return extensions;
    };
    let roots: Vec<String> = extensions.iter().cloned().collect();
    for root in roots {
        if let Ok(closure) = graph.resolve(std::slice::from_ref(&root)) {
            extensions.extend(closure.order);
        }
    }
    extensions
}

impl SdkInstallCommand {
    /// Create a new SdkInstallCommand instance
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
            target_board: None,
            container_args,
            dnf_args,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
            runtime: None,
            composed_config: None,
            tui_context: None,
        }
    }

    /// Set the CLI target board override
    pub fn with_target_board(mut self, target_board: Option<String>) -> Self {
        self.target_board = target_board;
        self
    }

    /// Set the no_stamps flag
    pub fn with_no_stamps(mut self, no_stamps: bool) -> Self {
        self.no_stamps = no_stamps;
        self
    }

    /// Set remote execution options
    pub fn with_runs_on(mut self, runs_on: Option<String>, nfs_port: Option<u16>) -> Self {
        self.runs_on = runs_on;
        self.nfs_port = nfs_port;
        self
    }

    /// Set SDK container architecture for cross-arch emulation
    pub fn with_sdk_arch(mut self, sdk_arch: Option<String>) -> Self {
        self.sdk_arch = sdk_arch;
        self
    }

    /// Scope the extension and compile-section scans to one runtime
    pub fn with_runtime(mut self, runtime: Option<String>) -> Self {
        self.runtime = runtime;
        self
    }

    /// The runtime this install's SDK scans (extension SDK dependencies,
    /// compile sections) are scoped to. With stacks, none: the SDK packages are
    /// the Project layer, and a layer keyed on one runtime's set would replace
    /// the view's tree with that set alone, dropping every other runtime's SDK
    /// packages (on a plain volume dnf only adds, so `-r` only gains there).
    fn sdk_scope(&self, on_stacks: bool) -> Option<&str> {
        if on_stacks {
            None
        } else {
            self.runtime.as_deref()
        }
    }

    /// The extensions whose SDK dependencies and compile sections this install
    /// covers. Scoped, the runtime's extensions plus everything they
    /// `depends_on`, as the extension step installs them: a base that only
    /// another runtime lists still needs its SDK dependencies and compile
    /// sections. Unscoped (no `-r`, or stacks), what the runtimes list. An
    /// unfetched remote extension's edges are unknown until the fetch, so a
    /// closure that does not resolve yet keeps the set as it is; the scan
    /// after the fetch expands it.
    fn sdk_extensions(
        &self,
        composed: &ComposedConfig,
        target: &str,
        config_path: &str,
        on_stacks: bool,
    ) -> Result<HashSet<String>> {
        let scope = self.sdk_scope(on_stacks);
        let extensions = find_active_extensions(
            &composed.config,
            &composed.merged_value,
            target,
            config_path,
            scope,
        )?;
        Ok(match scope {
            Some(_) => with_depends_on(composed, target, extensions),
            None => extensions,
        })
    }

    /// Every runtime's compile sections, with the extensions they reach through
    /// `depends_on`, so the sections of a scoped install are always among them.
    /// A scoped install judges removals and reinstalls the shared
    /// target-sysroot against this set.
    fn every_compile_section(
        config: &Config,
        composed: &ComposedConfig,
        target: &str,
    ) -> Result<Vec<String>> {
        let all_extensions = with_depends_on(
            composed,
            target,
            find_active_extensions(
                config,
                &composed.merged_value,
                target,
                &composed.config_path,
                None,
            )?,
        );
        find_active_compile_sections(
            config,
            &composed.merged_value,
            &all_extensions,
            target,
            &composed.config_path,
            None,
        )
    }

    /// Set pre-composed configuration to avoid reloading
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub fn with_tui_context(mut self, ctx: TuiContext) -> Self {
        self.tui_context = Some(ctx);
        self
    }

    /// Execute the sdk install command
    pub async fn execute(&mut self) -> Result<()> {
        let tui_guard = if self.tui_context.is_none() {
            Some(TuiGuard::new(
                TaskId::SdkInstall,
                "sdk install",
                self.verbose,
            ))
        } else {
            None
        };
        if self.tui_context.is_none() {
            self.tui_context = tui_guard.as_ref().and_then(|g| g.tui_context());
        }

        // Use provided config or load fresh
        let composed = match &self.composed_config {
            Some(cc) => Arc::clone(cc),
            None => Arc::new(
                Config::load_composed_with_board(
                    &self.config_path,
                    self.target.as_deref(),
                    self.target_board.as_deref(),
                )
                .with_context(|| {
                    format!("Failed to load composed config from {}", self.config_path)
                })?,
            ),
        };

        let config = &composed.config;
        let target = validate_and_log_target(self.target.as_deref(), config)?;

        // Apply the reproducible snapshot pin (auto-pin on first fetch) before
        // any repo_release is read, so the SDK + target sysroots fetch against
        // the frozen channel snapshot.
        crate::utils::snapshot::resolve_and_apply_for(config, &self.config_path, &target).await?;

        // Merge container args from config with CLI args
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Get the SDK image from configuration
        let container_image = config.get_sdk_image().ok_or_else(|| {
            anyhow::anyhow!("No container image specified in config under 'sdk.image'")
        })?;

        // Determine which extensions are active for this target based on runtime configuration
        // Before the stacks decision: scoped, and widened for the bootstrap once
        // stacks are known to be on (see `sdk_scope`).
        let active_extensions =
            self.sdk_extensions(&composed, &target, &composed.config_path, false)?;

        // Before the first download. `active_extensions` ignores `enabled`, so an
        // `enabled: false` extension with a package `source` still needs the
        // extension repository; a local one never does.
        let needs_extension_repo = Config::extensions_need_extension_repo(
            &composed.merged_value,
            active_extensions.iter().map(String::as_str),
        )?;
        config
            .preflight_feeds_once(
                &target,
                &self.config_path,
                &[
                    FeedStage::Sdk,
                    FeedStage::SdkTarget,
                    FeedStage::Rootfs,
                    FeedStage::Initramfs,
                ],
                needs_extension_repo,
                self.runs_on.is_some(),
            )
            .await?;

        print_info("Installing SDK dependencies.", OutputLevel::Normal);

        // Get SDK dependencies from the composed config (already has external deps merged)
        let sdk_dependencies = config
            .get_sdk_dependencies_for_target(&self.config_path, &target)
            .with_context(|| "Failed to get SDK dependencies with target interpolation")?;

        // Note: extension_sdk_dependencies is computed inside execute_bootstrap after
        // fetching remote extensions, since we need SDK repos to be available first

        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let feeds = config
            .materialize_feeds(&target, FeedStage::Sdk, &self.config_path)
            .await?;
        // The kernel resolver queries with the target repo conf, so it must see the
        // feed set the rootfs install will see — not the sdk-stage (host) set.
        let kernel_feeds = config
            .materialize_feeds(&target, FeedStage::Rootfs, &self.config_path)
            .await?;
        // The target-dev dnf reads the target reposdir, which the sdk-stage set
        // leaves empty: sdk-stage feeds are written for the host dnf confs.
        let target_dev_feeds = config
            .materialize_feeds(&target, FeedStage::SdkTarget, &self.config_path)
            .await?;

        // Use the container helper to run the installation. The SDK host-package
        // install runs nativesdk post-install scriptlets that mutate the
        // container's own `/usr/bin` (update-alternatives), which on a cold
        // volume leaves coreutils symlinks dangling. Keep these steps in their
        // own per-step containers so that damage never lands in a shared session
        // container a later step would reuse (`uname: command not found`). See
        // the `SdkContainer::session_reuse_enabled` field docs.
        let container_helper = SdkContainer::from_config(&self.config_path, config)?
            .verbose(self.verbose)
            .session_reuse(false);

        // Create shared RunsOnContext if running on remote host
        // This allows reusing the NFS server and volumes for all container runs
        let mut runs_on_context: Option<RunsOnContext> = if let Some(ref runs_on) = self.runs_on {
            Some(
                container_helper
                    .create_runs_on_context(runs_on, self.nfs_port, container_image, self.verbose)
                    .await?,
            )
        } else {
            None
        };

        // Stacks: the project's /opt/_avocado/<target> becomes a stack view and the
        // install steps below become layers. Not with --runs-on (its own volume plumbing).
        let stacks_root = match self.runs_on {
            None => crate::utils::stacks::active_root(&container_helper.container_tool).await,
            Some(_) => None,
        };
        let mut _install_lock = None;
        let stacks = match stacks_root {
            Some(root) => {
                let vs = crate::utils::volume::VolumeManager::new(
                    container_helper.container_tool.clone(),
                    self.verbose,
                )
                .get_or_create_volume(&container_helper.cwd)
                .await?;
                let project = config.project_root(&self.config_path);
                let lock = LockFile::load(&project)?;
                let releasever = std::env::var("AVOCADO_RELEASEVER").ok();
                // From the feed set this invocation pinned, which the layer keys hash: a
                // fresh resolve re-reads each path feed and can describe other digests.
                let notice = crate::utils::stacks::private_layers_notice(
                    lock.get_repo_snapshot(&target),
                    releasever.as_deref(),
                    feeds
                        .as_ref()
                        .and_then(|f| f.first_unpinned_feed.as_deref()),
                );
                // The volume's own source path (absolute, the one the volume reaper trusts),
                // not the config-relative project root: `avocado stack prune` judges the view
                // by it from any directory.
                let mut s = crate::utils::stacks::Stacks::new(
                    &root,
                    &container_helper.container_tool,
                    &vs.volume_name,
                    &target,
                    std::path::Path::new(&vs.source_path),
                    notice.is_none(),
                )?;
                s.guard_content(
                    feeds
                        .as_ref()
                        .map(|f| f.content_pins.clone())
                        .unwrap_or_default(),
                );
                if let Some(notice) = &notice {
                    // Not `print_info`: under `avocado install` the TUI renderer makes
                    // that a no-op, and the user needs to know sharing is off.
                    crate::utils::output::print_info_stderr(notice);
                }
                // One install at a time per view: the steps switch the view's layer.
                _install_lock = Some(s.lock_install().await?);
                s.ensure_view().await?;
                if !vs.stacks {
                    let mut vs = vs.clone();
                    vs.stacks = true;
                    vs.save_to_dir(&container_helper.cwd)?;
                }
                Some(s)
            }
            None => {
                if self.runs_on.is_none() {
                    let on_stacks =
                        crate::utils::volume::VolumeState::load_from_dir(&container_helper.cwd)?
                            .is_some_and(|v| v.stacks);
                    crate::utils::stacks::refuse_plain_install(on_stacks)?;
                }
                None
            }
        };

        // Under stacks a scoped install still fetches every runtime's remote
        // extensions: their SDK dependencies are part of the Project layer.
        let bootstrap_extensions = if stacks.is_some() && self.runtime.is_some() {
            self.sdk_extensions(&composed, &target, &composed.config_path, true)?
        } else {
            active_extensions.clone()
        };

        // Phase 1: Bootstrap — sets up SDK env, installs bootstrap package, fetches extensions
        let bootstrap_result = self
            .execute_bootstrap(
                stacks.as_ref(),
                config,
                &target,
                container_image,
                &sdk_dependencies,
                repo_url.as_deref(),
                repo_release.as_deref(),
                feeds.as_ref(),
                &container_helper,
                merged_container_args.as_ref(),
                runs_on_context.as_ref(),
                &bootstrap_extensions,
            )
            .await;

        // On bootstrap failure, teardown and return early
        let mut bootstrap = match bootstrap_result {
            Ok(b) => b,
            Err(e) => {
                if let Some(ref mut context) = runs_on_context {
                    if let Err(te) = context.teardown().await {
                        print_error(
                            &format!("Warning: Failed to cleanup remote resources: {te}"),
                            OutputLevel::Normal,
                        );
                    }
                }
                return Err(e);
            }
        };

        // Resolve the kernel for the target-sysroot install and compute
        // off-kernel `--exclude` flags before the parallel phase. The
        // compile-time deps that land in target-sysroot can transitively
        // recommend unqualified `kernel-module-X` virtuals, so without this
        // dnf can pick an off-kernel candidate (we observed 6 netfilter
        // modules + the kernel-base shell from the wrong kernel sneaking
        // into target-sysroot on a 5.15 install). Same helper / cached
        // repoquery as the other install paths.
        // Before the resolver re-pins it: the target-sysroot is cleaned when
        // this changes (see `execute_parallel_phase`).
        let prev_target_kver = bootstrap
            .lock_file
            .get_kernel_version(&target, &SysrootType::TargetSysroot)
            .cloned();
        let off_kernel_excludes = {
            let mut resolve_params = ResolveParams {
                container_helper: &container_helper,
                container_image,
                target: &target,
                sysroot: SysrootType::TargetSysroot,
                runtime_name: None,
                config: &bootstrap.composed.config,
                lock_file: &mut bootstrap.lock_file,
                repo_url: repo_url.as_deref(),
                repo_release: repo_release.as_deref(),
                feeds: kernel_feeds.as_ref(),
                merged_container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                runs_on_context: runs_on_context.as_ref(),
                sdk_arch: self.sdk_arch.as_ref(),
                verbose: self.verbose,
                tui_context: self.tui_context.clone(),
            };
            let kver = resolve_and_pin_kernel_version(&mut resolve_params).await?;
            // The kernel is picked from the rootfs feeds, so the target-sysroot
            // compiles against the kernel the image ships. The excludes are for
            // the target-dev dnf, so they must cover every kernel it can see.
            resolve_params.feeds = target_dev_feeds.as_ref();
            match kver.as_deref() {
                Some(k) => off_kernel_dnf_excludes(&resolve_params, k).await?,
                None => Vec::new(),
            }
        };

        // Phase 2: Run SDK packages, rootfs, initramfs, and target-dev in parallel.
        // Each task gets its own lock_file clone since they write to different sections.
        let this = &*self;
        let run = |part: Part, parent: Option<String>| {
            let bootstrap = &bootstrap;
            let stacks = stacks.as_ref();
            let container_helper = &container_helper;
            let off_kernel_excludes = &off_kernel_excludes;
            let prev_target_kver = prev_target_kver.as_deref();
            let feeds = feeds.as_ref();
            let target_dev_feeds = target_dev_feeds.as_ref();
            let merged_container_args = merged_container_args.as_ref();
            let runs_on_context = runs_on_context.as_ref();
            let (repo_url, repo_release, target) =
                (repo_url.as_deref(), repo_release.as_deref(), &target);
            async move {
                // Boxed: the phase future is large, and inline it overflows the main thread's
                // stack in debug builds.
                Box::pin(this.execute_parallel_phase(
                    stacks,
                    part,
                    parent.as_deref(),
                    bootstrap,
                    container_image,
                    repo_url,
                    repo_release,
                    feeds,
                    container_helper,
                    merged_container_args,
                    runs_on_context,
                    target,
                    off_kernel_excludes,
                    target_dev_feeds,
                    prev_target_kver,
                ))
                .await
            }
        };
        let result = if stacks.is_some() {
            match run(Part::Base, bootstrap.l0_key.clone()).await {
                Ok(base) => run(Part::Project, base).await.map(|_| ()),
                Err(e) => Err(e),
            }
        } else {
            run(Part::All, None).await.map(|_| ())
        };

        // Always teardown the context if it was created
        if let Some(ref mut context) = runs_on_context {
            if let Err(e) = context.teardown().await {
                print_error(
                    &format!("Warning: Failed to cleanup remote resources: {e}"),
                    OutputLevel::Normal,
                );
            }
        }

        if result.is_ok() {
            if let Some(ref guard) = tui_guard {
                guard.mark_success();
            }
        }

        result
    }

    /// Phase 2: Run SDK packages, rootfs, initramfs, and target-dev in parallel
    #[allow(clippy::too_many_arguments)]
    async fn execute_parallel_phase(
        &self,
        stacks: Option<&crate::utils::stacks::Stacks>,
        part: Part,
        parent: Option<&str>,
        bootstrap: &BootstrapResult,
        container_image: &str,
        repo_url: Option<&str>,
        repo_release: Option<&str>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        container_helper: &SdkContainer,
        merged_container_args: Option<&Vec<String>>,
        runs_on_context: Option<&RunsOnContext>,
        target: &str,
        off_kernel_excludes: &[String],
        target_dev_feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        prev_target_kver: Option<&str>,
    ) -> Result<Option<String>> {
        let composed = &bootstrap.composed;
        let config = &composed.config;
        let active_extensions = &bootstrap.active_extensions;
        let lock_file = &bootstrap.lock_file;
        let src_dir = &bootstrap.src_dir;

        // Discover whether target-dev sysroot is needed (compile sections from
        // fetched external extensions). Prepare the command BEFORE launching
        // the parallel sysroot installs so all four can run concurrently.
        let active_compile_sections = find_active_compile_sections(
            config,
            &composed.merged_value,
            active_extensions,
            target,
            &composed.config_path,
            self.sdk_scope(stacks.is_some()),
        )?;
        // An extension declaring device-tree overlays needs the delivery
        // hook in the target-sysroot, so provision the target-sysroot even when
        // there is no compile section (a no-#include overlay needs no kernel-devsrc).
        let dto_parsed = crate::utils::device_tree_overlay::with_boot_settings_for_target(
            config,
            &composed.merged_value,
            target,
        );
        let provision_dto =
            !crate::utils::device_tree_overlay::active_extensions_declaring_overlays(
                &dto_parsed,
                active_extensions,
            )
            .is_empty();
        // The SDK compile wrapper is only needed when an overlay has a source to
        // compile; stock overlays and boot_config need the hook alone.
        let provision_dto_compiler =
            !crate::utils::device_tree_overlay::active_extensions_compiling_overlays(
                &dto_parsed,
                active_extensions,
            )
            .is_empty();
        let provision_dto = provision_dto && part != Part::Base;
        let provision_dto_compiler = provision_dto_compiler && part != Part::Base;
        let need_target_dev = part != Part::Base
            && ((config.has_compile_sections() && !active_compile_sections.is_empty())
                || provision_dto);
        // This part's SDK package set: the platform's avocado-sdk-* packages for Base, all of them
        // (dnf installs only the delta over Base) otherwise.
        let empty_ext: HashMap<String, HashMap<String, serde_yaml::Value>> = HashMap::new();
        let (sdk_deps, ext_deps) = match part {
            Part::Base => (
                bootstrap.sdk_dependencies.as_ref().map(|m| {
                    m.iter()
                        .filter(|(k, _)| k.starts_with("avocado-sdk-"))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<HashMap<_, _>>()
                }),
                &empty_ext,
            ),
            _ => (
                bootstrap.sdk_dependencies.clone(),
                &bootstrap.extension_sdk_dependencies,
            ),
        };
        let run_sysroots = part != Part::Project;
        // A project that adds nothing over Base: no Project layer, no Project work.
        let adds_nothing = part == Part::Project
            && !need_target_dev
            && ext_deps.values().all(|d| d.is_empty())
            && sdk_deps
                .as_ref()
                .is_none_or(|m| m.keys().all(|k| k.starts_with("avocado-sdk-")));

        // The target-sysroot install is additive, like the rootfs one, so the
        // same two cases need a clean sysroot first (see `install_sysroot`). On
        // a kernel pin change the old kernel's packages stay beside the new
        // kernel's, and per-kernel packages that own the same path
        // (kernel-devsrc-<kver>'s /usr/src/kernel) refuse to co-install. A
        // compile dependency dropped from the config stays installed. Both
        // wipe the sysroot and drop its lock pins before the install.
        let target_sysroot_base_pkg = "avocado-sdk-target-sysroot";
        let mut target_dev_lock = lock_file.clone();
        // The pin only moves when a target-sysroot install succeeds (see
        // `merge_target_sysroot_lock`), so with nothing to install there is
        // nothing to clean: the change is still there when an install runs.
        let new_target_kver = lock_file
            .get_kernel_version(target, &SysrootType::TargetSysroot)
            .map(String::as_str);
        let target_kver_changed =
            need_target_dev && kernel_pin_moved(prev_target_kver, new_target_kver);
        let mut clean_target_sysroot = false;
        if target_kver_changed {
            // No previous pin is a first install, or a lock that `update` or
            // `unlock` cleared over an existing sysroot: clean either way (a
            // no-op on a first install), but only report a real change.
            if let (Some(prev), Some(new_kver)) = (prev_target_kver, new_target_kver) {
                print_info(
                    &format!(
                        "target-sysroot: kernel pin changed ({prev} -> {new_kver}); cleaning sysroot for fresh install"
                    ),
                    OutputLevel::Normal,
                );
            }
            target_dev_lock.clear_target_sysroot(target);
            clean_target_sysroot = true;
        }

        // Prepare target-dev install command if needed (CPU-only prep, no container calls)
        let target_dev_command = if need_target_dev {
            // The target-sysroot is shared by every runtime. Under `-r` it only
            // gains: removals are judged against every runtime's sections, and
            // a wipe reinstalls them all, so another runtime's packages are
            // never dropped by a scoped install.
            let every_section = if self.sdk_scope(stacks.is_some()).is_some() {
                Self::every_compile_section(config, composed, target)?
            } else {
                active_compile_sections.clone()
            };
            let compile_dependencies = config.get_compile_dependencies();

            if !target_kver_changed {
                let removed = target_sysroot_removals(
                    &compile_dependencies,
                    &every_section,
                    target_sysroot_base_pkg,
                    target,
                    lock_file,
                );
                if !removed.is_empty() {
                    print_info(
                        &format!(
                            "Packages removed from target-sysroot: {}. Cleaning sysroot for fresh install.",
                            removed.join(", ")
                        ),
                        OutputLevel::Normal,
                    );
                    target_dev_lock.remove_packages_from_sysroot(
                        target,
                        &SysrootType::TargetSysroot,
                        &removed,
                    );
                    clean_target_sysroot = true;
                }
            }

            // Pins come from the cleaned lock, so a wipe does not reinstall the
            // old kernel's versions.
            let install_sections = if clean_target_sysroot {
                &every_section
            } else {
                &active_compile_sections
            };
            let mut all_compile_package_names: Vec<String> = install_sections
                .iter()
                .filter_map(|s| compile_dependencies.get(s))
                .flat_map(|deps| self.extract_package_names(deps))
                .collect();
            all_compile_package_names.sort();
            all_compile_package_names.dedup();
            let mut all_compile_packages: Vec<String> = Vec::new();
            for section_name in install_sections {
                if let Some(dependencies) = compile_dependencies.get(section_name) {
                    all_compile_packages.extend(self.build_package_list_with_lock(
                        dependencies,
                        &target_dev_lock,
                        target,
                        &SysrootType::TargetSysroot,
                    ));
                }
            }
            all_compile_packages.sort();
            all_compile_packages.dedup();

            // dnf never prompts here: this applies the package set avocado.yaml and
            // avocado.lock already declare, so there is no decision left to make.
            // `sdk dnf` / `ext dnf` / `runtime dnf` are the interactive path.
            let yes = "-y";
            let dnf_args_str = if let Some(args) = &self.dnf_args {
                format!(" {} ", crate::utils::shell::join_argv(args))
            } else {
                String::new()
            };
            let exclude_str = if off_kernel_excludes.is_empty() {
                String::new()
            } else {
                off_kernel_excludes.join(" ")
            };
            let target_sysroot_config_version = "*";
            let target_sysroot_pkg = build_package_spec_with_lock(
                &target_dev_lock,
                target,
                &SysrootType::TargetSysroot,
                target_sysroot_base_pkg,
                target_sysroot_config_version,
            );

            // The per-BSP delivery hook lands in the target-sysroot so the
            // runtime build can invoke it. A BSP that ships no hook package fails the
            // install here, earlier and clearer than the build-time backstop.
            let dto_hook_pkg = if provision_dto {
                build_package_spec_with_lock(
                    &target_dev_lock,
                    target,
                    &SysrootType::TargetSysroot,
                    crate::utils::device_tree_overlay::DELIVERY_HOOK_PACKAGE,
                    "*",
                )
            } else {
                String::new()
            };

            let wipe = if clean_target_sysroot {
                target_sysroot_wipe_command()
            } else {
                String::new()
            };
            let command = format!(
                r#"
{wipe}
unset RPM_CONFIGDIR
RPM_ETCCONFIGDIR="$DNF_SDK_TARGET_PREFIX" \
$DNF_SDK_HOST $DNF_NO_SCRIPTS $DNF_SDK_TARGET_REPO_CONF \
    --disablerepo=${{AVOCADO_TARGET}}-target-ext \
    {} {} {} --installroot ${{AVOCADO_PREFIX}}/sdk/target-sysroot \
    install {} {} {}
"#,
                dnf_args_str,
                exclude_str,
                yes,
                target_sysroot_pkg,
                all_compile_packages.join(" "),
                dto_hook_pkg
            );

            Some((
                command,
                all_compile_package_names,
                target_sysroot_base_pkg.to_string(),
            ))
        } else {
            None
        };

        // Read both sysroots' install stamps in a single container
        // invocation, before the parallel phase starts. `install_sysroot`
        // compares each against its freshly computed inputs and skips the
        // whole install when they match — so an unchanged project does no
        // container work for rootfs/initramfs at all. Batching matters
        // because stamps live in the `/opt/_avocado` named volume, not a host
        // bind mount, so each read otherwise costs its own container run.
        // With stacks the sysroot stamps describe the layer the view is on *now*, and a
        // missed step first moves the view to the step's parent: a stamp read here would then
        // skip an install the parent does not have. The step decides instead (hit or build).
        let (rootfs_stamp, initramfs_stamp) = if self.no_stamps || stacks.is_some() {
            (None, None)
        } else {
            let rootfs_req = StampRequirement::rootfs_install();
            let initramfs_req = StampRequirement::initramfs_install();
            let batch = read_stamps_batch(
                &[rootfs_req.clone(), initramfs_req.clone()],
                container_helper,
                RunConfig {
                    container_image: container_image.to_string(),
                    target: target.to_string(),
                    repo_url: repo_url.map(|s| s.to_string()),
                    feeds: feeds.cloned(),
                    repo_release: repo_release.map(|s| s.to_string()),
                    container_args: merged_container_args.cloned(),
                    sdk_arch: self.sdk_arch.clone(),
                    ..Default::default()
                },
                runs_on_context,
            )
            .await?;
            (
                batch.stamp_for(&rootfs_req),
                batch.stamp_for(&initramfs_req),
            )
        };

        // Register parallel tasks on TUI and signal status transitions.
        if let Some(r) = crate::utils::tui::get_active_renderer() {
            r.set_status(&TaskId::SdkInstall, TaskStatus::Success);
            r.register_task(TaskId::SdkPackages, "sdk packages".to_string());
            r.set_status(&TaskId::SdkPackages, TaskStatus::Running);
            r.set_status(&TaskId::RootfsInstall, TaskStatus::Running);
            r.set_status(&TaskId::InitramfsInstall, TaskStatus::Running);
            if need_target_dev {
                r.register_task(TaskId::TargetDevInstall, "target-dev install".to_string());
                r.set_status(&TaskId::TargetDevInstall, TaskStatus::Running);
            }
        }

        // Stacks: what this part's installs read, and nothing else, so a project that only
        // differs in another part's sections still shares this layer. The sysroots key on
        // exactly what their install stamp keys on (effective packages, overlay and post_install
        // contents, permissions, kernel, feeds, SDK image), so neither can drift from the other.
        let sysroot_inputs = match (stacks, part) {
            (Some(_), Part::Base) if !adds_nothing => Some(base_layer_sysroot_inputs(
                config,
                &composed.merged_value,
                &config.project_root(&self.config_path),
                target,
                self.target_board.as_deref(),
                repo_url,
                repo_release,
                self.dnf_args.as_deref(),
                lock_file,
            )?),
            _ => None,
        };
        let compile_deps = match (stacks, part) {
            (Some(_), Part::Project) if !adds_nothing => Some(
                compute_compile_deps_input_hash(&composed.merged_value, &active_compile_sections)?
                    .config_hash,
            ),
            _ => None,
        };
        let lock_json = key_lock(lock_file, target);
        let releasever = std::env::var("AVOCADO_RELEASEVER").ok();
        let l1_inputs = stacks.filter(|_| !adds_nothing).map(|s| {
            let mut v = part_layer_inputs(&PartKeyInputs {
                part,
                releasever: releasever.as_deref(),
                target,
                sdk_deps: &sdk_deps,
                ext_deps,
                feeds_fingerprint: feeds.map(|f| f.fingerprint.as_str()),
                feeds_config: &composed.merged_value["feeds"],
                repo_url,
                repo_release,
                dnf_args: self.dnf_args.as_deref(),
                no_weak_deps: config.get_sdk_disable_weak_dependencies(),
                container_args: merged_container_args.map(|a| a.as_slice()),
                lock: &lock_json,
                sysroots: sysroot_inputs.clone(),
                // Names, not the rendered dnf command: the command embeds versions from the
                // lock, which the key carries as its lock sections (and re-run aliases refresh).
                target_dev: target_dev_command.as_ref().map(|(_, names, base)| {
                    serde_json::json!({"packages": names, "base": base, "excludes": off_kernel_excludes})
                }),
                target_dev_feeds: target_dev_feeds.map(|f| f.fingerprint.as_str()),
                compile_deps: compile_deps.clone(),
                provision_dto,
                provision_dto_compiler,
                no_stamps: self.no_stamps,
            });
            s.scope(&mut v);
            (s, v)
        });
        let phase = async {
            // Clone lock files for each parallel task (they write to different sections)
            let mut sdk_pkg_lock = lock_file.clone();
            let mut rootfs_lock = lock_file.clone();
            let mut initramfs_lock = lock_file.clone();

            // Build SDK packages future
            let sdk_pkg_fut = self.install_sdk_packages(
                config,
                &sdk_deps,
                ext_deps,
                provision_dto_compiler,
                &mut sdk_pkg_lock,
                &bootstrap.all_sdk_package_names,
                &bootstrap.sdk_sysroot,
                container_image,
                target,
                repo_url,
                repo_release,
                feeds,
                container_helper,
                merged_container_args,
                runs_on_context,
            );

            // Build sysroot install params
            // Build TUI contexts for each sysroot task
            let rootfs_tui = self.tui_context.as_ref().map(|ctx| TuiContext {
                task_id: TaskId::RootfsInstall,
                renderer: ctx.renderer.clone(),
            });
            let initramfs_tui = self.tui_context.as_ref().map(|ctx| TuiContext {
                task_id: TaskId::InitramfsInstall,
                renderer: ctx.renderer.clone(),
            });

            // These two run the rootfs/initramfs dnf transactions, so they take
            // their own stage's feeds rather than the sdk-stage set this fn holds.
            let rootfs_feeds = config
                .materialize_feeds(target, FeedStage::Rootfs, &self.config_path)
                .await?;
            let initramfs_feeds = config
                .materialize_feeds(target, FeedStage::Initramfs, &self.config_path)
                .await?;
            let mut rootfs_params = SysrootInstallParams {
                sysroot_type: SysrootType::Rootfs,
                config,
                lock_file: &mut rootfs_lock,
                src_dir,
                container_helper,
                container_image,
                target,
                target_board: self.target_board.as_deref(),
                repo_url,
                repo_release,
                feeds: rootfs_feeds.as_ref(),
                merged_container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                verbose: self.verbose,
                runs_on_context,
                sdk_arch: self.sdk_arch.as_ref(),
                no_stamps: self.no_stamps,
                parsed: Some(&composed.merged_value),
                prefetched_stamp: rootfs_stamp,
                tui_context: rootfs_tui,
                pins_recorded: false,
            };
            let mut initramfs_params = SysrootInstallParams {
                sysroot_type: SysrootType::Initramfs,
                config,
                lock_file: &mut initramfs_lock,
                src_dir,
                container_helper,
                container_image,
                target,
                target_board: self.target_board.as_deref(),
                repo_url,
                repo_release,
                feeds: initramfs_feeds.as_ref(),
                merged_container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                verbose: self.verbose,
                runs_on_context,
                sdk_arch: self.sdk_arch.as_ref(),
                no_stamps: self.no_stamps,
                parsed: Some(&composed.merged_value),
                prefetched_stamp: initramfs_stamp,
                tui_context: initramfs_tui,
                pins_recorded: false,
            };

            // Build the target-dev future (or a no-op if not needed)
            let target_dev_tui_ctx = if need_target_dev {
                self.tui_context.as_ref().map(|ctx| TuiContext {
                    task_id: TaskId::TargetDevInstall,
                    renderer: ctx.renderer.clone(),
                })
            } else {
                None
            };

            let target_dev_fut = async {
                if let Some((ref cmd, _, _)) = target_dev_command {
                    let run_config = RunConfig {
                        container_image: container_image.to_string(),
                        target: target.to_string(),
                        command: cmd.clone(),
                        verbose: self.verbose,
                        source_environment: false,
                        // dnf runs with -y, so nothing here can prompt: no PTY, ever.
                        interactive: false,
                        repo_url: repo_url.map(|s| s.to_string()),
                        feeds: target_dev_feeds.cloned(),
                        repo_release: repo_release.map(|s| s.to_string()),
                        container_args: merged_container_args.cloned(),
                        dnf_args: self.dnf_args.clone(),
                        disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                        tui_context: target_dev_tui_ctx.clone(),
                        ..Default::default()
                    };
                    let success = run_container_command(
                        container_helper,
                        run_config,
                        runs_on_context,
                        self.sdk_arch.as_ref(),
                    )
                    .await?;
                    if success {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!(
                            "Failed to install target-sysroot with compile dependencies."
                        ))
                    }
                } else {
                    Ok(())
                }
            };

            // Same rule AND the same number as the install and build DAGs. Reading
            // it as a plain yes/no is what the fixed four tasks here invite, and it
            // is wrong: at `AVOCADO_PARALLEL_TASKS=2` all four would still start at
            // once, so the override only ever meant anything at `1`. Bounding by
            // the limit also removes the separate sequential path -- at `1` the
            // permits serialize these in the order `tokio::join!` first polls them,
            // because tokio hands out permits first-come-first-served.
            let limit = crate::utils::scheduler::max_parallel(self.runs_on.is_some());
            let permits = tokio::sync::Semaphore::new(limit);

            // Helper: hold a permit for the whole task, and set TUI status
            // immediately on completion.
            macro_rules! with_tui_status {
                ($fut:expr, $task_id:expr) => {
                    async {
                        let _permit = permits
                            .acquire()
                            .await
                            .expect("the parallelism semaphore is never closed");
                        let result = $fut.await;
                        if let Some(r) = crate::utils::tui::get_active_renderer() {
                            match &result {
                                Ok(_) => r.set_status(&$task_id, TaskStatus::Success),
                                Err(e) => {
                                    // Same shape as the scheduler executor: the
                                    // message must be set for --json to emit a
                                    // step_error event; a bare Failed status
                                    // carries no reason and print_error is
                                    // suppressed in that mode.
                                    r.set_error(&$task_id, format!("{e:#}"));
                                    r.set_status(&$task_id, TaskStatus::Failed);
                                }
                            }
                        }
                        result
                    }
                };
            }

            let (sdk_pkg_result, rootfs_result, initramfs_result, target_dev_result) = tokio::join!(
                with_tui_status!(sdk_pkg_fut, TaskId::SdkPackages),
                with_tui_status!(
                    async {
                        if run_sysroots {
                            install_sysroot(&mut rootfs_params).await
                        } else {
                            Ok(())
                        }
                    },
                    TaskId::RootfsInstall
                ),
                with_tui_status!(
                    async {
                        if run_sysroots {
                            install_sysroot(&mut initramfs_params).await
                        } else {
                            Ok(())
                        }
                    },
                    TaskId::InitramfsInstall
                ),
                with_tui_status!(target_dev_fut, TaskId::TargetDevInstall),
            );

            // Merge lock file changes back into a single lock file for saving
            let mut final_lock = lock_file.clone();

            // A sysroot install that failed *after* recording its pins still has
            // pins worth merging — they describe the packages that landed. See
            // `SysrootInstallParams::pins_recorded`.
            let rootfs_landed = rootfs_result.is_ok() || rootfs_params.pins_recorded;
            let initramfs_landed = initramfs_result.is_ok() || initramfs_params.pins_recorded;

            // Merge SDK packages lock
            if sdk_pkg_result.is_ok() {
                if let Some(target_locks) = sdk_pkg_lock.targets.get(target) {
                    let entry = final_lock.targets.entry(target.to_string()).or_default();
                    entry.sdk = target_locks.sdk.clone();
                }
            }
            // Merge rootfs lock — both the package map and the per-sysroot kernel
            // version pin the resolver wrote into the clone. Also pull in the
            // `kernels` entries staged from the rootfs install (Phase 2c) — they
            // live on the clone too and would otherwise be dropped on the merge
            // floor.
            if rootfs_landed {
                if let Some(target_locks) = rootfs_lock.targets.get(target) {
                    let entry = final_lock.targets.entry(target.to_string()).or_default();
                    entry.rootfs = target_locks.rootfs.clone();
                    // `cleared_sections` is `#[serde(skip)]`, so it lives only on the
                    // clone `install_sysroot` ran against. Carry it over or the flag
                    // dies here: `final_lock.save()` would merge the old kernel's
                    // keys back off disk, and a kernel repin would never stick.
                    entry
                        .cleared_sections
                        .extend(target_locks.cleared_sections.iter().cloned());
                    if let Some(kver) = target_locks
                        .kernel_versions
                        .get(&SysrootType::Rootfs.lock_key())
                    {
                        entry
                            .kernel_versions
                            .insert(SysrootType::Rootfs.lock_key(), kver.clone());
                    }
                    // Per-kernel sysroot package state (Phase 2c). The clone may
                    // hold one or more entries keyed by KERNEL_VERSION; merge
                    // each into the final lock.
                    for (kver, pkgs) in &target_locks.kernels {
                        entry.kernels.insert(kver.clone(), pkgs.clone());
                    }
                }
                final_lock.copy_sysroot_providers_from(&rootfs_lock, target, &SysrootType::Rootfs);
            }
            // Merge initramfs lock.
            if initramfs_landed {
                if let Some(target_locks) = initramfs_lock.targets.get(target) {
                    let entry = final_lock.targets.entry(target.to_string()).or_default();
                    entry.initramfs = target_locks.initramfs.clone();
                    // Same as the rootfs merge above — the in-memory-only flag has to
                    // cross the clone boundary or the save re-merges stale keys.
                    entry
                        .cleared_sections
                        .extend(target_locks.cleared_sections.iter().cloned());
                    if let Some(kver) = target_locks
                        .kernel_versions
                        .get(&SysrootType::Initramfs.lock_key())
                    {
                        entry
                            .kernel_versions
                            .insert(SysrootType::Initramfs.lock_key(), kver.clone());
                    }
                }
                final_lock.copy_sysroot_providers_from(
                    &initramfs_lock,
                    target,
                    &SysrootType::Initramfs,
                );
            }
            // Merge target-dev lock
            let target_dev_installed = need_target_dev && target_dev_result.is_ok();
            merge_target_sysroot_lock(
                &mut final_lock,
                &target_dev_lock,
                target,
                target_dev_installed,
                prev_target_kver,
            );
            if target_dev_installed {
                // Post-install: query versions and update lock file
                if let Some((_, ref all_compile_package_names, ref base_pkg)) = target_dev_command {
                    print_success(
                        "Installed target-sysroot with compile dependencies.",
                        OutputLevel::Normal,
                    );
                    let mut packages_to_query = all_compile_package_names.clone();
                    packages_to_query.push(base_pkg.clone());

                    let installed_versions = container_helper
                        .query_installed_packages(
                            &SysrootType::TargetSysroot,
                            &packages_to_query,
                            container_image,
                            target,
                            repo_url.map(|s| s.to_string()),
                            repo_release.map(|s| s.to_string()),
                            merged_container_args.cloned(),
                            runs_on_context,
                            self.sdk_arch.as_ref(),
                            None,
                        )
                        .await?;

                    if !installed_versions.is_empty() {
                        final_lock.update_sysroot_versions(
                            target,
                            &SysrootType::TargetSysroot,
                            installed_versions,
                        );
                        // Then where each one came from. Best effort, and separate
                        // from the versions for a reason: `rpm` is authoritative
                        // about what is installed and cannot say where it came
                        // from, dnf knows the origin from the installroot's own
                        // history. A lock records a bare version when the origin
                        // cannot be determined, so this never fails a build.
                        let origins = container_helper
                            .query_installed_origins(
                                &SysrootType::TargetSysroot,
                                container_image,
                                target,
                                repo_url.map(|s| s.to_string()),
                                repo_release.map(|s| s.to_string()),
                                merged_container_args.cloned(),
                                runs_on_context,
                                self.sdk_arch.as_ref(),
                                None,
                            )
                            .await;
                        final_lock.set_sysroot_origins(
                            target,
                            &SysrootType::TargetSysroot,
                            &origins,
                        );
                    }
                }
            }
            final_lock.save(src_dir)?;

            // Propagate errors
            sdk_pkg_result?;
            rootfs_result?;
            initramfs_result?;
            target_dev_result?;
            // The lock this part leaves behind: recorded on its layer, so a project that hits
            // the layer gets the pins of what it now has.
            let saved = serde_json::to_value(LockFile::load(src_dir)?.targets.get(target))
                .unwrap_or_default();
            Ok::<serde_json::Value, anyhow::Error>(layer_lock(&saved, part))
        };
        let key = match l1_inputs {
            Some((s, ref v)) => {
                let label = v["step"].as_str().unwrap_or("step").to_string();
                let r = s
                    .step(&label, parent.unwrap_or("empty"), v, || phase)
                    .await?;
                if r.outcome != crate::utils::stacks::Outcome::Built && !r.lock.is_null() {
                    let mut lf = LockFile::load(src_dir)?;
                    let mut current =
                        serde_json::to_value(lf.targets.get(target)).unwrap_or_default();
                    crate::utils::stacks::fill_missing(&mut current, &r.lock);
                    lf.targets.insert(
                        target.to_string(),
                        serde_json::from_value(current)
                            .context("merge the layer's lock pins into the lock file")?,
                    );
                    lf.save(src_dir)?;
                }
                let key = r.key;
                if part == Part::Project {
                    let saved = LockFile::load(src_dir)?;
                    s.alias_for_lock(&key_lock(&saved, target)).await?;
                }
                Some(key)
            }
            None if adds_nothing => {
                if let (Some(s), Some(base)) = (stacks, parent) {
                    // A project that no longer adds anything over Base: its view must be on
                    // Base itself, not on the Project layer it had, or what it removed stays.
                    s.settle_on(base).await?;
                }
                if let Some(s) = stacks {
                    let saved = LockFile::load(src_dir)?;
                    s.alias_for_lock(&key_lock(&saved, target)).await?;
                }
                parent.map(String::from)
            }
            None => {
                phase.await?;
                None
            }
        };
        if let (Some(s), Part::Project) = (stacks, part) {
            if let Err(e) = s.auto_gc().await {
                crate::utils::output::print_warning_above(&format!("Stacks cleanup failed: {e:#}"));
            }
        }
        if part == Part::Base {
            // The stamps below describe the whole install: they belong to the last part.
            return Ok(key);
        }

        // Write compile-deps stamp (unless --no-stamps)
        // This tracks which compile dependencies are installed in the target-sysroot.
        // When runtimes change, the active compile sections change, making this stamp stale.
        if !self.no_stamps {
            let compile_inputs =
                compute_compile_deps_input_hash(&composed.merged_value, &active_compile_sections)?;

            let stamp_script = if self.runs_on.is_some() {
                // For remote execution, use dynamic arch detection
                // Build the stamp JSON with a placeholder that gets replaced at runtime
                let outputs = StampOutputs::default();
                let stamp = Stamp::compile_deps_install("DYNAMIC_ARCH", compile_inputs, outputs);
                let stamp_json = stamp.to_json()?;
                // Replace the placeholder with dynamic arch detection
                let stamp_json_escaped = stamp_json.replace('"', "\\\"");
                format!(
                    r#"
HOST_ARCH=$(uname -m)
STAMP_DIR="${{AVOCADO_PREFIX}}/.stamps/sdk/${{HOST_ARCH}}"
mkdir -p "$STAMP_DIR"
STAMP_JSON="{stamp_json_escaped}"
STAMP_JSON=$(echo "$STAMP_JSON" | sed "s/DYNAMIC_ARCH/$HOST_ARCH/g")
echo "$STAMP_JSON" > "$STAMP_DIR/compile-deps.stamp"
echo "[INFO] Wrote compile-deps stamp for arch $HOST_ARCH"
"#
                )
            } else {
                let outputs = StampOutputs::default();
                let host_arch = get_local_arch();
                let stamp = Stamp::compile_deps_install(host_arch, compile_inputs, outputs);
                generate_write_stamp_script(&stamp)?
            };

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: stamp_script,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if self.verbose {
                print_info("Wrote compile-deps stamp.", OutputLevel::Normal);
            }
        }

        // Write SDK install stamp (unless --no-stamps)
        // The stamp uses the host architecture (CPU arch where SDK runs) rather than
        // the target architecture (what you're building for). This allows --runs-on
        // to detect if the SDK is installed for the remote's architecture.
        if !self.no_stamps {
            let inputs = compute_sdk_input_hash(&composed.merged_value)?;

            // When using --runs-on, we need to detect the remote architecture dynamically
            // since the remote host may have a different CPU arch than the local machine.
            // Otherwise, use the local architecture.
            let stamp_script = if self.runs_on.is_some() {
                // Use dynamic arch detection for remote execution
                generate_write_sdk_stamp_script_dynamic_arch(inputs)
            } else {
                // Use local architecture for local execution
                let outputs = StampOutputs::default();
                let host_arch = get_local_arch();
                let stamp = Stamp::sdk_install(host_arch, inputs, outputs);
                generate_write_stamp_script(&stamp)?
            };

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: stamp_script,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if self.verbose {
                print_info("Wrote SDK install stamp.", OutputLevel::Normal);
            }
        }

        Ok(key)
    }

    /// Fetch remote extensions after SDK bootstrap
    ///
    /// This discovers extensions with a `source` field and fetches them
    /// using the SDK environment where repos are already configured.
    /// Only fetches extensions that are in the active_extensions set.
    async fn fetch_remote_extensions_in_sdk(
        &self,
        target: &str,
        merged_container_args: Option<&Vec<String>>,
        active_extensions: &std::collections::HashSet<String>,
    ) -> Result<()> {
        use crate::commands::ext::ExtFetchCommand;

        // Discover remote extensions (with target interpolation for extension names)
        let all_remote_extensions =
            Config::discover_remote_extensions(&self.config_path, Some(target))?;

        // Filter to only extensions referenced by active runtimes
        let remote_extensions: Vec<_> = all_remote_extensions
            .into_iter()
            .filter(|(name, _)| active_extensions.contains(name))
            .collect();

        if remote_extensions.is_empty() {
            return Ok(());
        }

        print_info(
            &format!(
                "Fetching {} remote extension(s)...",
                remote_extensions.len()
            ),
            OutputLevel::Normal,
        );

        // Fetch each active remote extension individually
        for (ext_name, _source) in &remote_extensions {
            let mut fetch_cmd = ExtFetchCommand::new(
                self.config_path.clone(),
                Some(ext_name.clone()),
                self.verbose,
                false, // Don't force re-fetch
                Some(target.to_string()),
                merged_container_args.cloned(),
            )
            .with_sdk_arch(self.sdk_arch.clone());

            // Pass through the runs_on context for remote execution
            if let Some(runs_on) = &self.runs_on {
                fetch_cmd = fetch_cmd.with_runs_on(runs_on.clone(), self.nfs_port);
            }

            fetch_cmd.execute().await?;
        }

        Ok(())
    }

    /// Bootstrap phase: sets up SDK environment, installs bootstrap package,
    /// fetches remote extensions, reloads config. Returns data needed for the
    /// parallel install phase.
    #[allow(clippy::too_many_arguments)]
    async fn execute_bootstrap(
        &self,
        stacks: Option<&crate::utils::stacks::Stacks>,
        config: &Config,
        target: &str,
        container_image: &str,
        sdk_dependencies: &Option<HashMap<String, serde_yaml::Value>>,
        repo_url: Option<&str>,
        repo_release: Option<&str>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        container_helper: &SdkContainer,
        merged_container_args: Option<&Vec<String>>,
        runs_on_context: Option<&RunsOnContext>,
        initial_active_extensions: &HashSet<String>,
    ) -> Result<BootstrapResult> {
        // Determine host architecture for SDK package tracking
        // Priority: sdk_arch (for cross-arch emulation) > runs_on remote arch > local arch
        let host_arch = if let Some(ref arch) = self.sdk_arch {
            // Convert sdk_arch to normalized architecture name (e.g., "aarch64", "x86_64")
            normalize_sdk_arch(arch)?
        } else if let Some(context) = runs_on_context {
            context
                .get_host_arch()
                .await
                .with_context(|| "Failed to get remote host architecture")?
        } else {
            get_local_arch().to_string()
        };

        // Create SDK sysroot type with the host architecture
        let sdk_sysroot = SysrootType::Sdk(host_arch.clone());

        if self.verbose {
            print_info(
                &format!("Using host architecture '{host_arch}' for SDK package tracking."),
                OutputLevel::Normal,
            );
        }

        // Load lock file for reproducible builds
        let src_dir = config
            .get_resolved_src_dir(&self.config_path)
            .unwrap_or_else(|| {
                PathBuf::from(&self.config_path)
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .to_path_buf()
            });
        let mut lock_file = LockFile::load(&src_dir).with_context(|| "Failed to load lock file")?;
        lock_file.check_distro_release_compat(config.get_distro_release().as_deref());
        lock_file.distro_release = config.get_distro_release();

        if self.verbose && !lock_file.is_empty() {
            print_info(
                "Using existing lock file for version pinning.",
                OutputLevel::Normal,
            );
        }

        let sdk_target_pkg_name = format!("avocado-sdk-{target}");
        let bootstrap_pkg_name = "avocado-sdk-bootstrap";
        // Both are queried for the lock file later, whether installed now or taken from a layer.
        let all_sdk_package_names: Vec<String> =
            vec![sdk_target_pkg_name.clone(), bootstrap_pkg_name.to_string()];

        // L0 (stacks): everything the four runs below read. Lock pins are in it, so a
        // project pinned to other versions gets its own layer.
        let l0_inputs = match stacks {
            Some(s) => {
                let mut v = l0_layer_inputs(&L0KeyInputs {
                    releasever: std::env::var("AVOCADO_RELEASEVER").ok().as_deref(),
                    target,
                    host_arch: host_arch.as_str(),
                    image_id: &crate::utils::stacks::image_id(
                        &container_helper.container_tool,
                        container_image,
                    )
                    .await?,
                    repo_url,
                    repo_release,
                    feeds_fingerprint: feeds.map(|f| f.fingerprint.as_str()),
                    lock: &serde_json::to_value(lock_file.targets.get(target)).unwrap_or_default(),
                    sdk_target_pkg: &sdk_target_pkg_name,
                    dnf_args: self.dnf_args.as_deref(),
                    no_weak_deps: config.get_sdk_disable_weak_dependencies(),
                    container_args: merged_container_args.map(|a| a.as_slice()),
                    repo_ca: repo_ca_identity(),
                });
                s.scope(&mut v);
                Some((s, v))
            }
            None => None,
        };

        let installs = async {
            // Initialize SDK environment first (creates directories, copies configs, sets up wrappers)
            print_info("Initializing SDK environment.", OutputLevel::Normal);

            let sdk_init_command = r#"
echo "[INFO] Initializing Avocado SDK."
mkdir -p $AVOCADO_SDK_PREFIX/etc
# $AVOCADO_EXT_SYSROOTS is a symlink into the active runtime. `avocado runtime
# clean` deletes that runtime and leaves the symlink dangling, and `mkdir -p`
# fails on a dangling symlink ("File exists") rather than following it -- so a
# clean followed by an install died in SDK init, before installing anything.
# Create the link target instead; `mkdir -p` below then succeeds either way.
if [ -L "$AVOCADO_EXT_SYSROOTS" ] && [ ! -d "$AVOCADO_EXT_SYSROOTS" ]; then
    mkdir -p "$(readlink "$AVOCADO_EXT_SYSROOTS")"
fi
mkdir -p $AVOCADO_EXT_SYSROOTS
cp /etc/rpmrc $AVOCADO_SDK_PREFIX/etc
cp -r /etc/rpm $AVOCADO_SDK_PREFIX/etc
cp -r /etc/dnf $AVOCADO_SDK_PREFIX/etc
cp -r /etc/yum.repos.d $AVOCADO_SDK_PREFIX/etc

# Compute the machine-scoped SDK arch (SDKIMGARCH) for this machine+host combination.
# This arch is used by nativesdk packages so that each machine gets independent PR
# revision tracking while sharing the same SDK host arch repo path.
MACHINE_US=$(echo "$AVOCADO_TARGET" | tr '-' '_')
SDK_ARCH_US=$(uname -m | tr '-' '_')
SDKIMGARCH_US="${MACHINE_US}_${SDK_ARCH_US}_avocadosdk"
GENERIC_SDK_ARCH_US="${SDK_ARCH_US}_avocadosdk"

# Append arch compat entries to the rpmrc so RPM will accept SDKIMGARCH packages
# during bootstrap install. RPM_ETCCONFIGDIR points here for the bootstrap dnf call.
echo "arch_compat: ${SDKIMGARCH_US}: all any noarch ${SDK_ARCH_US} ${GENERIC_SDK_ARCH_US} all_avocadosdk ${SDKIMGARCH_US}" >> $AVOCADO_SDK_PREFIX/etc/rpmrc
echo "buildarch_compat: ${SDKIMGARCH_US}: noarch" >> $AVOCADO_SDK_PREFIX/etc/rpmrc

# Prepend the SDKIMGARCH to the dnf arch vars so DNF searches the machine-scoped
# SDK repo for bootstrap packages (varsdir points here for the bootstrap dnf call).
ARCH_FILE=$AVOCADO_SDK_PREFIX/etc/dnf/vars/arch
EXISTING_ARCH=$(cat "$ARCH_FILE" 2>/dev/null || echo "")
if [ -n "$EXISTING_ARCH" ]; then
    echo "${SDKIMGARCH_US}:${EXISTING_ARCH}" > "$ARCH_FILE"
else
    echo "${SDKIMGARCH_US}" > "$ARCH_FILE"
fi

# Update the rpm platform file to SDKIMGARCH so RPM's transaction check accepts
# machine-scoped packages. The platform file determines the host arch for RPM;
# without this, RPM sees x86_64_avocadosdk and rejects qemux86_64_x86_64_avocadosdk
# packages as "intended for a different architecture".
PLATFORM_FILE=$AVOCADO_SDK_PREFIX/etc/rpm/platform
rm -f "$PLATFORM_FILE"
echo "${SDKIMGARCH_US}-avocado-linux" > "$PLATFORM_FILE"

# Restore custom repo URL after copying container defaults (which may overwrite it)
if [ -n "$AVOCADO_SDK_REPO_URL" ]; then
    mkdir -p $AVOCADO_SDK_PREFIX/etc/dnf/vars
    echo "$AVOCADO_SDK_REPO_URL" > $AVOCADO_SDK_PREFIX/etc/dnf/vars/repo_url
fi

mkdir -p $AVOCADO_SDK_PREFIX/usr/lib/rpm
# Seed the rpm config from the container image only when the sysroot has none.
# nativesdk-rpm installs its own macros at this path, and they have to match the
# rpm binaries in the sysroot rather than the ones in the image, which can be a
# release behind. An image on rpm 4.19 overwriting a wrynose sysroot drops the
# %mkbuilddir stage macros that rpm 4.20 requires, and rpmbuild then fails every
# `avocado ext package` with "Couldn't exec %{__spec_builddir_cmd}".
if [ ! -f $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros ]; then
    cp -r /usr/lib/rpm/* $AVOCADO_SDK_PREFIX/usr/lib/rpm/
fi

# Before calling DNF, $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros needs to be updated to point:
#   - /usr -> $AVOCADO_SDK_PREFIX/usr
#   - /var -> $AVOCADO_SDK_PREFIX/var
sed -i "s|^%_usr[[:space:]]*/usr$|%_usr                   $AVOCADO_SDK_PREFIX/usr|" $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros
sed -i "s|^%_var[[:space:]]*/var$|%_var                   $AVOCADO_SDK_PREFIX/var|" $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros

# Create separate rpm config for versioned extensions with custom %_dbpath
mkdir -p $AVOCADO_SDK_PREFIX/ext-rpm-config
cp -r /usr/lib/rpm/* $AVOCADO_SDK_PREFIX/ext-rpm-config/
# Update macros for versioned extensions to use extension.d/rpm database location
sed -i "s|^%_dbpath[[:space:]]*%{_var}/lib/rpm$|%_dbpath                %{_var}/lib/extension.d/rpm|" $AVOCADO_SDK_PREFIX/ext-rpm-config/macros

# Create separate rpm config for extension scriptlets with selective execution
# This allows only update-alternatives and opkg to run, blocking other scriptlet commands
mkdir -p $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts
cp -r /usr/lib/rpm/* $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/

# Create a bin directory for command wrappers
mkdir -p $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin

# Create update-alternatives wrapper that uses OPKG_OFFLINE_ROOT
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/update-alternatives << 'UAWRAPPER_EOF'
#!/bin/bash
# update-alternatives wrapper for extension scriptlets
# Sets OPKG_OFFLINE_ROOT to manage alternatives within the extension sysroot

if [ -n "$AVOCADO_EXT_INSTALLROOT" ]; then
    case "$1" in
        --install|--remove|--config|--auto|--display|--list|--query|--set)
            # Debug: Show what we're doing
            echo "update-alternatives: OPKG_OFFLINE_ROOT=$AVOCADO_EXT_INSTALLROOT"
            echo "update-alternatives: executing: update-alternatives $*"

            # Set OPKG_OFFLINE_ROOT to the extension's installroot
            # This tells opkg-update-alternatives to operate within that root
            # Also ensure alternatives directory is created
            /usr/bin/mkdir -p "${AVOCADO_EXT_INSTALLROOT}/var/lib/opkg/alternatives" 2>/dev/null || true

            # Set clean PATH and call update-alternatives with OPKG_OFFLINE_ROOT
            export OPKG_OFFLINE_ROOT="$AVOCADO_EXT_INSTALLROOT"
            PATH="${AVOCADO_SDK_PREFIX}/usr/bin:/usr/bin:/bin" \
                exec ${AVOCADO_SDK_PREFIX}/usr/bin/update-alternatives "$@"
            ;;
    esac
fi

# If called without AVOCADO_EXT_INSTALLROOT, fail safely
exit 0
UAWRAPPER_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/update-alternatives

# Create opkg wrapper
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/opkg << 'OPKGWRAPPER_EOF'
#!/bin/bash
# opkg wrapper for extension scriptlets
exec ${AVOCADO_SDK_PREFIX}/usr/bin/opkg "$@"
OPKGWRAPPER_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/opkg

# Create generic noop wrapper for commands we don't want to execute
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/noop-command << 'NOOP_EOF'
#!/bin/bash
# Generic noop wrapper - always succeeds
exit 0
NOOP_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/noop-command

# Create a smart grep wrapper that pretends users/groups exist
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/grep << 'GREP_EOF'
#!/bin/bash
# Smart grep wrapper for scriptlet user/group validation
# When checking /etc/passwd or /etc/group, pretend the user/group exists
# For everything else, use the real grep

# Check if this looks like a user/group existence check
if [[ "$*" =~ /etc/passwd ]] || [[ "$*" =~ /etc/group ]]; then
    # Pretend we found a match - output a fake line and exit 0
    echo "placeholder:x:1000:1000::/:/bin/false"
    exit 0
fi

# For everything else, use real grep (find it in original PATH, not our wrapper dir)
# Remove our wrapper directory from PATH to find the real grep
ORIGINAL_PATH="${PATH#${AVOCADO_SDK_PREFIX}/ext-rpm-config-scripts/bin:}"
exec env PATH="$ORIGINAL_PATH" grep "$@"
GREP_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/grep

# Create symlinks for common scriptlet commands that should noop
# Allowlist approach: we create wrappers for what we DON'T want, not for what we DO want
for cmd in useradd groupadd usermod groupmod userdel groupdel chown chmod chgrp \
           flock systemd-tmpfiles udevadm \
           dbus-send killall service update-rc.d invoke-rc.d \
           gtk-update-icon-cache glib-compile-schemas update-desktop-database \
           fc-cache mkfontdir mkfontscale install-info update-mime-database \
           passwd chpasswd gpasswd newusers \
           systemd-sysusers systemd-hwdb kmod insmod modprobe \
           setcap getcap chcon restorecon selinuxenabled getenforce \
           rpm-helper gtk-query-immodules-3.0 \
           gdk-pixbuf-query-loaders gio-querymodules \
           dconf gsettings glib-compile-resources \
           bbnote bbfatal bbwarn bbdebug; do
    ln -sf noop-command $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/$cmd
done

# Create depmod wrapper that operates against the installroot sysroot
# Only runs when AVOCADO_SYSROOT_SCRIPTS=1 (set for rootfs/initramfs installs,
# NOT for extension installs where depmod is unnecessary)
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/depmod << 'DEPMOD_EOF'
#!/bin/bash
# depmod wrapper for sysroot installs
# Only active for rootfs/initramfs (AVOCADO_SYSROOT_SCRIPTS=1), noop for extensions
if [ "$AVOCADO_SYSROOT_SCRIPTS" = "1" ] && [ -n "$AVOCADO_EXT_INSTALLROOT" ]; then
    # Extract kernel version from arguments (last non-flag argument)
    KVER=""
    ARGS=()
    for arg in "$@"; do
        case "$arg" in
            -*) ARGS+=("$arg") ;;
            *)  KVER="$arg" ;;
        esac
    done
    if [ -z "$KVER" ]; then
        KVER=$(ls "$AVOCADO_EXT_INSTALLROOT/usr/lib/modules/" 2>/dev/null | head -n 1)
    fi
    if [ -n "$KVER" ] && [ -d "$AVOCADO_EXT_INSTALLROOT/usr/lib/modules/$KVER" ]; then
        exec /sbin/depmod "${ARGS[@]}" -b "$AVOCADO_EXT_INSTALLROOT" "$KVER"
    fi
fi
exit 0
DEPMOD_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/depmod

# OE's offline depmod, which kernel and module postinsts call when $D is set.
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/depmodwrapper << 'DEPMODWRAPPER_EOF'
@DEPMODWRAPPER@DEPMODWRAPPER_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/depmodwrapper

# ldconfig is noop'd during install — ldconfig -r requires chroot which doesn't
# work cross-arch. Instead, ldconfig is run during the rootfs/initramfs build step
# against the work copy so ld.so.cache is baked into the final image.
ln -sf noop-command $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/ldconfig

# Create systemctl wrapper that handles enable/disable/preset for sysroot installs.
# Only active for rootfs/initramfs (AVOCADO_SYSROOT_SCRIPTS=1), noop for extensions.
# This is a minimal offline implementation (like Yocto's systemd-systemctl-native)
# because the SDK's systemctl has hardcoded sysconfdir paths that break --root.
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/systemctl << 'SYSTEMCTL_EOF'
@SYSTEMCTL_WRAPPER@SYSTEMCTL_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin/systemctl

# Create shell wrapper for scriptlet interpreter
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/scriptlet-shell.sh << 'SHELL_EOF'
@SCRIPTLET_SHELL@SHELL_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/scriptlet-shell.sh

# OE scriptlets hand deferred work (font and icon caches, and so on) to
# $INTERCEPT_DIR/postinst_intercept when $D is set. None of it applies here.
mkdir -p $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/intercepts
cat > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/intercepts/postinst_intercept << 'INTERCEPT_EOF'
@POSTINST_INTERCEPT@INTERCEPT_EOF
chmod +x $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/intercepts/postinst_intercept

# SDK host (nativesdk) package scriptlets keep their alternatives registry in
# the SDK, not in the container (sdk_host_scriptlet_env puts this first on PATH).
mkdir -p $AVOCADO_SDK_PREFIX/sdk-host-scripts/bin
cat > $AVOCADO_SDK_PREFIX/sdk-host-scripts/bin/update-alternatives << 'SDK_HOST_UA_EOF'
@SDK_HOST_UPDATE_ALTERNATIVES@SDK_HOST_UA_EOF
chmod +x $AVOCADO_SDK_PREFIX/sdk-host-scripts/bin/update-alternatives

# The scriptlet contract these wrappers implement; installs check it before
# running scriptlets (scriptlet_contract_check).
echo "@SCRIPTLET_CONTRACT@" > $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/contract

# Update macros for extension scriptlets
sed -i "s|^%_dbpath[[:space:]]*%{_var}/lib/rpm$|%_dbpath                %{_var}/lib/rpm|" $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/macros

# Add macro overrides for shell interpreter only
cat >> $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/macros << 'MACROS_EOF'

# Override shell interpreter for scriptlets to use our custom shell
%__bash                 $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/scriptlet-shell.sh
%__sh                   $AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/scriptlet-shell.sh
MACROS_EOF
"#
        .replace("@SYSTEMCTL_WRAPPER@", SYSTEMCTL_WRAPPER)
        .replace("@DEPMODWRAPPER@", DEPMODWRAPPER)
        .replace("@SCRIPTLET_SHELL@", SCRIPTLET_SHELL)
        .replace("@POSTINST_INTERCEPT@", POSTINST_INTERCEPT)
        .replace("@SDK_HOST_UPDATE_ALTERNATIVES@", SDK_HOST_UPDATE_ALTERNATIVES)
        .replace("@SCRIPTLET_CONTRACT@", crate::utils::stamps::SCRIPTLET_CONTRACT);

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: sdk_init_command.to_string(),
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            let init_success = run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if init_success {
                print_success("Initialized SDK environment.", OutputLevel::Normal);
            } else {
                return Err(anyhow::anyhow!("Failed to initialize SDK environment."));
            }

            // Install avocado-sdk-{target} with version from distro.version
            print_info(
                &format!("Installing SDK for target '{target}'."),
                OutputLevel::Normal,
            );

            // Build package name and spec with lock file support
            let sdk_target_config_version = "*";
            let sdk_target_pkg = build_package_spec_with_lock(
                &lock_file,
                target,
                &sdk_sysroot,
                &sdk_target_pkg_name,
                sdk_target_config_version,
            );

            // `avocado update` clears this sysroot's pins (LockFile::clear_all), so an
            // empty set means "follow the feed", exactly as it does for the rootfs.
            //
            // `dnf install` cannot express that on an existing SDK: it is additive and
            // leaves an already-installed package at whatever version it has. That is
            // invisible for the packages named above -- they are pinned or wildcarded
            // and dnf reinstalls them -- but avocado-sdk-target arrives *transitively*
            // through avocado-sdk-{target}, and it owns the two files a BSP rebuild
            // most often changes: stone-<target>.json and the avocado-build-<target> /
            // avocado-provision-<target> hooks. So a rebuilt-and-republished feed
            // updated every sysroot except the one holding the build manifest, and the
            // build kept running against a stale manifest with no diagnostic.
            //
            // Mirrors dnf_sync_step() in commands/rootfs/install.rs. Combined repo conf
            // because avocado-sdk-target is built for SDKPKGARCH and published to the
            // per-target SDK repo, which only target-repoconf carries.
            let sdk_fresh_resolve = lock_file
                .get_locked_package_names(target, &sdk_sysroot)
                .is_empty();
            let sdk_sync_snippet = sdk_dnf_sync_step(sdk_fresh_resolve);

            let sdk_target_command = format!(
                r#"
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm \
RPM_ETCCONFIGDIR=$AVOCADO_SDK_PREFIX \
$DNF_SDK_HOST $DNF_NO_SCRIPTS \
    $DNF_SDK_HOST_OPTS \
    $DNF_SDK_HOST_REPO_CONF \
    -y \
    install \
    {sdk_target_pkg}
{sdk_sync_snippet}"#
            );

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: sdk_target_command,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            let sdk_target_success = run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if sdk_target_success {
                print_success(
                    &format!("Installed SDK for target '{target}'."),
                    OutputLevel::Normal,
                );
            } else {
                return Err(anyhow::anyhow!(
                    "Failed to install SDK for target '{target}'."
                ));
            }

            // Run check-update to refresh metadata using the combined repo config.
            // This uses arch-specific varsdir for correct architecture filtering,
            // with repos from both arch-specific SDK and target-repoconf.
            let check_update_command = r#"
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm \
RPM_ETCCONFIGDIR=$AVOCADO_SDK_PREFIX \
$DNF_SDK_HOST \
    $DNF_SDK_HOST_OPTS \
    $DNF_SDK_COMBINED_REPO_CONF \
    check-update || true
"#;

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: check_update_command.to_string(),
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            // check-update ends with `|| true` (exit 100 "updates available" is not a
            // failure), so the in-container result is always success. Only a host or
            // launch error, propagated by `?`, matters here. The bool is not acted on
            // by design.
            run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            // Install avocado-sdk-bootstrap — repo scoping via --releasever, lock file pins exact version
            print_info("Installing SDK bootstrap.", OutputLevel::Normal);

            let bootstrap_config_version = "*";
            let bootstrap_pkg = build_package_spec_with_lock(
                &lock_file,
                target,
                &sdk_sysroot,
                bootstrap_pkg_name,
                bootstrap_config_version,
            );

            // Use combined repo config for bootstrap installation.
            // The bootstrap package is a nativesdk package that needs both the base repos
            // (from arch-specific SDK) and target-specific repos (from target-repoconf).
            let bootstrap_command = format!(
                r#"
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm \
RPM_ETCCONFIGDIR=$AVOCADO_SDK_PREFIX \
$DNF_SDK_HOST $DNF_NO_SCRIPTS \
    $DNF_SDK_HOST_OPTS \
    $DNF_SDK_COMBINED_REPO_CONF \
    -y \
    install \
    {bootstrap_pkg}
"#
            );

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: bootstrap_command,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };

            let bootstrap_success = run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if bootstrap_success {
                print_success("Installed SDK bootstrap.", OutputLevel::Normal);
            } else {
                return Err(anyhow::anyhow!("Failed to install SDK bootstrap."));
            }

            Ok::<(), anyhow::Error>(())
        };
        let l0_key = match l0_inputs {
            Some((s, ref v)) => Some(
                s.step("L0 sdk bootstrap", "empty", v, || async {
                    installs.await.map(|_| serde_json::Value::Null)
                })
                .await?
                .key,
            ),
            None => {
                installs.await?;
                None
            }
        };

        // Fetch remote extensions now that SDK repos are available
        // Only fetch extensions that are referenced by active runtimes
        self.fetch_remote_extensions_in_sdk(
            target,
            merged_container_args,
            initial_active_extensions,
        )
        .await?;

        // Reload composed config to include extension configs
        let composed = Config::load_composed_with_board(
            &self.config_path,
            Some(target),
            self.target_board.as_deref(),
        )
        .with_context(|| "Failed to reload composed config after fetching extensions")?;
        let config = &composed.config;

        // Re-compute active extensions after config reload (remote extension configs may be merged)
        let active_extensions =
            self.sdk_extensions(&composed, target, &self.config_path, stacks.is_some())?;

        // Re-compute extension SDK dependencies, filtered to only active extensions
        let config_content = serde_yaml::to_string(&composed.merged_value)
            .with_context(|| "Failed to serialize composed config")?;
        let all_extension_sdk_dependencies = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                &config_content,
                Some(&self.config_path),
                Some(target),
            )
            .with_context(|| "Failed to parse extension SDK dependencies")?;
        let extension_sdk_dependencies: HashMap<String, HashMap<String, serde_yaml::Value>> =
            all_extension_sdk_dependencies
                .into_iter()
                .filter(|(ext_name, _)| active_extensions.contains(ext_name))
                .collect();

        // After bootstrap, source environment-setup and configure SSL certs for subsequent commands
        if self.verbose {
            print_info(
                "Configuring SDK environment after bootstrap.",
                OutputLevel::Normal,
            );
        }

        let env_setup_command = r#"
# Source the environment setup if it exists
if [ -f "${AVOCADO_SDK_PREFIX}/environment-setup" ]; then
    source "${AVOCADO_SDK_PREFIX}/environment-setup"
    echo "[INFO] Sourced SDK environment setup."
fi

# Add SSL certificate path to DNF options and CURL if it exists
if [ -f "${AVOCADO_SDK_PREFIX}/etc/ssl/certs/ca-certificates.crt" ]; then
    export DNF_SDK_HOST_OPTS="${DNF_SDK_HOST_OPTS} \
      --setopt=sslcacert=${SSL_CERT_FILE} \
"
    export CURL_CA_BUNDLE=${AVOCADO_SDK_PREFIX}/etc/ssl/certs/ca-certificates.crt
    echo "[INFO] SSL certificates configured."
fi
"#;

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            // Append the shared repo-TLS setup so the bootstrap's FIRST dnf (installing the
            // target package from the sdk/all repo) trusts a custom CA / honors insecure.
            command: format!(
                "{}{}",
                env_setup_command,
                crate::utils::container::REPO_TLS_SETUP_SNIPPET
            ),
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.map(|s| s.to_string()),
            feeds: feeds.cloned(),
            repo_release: repo_release.map(|s| s.to_string()),
            container_args: merged_container_args.cloned(),
            dnf_args: self.dnf_args.clone(),
            disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
            // runs_on handled by shared context
            tui_context: self.tui_context.clone(),
            ..Default::default()
        };

        run_container_command(
            container_helper,
            run_config,
            runs_on_context,
            self.sdk_arch.as_ref(),
        )
        .await?;

        // Return data needed for the parallel phase
        Ok(BootstrapResult {
            composed,
            extension_sdk_dependencies,
            sdk_dependencies: sdk_dependencies.clone(),
            all_sdk_package_names,
            sdk_sysroot,
            lock_file,
            active_extensions,
            src_dir,
            l0_key,
        })
    }

    /// Install SDK packages (dependencies from config + extension SDK deps).
    /// Runs as one of the parallel tasks after bootstrap completes.
    #[allow(clippy::too_many_arguments)]
    async fn install_sdk_packages(
        &self,
        config: &Config,
        sdk_dependencies: &Option<HashMap<String, serde_yaml::Value>>,
        extension_sdk_dependencies: &HashMap<String, HashMap<String, serde_yaml::Value>>,
        provision_dto_compiler: bool,
        lock_file: &mut LockFile,
        bootstrap_package_names: &[String],
        sdk_sysroot: &SysrootType,
        container_image: &str,
        target: &str,
        repo_url: Option<&str>,
        repo_release: Option<&str>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        container_helper: &SdkContainer,
        merged_container_args: Option<&Vec<String>>,
        runs_on_context: Option<&RunsOnContext>,
    ) -> Result<()> {
        let mut sdk_packages = Vec::new();
        let mut sdk_package_names = Vec::new();

        // Add regular SDK dependencies
        if let Some(ref dependencies) = sdk_dependencies {
            sdk_packages.extend(self.build_package_list_with_lock(
                dependencies,
                lock_file,
                target,
                sdk_sysroot,
            ));
            sdk_package_names.extend(self.extract_package_names(dependencies));
        }

        // Add extension SDK dependencies to the package list
        for (ext_name, ext_deps) in extension_sdk_dependencies {
            if self.verbose {
                print_info(
                    &format!("Adding SDK dependencies from extension '{ext_name}'"),
                    OutputLevel::Normal,
                );
            }
            let ext_packages =
                self.build_package_list_with_lock(ext_deps, lock_file, target, sdk_sysroot);
            sdk_packages.extend(ext_packages);
            sdk_package_names.extend(self.extract_package_names(ext_deps));
        }

        // Provision the SDK overlay build wrapper when any active
        // extension declares a device-tree overlay with a source to compile.
        // Its RDEPENDS pulls nativesdk-dtc, and stone is a baseline SDK
        // package, so neither is provisioned separately.
        if provision_dto_compiler {
            sdk_packages.push(build_package_spec_with_lock(
                lock_file,
                target,
                sdk_sysroot,
                crate::utils::device_tree_overlay::SDK_OVERLAY_PACKAGE,
                "*",
            ));
            sdk_package_names
                .push(crate::utils::device_tree_overlay::SDK_OVERLAY_PACKAGE.to_string());
        }

        // Track all SDK package names for version query (bootstrap pkgs + new deps)
        let mut all_sdk_package_names: Vec<String> = bootstrap_package_names.to_vec();

        if !sdk_packages.is_empty() {
            // dnf never prompts here: this applies the package set avocado.yaml and
            // avocado.lock already declare, so there is no decision left to make.
            // `sdk dnf` / `ext dnf` / `runtime dnf` are the interactive path.
            let yes = "-y";
            let dnf_args_str = if let Some(args) = &self.dnf_args {
                format!(" {} ", crate::utils::shell::join_argv(args))
            } else {
                String::new()
            };

            // Use combined repo config for SDK dependencies.
            // SDK dependencies are nativesdk packages that need both the base repos
            // (from arch-specific SDK) and target-specific repos (from target-repoconf).
            // The combined config uses arch-specific varsdir for correct architecture
            // filtering, which is critical for --runs-on with cross-arch targets.
            let sdk_pkg_tui_ctx = self.tui_context.as_ref().map(|ctx| TuiContext {
                task_id: TaskId::SdkPackages,
                renderer: ctx.renderer.clone(),
            });
            let command = sdk_packages_install_command(&dnf_args_str, yes, &sdk_packages);

            // Use the container helper's run_in_container method
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command,
                verbose: self.verbose,
                source_environment: true,
                // dnf runs with -y, so nothing here can prompt: no PTY, ever.
                interactive: false,
                repo_url: repo_url.map(|s| s.to_string()),
                feeds: feeds.cloned(),
                repo_release: repo_release.map(|s| s.to_string()),
                container_args: merged_container_args.cloned(),
                dnf_args: self.dnf_args.clone(),
                disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                // runs_on handled by shared context
                tui_context: sdk_pkg_tui_ctx,
                ..Default::default()
            };
            let install_success = run_container_command(
                container_helper,
                run_config,
                runs_on_context,
                self.sdk_arch.as_ref(),
            )
            .await?;

            if install_success {
                print_success("Installed SDK dependencies.", OutputLevel::Normal);
                // Add SDK dependency package names to the list
                all_sdk_package_names.extend(sdk_package_names);
            } else {
                return Err(anyhow::anyhow!("Failed to install SDK package(s)."));
            }
        } else {
            print_success("No dependencies configured.", OutputLevel::Normal);
        }

        // Query all SDK packages at once (bootstrap + dependencies)
        // This is done after environment-setup is sourced for reliability
        if !all_sdk_package_names.is_empty() {
            let installed_versions = container_helper
                .query_installed_packages(
                    sdk_sysroot,
                    &all_sdk_package_names,
                    container_image,
                    target,
                    repo_url.map(|s| s.to_string()),
                    repo_release.map(|s| s.to_string()),
                    merged_container_args.cloned(),
                    runs_on_context,
                    self.sdk_arch.as_ref(),
                    None,
                )
                .await?;

            if !installed_versions.is_empty() {
                lock_file.update_sysroot_versions(target, sdk_sysroot, installed_versions);
                if self.verbose {
                    print_info(
                        &format!(
                            "Updated lock file with {} SDK package versions.",
                            all_sdk_package_names.len()
                        ),
                        OutputLevel::Normal,
                    );
                }
            }
        }

        Ok(())
    }

    /// Build a list of packages from dependencies HashMap, using lock file for pinned versions
    fn build_package_list_with_lock(
        &self,
        dependencies: &HashMap<String, serde_yaml::Value>,
        lock_file: &LockFile,
        target: &str,
        sysroot: &SysrootType,
    ) -> Vec<String> {
        let mut packages = Vec::new();

        for (package_name, version) in dependencies {
            let config_version = match version {
                serde_yaml::Value::String(v) => v.clone(),
                serde_yaml::Value::Mapping(_) => "*".to_string(),
                _ => "*".to_string(),
            };

            let package_spec = build_package_spec_with_lock(
                lock_file,
                target,
                sysroot,
                package_name,
                &config_version,
            );
            packages.push(package_spec);
        }

        packages
    }

    /// Extract just the package names from a dependencies HashMap
    fn extract_package_names(
        &self,
        dependencies: &HashMap<String, serde_yaml::Value>,
    ) -> Vec<String> {
        dependencies.keys().cloned().collect()
    }
}

/// Helper function to run a container command, using shared context if available
async fn run_container_command(
    container_helper: &SdkContainer,
    mut config: RunConfig,
    runs_on_context: Option<&RunsOnContext>,
    sdk_arch: Option<&String>,
) -> Result<bool> {
    // Inject sdk_arch if provided
    if let Some(arch) = sdk_arch {
        config.sdk_arch = Some(arch.clone());
    }

    if let Some(context) = runs_on_context {
        // Use the shared context - don't set runs_on in config as we're handling it
        container_helper
            .run_in_container_with_context(&config, context)
            .await
    } else {
        // No shared context - use regular execution (may create its own context if runs_on is set)
        container_helper.run_in_container(config).await
    }
}

/// The dnf install of the SDK packages (sdk.packages and extension SDK
/// dependencies). Unlike the bootstrap and SDK target installs, this one runs
/// the nativesdk scriptlets, so it carries [`sdk_host_scriptlet_env`].
fn sdk_packages_install_command(dnf_args_str: &str, yes: &str, packages: &[String]) -> String {
    format!(
        r#"
{sdk_host_env}RPM_ETCCONFIGDIR=$AVOCADO_SDK_PREFIX \
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm \
$DNF_SDK_HOST \
    $DNF_SDK_HOST_OPTS \
    $DNF_SDK_COMBINED_REPO_CONF \
    --disablerepo=${{AVOCADO_TARGET}}-target-ext \
    {dnf_args_str} \
    {yes} \
    install \
    {packages}
"#,
        sdk_host_env = sdk_host_scriptlet_env(),
        packages = packages.join(" ")
    )
}

/// Carry the target-sysroot section of the install's lock into the one that is
/// saved, but only after a successful install. Otherwise the disk section stays
/// and the kernel pin goes back to `prev_kver`, so both clean triggers fire
/// again on the next run: a compile dependency removed from the config is still
/// in the lock, and the kernel change is still a change. Either way the wipe
/// may never have run (the container can fail before the `rm -rf`).
///
/// The pin also stays put when nothing was installed: a project with no
/// target-sysroot this run cleans it when one is next installed.
fn merge_target_sysroot_lock(
    final_lock: &mut LockFile,
    target_dev_lock: &LockFile,
    target: &str,
    installed: bool,
    prev_kver: Option<&str>,
) {
    if !installed {
        match prev_kver {
            Some(prev) => final_lock.set_kernel_version(target, &SysrootType::TargetSysroot, prev),
            None => final_lock.remove_kernel_version(target, &SysrootType::TargetSysroot),
        }
        return;
    }
    if let Some(target_locks) = target_dev_lock.targets.get(target) {
        let entry = final_lock.targets.entry(target.to_string()).or_default();
        entry.target_sysroot = target_locks.target_sysroot.clone();
        // In-memory only, like the rootfs merge: without it the save re-merges
        // the old kernel's keys from disk.
        entry
            .cleared_sections
            .extend(target_locks.cleared_sections.iter().cloned());
    }
}

/// The target-sysroot, relative to `$AVOCADO_PREFIX`.
const TARGET_SYSROOT_DIR: &str = "sdk/target-sysroot";

/// Empty the target-sysroot before a fresh install, and drop the compile-deps
/// stamps with it: their inputs do not cover the kernel, so after a wipe and a
/// failed install they would still read current over an empty sysroot and
/// `avocado build` would compile against it. Fails the run if the sysroot
/// cannot be removed, since dnf would then install beside the old contents.
fn target_sysroot_wipe_command() -> String {
    format!(
        r#"rm -rf "$AVOCADO_PREFIX/{TARGET_SYSROOT_DIR}" || exit 1
rm -f "$AVOCADO_PREFIX"/.stamps/sdk/*/compile-deps.stamp || exit 1"#
    )
}

/// The dnf pass that makes an existing SDK sysroot follow the feed after
/// `avocado update` (or on a first install, where it is a no-op). Empty when the
/// lock carries pins - then the lock, not the feed, says which versions belong.
///
/// Combined repo conf on purpose: avocado-sdk-target is built for SDKPKGARCH and
/// published to the per-target SDK repo, which only target-repoconf carries.
fn sdk_dnf_sync_step(fresh_resolve: bool) -> &'static str {
    if !fresh_resolve {
        return "";
    }
    r#"
# No version pins for the SDK sysroot (first install, or `avocado update` cleared
# them): bring already-installed packages in line with the feed too.
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm \
RPM_ETCCONFIGDIR=$AVOCADO_SDK_PREFIX \
$DNF_SDK_HOST $DNF_NO_SCRIPTS \
    $DNF_SDK_HOST_OPTS \
    $DNF_SDK_COMBINED_REPO_CONF \
    --refresh -y \
    distro-sync
"#
}

/// Target-sysroot packages the config no longer asks for. `sections` must be
/// every runtime's compile sections, not only a `-r` scope's: another
/// runtime's packages would otherwise count as removed and wipe the shared
/// sysroot. The lock also records the base package.
fn target_sysroot_removals(
    compile_dependencies: &HashMap<String, &HashMap<String, serde_yaml::Value>>,
    sections: &[String],
    base_pkg: &str,
    target: &str,
    lock_file: &LockFile,
) -> Vec<String> {
    let effective: HashSet<String> = sections
        .iter()
        .filter_map(|s| compile_dependencies.get(s))
        .flat_map(|deps| deps.keys().cloned())
        .chain(std::iter::once(base_pkg.to_string()))
        .collect();
    detect_sysroot_package_removals(
        &effective,
        &SysrootType::TargetSysroot,
        target,
        lock_file,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_yaml::Value;
    use std::collections::HashMap;

    const STACKS_BASE_CONFIG: &str = r#"
sdk:
  image: "docker.io/avocadolinux/sdk:2024"
  packages:
    avocado-sdk-toolchain: '*'
rootfs:
  overlay: rootfs-overlay
  post_install: post-install.sh
initramfs:
  packages:
    avocado-pkg-initramfs: '*'
runtimes:
  dev:
    target: qemux86-64
"#;

    /// The Base layer's key inputs for the project in `dir` (config `yaml`).
    fn base_inputs_of(dir: &std::path::Path, yaml: &str) -> serde_json::Value {
        let config_path = dir.join("avocado.yaml");
        std::fs::write(&config_path, yaml).unwrap();
        let path = config_path.to_string_lossy().to_string();
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        let root = composed.config.project_root(&path);
        base_layer_sysroot_inputs(
            &composed.config,
            &composed.merged_value,
            &root,
            "qemux86-64",
            None,
            None,
            None,
            None,
            &LockFile::load(&root).unwrap(),
        )
        .unwrap()
    }

    fn stacks_project() -> tempfile::TempDir {
        let t = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(t.path().join("rootfs-overlay/etc")).unwrap();
        std::fs::write(t.path().join("rootfs-overlay/etc/app.conf"), "a\n").unwrap();
        std::fs::write(t.path().join("post-install.sh"), "#!/bin/sh\ntrue\n").unwrap();
        t
    }

    /// Every input the rootfs/initramfs install reads must move the Base layer's key, or two
    /// projects that differ in it share one tree (project B, differing only in an overlay
    /// file, would get project A's file).
    #[test]
    fn base_layer_key_moves_with_every_sysroot_input() {
        let t = stacks_project();
        let base = base_inputs_of(t.path(), STACKS_BASE_CONFIG);
        assert!(
            base["rootfs"].is_string() && base["initramfs"].is_string(),
            "{base}"
        );

        // File contents, not just config text.
        std::fs::write(t.path().join("rootfs-overlay/etc/app.conf"), "b\n").unwrap();
        assert_ne!(
            base_inputs_of(t.path(), STACKS_BASE_CONFIG)["rootfs"],
            base["rootfs"],
            "overlay content"
        );
        std::fs::write(t.path().join("rootfs-overlay/etc/app.conf"), "a\n").unwrap();
        std::fs::write(t.path().join("post-install.sh"), "#!/bin/sh\nexit 0\n").unwrap();
        assert_ne!(
            base_inputs_of(t.path(), STACKS_BASE_CONFIG)["rootfs"],
            base["rootfs"],
            "post_install content"
        );
        std::fs::write(t.path().join("post-install.sh"), "#!/bin/sh\ntrue\n").unwrap();
        assert_eq!(
            base_inputs_of(t.path(), STACKS_BASE_CONFIG),
            base,
            "restored"
        );

        for (what, edited) in [
            (
                "rootfs packages",
                STACKS_BASE_CONFIG.replace("rootfs:\n", "rootfs:\n  packages:\n    vim: '*'\n"),
            ),
            (
                "initramfs packages",
                STACKS_BASE_CONFIG.replace("avocado-pkg-initramfs", "avocado-pkg-initramfs-tiny"),
            ),
            (
                "permissions",
                format!("{STACKS_BASE_CONFIG}permissions:\n  app:\n    users:\n      app: {{}}\n"),
            ),
            (
                "kernel",
                format!(
                    "{STACKS_BASE_CONFIG}kernel:\n  stock:\n    package: kernel-image\n    version: '6.6.1'\n"
                ),
            ),
            (
                "sdk image",
                STACKS_BASE_CONFIG.replace("sdk:2024", "sdk:2026"),
            ),
        ] {
            let got = base_inputs_of(t.path(), &edited);
            assert_ne!(got, base, "{what} must change the Base layer key");
        }
    }

    /// The layer a config field's install changes: its key, and so every layer above, must move.
    const L0: usize = 0;
    const L1: usize = 1;
    const L2: usize = 2;

    /// How one config field relates to the stack layer keys.
    enum KeyRole {
        /// Changes what `sdk install` puts in this layer: setting the field to this YAML value
        /// must change the layer's key.
        Keyed(usize, &'static str),
        /// Like `Keyed`, on a base that first sets these other fields (on both sides).
        KeyedOver(usize, &'static [(&'static str, &'static str)], &'static str),
        /// An old name for another field: the same value under either name gives the same keys,
        /// and this layer's key differs from the base config's.
        Alias(usize, &'static str, &'static str),
        /// Not read by `sdk install` (or read without changing the installed tree): why.
        #[allow(dead_code)]
        Unread(&'static str),
        /// A section whose fields are classified one by one.
        Section,
    }

    /// One enabled feed, `extra`, of each shape a `repos.extra.*` field is checked against.
    const URL_FEED: &[(&str, &str)] = &[
        ("distro.feeds", "[extra]"),
        (
            "repos.extra",
            "{url: 'https://example.com/extra/$releasever'}",
        ),
    ];
    const RELEASE_FEED: &[(&str, &str)] = &[
        ("distro.feeds", "[extra]"),
        (
            "repos.extra",
            "{url: 'https://example.com/extra/$releasever', release: '2024', channel: stable}",
        ),
    ];
    const CREDENTIAL_FEED: &[(&str, &str)] = &[
        ("distro.feeds", "[extra]"),
        (
            "repos.extra",
            "{url: 'https://example.com/extra/$releasever', username: me, password: secret}",
        ),
    ];
    const PATH_FEED: &[(&str, &str)] = &[
        ("distro.feeds", "[extra]"),
        ("repos.extra", "{path: ./feed-a}"),
    ];
    const ORG_FEED: &[(&str, &str)] =
        &[("distro.feeds", "[extra]"), ("repos.extra", "{org: acme}")];
    const LOOPBACK_FEED: &[(&str, &str)] = &[
        ("distro.feeds", "[extra]"),
        (
            "repos.extra",
            "{url: 'http://localhost:8080/r', rewrite_loopback: false}",
        ),
    ];

    /// Every field of the config schema, top level and inside the sections `sdk install` reads.
    /// A field added to the schema fails `every_config_field_is_classified_for_stack_keys` until
    /// it is classified here, so nobody adds an install input that silently shares layers
    /// between projects that differ in it.
    const STACK_KEY_ROLES: &[(&str, KeyRole)] = &[
        (
            "cli_requirement",
            KeyRole::Unread("checked before anything runs"),
        ),
        (
            "connect",
            KeyRole::Unread("Connect provisioning, after install"),
        ),
        (
            "default_runtime",
            KeyRole::Unread("picks the runtime; the install's own inputs are keyed"),
        ),
        (
            "default_target",
            KeyRole::Unread("picks the target, which every key carries"),
        ),
        (
            "default_target_board",
            KeyRole::Unread("picks the board; its packages are keyed"),
        ),
        ("distro", KeyRole::Section),
        ("distro.channel", KeyRole::Keyed(L0, "next")),
        (
            "distro.feeds",
            // A declared repo is only a definition; enabling it must move the key.
            KeyRole::KeyedOver(
                L1,
                &[(
                    "repos.extra",
                    "{url: 'https://example.com/extra/$releasever'}",
                )],
                "[extra]",
            ),
        ),
        // An org's private feed: other packages under the same release, channel and snapshot
        // id, so never one layer with the public feed's.
        ("distro.org", KeyRole::Keyed(L0, "acme")),
        ("distro.release", KeyRole::Keyed(L0, "'2099'")),
        (
            "distro.repo",
            KeyRole::Keyed(L0, "{url: 'https://example.com/other'}"),
        ),
        (
            "distro.version",
            KeyRole::Alias(L0, "distro.release", "'2099'"),
        ),
        (
            "ext",
            KeyRole::Unread("old top-level name, rejected by the schema's newer form"),
        ),
        (
            "extensions",
            KeyRole::Keyed(L2, "{app: {sdk: {packages: {vim: '*'}}}}"),
        ),
        ("initramfs", KeyRole::Section),
        (
            "initramfs.dependencies",
            KeyRole::Alias(L1, "initramfs.packages", "{busybox: '*'}"),
        ),
        (
            "initramfs.filesystem",
            KeyRole::Unread("image build, after install"),
        ),
        (
            "initramfs.image",
            KeyRole::Unread("image build, after install"),
        ),
        ("initramfs.overlay", KeyRole::Keyed(L1, "rootfs-overlay")),
        ("initramfs.packages", KeyRole::Keyed(L1, "{busybox: '*'}")),
        (
            "initramfs.permissions",
            KeyRole::Keyed(L1, "{users: {app: {}}}"),
        ),
        (
            "initramfs.post_install",
            KeyRole::Keyed(L1, "post-install.sh"),
        ),
        (
            "initramfs.source",
            KeyRole::Unread("image build, after install"),
        ),
        ("kernel", KeyRole::Section),
        (
            "kernel.cmdline",
            KeyRole::Unread("runtime build, after install"),
        ),
        (
            "kernel.cmdline_extra",
            KeyRole::Unread("runtime build, after install"),
        ),
        (
            "kernel.compile",
            KeyRole::Unread("names an sdk.compile section, keyed there"),
        ),
        (
            "kernel.image",
            KeyRole::Unread("runtime build, after install"),
        ),
        (
            "kernel.install",
            KeyRole::Unread("runtime build, after install"),
        ),
        ("kernel.package", KeyRole::Keyed(L1, "kernel-image-other")),
        (
            "kernel.source",
            KeyRole::Unread("kernel compile, after install"),
        ),
        ("kernel.version", KeyRole::Keyed(L1, "'6.6.99'")),
        ("permissions", KeyRole::Keyed(L1, "{users: {app: {}}}")),
        ("provision", KeyRole::Unread("provisioning, after install")),
        (
            "provision_profiles",
            KeyRole::Unread("provisioning, after install"),
        ),
        // Each field of one enabled feed, `extra` (see `schema_fields`).
        ("repos", KeyRole::Section),
        (
            "repos.extra.ca",
            KeyRole::Unread("TLS trust for the fetch, not what is fetched"),
        ),
        (
            "repos.extra.channel",
            KeyRole::KeyedOver(L0, RELEASE_FEED, "beta"),
        ),
        (
            "repos.extra.gpgcheck",
            KeyRole::KeyedOver(L0, URL_FEED, "true"),
        ),
        (
            "repos.extra.gpgkey",
            KeyRole::KeyedOver(L0, URL_FEED, "'file:///k.asc'"),
        ),
        ("repos.extra.org", KeyRole::KeyedOver(L0, ORG_FEED, "other")),
        (
            "repos.extra.password",
            KeyRole::Unread("a secret; the username's identity is keyed"),
        ),
        (
            "repos.extra.path",
            KeyRole::KeyedOver(L0, PATH_FEED, "./feed-b"),
        ),
        (
            "repos.extra.release",
            KeyRole::KeyedOver(L0, RELEASE_FEED, "'2099'"),
        ),
        (
            "repos.extra.releasever",
            KeyRole::KeyedOver(L0, URL_FEED, "'2099/beta'"),
        ),
        (
            "repos.extra.rewrite_loopback",
            KeyRole::KeyedOver(L0, LOOPBACK_FEED, "true"),
        ),
        (
            "repos.extra.stages",
            KeyRole::KeyedOver(L0, URL_FEED, "[rootfs]"),
        ),
        (
            "repos.extra.targets",
            KeyRole::KeyedOver(L0, URL_FEED, "[other]"),
        ),
        (
            "repos.extra.tls_verify",
            KeyRole::KeyedOver(L0, URL_FEED, "false"),
        ),
        (
            "repos.extra.url",
            KeyRole::KeyedOver(L0, URL_FEED, "'https://example.com/other/$releasever'"),
        ),
        (
            "repos.extra.username",
            KeyRole::KeyedOver(L0, CREDENTIAL_FEED, "someone"),
        ),
        ("rootfs", KeyRole::Section),
        (
            "rootfs.dependencies",
            KeyRole::Alias(L1, "rootfs.packages", "{vim: '*'}"),
        ),
        (
            "rootfs.filesystem",
            KeyRole::Unread("image build, after install"),
        ),
        (
            "rootfs.image",
            KeyRole::Unread("image build, after install"),
        ),
        ("rootfs.overlay", KeyRole::Keyed(L1, "other-overlay")),
        ("rootfs.packages", KeyRole::Keyed(L1, "{vim: '*'}")),
        (
            "rootfs.permissions",
            KeyRole::Keyed(L1, "{users: {app: {}}}"),
        ),
        (
            "rootfs.post_install",
            KeyRole::Keyed(L1, "other-post-install.sh"),
        ),
        (
            "rootfs.source",
            KeyRole::Unread("image build, after install"),
        ),
        (
            "rubicon",
            KeyRole::Unread("Rubicon hub run profiles, not installed"),
        ),
        ("runtime", KeyRole::Unread("old top-level name")),
        (
            "runtimes",
            KeyRole::Keyed(L2, "{dev: {target: qemux86-64}}"),
        ),
        ("sdk", KeyRole::Section),
        (
            "sdk.compile",
            KeyRole::Keyed(L2, "{app: {packages: {make: '*'}}}"),
        ),
        // Read with container_args (all_container_args), so it keys the same way.
        (
            "sdk.container",
            KeyRole::Keyed(L0, "{environment: {X: '1'}}"),
        ),
        ("sdk.container_args", KeyRole::Keyed(L0, "['-e', 'X=1']")),
        (
            "sdk.dependencies",
            // ponytail: install reads only `packages` (get_sdk_dependencies_for_target), so the old
            // name installs nothing and cannot split layers. When that is fixed, make this
            // Alias("sdk.packages", ...) and the test checks it keys like `packages`.
            KeyRole::Unread("sdk install ignores the old name (reads only sdk.packages)"),
        ),
        ("sdk.disable_weak_dependencies", KeyRole::Keyed(L0, "true")),
        ("sdk.host_gid", KeyRole::Unread("schema: no effect")),
        (
            "sdk.host_uid",
            KeyRole::Unread("schema: no effect; overlays copy as root regardless"),
        ),
        (
            "sdk.image",
            KeyRole::Keyed(L0, "docker.io/avocadolinux/sdk:2099"),
        ),
        ("sdk.packages", KeyRole::Keyed(L2, "{nano: '*'}")),
        ("sdk.repo_release", KeyRole::Keyed(L0, "'2099'")),
        (
            "sdk.repo_url",
            KeyRole::Keyed(L0, "https://example.com/repo"),
        ),
        ("signing_keys", KeyRole::Unread("signing, after install")),
        (
            "source_date_epoch",
            KeyRole::Unread("image and runtime builds, after install"),
        ),
        (
            "src_dir",
            KeyRole::Unread("where sources are; their contents are keyed"),
        ),
        (
            "supported_targets",
            KeyRole::Unread("validates the target, which every key carries"),
        ),
    ];

    /// The three layer keys `sdk install` computes for a config, each on its parent, from the
    /// same input builders the install uses (`l0_layer_inputs`, `part_layer_inputs`) fed by the
    /// same config readers. Left at fixed values: what does not come from the config (the SDK
    /// image's id, which stands in as its name, lock pins, the CLI build, `--dnf-arg`) and the
    /// target-dev package names (rendered with the dnf command; their sources, the compile
    /// sections, are keyed through `compile_deps`).
    fn stack_layer_keys(dir: &std::path::Path, yaml: &str) -> anyhow::Result<[String; 3]> {
        use crate::utils::device_tree_overlay as dto;
        let config_path = dir.join("avocado.yaml");
        std::fs::write(&config_path, yaml)?;
        let path = config_path.to_string_lossy().to_string();
        let target = "qemux86-64";
        let composed = Config::load_composed(&path, Some(target))?;
        let (config, merged) = (&composed.config, &composed.merged_value);
        let root = config.project_root(&path);
        let lock = LockFile::load(&root)?;
        let lock_json = serde_json::to_value(lock.targets.get(target))?;
        // A fresh resolve per config, not `materialize_feeds`: that pins the first feed set
        // for the process, so every later config would hash the same feeds.
        let feeds = |stage| -> anyhow::Result<Option<String>> {
            crate::utils::feeds::ResolvedFeedSet::resolve(config, target, &root, None)?
                .map(|set| set.layer_key_fingerprint(stage))
                .transpose()
        };
        let (sdk_feeds, target_dev_feeds) = (feeds(FeedStage::Sdk)?, feeds(FeedStage::SdkTarget)?);
        let (repo_url, repo_release) = (config.get_sdk_repo_url(), config.get_sdk_repo_release());
        let container_args = config.merge_sdk_container_args(None);
        let no_weak_deps = config.get_sdk_disable_weak_dependencies();
        let image = config.get_sdk_image().cloned().unwrap_or_default();

        let l0 = l0_layer_inputs(&L0KeyInputs {
            releasever: None,
            target,
            host_arch: "x86_64",
            image_id: &image,
            repo_url: repo_url.as_deref(),
            repo_release: repo_release.as_deref(),
            feeds_fingerprint: sdk_feeds.as_deref(),
            lock: &lock_json,
            sdk_target_pkg: "avocado-sdk-qemux86-64",
            dnf_args: None,
            no_weak_deps,
            container_args: container_args.as_deref(),
            repo_ca: None,
        });

        let active =
            crate::utils::config::find_active_extensions(config, merged, target, &path, None)?;
        let sections = crate::utils::config::find_active_compile_sections(
            config, merged, &active, target, &path, None,
        )?;
        let sdk_deps = config.get_sdk_dependencies_for_target(&path, target)?;
        let base_sdk_deps = sdk_deps.as_ref().map(|m| {
            m.iter()
                .filter(|(k, _)| k.starts_with("avocado-sdk-"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<HashMap<_, _>>()
        });
        let ext_deps: HashMap<String, HashMap<String, Value>> = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                yaml,
                Some(&path),
                Some(target),
            )?
            .into_iter()
            .filter(|(name, _)| active.contains(name))
            .collect();
        let no_ext = HashMap::new();
        let dto_parsed = dto::with_boot_settings_for_target(config, merged, target);
        let part = |part, sdk_deps, ext_deps, sysroots, compile_deps| {
            part_layer_inputs(&PartKeyInputs {
                part,
                releasever: None,
                target,
                sdk_deps,
                ext_deps,
                feeds_fingerprint: sdk_feeds.as_deref(),
                feeds_config: &merged["feeds"],
                repo_url: repo_url.as_deref(),
                repo_release: repo_release.as_deref(),
                dnf_args: None,
                no_weak_deps,
                container_args: container_args.as_deref(),
                lock: &lock_json,
                sysroots,
                target_dev: None,
                target_dev_feeds: target_dev_feeds.as_deref(),
                compile_deps,
                provision_dto: part == Part::Project
                    && !dto::active_extensions_declaring_overlays(&dto_parsed, &active).is_empty(),
                provision_dto_compiler: part == Part::Project
                    && !dto::active_extensions_compiling_overlays(&dto_parsed, &active).is_empty(),
                no_stamps: false,
            })
        };
        let l1 = part(
            Part::Base,
            &base_sdk_deps,
            &no_ext,
            Some(base_layer_sysroot_inputs(
                config,
                merged,
                &root,
                target,
                None,
                repo_url.as_deref(),
                repo_release.as_deref(),
                None,
                &lock,
            )?),
            None,
        );
        let l2 = part(
            Part::Project,
            &sdk_deps,
            &ext_deps,
            None,
            Some(
                crate::utils::stamps::compute_compile_deps_input_hash(merged, &sections)?
                    .config_hash,
            ),
        );
        let key = |parent: &str, inputs| {
            crate::utils::stacks::key_of(&serde_json::json!({"parent": parent, "inputs": inputs}))
        };
        let k0 = key("empty", l0);
        let k1 = key(&k0, l1);
        let k2 = key(&k1, l2);
        Ok([k0, k1, k2])
    }

    /// `STACKS_BASE_CONFIG` plus what makes every field observable: a distro (release and
    /// channel together form the releasever), and an extension and a compile section the runtime
    /// uses (only active ones are installed).
    fn key_roles_config() -> String {
        let with_ext = STACKS_BASE_CONFIG.replace(
            "runtimes:",
            "extensions:\n  app:\n    sdk:\n      packages:\n        nano: '*'\nruntimes:",
        );
        [
            ("distro", "{release: '2024', channel: edge}"),
            ("sdk.compile", "{app: {packages: {gcc: '*'}}}"),
            (
                "runtimes",
                "{dev: {target: qemux86-64, kernel: {compile: app}, extensions: [app]}}",
            ),
        ]
        .iter()
        .fold(with_ext, |y, (f, v)| with_field(&y, f, v))
    }

    /// `yaml` with `path` (dotted) set to `value` (YAML), creating sections on the way.
    fn with_field(yaml: &str, path: &str, value: &str) -> String {
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        let mut node = &mut doc;
        let parts: Vec<&str> = path.split('.').collect();
        for p in &parts[..parts.len() - 1] {
            let m = node.as_mapping_mut().unwrap();
            node = m
                .entry(Value::from(*p))
                .or_insert_with(|| Value::Mapping(Default::default()));
        }
        node.as_mapping_mut().unwrap().insert(
            Value::from(*parts.last().unwrap()),
            serde_yaml::from_str(value).unwrap(),
        );
        serde_yaml::to_string(&doc).unwrap()
    }

    /// `yaml` without `path` (dotted).
    fn without_field(yaml: &str, path: &str) -> String {
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        let parts: Vec<&str> = path.split('.').collect();
        let mut node = &mut doc;
        for p in &parts[..parts.len() - 1] {
            node = node.get_mut(*p).unwrap();
        }
        node.as_mapping_mut()
            .unwrap()
            .remove(Value::from(*parts.last().unwrap()));
        serde_yaml::to_string(&doc).unwrap()
    }

    /// The schema's fields: the top level, and one level into each section classified
    /// `Section`.
    fn schema_fields() -> Vec<String> {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/avocado-config.json")).unwrap();
        let defs = schema
            .get("definitions")
            .or_else(|| schema.get("$defs"))
            .cloned()
            .unwrap_or_default();
        fn resolve(n: &serde_json::Value, defs: &serde_json::Value) -> serde_json::Value {
            let mut n = n.clone();
            while let Some(r) = n.get("$ref").and_then(|r| r.as_str()) {
                n = defs[r.rsplit('/').next().unwrap()].clone();
            }
            for k in ["anyOf", "oneOf"] {
                if let Some(alts) = n.get(k).and_then(|a| a.as_array()) {
                    if let Some(o) = alts
                        .iter()
                        .map(|a| resolve(a, defs))
                        .find(|a| a.get("properties").is_some())
                    {
                        return o;
                    }
                }
            }
            n
        }
        let mut out = Vec::new();
        for (top, node) in schema["properties"].as_object().unwrap() {
            out.push(top.clone());
            let is_section = STACK_KEY_ROLES
                .iter()
                .any(|(f, r)| f == top && matches!(r, KeyRole::Section));
            if is_section {
                let node = resolve(node, &defs);
                if let Some(props) = node["properties"].as_object() {
                    out.extend(props.keys().map(|k| format!("{top}.{k}")));
                } else if let Some(props) =
                    resolve(&node["additionalProperties"], &defs)["properties"].as_object()
                {
                    // A map of named entries (`repos`): the fields of one entry, `extra`.
                    out.extend(props.keys().map(|k| format!("{top}.extra.{k}")));
                }
            }
        }
        out.sort();
        out
    }

    /// Cross-project pollution guard: every schema field is classified, and every field
    /// classified as an install input moves the key material when it changes. A new schema field
    /// fails here until someone decides which it is.
    #[test]
    #[serial_test::serial]
    fn every_config_field_is_classified_for_stack_keys() {
        let mut classified: Vec<String> =
            STACK_KEY_ROLES.iter().map(|(f, _)| f.to_string()).collect();
        classified.sort();
        assert_eq!(
            schema_fields(),
            classified,
            "schema fields and STACK_KEY_ROLES differ: classify the new field (Keyed if \
             `sdk install` reads it, Unread with the reason if not)"
        );

        let t = stacks_project();
        std::fs::create_dir_all(t.path().join("other-overlay/etc")).unwrap();
        std::fs::write(t.path().join("other-overlay/etc/x"), "x\n").unwrap();
        std::fs::write(
            t.path().join("other-post-install.sh"),
            "#!/bin/sh\nexit 0\n",
        )
        .unwrap();
        for feed in ["feed-a", "feed-b"] {
            std::fs::create_dir_all(t.path().join(feed).join("repodata")).unwrap();
            std::fs::write(
                t.path().join(feed).join("repodata/repomd.xml"),
                format!("<repomd>{feed}</repomd>"),
            )
            .unwrap();
        }
        let base_config = key_roles_config();
        let base = stack_layer_keys(t.path(), &base_config).unwrap();
        let (mut unmoved, mut invalid) = (Vec::new(), Vec::new());
        for (field, role) in STACK_KEY_ROLES {
            let keys = |yaml: &str| {
                stack_layer_keys(t.path(), yaml).map_err(|e| format!("{field}: {e:#}"))
            };
            match role {
                KeyRole::Keyed(layer, value) => {
                    match keys(&with_field(&base_config, field, value)) {
                        Ok(k) if k[*layer] == base[*layer] => unmoved.push(*field),
                        Ok(_) => {}
                        Err(e) => invalid.push(e),
                    }
                }
                KeyRole::KeyedOver(layer, pre, value) => {
                    let over = pre
                        .iter()
                        .fold(base_config.clone(), |y, (f, v)| with_field(&y, f, v));
                    match (keys(&over), keys(&with_field(&over, field, value))) {
                        (Ok(b), Ok(k)) if b[*layer] == k[*layer] => unmoved.push(*field),
                        (Ok(_), Ok(_)) => {}
                        (Err(e), _) | (_, Err(e)) => invalid.push(e),
                    }
                }
                KeyRole::Alias(layer, new_name, value) => {
                    let new = with_field(&base_config, new_name, value);
                    let old = with_field(&without_field(&base_config, new_name), field, value);
                    match (keys(&new), keys(&old)) {
                        (Ok(n), Ok(o)) if n != o => {
                            invalid.push(format!("{field} does not key like {new_name}"))
                        }
                        (Ok(_), Ok(o)) if o[*layer] == base[*layer] => unmoved.push(*field),
                        (Ok(_), Ok(_)) => {}
                        (Err(e), _) | (_, Err(e)) => invalid.push(e),
                    }
                }
                _ => {}
            }
        }
        assert!(invalid.is_empty(), "fix these test values: {invalid:#?}");
        assert!(
            unmoved.is_empty(),
            "these install inputs do not reach the stack keys: {unmoved:?}"
        );
    }

    fn key_inputs<'a>(
        part: Part,
        lock: &'a serde_json::Value,
        sdk_deps: &'a Option<HashMap<String, serde_yaml::Value>>,
        ext_deps: &'a HashMap<String, HashMap<String, serde_yaml::Value>>,
        feeds_config: &'a serde_yaml::Value,
    ) -> PartKeyInputs<'a> {
        PartKeyInputs {
            part,
            releasever: Some("2026/edge/snapshots/1"),
            target: "qemux86-64",
            sdk_deps,
            ext_deps,
            feeds_fingerprint: None,
            feeds_config,
            repo_url: None,
            repo_release: None,
            dnf_args: None,
            no_weak_deps: false,
            container_args: None,
            lock,
            sysroots: Some(serde_json::json!({"rootfs": "r1", "initramfs": "i1"})),
            target_dev: Some(serde_json::json!({"packages": ["libfoo"]})),
            target_dev_feeds: None,
            compile_deps: Some("c1".into()),
            provision_dto: false,
            provision_dto_compiler: false,
            no_stamps: false,
        }
    }

    /// A repo CA lands in L0's CA bundle: projects with another CA, or none, get their own L0.
    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn the_repo_ca_keys_l0() {
        let ca = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca.path(), "-----BEGIN CERTIFICATE-----\nA\n").unwrap();
        std::env::remove_var("AVOCADO_REPO_CA_B64");
        std::env::set_var("AVOCADO_REPO_CA", ca.path());
        let from_file = repo_ca_identity();
        std::fs::write(ca.path(), "-----BEGIN CERTIFICATE-----\nB\n").unwrap();
        let other = repo_ca_identity();
        std::env::remove_var("AVOCADO_REPO_CA");
        let none = repo_ca_identity();
        assert!(from_file.is_some() && other.is_some());
        assert_ne!(from_file, other);
        assert_eq!(none, None);
    }

    /// `--no-stamps` leaves the sysroot install stamps out of the Base tree, so a stamped
    /// project must not hit an unstamped L1 (its runtime build would find no stamps).
    #[test]
    fn no_stamps_splits_the_base_layer_only() {
        let (lock, sdk, ext, feeds) = (a_lock(), None, HashMap::new(), serde_yaml::Value::Null);
        for (part, splits) in [(Part::Base, true), (Part::Project, false)] {
            let stamped = part_layer_inputs(&key_inputs(part, &lock, &sdk, &ext, &feeds));
            let unstamped = part_layer_inputs(&PartKeyInputs {
                no_stamps: true,
                ..key_inputs(part, &lock, &sdk, &ext, &feeds)
            });
            assert_eq!(stamped != unstamped, splits, "{part:?}");
        }
    }

    fn a_lock() -> serde_json::Value {
        serde_json::json!({
            "sdk": {"x86_64": {"avocado-sdk-toolchain": "1"}},
            "rootfs": {"r": "1"}, "initramfs": {"i": "1"},
            "kernel-versions": {"rootfs": "6.6.1"}, "kernels": {"6.6.1": {"k": "1"}},
            "target-sysroot": {"libfoo": "1.0"},
            "extensions": {"app": {"version": "0.1.0-r0.only-in-project-a"}},
        })
    }

    /// Two projects on one platform, one with an extra SDK package: once their locks hold
    /// that package's pin (in the same `sdk` section as the platform's), their Base layers
    /// must still be one. A platform package's pin does move the key; and the re-run key and
    /// the recorded lock narrow the same way.
    #[test]
    fn project_sdk_pins_do_not_move_the_base_key() {
        let (sdk, ext, feeds) = (None, HashMap::new(), serde_yaml::Value::Null);
        let base = |lock: &serde_json::Value| {
            part_layer_inputs(&key_inputs(Part::Base, lock, &sdk, &ext, &feeds))
        };
        let b = a_lock();
        let mut a = a_lock();
        a["sdk"]["x86_64"]["nativesdk-cmake"] = "3.28-r0".into();
        assert_eq!(base(&a), base(&b));
        let mut moved = a_lock();
        moved["sdk"]["x86_64"]["avocado-sdk-toolchain"] = "2".into();
        assert_ne!(base(&moved), base(&b));
        // The Project part still keys on every SDK pin.
        let proj = |lock: &serde_json::Value| {
            part_layer_inputs(&key_inputs(Part::Project, lock, &sdk, &ext, &feeds))
        };
        assert_ne!(proj(&a), proj(&b));
        // The re-run key, computed from A's saved lock, matches B's.
        let empty = serde_json::json!({});
        let first = base(&empty);
        let k = crate::utils::stacks::key_of(&serde_json::json!({"parent": "l0", "inputs": first}));
        let next = |saved: &serde_json::Value| {
            crate::utils::stacks::next_keys(&[("l0".to_string(), first.clone(), k.clone())], saved)
        };
        assert_eq!(next(&a), next(&b));
        assert_eq!(
            layer_lock(&a, Part::Base)["sdk"],
            serde_json::json!({"x86_64": {"avocado-sdk-toolchain": "1"}})
        );
    }

    /// A project without a target-sysroot: the resolver pins its kernel before the key, the
    /// saved lock drops it. Both must give the same Base key, or every warm install misses.
    #[test]
    fn the_target_sysroot_kernel_pin_does_not_move_the_base_key() {
        let mut pinned = LockFile::new();
        pinned.set_kernel_version("qemux86-64", &SysrootType::Rootfs, "6.6.1");
        let saved = pinned.clone();
        pinned.set_kernel_version("qemux86-64", &SysrootType::TargetSysroot, "6.6.1");
        let (sdk, ext, feeds) = (None, HashMap::new(), serde_yaml::Value::Null);
        let base = |lock: &LockFile| {
            let lock = key_lock(lock, "qemux86-64");
            part_layer_inputs(&key_inputs(Part::Base, &lock, &sdk, &ext, &feeds))
        };
        assert_eq!(base(&pinned), base(&saved));
        assert_eq!(base(&saved)["lock"]["kernel-versions"]["rootfs"], "6.6.1");
    }

    /// Each part's key carries the lock sections its installs pin, under the lock file's own
    /// names (`kernel-versions`, `target-sysroot`): a misspelled section reads as nothing and
    /// a kernel repin would not move the key.
    #[test]
    fn part_keys_carry_their_lock_sections_by_their_real_names() {
        let (lock, sdk, ext, feeds) = (a_lock(), None, HashMap::new(), serde_yaml::Value::Null);
        let base = part_layer_inputs(&key_inputs(Part::Base, &lock, &sdk, &ext, &feeds));
        for s in ["sdk", "rootfs", "initramfs", "kernel-versions", "kernels"] {
            assert!(!base["lock"][s].is_null(), "Base key misses {s}: {base}");
        }
        assert!(base["lock"].get("target-sysroot").is_none());
        let proj = part_layer_inputs(&key_inputs(Part::Project, &lock, &sdk, &ext, &feeds));
        assert_eq!(proj["lock"]["target-sysroot"], lock["target-sysroot"]);
        assert!(proj["lock"].get("rootfs").is_none());
        // Another project's extension pins are in no key and in no recorded section.
        for v in [&base, &proj] {
            assert!(!v.to_string().contains("only-in-project-a"), "{v}");
        }
        assert!(!lock_sections(&lock, part_lock_sections(Part::Base))
            .to_string()
            .contains("only-in-project-a"));
        assert!(!lock_sections(&lock, part_lock_sections(Part::Project))
            .to_string()
            .contains("only-in-project-a"));
    }

    /// A first install (empty lock) must alias the key its re-run computes once the lock is
    /// saved: every section the key reads is present from the start, so the alias refresh
    /// reaches it.
    #[test]
    fn a_first_install_aliases_the_key_its_rerun_computes() {
        let (sdk, ext, feeds) = (None, HashMap::new(), serde_yaml::Value::Null);
        let empty = serde_json::json!({});
        let first = part_layer_inputs(&key_inputs(Part::Base, &empty, &sdk, &ext, &feeds));
        for s in part_lock_sections(Part::Base) {
            assert!(
                first["lock"].get(*s).is_some(),
                "{s} missing on a first install"
            );
        }
        let k1 =
            crate::utils::stacks::key_of(&serde_json::json!({"parent": "l0", "inputs": first}));
        let saved = a_lock();
        let next = crate::utils::stacks::next_keys(
            &[("l0".to_string(), first.clone(), k1.clone())],
            &saved,
        );
        let rerun = part_layer_inputs(&key_inputs(Part::Base, &saved, &sdk, &ext, &feeds));
        let k2 =
            crate::utils::stacks::key_of(&serde_json::json!({"parent": "l0", "inputs": rerun}));
        assert_eq!(
            next,
            vec![(k2, k1)],
            "the re-run's key must alias the first run's layer"
        );
    }

    /// What a layer records (null for sections it was built without) fills a project's lock
    /// and the result is still a valid lock.
    #[test]
    fn a_layer_lock_fills_a_project_lock_that_stays_valid() {
        let recorded = lock_sections(&a_lock(), part_lock_sections(Part::Project));
        let mut sparse = lock_sections(&serde_json::json!({}), part_lock_sections(Part::Base));
        let mut current = serde_json::json!({});
        crate::utils::stacks::fill_missing(&mut current, &recorded);
        crate::utils::stacks::fill_missing(&mut current, &sparse);
        let t: crate::utils::lockfile::TargetLocks =
            serde_json::from_value(current).expect("a filled lock deserializes");
        assert!(t.target_sysroot.contains_key("libfoo"));
        sparse["rootfs"] = serde_json::json!({"r": "1"});
        let mut absent = serde_json::Value::Null;
        crate::utils::stacks::fill_missing(&mut absent, &sparse);
        assert_eq!(absent["rootfs"]["r"], "1");
        let _: crate::utils::lockfile::TargetLocks = serde_json::from_value(absent).unwrap();
        let mut c2 = serde_json::json!({"rootfs": {}});
        crate::utils::stacks::fill_missing(&mut c2, &sparse);
        let _: crate::utils::lockfile::TargetLocks = serde_json::from_value(c2).unwrap();
    }

    /// A project that reuses a layer gets the `providers` entries of the sysroots that layer
    /// installed, the same lock a build would have written, and those entries never move a key.
    #[test]
    fn a_layer_lock_carries_its_sysroots_providers_outside_the_key() {
        let mut saved = a_lock();
        saved["providers"] = serde_json::json!({
            "rootfs": {"kernel-module-foo": ["kernel-module-foo-6.6.1 1-r0.x86_64"]},
            "initramfs": {"kernel-module-bar": ["kernel-module-bar-6.6.1 1-r0.x86_64"]},
            "target-sysroot": {"libbar-dev": ["libbar-dev 1-r0.x86_64"]},
            "extensions/app": {"virt-app": ["app 0.1.0-r0.x86_64"]},
        });
        let names = |v: &serde_json::Value| {
            let mut k: Vec<String> = v["providers"]
                .as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            k.sort();
            k
        };
        let base = layer_lock(&saved, Part::Base);
        assert_eq!(names(&base), ["initramfs", "rootfs"]);
        assert_eq!(
            names(&layer_lock(&saved, Part::Project)),
            ["target-sysroot"]
        );
        assert!(layer_lock(&a_lock(), Part::Base).get("providers").is_none());

        let mut reused = serde_json::json!({});
        crate::utils::stacks::fill_missing(&mut reused, &base);
        let t: crate::utils::lockfile::TargetLocks =
            serde_json::from_value(reused).expect("a filled lock deserializes");
        assert_eq!(
            t.providers["rootfs"]["kernel-module-foo"],
            ["kernel-module-foo-6.6.1 1-r0.x86_64"]
        );

        let (sdk, ext, feeds) = (None, HashMap::new(), serde_yaml::Value::Null);
        for part in [Part::Base, Part::Project] {
            let key = |lock: &serde_json::Value| {
                crate::utils::stacks::key_of(&part_layer_inputs(&key_inputs(
                    part, lock, &sdk, &ext, &feeds,
                )))
            };
            assert_eq!(key(&saved), key(&a_lock()), "{part:?}");
        }
    }

    /// The key-table for the parts: each input moves its own part's key and only that one.
    #[test]
    fn part_keys_move_with_their_own_inputs_only() {
        let (lock, sdk, ext, feeds) = (a_lock(), None, HashMap::new(), serde_yaml::Value::Null);
        let key = |p: &PartKeyInputs| crate::utils::stacks::key_of(&part_layer_inputs(p));
        let base = key(&key_inputs(Part::Base, &lock, &sdk, &ext, &feeds));
        let proj = key(&key_inputs(Part::Project, &lock, &sdk, &ext, &feeds));
        let args = vec!["-e".to_string(), "FOO=1".to_string()];

        // Version pins on compile deps reach the Project key through the compile-deps hash,
        // and nothing about Project moves Base.
        let mut p = key_inputs(Part::Project, &lock, &sdk, &ext, &feeds);
        p.compile_deps = Some("c2".into());
        assert_ne!(key(&p), proj, "compile deps");
        let mut b = key_inputs(Part::Base, &lock, &sdk, &ext, &feeds);
        b.compile_deps = Some("c2".into());
        b.target_dev = Some(serde_json::json!({"packages": ["libbar"]}));
        assert_eq!(key(&b), base, "Project inputs must not move Base");

        // Sysroot inputs move Base and not Project.
        let mut b = key_inputs(Part::Base, &lock, &sdk, &ext, &feeds);
        b.sysroots = Some(serde_json::json!({"rootfs": "r2", "initramfs": "i1"}));
        assert_ne!(key(&b), base, "sysroots");
        let mut p = key_inputs(Part::Project, &lock, &sdk, &ext, &feeds);
        p.sysroots = Some(serde_json::json!({"rootfs": "r2"}));
        assert_eq!(key(&p), proj, "Base inputs must not move Project");

        // Container args can change what dnf installs: both parts.
        for part in [Part::Base, Part::Project] {
            let mut x = key_inputs(part, &lock, &sdk, &ext, &feeds);
            let before = key(&x);
            x.container_args = Some(&args);
            assert_ne!(key(&x), before, "container args, {part:?}");
        }

        // A kernel repin moves Base.
        let mut relock = a_lock();
        relock["kernel-versions"]["rootfs"] = "6.6.2".into();
        assert_ne!(
            key(&key_inputs(Part::Base, &relock, &sdk, &ext, &feeds)),
            base
        );
    }

    /// The other side: what only the Project layer reads must not move the Base key, or
    /// no two projects would ever share their base.
    #[test]
    fn base_layer_key_ignores_project_only_sections() {
        let t = stacks_project();
        let base = base_inputs_of(t.path(), STACKS_BASE_CONFIG);
        let edited = STACKS_BASE_CONFIG.replace(
            "    avocado-sdk-toolchain: '*'\n",
            "    avocado-sdk-toolchain: '*'\n    nativesdk-cmake: '*'\n",
        );
        assert_eq!(base_inputs_of(t.path(), &edited), base);
    }

    fn sdk_install(runtime: Option<&str>) -> SdkInstallCommand {
        SdkInstallCommand::new("avocado.yaml".into(), false, None, None, None)
            .with_runtime(runtime.map(String::from))
    }

    /// `install -r dev`: `dev` lists `app`, `app` depends on `base`, and only
    /// `prod` lists `base`. The SDK step still covers `base`, as the extension
    /// step installs it. Unscoped, the set is what the runtimes list.
    #[test]
    fn a_scoped_install_follows_depends_on() {
        let yaml = r#"
default_target: qemux86-64
supported_targets:
  - qemux86-64
runtimes:
  dev:
    extensions: [app]
  prod:
    extensions: [base]
extensions:
  app:
    version: "1.0.0"
    depends_on:
      - base
    packages: { a: '*' }
  base:
    version: "1.0.0"
    packages: { b: '*' }
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, yaml).unwrap();
        let config_path = path.to_str().unwrap();
        let composed = Config::load_composed(config_path, Some("qemux86-64")).unwrap();
        let scan = |runtime: Option<&str>| {
            let mut exts: Vec<String> = sdk_install(runtime)
                .sdk_extensions(&composed, "qemux86-64", config_path, false)
                .unwrap()
                .into_iter()
                .collect();
            exts.sort();
            exts
        };
        assert_eq!(scan(Some("dev")), ["app", "base"]);
        assert_eq!(scan(Some("prod")), ["base"]);
        assert_eq!(scan(None), ["app", "base"]);
    }

    /// With stacks, the SDK packages are the Project layer, and a layer is the
    /// whole tree, not a delta: keyed on `prod`'s set alone, `install -r prod`
    /// after `install -r dev` would put the view on a layer without `dev`'s
    /// extension SDK packages and compile sections. So with stacks a scoped
    /// install covers every runtime, like an unscoped one, and only a plain
    /// volume (where dnf only adds) scopes them.
    #[test]
    fn under_stacks_a_scoped_install_covers_every_runtimes_sdk_packages() {
        let yaml = r#"
default_target: qemux86-64
supported_targets:
  - qemux86-64
runtimes:
  dev:
    extensions: [tools]
  prod:
    extensions: [app]
extensions:
  tools:
    version: "1.0.0"
    sdk:
      packages: { gdb: '*' }
    packages:
      t:
        compile: tools-dev
  app:
    version: "1.0.0"
    packages: { a: '*' }
sdk:
  compile:
    tools-dev:
      packages: { libtools-dev: '*' }
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, yaml).unwrap();
        let config_path = path.to_str().unwrap();
        let composed = Config::load_composed(config_path, Some("qemux86-64")).unwrap();
        let scan = |runtime: Option<&str>, on_stacks: bool| {
            let cmd = sdk_install(runtime);
            let exts = cmd
                .sdk_extensions(&composed, "qemux86-64", config_path, on_stacks)
                .unwrap();
            let sections = find_active_compile_sections(
                &composed.config,
                &composed.merged_value,
                &exts,
                "qemux86-64",
                config_path,
                cmd.sdk_scope(on_stacks),
            )
            .unwrap();
            let mut exts: Vec<String> = exts.into_iter().collect();
            exts.sort();
            (exts, sections)
        };
        let full = scan(None, true);
        assert_eq!(
            full,
            (vec!["app".into(), "tools".into()], vec!["tools-dev".into()])
        );
        // The Project key and package set of `install -r prod` are the full install's.
        assert_eq!(scan(Some("prod"), true), full);
        assert_eq!(scan(Some("dev"), true), full);
        // A plain volume stays scoped.
        assert_eq!(scan(Some("prod"), false), (vec!["app".into()], vec![]));
    }

    /// `dev` lists `app`, and `app` depends on `lib`, which no runtime lists
    /// and which has a compile section. `prod` lists a remote that a scoped
    /// install never fetches, so its closure stays unresolved. `install -r dev` installs `lib-dev`,
    /// so the set it judges removals and reinstalls against must hold it too,
    /// or the next `install -r dev` reads its packages as removed and drops
    /// them on the wipe.
    #[test]
    fn every_compile_section_holds_the_scoped_ones() {
        let yaml = r#"
default_target: qemux86-64
supported_targets:
  - qemux86-64
runtimes:
  dev:
    extensions: [app]
  prod:
    extensions: [remote]
extensions:
  remote:
    source: { type: package, version: "1.0.0" }
  app:
    version: "1.0.0"
    depends_on:
      - lib
    packages: { a: '*' }
  lib:
    version: "1.0.0"
    packages:
      l:
        compile: lib-dev
sdk:
  compile:
    lib-dev:
      packages: { libfoo-dev: '*' }
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(&path, yaml).unwrap();
        let config_path = path.to_str().unwrap();
        let composed = Config::load_composed(config_path, Some("qemux86-64")).unwrap();
        let scoped = sdk_install(Some("dev"))
            .sdk_extensions(&composed, "qemux86-64", config_path, false)
            .unwrap();
        let scoped_sections = find_active_compile_sections(
            &composed.config,
            &composed.merged_value,
            &scoped,
            "qemux86-64",
            config_path,
            Some("dev"),
        )
        .unwrap();
        assert_eq!(scoped_sections, ["lib-dev"]);
        let every =
            SdkInstallCommand::every_compile_section(&composed.config, &composed, "qemux86-64")
                .unwrap();
        assert_eq!(every, ["lib-dev"]);
    }

    /// After an unscoped install put `dev`'s and `prod`'s compile packages in
    /// the shared target-sysroot, `install -r dev` finds nothing removed, so
    /// it neither wipes the sysroot nor drops its compile-deps stamp. Judged
    /// against `dev`'s sections alone, `prod`'s package would read as removed.
    #[test]
    fn a_scoped_install_keeps_other_runtimes_target_sysroot_packages() {
        let mut lock = LockFile::new();
        for pkg in ["dev-pkg", "prod-pkg", "avocado-sdk-target-sysroot"] {
            lock.set_locked_version("t", &SysrootType::TargetSysroot, pkg, "1.0");
        }
        let dev: HashMap<String, Value> = HashMap::from([("dev-pkg".into(), "*".into())]);
        let prod: HashMap<String, Value> = HashMap::from([("prod-pkg".into(), "*".into())]);
        let deps = HashMap::from([
            ("dev-lib".to_string(), &dev),
            ("prod-lib".to_string(), &prod),
        ]);
        let removals = |sections: &[&str]| {
            let sections: Vec<String> = sections.iter().map(|s| s.to_string()).collect();
            target_sysroot_removals(&deps, &sections, "avocado-sdk-target-sysroot", "t", &lock)
        };
        assert!(removals(&["dev-lib", "prod-lib"]).is_empty());
        assert_eq!(removals(&["dev-lib"]), ["prod-pkg"]);
    }

    /// A failed install keeps the disk section and the old kernel pin, so both
    /// clean triggers fire again on the next run: the wipe may never have run.
    /// Covers the removed compile dependency, which the kernel pin alone would
    /// not bring back.
    #[test]
    fn failed_install_keeps_both_clean_triggers() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = "jetson-agx-thor";
        let ts = SysrootType::TargetSysroot;
        let dropped = "libfoo-dev";

        let mut on_disk = LockFile::new();
        on_disk.set_locked_version(target, &ts, dropped, "1.0-r0");
        on_disk.set_kernel_version(target, &ts, "6.18.52-yocto-standard");
        on_disk.save(temp_dir.path()).unwrap();

        // The resolver re-pinned the kernel and the dependency left the
        // config: the install's lock is cleaned.
        let mut final_lock = LockFile::load(temp_dir.path()).unwrap();
        final_lock.set_kernel_version(target, &ts, "6.8.12-l4t");
        let mut target_dev_lock = final_lock.clone();
        target_dev_lock.clear_target_sysroot(target);
        let mut succeeded = final_lock.clone();

        merge_target_sysroot_lock(
            &mut final_lock,
            &target_dev_lock,
            target,
            false,
            Some("6.18.52-yocto-standard"),
        );
        final_lock.save(temp_dir.path()).unwrap();
        let saved = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(
            saved.get_locked_version(target, &ts, dropped),
            Some(&"1.0-r0".to_string()),
            "the removed dependency must still be found on the next run"
        );
        assert_eq!(
            saved.get_kernel_version(target, &ts),
            Some(&"6.18.52-yocto-standard".to_string()),
            "the kernel change must still be seen on the next run"
        );

        // A successful install takes the cleaned section and the new pin.
        merge_target_sysroot_lock(
            &mut succeeded,
            &target_dev_lock,
            target,
            true,
            Some("6.18.52-yocto-standard"),
        );
        succeeded.save(temp_dir.path()).unwrap();
        let saved = LockFile::load(temp_dir.path()).unwrap();
        assert_eq!(saved.get_locked_version(target, &ts, dropped), None);
        assert_eq!(
            saved.get_kernel_version(target, &ts),
            Some(&"6.8.12-l4t".to_string())
        );
    }

    /// With no target-sysroot to install, the pin does not move, so the change
    /// is cleaned when one is next installed. No previous pin stays none.
    #[test]
    fn no_install_leaves_the_kernel_pin() {
        let target = "jetson-agx-thor";
        let ts = SysrootType::TargetSysroot;
        for prev in [Some("6.18.52-yocto-standard"), None] {
            let mut final_lock = LockFile::new();
            final_lock.set_kernel_version(target, &ts, "6.8.12-l4t");
            let target_dev_lock = final_lock.clone();
            merge_target_sysroot_lock(&mut final_lock, &target_dev_lock, target, false, prev);
            assert_eq!(
                final_lock
                    .get_kernel_version(target, &ts)
                    .map(String::as_str),
                prev
            );
        }
    }

    /// The wipe empties the target-sysroot and drops the compile-deps stamps,
    /// which do not cover the kernel; other stamps stay.
    #[cfg(unix)]
    #[test]
    fn target_sysroot_wipe_drops_the_compile_deps_stamp() {
        let prefix = tempfile::tempdir().unwrap();
        let p = prefix.path();
        std::fs::create_dir_all(p.join("sdk/target-sysroot/usr/src/kernel")).unwrap();
        std::fs::create_dir_all(p.join(".stamps/sdk/x86_64")).unwrap();
        std::fs::write(p.join(".stamps/sdk/x86_64/compile-deps.stamp"), "{}").unwrap();
        std::fs::write(p.join(".stamps/sdk/x86_64/install.stamp"), "{}").unwrap();

        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(target_sysroot_wipe_command())
            .env("AVOCADO_PREFIX", p)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!p.join("sdk/target-sysroot").exists());
        assert!(!p.join(".stamps/sdk/x86_64/compile-deps.stamp").exists());
        assert!(p.join(".stamps/sdk/x86_64/install.stamp").exists());

        // A first install: nothing there, still succeeds.
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(target_sysroot_wipe_command())
            .env("AVOCADO_PREFIX", p)
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Write `body` to `dir/name` as an executable script.
    #[cfg(unix)]
    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Run a script `write_script` just wrote. Another test thread can fork
    /// while the script is still open for writing here; until that child execs
    /// and its close-on-exec copy goes away, exec of the script fails with
    /// ETXTBSY. Retry on exactly that.
    #[cfg(unix)]
    fn run_status(cmd: &mut std::process::Command) -> std::process::ExitStatus {
        const ETXTBSY: i32 = 26;
        for _ in 0..100 {
            match cmd.status() {
                Err(e) if e.raw_os_error() == Some(ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20))
                }
                status => return status.unwrap(),
            }
        }
        cmd.status().unwrap()
    }

    /// OE postinsts write through $D. A command prefixed with the offline
    /// environment sees every variable of the contract name the install root,
    /// so `$D/etc/shells` lands in the sysroot.
    #[cfg(unix)]
    #[test]
    fn offline_scriptlet_env_names_the_install_root() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path().display().to_string();
        let script = format!(
            "{}sh -c 'echo \"$D|$OFFLINE_ROOT|$OPKG_OFFLINE_ROOT|$IPKG_OFFLINE_ROOT|$INTERCEPT_DIR\"; mkdir -p \"$D/etc\"; echo /usr/bin/bash >> \"$D/etc/shells\"'",
            offline_scriptlet_env(&r)
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("AVOCADO_SDK_PREFIX", "/sdk")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("{r}|{r}|{r}|{r}|/sdk/ext-rpm-config-scripts/intercepts")
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("etc/shells")).unwrap(),
            "/usr/bin/bash\n"
        );
    }

    /// Every dnf invocation that runs target scriptlets outside a chroot must
    /// carry the offline environment, or those scriptlets act on the SDK
    /// container. A new call site that copies the env block without it fails
    /// here.
    #[test]
    fn every_no_chroot_install_carries_the_offline_env() {
        for (file, src) in [
            ("ext/install.rs", include_str!("../ext/install.rs")),
            ("ext/dnf.rs", include_str!("../ext/dnf.rs")),
            ("rootfs/install.rs", include_str!("../rootfs/install.rs")),
        ] {
            let no_chroot = src.matches("RPM_NO_CHROOT_FOR_SCRIPTS=1 \\").count();
            let offline = src.matches("{offline_env}").count();
            let checked = src.matches("{contract_check}").count();
            assert!(no_chroot > 0, "{file}: no no-chroot install found");
            assert_eq!(
                no_chroot, offline,
                "{file}: a no-chroot install lacks the offline env"
            );
            assert_eq!(
                no_chroot, checked,
                "{file}: a no-chroot install skips the scriptlet contract check"
            );
        }
    }

    /// A nativesdk postinst registers an alternative with absolute SDK paths.
    /// The link lands in the SDK, the registry lands in the SDK (not in the
    /// container's /usr/lib/opkg), and the throwaway root is removed. The stub
    /// keeps the parts of opkg's update-alternatives that use
    /// $OPKG_OFFLINE_ROOT.
    #[cfg(unix)]
    #[test]
    fn sdk_host_update_alternatives_keeps_the_registry_in_the_sdk() {
        let dir = tempfile::tempdir().unwrap();
        let sdk = dir.path().join("opt/_avocado/qemuarm64/sdk/aarch64");
        let tmp = dir.path().join("tmp");
        std::fs::create_dir_all(sdk.join("usr/bin")).unwrap();
        std::fs::create_dir_all(sdk.join("bin")).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(sdk.join("bin/uname.coreutils"), "").unwrap();
        write_script(
            &sdk.join("usr/bin"),
            "update-alternatives",
            r#"#!/bin/sh
set -e
ad="$OPKG_OFFLINE_ROOT/usr/lib/opkg/alternatives"
[ "$1" = --install ] || exit 2
mkdir -p "$ad"
echo "$2" > "$ad/$3"
echo "$4 $5" >> "$ad/$3"
ln -snf "$4" "$OPKG_OFFLINE_ROOT$2"
"#,
        );
        let bin = tempfile::tempdir().unwrap();
        let wrapper = write_script(
            bin.path(),
            "update-alternatives",
            SDK_HOST_UPDATE_ALTERNATIVES,
        );
        let link = sdk.join("bin/uname");
        let target = sdk.join("bin/uname.coreutils");
        let status = run_status(
            std::process::Command::new(&wrapper)
                .arg("--install")
                .arg(&link)
                .arg("uname")
                .arg(&target)
                .arg("100")
                .env("AVOCADO_SDK_PREFIX", &sdk)
                .env("TMPDIR", &tmp),
        );
        assert!(status.success());
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
        assert_eq!(
            std::fs::read_to_string(sdk.join("usr/lib/opkg/alternatives/uname")).unwrap(),
            format!("{}\n{} 100\n", link.display(), target.display())
        );
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "the throwaway root must be removed"
        );
    }

    /// The SDK packages install runs nativesdk scriptlets with the SDK host
    /// wrapper first on PATH and without `$D`: the packages install in place,
    /// so an install root would double their paths.
    #[cfg(unix)]
    #[test]
    fn sdk_packages_install_runs_scriptlets_with_the_sdk_host_env() {
        let sdk = tempfile::tempdir().unwrap();
        let host_bin = sdk.path().join("sdk-host-scripts/bin");
        std::fs::create_dir_all(&host_bin).unwrap();
        write_script(&host_bin, "update-alternatives", "#!/bin/sh\n");
        let dnf = write_script(
            sdk.path(),
            "dnf",
            "#!/bin/sh\necho \"$(command -v update-alternatives)|$D|$OPKG_OFFLINE_ROOT\"\n",
        );
        let command = sdk_packages_install_command("", "-y", &["nativesdk-coreutils".to_string()]);
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&command)
            .env("AVOCADO_SDK_PREFIX", sdk.path())
            .env("DNF_SDK_HOST", &dnf)
            .env_remove("D")
            .env_remove("OPKG_OFFLINE_ROOT")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("{}||", host_bin.join("update-alternatives").display())
        );
    }

    /// The kernel postinst's offline call runs depmod against the root and
    /// kernel version, not the trailing package name, and only for sysroots.
    #[cfg(unix)]
    #[test]
    fn depmodwrapper_runs_depmod_on_the_sysroot_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("usr/lib/modules/6.12.0")).unwrap();
        let log = dir.path().join("depmod.log");
        let stub = write_script(
            dir.path(),
            "depmod",
            &format!("#!/bin/sh\necho \"$*\" >> {}\n", log.display()),
        );
        let wrapper = write_script(dir.path(), "depmodwrapper", DEPMODWRAPPER);
        let run = |sysroot_scripts: bool| {
            let mut cmd = std::process::Command::new(&wrapper);
            cmd.args(["-a", "-b"])
                .arg(&root)
                .args(["6.12.0", "kernel"])
                .env("AVOCADO_DEPMOD", &stub);
            if sysroot_scripts {
                cmd.env("AVOCADO_SYSROOT_SCRIPTS", "1");
            } else {
                cmd.env_remove("AVOCADO_SYSROOT_SCRIPTS");
            }
            assert!(run_status(&mut cmd).success());
        };
        run(false);
        assert!(!log.exists(), "extensions must not run depmod");
        run(true);
        assert_eq!(
            std::fs::read_to_string(&log).unwrap().trim(),
            format!("-a -b {} 6.12.0", root.display())
        );
    }

    /// Installs refuse to run scriptlets against wrappers an older CLI wrote
    /// (no contract file, or a different one), and run against current ones.
    #[cfg(unix)]
    #[test]
    fn scriptlet_contract_check_refuses_old_wrappers() {
        let prefix = tempfile::tempdir().unwrap();
        let dir = prefix.path().join("ext-rpm-config-scripts");
        std::fs::create_dir_all(&dir).unwrap();
        let run = || {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{}echo ran", scriptlet_contract_check()))
                .env("AVOCADO_SDK_PREFIX", prefix.path())
                .output()
                .unwrap()
        };
        let missing = run();
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("avocado sdk install"));
        std::fs::write(dir.join("contract"), "offline-root-0\n").unwrap();
        assert!(!run().status.success(), "an older contract must be refused");
        std::fs::write(
            dir.join("contract"),
            format!("{}\n", crate::utils::stamps::SCRIPTLET_CONTRACT),
        )
        .unwrap();
        let current = run();
        assert!(current.status.success());
        assert_eq!(String::from_utf8_lossy(&current.stdout).trim(), "ran");
    }

    #[cfg(unix)]
    #[test]
    fn postinst_intercepts_succeed_without_action() {
        let dir = tempfile::tempdir().unwrap();
        let intercept = write_script(dir.path(), "postinst_intercept", POSTINST_INTERCEPT);
        let status = run_status(std::process::Command::new(&intercept).args([
            "update_font_cache",
            "fontconfig-utils",
            "mlprefix=",
        ]));
        assert!(status.success());
    }

    /// OE's systemd postinst runs `systemctl --root=$D enable <unit>`. For a
    /// rootfs install that enables the unit; for an extension it must not,
    /// because the runtime's enable_services decides what runs.
    #[cfg(unix)]
    #[test]
    fn systemctl_enables_for_sysroots_but_never_for_extensions() {
        let bin = tempfile::tempdir().unwrap();
        let systemctl = write_script(bin.path(), "systemctl", SYSTEMCTL_WRAPPER);
        let enable = |sysroot_scripts: bool| {
            let root = tempfile::tempdir().unwrap();
            let units = root.path().join("usr/lib/systemd/system");
            std::fs::create_dir_all(&units).unwrap();
            std::fs::write(
                units.join("demo.service"),
                "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
            )
            .unwrap();
            let mut cmd = std::process::Command::new(&systemctl);
            cmd.arg(format!("--root={}", root.path().display()))
                .args(["enable", "demo.service"])
                .env("AVOCADO_EXT_INSTALLROOT", root.path());
            if sysroot_scripts {
                cmd.env("AVOCADO_SYSROOT_SCRIPTS", "1");
            } else {
                cmd.env_remove("AVOCADO_SYSROOT_SCRIPTS");
            }
            assert!(run_status(&mut cmd).success());
            root.path()
                .join("etc/systemd/system/multi-user.target.wants/demo.service")
                .symlink_metadata()
                .is_ok()
        };
        assert!(enable(true), "rootfs install must enable the unit");
        assert!(!enable(false), "extension install must not enable the unit");
    }

    /// Run the offline systemctl, once per entry of `runs`, against one sysroot
    /// holding `units` (name, body) and `presets` (file name, body); returns
    /// the sysroot's etc/systemd/system tree as sorted "dir/link -> target".
    #[cfg(unix)]
    fn offline_systemctl(
        units: &[(&str, &str)],
        presets: &[(&str, &str)],
        runs: &[&[&str]],
    ) -> Vec<String> {
        let bin = tempfile::tempdir().unwrap();
        let systemctl = write_script(bin.path(), "systemctl", SYSTEMCTL_WRAPPER);
        let root = tempfile::tempdir().unwrap();
        let unit_dir = root.path().join("usr/lib/systemd/system");
        let preset_dir = root.path().join("usr/lib/systemd/system-preset");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::create_dir_all(&preset_dir).unwrap();
        for (name, body) in units {
            std::fs::write(unit_dir.join(name), body).unwrap();
        }
        for (name, body) in presets {
            std::fs::write(preset_dir.join(name), body).unwrap();
        }
        for args in runs {
            let mut cmd = std::process::Command::new(&systemctl);
            cmd.arg(format!("--root={}", root.path().display()))
                .args(*args)
                .env("AVOCADO_SYSROOT_SCRIPTS", "1")
                .env_remove("AVOCADO_EXT_INSTALLROOT");
            assert!(run_status(&mut cmd).success());
        }
        let etc = root.path().join("etc/systemd/system");
        let mut links = Vec::new();
        for dir in std::fs::read_dir(&etc).into_iter().flatten().flatten() {
            for link in std::fs::read_dir(dir.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let target = std::fs::read_link(link.path()).unwrap();
                links.push(format!(
                    "{}/{} -> {}",
                    dir.file_name().to_string_lossy(),
                    link.file_name().to_string_lossy(),
                    target.display()
                ));
            }
        }
        links.sort();
        links
    }

    const GETTY: &str = "[Service]\nExecStart=/sbin/agetty %I\n[Install]\nWantedBy=getty.target\nDefaultInstance=tty1\n";

    /// A bare template is never linked itself: systemd runs a wants link named
    /// getty@.service as getty@getty, which has no tty, so every image with
    /// OE's "enable getty@.service" preset booted degraded with no console
    /// login. It enables the preset's instances, else DefaultInstance.
    #[cfg(unix)]
    #[test]
    fn offline_systemctl_enables_template_instances_never_the_template() {
        let via_default = offline_systemctl(
            &[("getty@.service", GETTY)],
            &[("90-systemd.preset", "enable getty@.service\n")],
            &[&["--preset-mode=enable-only", "preset-all"]],
        );
        assert_eq!(
            via_default,
            ["getty.target.wants/getty@tty1.service -> /usr/lib/systemd/system/getty@.service"]
        );

        // An earlier rule's instance list wins over the bare rule after it.
        let via_preset = offline_systemctl(
            &[("getty@.service", GETTY)],
            &[
                ("89-console.preset", "enable getty@.service tty2 tty3\n"),
                ("90-systemd.preset", "enable getty@.service\n"),
            ],
            &[&["preset-all"]],
        );
        assert_eq!(
            via_preset,
            [
                "getty.target.wants/getty@tty2.service -> /usr/lib/systemd/system/getty@.service",
                "getty.target.wants/getty@tty3.service -> /usr/lib/systemd/system/getty@.service",
            ]
        );

        // No instance anywhere: nothing to enable, as systemctl does.
        let none = offline_systemctl(
            &[(
                "x@.service",
                "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
            )],
            &[("90-x.preset", "enable x@.service\n")],
            &[&["preset-all"]],
        );
        assert!(none.is_empty(), "{none:?}");

        // An explicit instance is backed by its template's unit file.
        let instance = offline_systemctl(
            &[(
                "serial-getty@.service",
                "[Service]\nExecStart=/sbin/agetty %I\n[Install]\nWantedBy=getty.target\n",
            )],
            &[],
            &[&["enable", "serial-getty@ttyS0.service"]],
        );
        assert_eq!(
            instance,
            ["getty.target.wants/serial-getty@ttyS0.service -> /usr/lib/systemd/system/serial-getty@.service"]
        );
    }

    /// Disabling a template takes its instances with it; the serial-console
    /// preset relies on this to keep VT gettys off boards without a VT.
    #[cfg(unix)]
    #[test]
    fn offline_systemctl_disabling_a_template_removes_its_instances() {
        let presets = [
            ("89-serial.preset", "disable getty@.service\n"),
            ("90-systemd.preset", "enable getty@.service\n"),
        ];
        let enabled = offline_systemctl(
            &[("getty@.service", GETTY)],
            &presets,
            &[&["enable", "getty@tty1.service", "getty@tty2.service"]],
        );
        assert_eq!(enabled.len(), 2, "instances must enable first: {enabled:?}");
        let links = offline_systemctl(
            &[("getty@.service", GETTY)],
            &presets,
            &[
                &["enable", "getty@tty1.service", "getty@tty2.service"],
                &["preset-all"],
            ],
        );
        assert!(links.is_empty(), "{links:?}");
    }

    /// Instance names follow systemctl: an instance's own unit file wins over
    /// its template, a dotted instance is not the bare template, and an
    /// explicit instance matches a preset rule that lists it.
    #[cfg(unix)]
    #[test]
    fn offline_systemctl_instance_names_follow_systemctl() {
        let own_file = offline_systemctl(
            &[(
                "demo@tty1.service",
                "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
            )],
            &[],
            &[&["enable", "demo@tty1.service"]],
        );
        assert_eq!(
            own_file,
            ["multi-user.target.wants/demo@tty1.service -> /usr/lib/systemd/system/demo@tty1.service"]
        );

        let worker = "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n";
        let dotted = offline_systemctl(
            &[("worker@.service", worker)],
            &[],
            &[
                &["enable", "worker@.blue.service", "worker@red.service"],
                &["disable", "worker@.blue.service"],
            ],
        );
        assert_eq!(
            dotted,
            ["multi-user.target.wants/worker@red.service -> /usr/lib/systemd/system/worker@.service"]
        );

        let listed = offline_systemctl(
            &[("getty@.service", GETTY)],
            &[(
                "90-x.preset",
                "enable getty@.service tty2 tty3\ndisable *\n",
            )],
            &[&["preset", "getty@tty2.service", "getty@tty4.service"]],
        );
        assert_eq!(
            listed,
            ["getty.target.wants/getty@tty2.service -> /usr/lib/systemd/system/getty@.service"]
        );
    }

    /// A feed rebuilt in place advances avocado-sdk-target, which arrives
    /// transitively and so is never named on the install line. Without the
    /// distro-sync the SDK keeps the old stone manifest and build hook.
    #[test]
    fn fresh_resolve_adds_a_distro_sync_and_pins_do_not() {
        let fresh = sdk_dnf_sync_step(true);
        assert!(
            fresh.contains("distro-sync"),
            "cleared pins must sync the SDK sysroot: {fresh}"
        );
        assert!(
            fresh.contains("--refresh"),
            "dnf keeps its own expiry bookkeeping; a feed rebuilt under the same \
             URL stays invisible without --refresh: {fresh}"
        );
        assert!(
            fresh.contains("$DNF_SDK_COMBINED_REPO_CONF"),
            "avocado-sdk-target lives in the per-target SDK repo, which only \
             target-repoconf carries: {fresh}"
        );
        assert_eq!(
            sdk_dnf_sync_step(false),
            "",
            "with pins present the lock is authoritative and nothing is synced"
        );
    }

    #[test]
    fn test_build_package_list_with_lock() {
        let cmd = SdkInstallCommand::new("test.yaml".to_string(), false, None, None, None);
        let lock_file = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        let mut deps = HashMap::new();
        deps.insert("package1".to_string(), Value::String("*".to_string()));
        deps.insert("package2".to_string(), Value::String("1.0.0".to_string()));
        deps.insert(
            "package3".to_string(),
            serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
        );

        let packages = cmd.build_package_list_with_lock(&deps, &lock_file, target, &sdk_x86);

        assert_eq!(packages.len(), 3);
        assert!(packages.contains(&"package1".to_string()));
        assert!(packages.contains(&"package2-1.0.0".to_string()));
        assert!(packages.contains(&"package3".to_string()));
    }

    #[test]
    fn test_build_package_list_with_lock_uses_locked_version() {
        let cmd = SdkInstallCommand::new("test.yaml".to_string(), false, None, None, None);
        let mut lock_file = LockFile::new();
        let target = "qemux86-64";
        let sdk_x86 = SysrootType::Sdk("x86_64".to_string());

        // Add a locked version for package1
        lock_file.update_sysroot_versions(
            target,
            &sdk_x86,
            [("package1".to_string(), "2.0.0-r0.x86_64".to_string())]
                .into_iter()
                .collect(),
        );

        let mut deps = HashMap::new();
        deps.insert("package1".to_string(), Value::String("*".to_string()));
        deps.insert("package2".to_string(), Value::String("1.0.0".to_string()));

        let packages = cmd.build_package_list_with_lock(&deps, &lock_file, target, &sdk_x86);

        assert_eq!(packages.len(), 2);
        // package1 should use locked version instead of "*"
        assert!(packages.contains(&"package1-2.0.0-r0.x86_64".to_string()));
        // package2 has no lock entry, uses config version
        assert!(packages.contains(&"package2-1.0.0".to_string()));
    }

    #[test]
    fn test_new() {
        let cmd = SdkInstallCommand::new(
            "config.toml".to_string(),
            true,
            Some("test-target".to_string()),
            None,
            None,
        );

        assert_eq!(cmd.config_path, "config.toml");
        assert!(cmd.verbose);
        assert_eq!(cmd.target, Some("test-target".to_string()));
    }
}
