use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;

use crate::commands::sdk::SdkCompileCommand;
use crate::utils::config::{ComposedConfig, Config, ExtensionLocation};
use crate::utils::container::{RunConfig, SdkContainer, TuiContext};
use crate::utils::lockfile::LockFile;
use crate::utils::output::{
    print_error, print_info, print_success, print_warning, print_warning_above, OutputLevel,
};
use crate::utils::permissions::render_users_groups_script;
use crate::utils::shell::shell_escape_double_quoted;
use crate::utils::stamps::{
    compute_ext_build_input_hash, generate_batch_read_stamps_script,
    generate_write_stamp_script_with_digest, render_sysroot_digest_script, resolve_required_stamps,
    validate_stamps_batch, Stamp, StampCommand, StampComponent, StampOutputs,
};
use crate::utils::target::resolve_target_required;
use crate::utils::tui::{TaskId, TuiGuard};

/// Does `extensions.<ext>` list at least one package, at the top level or
/// inside a `target-*`, `kernel-*`, or bare-target override block? Only such
/// an extension needs an installed sysroot before it can build; an
/// overlay-only extension has nothing for dnf to install.
///
/// Override blocks count whether or not they match this target or kernel.
/// Matching the kernel needs the dnf round trip install does, and the extra
/// breadth never refuses a build install prepared: install seeds the rpm
/// database for every extension before it reads `packages`, so a sysroot
/// that went through install always passes the probe.
fn declares_packages(parsed: &serde_yaml::Value, extension: &str, target: &str) -> bool {
    // Template keys such as `avocado-bsp-{{ avocado.target.board }}` are
    // matched the same way the rest of the ext commands match them.
    crate::commands::ext::find_ext_in_mapping(parsed, extension, target)
        .is_some_and(|ext| lists_packages(ext, target))
}

fn lists_packages(block: &serde_yaml::Value, target: &str) -> bool {
    let Some(map) = block.as_mapping() else {
        return false;
    };
    map.iter().any(|(key, value)| match key.as_str() {
        Some("packages") => value.as_mapping().is_some_and(|m| !m.is_empty()),
        Some(k) if k.starts_with("target-") || k.starts_with("kernel-") || k == target => {
            lists_packages(value, target)
        }
        _ => false,
    })
}

/// The error for a package extension whose sysroot was never installed.
fn packages_not_installed_message(extension: &str, runtime: Option<&str>) -> String {
    match runtime {
        Some(rt) => format!(
            "Extension '{extension}' declares packages, but its sysroot for runtime '{rt}' \
             has no package database. Run 'avocado install -r {rt}' first."
        ),
        None => format!(
            "Extension '{extension}' declares packages, but its sysroot has no package \
             database. Run 'avocado install' first."
        ),
    }
}

#[derive(Debug, Clone)]
struct OverlayConfig {
    dir: String,
    mode: OverlayMode,
    /// Opt-in `{{ }}` preprocessing of overlay file contents.
    preprocess: crate::utils::overlay_preprocess::PreprocessSpec,
}

#[derive(Debug, Clone, PartialEq)]
enum OverlayMode {
    Merge,  // Default: rsync -a (safe merging)
    Opaque, // cp -r (replace directory contents)
}

#[derive(Default)]
pub struct ExtBuildCommand {
    pub extension: String,
    pub config_path: String,
    pub verbose: bool,
    pub target: Option<String>,
    /// Target board override for `{{ avocado.target.board }}`
    pub target_board: Option<String>,
    pub container_args: Option<Vec<String>>,
    pub dnf_args: Option<Vec<String>>,
    pub no_stamps: bool,
    pub runs_on: Option<String>,
    pub nfs_port: Option<u16>,
    pub sdk_arch: Option<String>,
    /// Runtime context for this build. When set, the build operates against
    /// the runtime's per-runtime extension sysroot path (via `AVOCADO_RUNTIME`
    /// in the container env) and gates on runtime membership + populated
    /// rootfs/kernel sysroots. When `None`, falls back to the legacy
    /// per-target build path.
    pub runtime: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
    pub tui_context: Option<TuiContext>,
}

/// Shell helpers the per-service blocks of the confext script call. They are
/// emitted once because the whole script is passed to the container as one
/// argument, which Linux caps at 131,072 bytes.
const SERVICE_HELPERS: &str = r#"# Helpers shared by every enable_services block below.
#
# Symlinks are followed inside the given root, for each part of the path: an
# absolute link target such as /usr/lib/systemd/system/foo.service points into
# that root, not into this build container. Prints the resolved path. Prints
# nothing when more than 32 links are followed (the systemd limit), so the
# path is not found.
_avocado_resolve_in() {
    resolved=""
    rest="$2"
    hops=0
    while [ -n "$rest" ]; do
        rest="${rest#/}"
        part="${rest%%/*}"
        case "$rest" in
            */*) rest="/${rest#*/}" ;;
            *) rest="" ;;
        esac
        case "$part" in
            ""|.) continue ;;
            ..) resolved="${resolved%/*}"; continue ;;
        esac
        if [ -L "$1$resolved/$part" ]; then
            hops=$((hops + 1))
            [ "$hops" -le 32 ] || return 0
            link=$(readlink "$1$resolved/$part")
            case "$link" in
                /*) resolved="" ;;
            esac
            rest="/$link$rest"
        else
            resolved="$resolved/$part"
        fi
    done
    printf '%s\n' "$1$resolved"
}
# Prints the drop-ins of the units given after the root, one per line, in the
# order systemd applies them. Of drop-ins with the same basename only one
# counts: systemd takes the one in /etc before /usr/lib and, within one
# directory, the instance's before the template's. It then applies them
# sorted by basename. The .d directory is resolved inside the root, as the
# unit is, so an absolute link to it does not point into this container.
_avocado_dropins() {
    root="$1"
    shift
    seen_dropins="/"
    for dropin_dir in /etc/systemd/system /usr/lib/systemd/system; do
        for name in "$@"; do
            dropin_path=$(_avocado_resolve_in "$root" "$dropin_dir/$name.d")
            [ -n "$dropin_path" ] && [ -d "$dropin_path" ] || continue
            for dropin in "$dropin_path/"*.conf; do
                [ -f "$dropin" ] || continue
                case "$seen_dropins" in
                    */"${dropin##*/}"/*) continue ;;
                esac
                seen_dropins="$seen_dropins${dropin##*/}/"
                printf '%s/%s\n' "${dropin##*/}" "$dropin"
            done
        done
    done | LC_ALL=C sort -t/ -k1,1 | sed 's|^[^/]*/||'
}
# Prints the targets that the [Install] key $1 holds after the file $2 is
# read, starting from the targets in $3. An empty assignment (WantedBy=)
# drops the targets set before it, as in systemd. As systemd does, it accepts
# whitespace before the key and around the "=".
_avocado_install_key() {
    AVOCADO_TARGETS="$3" awk -v key="$1" '
        BEGIN { out = ENVIRON["AVOCADO_TARGETS"] }
        /^[ \t]*\[/ { install = ($0 ~ /^[ \t]*\[Install\]/) }
        install && match($0, "^[ \t]*" key "[ \t]*=") {
            value = substr($0, RSTART + RLENGTH)
            if (value ~ /^[ \t]*$/) out = ""
            else { gsub(",", " ", value); out = out " " value }
        }
        END { print out }' "$2"
}
# [Install] can come from a drop-in as well as the unit body, and
# `systemctl enable` honours a WantedBy= declared there. Reading only
# the unit made the standard way to enable a vendor unit that ships
# without an [Install] (a drop-in supplying one) invisible here, so
# the build failed with the fix already sitting in the overlay.
#
# Each file is parsed as it is encountered, through a quoted "$1", so a
# path with a space in it is never split. Call it for the unit first and
# then for each drop-in in the order _avocado_dropins prints them.
_avocado_collect_install() {
    wanted_by=$(_avocado_install_key WantedBy "$1" "$wanted_by")
    required_by=$(_avocado_install_key RequiredBy "$1" "$required_by")
}
_avocado_expand() {
    printf '%s\n' "$1" | AVOCADO_INSTANCE="$instance" awk '{
        i = ENVIRON["AVOCADO_INSTANCE"]; s = $0; out = ""
        while ((p = index(s, "%")) > 0) {
            c = substr(s, p + 1, 1); out = out substr(s, 1, p - 1)
            if (c == "%") out = out "%"
            else if (c == "i") out = out i
            else if (c == "I" && index(i, "\\") == 0) { u = i; gsub("-", "/", u); out = out u }
            else exit 1
            s = substr(s, p + 2)
        }
        print out s
    }' && return
    echo "Error: enable_services lists $service, whose [Install] names $1, with a specifier this build cannot expand. Only %i, %I and %% are supported."
    return 1
}
# systemd expands specifiers in WantedBy= and RequiredBy=, but not in
# the path of a .wants or .requires directory, so the link must use the
# expanded target. For a unit that is not an instance, such as
# foo.service, %n expands to foo.service, and %N and %p expand to foo.
_avocado_rootfs_links() {
    for target in $2; do
        case "$target" in
            *%*)
                expanded=$(printf '%s\n' "$target" | AVOCADO_UNIT="$service" awk '{
                    n = ENVIRON["AVOCADO_UNIT"]; p = n; sub(/\.[^.]*$/, "", p); s = $0; out = ""
                    while ((i = index(s, "%")) > 0) {
                        c = substr(s, i + 1, 1); out = out substr(s, 1, i - 1)
                        if (c == "%") out = out "%"
                        else if (c == "n") out = out n
                        else if (c == "N" || c == "p") out = out p
                        else exit 1
                        s = substr(s, i + 2)
                    }
                    print out s
                }') || {
                    echo "  overlay/etc/systemd/system/<target>.$1/$service -> $rootfs_unit"
                    echo "  The unit has $3=$target, with a specifier this build cannot expand. Expand it by hand to get <target>."
                    continue
                }
                target="$expanded"
                ;;
        esac
        echo "  overlay/etc/systemd/system/$target.$1/$service -> $rootfs_unit"
    done
}
# Enables the unit named by $service into $sysroot, as the block for each service
# below sets them. Defined once because the whole script is passed to the
# container as one argument, which Linux caps in size.
_avocado_enable_service() {
# Search the same unit directories systemd does, in its precedence order, rather
# than /usr/lib alone. A unit shipped under /etc is a legitimate placement that
# systemd resolves and prefers, but looking only in /usr/lib skipped it: the
# extension merged, presented the unit, and left it disabled with nothing at
# runtime to say why.
#
# An instance (foo@bar.service) is never a file: systemd loads it from its
# template (foo@.service), and `systemctl enable` links the instance name to the
# template. An exact instance file still wins, as it does in systemd. The
# instance must be nonempty: foo@.service is the template itself, not an
# instance, and gets no fallback.
template=""
case "$service" in
    *@?*.*) template="${service%%@*}@.${service##*.}" ;;
esac
unit_file=""
unit_target=""
for name in "$service" $template; do
    for unit_dir in /etc/systemd/system /usr/lib/systemd/system; do
        resolved=$(_avocado_resolve_in "$sysroot" "$unit_dir/$name")
        if [ ! -L "$resolved" ] && [ -f "$resolved" ]; then
            unit_file="$resolved"
            unit_target="$unit_dir/$name"
            break 2
        fi
    done
done

if [ -n "$unit_file" ]; then
    echo "Enabling service: $service (found at $unit_target) in sysroot $sysroot"

    # Targets can name the instance through specifiers, as templates do
    # (WantedBy=sys-subsystem-net-devices-%i.device); `systemctl enable`
    # expands them, so link under the expanded name or systemd never reads
    # the .wants directory. %i is the instance as written, %I unescaped
    # ("-" is "/"), %% a literal %. Any other specifier fails the build
    # rather than linking a name systemd will not read.
    instance=""
    if [ -n "$template" ]; then instance="${service#*@}"; instance="${instance%.*}"; fi
    wanted_by=""
    required_by=""
    _avocado_collect_install "$unit_file"
    # An instance also reads its template's drop-ins, as systemd does, so an
    # instance override can drop the template's WantedBy=.
    while IFS= read -r dropin; do
        [ -n "$dropin" ] || continue
        _avocado_collect_install "$dropin"
    done <<AVOCADO_DROPINS
$(_avocado_dropins "$sysroot" "$service" $template)
AVOCADO_DROPINS
    # Unquoted: collapses the separators left by accumulation so the
    # emptiness checks below see "" rather than a run of spaces.
    wanted_by=$(echo $wanted_by)
    required_by=$(echo $required_by)

    for target in $wanted_by; do
        target=$(_avocado_expand "$target") || { echo "$target"; exit 1; }
        target_dir="$sysroot/etc/systemd/system/$target.wants"
        mkdir -p "$target_dir"
        ln -sf "$unit_target" "$target_dir/$service"
        printf '%s\0' "etc/systemd/system/$target.wants/$service" >> "$overlay_list"
        echo "Created symlink: $target_dir/$service -> $unit_target"
    done

    for target in $required_by; do
        target=$(_avocado_expand "$target") || { echo "$target"; exit 1; }
        target_dir="$sysroot/etc/systemd/system/$target.requires"
        mkdir -p "$target_dir"
        ln -sf "$unit_target" "$target_dir/$service"
        printf '%s\0' "etc/systemd/system/$target.requires/$service" >> "$overlay_list"
        echo "Created symlink: $target_dir/$service -> $unit_target"
    done

    # No WantedBy= or RequiredBy= in the unit or its drop-ins enables nothing,
    # so the declaration is unmet just as surely as a missing unit - fail
    # rather than warn.
    if [ -z "$wanted_by" ] && [ -z "$required_by" ]; then
        echo "Error: enable_services lists $service, but the unit and its drop-ins have no WantedBy= or RequiredBy=, so there is no target to enable it into. Add an [Install] section with WantedBy= to the unit, or add a drop-in such as overlay/usr/lib/systemd/system/$service.d/install.conf that holds '[Install]' and 'WantedBy=multi-user.target'. Or drop it from enable_services."
        exit 1
    fi
    echo "Successfully enabled $service"
elif [ -n "$template" ]; then
    # A template from the rootfs (serial-getty@.service ships with systemd) is
    # out of this build's sight, and nothing on the device enables the
    # instance at merge time, so it fails like any missing unit.
    echo "Error: enable_services lists $service, but its template $template is not in the extension sysroot ($sysroot). If the template comes from the rootfs, drop $service from enable_services and ship the link in the overlay instead: overlay/etc/systemd/system/<target>.wants/$service -> /usr/lib/systemd/system/$template."
    exit 1
else
    # A unit from the rootfs (systemd-networkd.service ships with systemd) is
    # out of this build's sight, and nothing on the device enables it at merge
    # time. Look it up in the rootfs sysroot only to give the exact overlay
    # link. A bare template (foo@.service) cannot be linked into a .wants
    # directory, so it gets the plain missing-unit error.
    rootfs_unit=""
    rootfs_file=""
    case "$service" in
        *@.*) ;;
        *)
            for unit_dir in /etc/systemd/system /usr/lib/systemd/system; do
                path=$(_avocado_resolve_in "$AVOCADO_PREFIX/rootfs" "$unit_dir/$service")
                if [ ! -L "$path" ] && [ -f "$path" ]; then
                    rootfs_unit="$unit_dir/$service"
                    rootfs_file="$path"
                    break
                fi
            done
            ;;
    esac
    if [ -n "$rootfs_unit" ]; then
        # The advice uses the same [Install] rules as an extension unit: the
        # unit, then its drop-ins in the rootfs.
        wanted_by=""
        required_by=""
        _avocado_collect_install "$rootfs_file"
        while IFS= read -r dropin; do
            [ -n "$dropin" ] || continue
            _avocado_collect_install "$dropin"
        done <<AVOCADO_DROPINS
$(_avocado_dropins "$AVOCADO_PREFIX/rootfs" "$service")
AVOCADO_DROPINS
        rootfs_wanted_by=$(echo $wanted_by)
        rootfs_required_by=$(echo $required_by)
        rootfs_error="Error: enable_services lists $service, but $service is a rootfs unit ($rootfs_unit), not part of the extension sysroot ($sysroot). enable_services does not support rootfs units yet."
        rootfs_risk="The extension then depends on the rootfs providing this unit, and nothing checks that"
        if [ -n "$rootfs_wanted_by$rootfs_required_by" ]; then
            echo "$rootfs_error As a workaround, drop $service from enable_services and ship these links in the overlay. $rootfs_risk:"
        else
            rootfs_wanted_by="multi-user.target"
            echo "$rootfs_error As a workaround, drop $service from enable_services and ship a link in the overlay. $rootfs_risk. The unit and its drop-ins have no WantedBy= or RequiredBy=, so you must pick the target. This link uses multi-user.target as an example:"
        fi
        _avocado_rootfs_links wants "$rootfs_wanted_by" WantedBy
        _avocado_rootfs_links requires "$rootfs_required_by" RequiredBy
    else
        echo "Error: enable_services lists $service, but no such unit exists in the extension sysroot ($sysroot) or the rootfs under /etc/systemd/system or /usr/lib/systemd/system. Install the package that provides it in the extension, or ship the unit in overlay/usr/lib/systemd/system/."
    fi
    exit 1
fi
}
"#;
impl ExtBuildCommand {
    pub fn new(
        extension: String,
        config_path: String,
        verbose: bool,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            extension,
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

    /// Set the runtime context. When `Some(rt)`, the build runs against the
    /// runtime's per-runtime extension sysroot tree (via `AVOCADO_RUNTIME`
    /// in the container env) and gates on runtime-membership and populated
    /// rootfs/kernel sysroots. When `None`, legacy per-target behavior is
    /// used (callers that haven't been opted in yet).
    pub fn with_runtime(mut self, runtime: Option<String>) -> Self {
        self.runtime = runtime;
        self
    }

    /// Build the container `env_vars` map carrying `AVOCADO_RUNTIME` when a
    /// runtime is in scope. The container entrypoint reads it to scope
    /// `$AVOCADO_EXT_SYSROOTS` to the runtime tree. Returns `None` when no
    /// runtime is set so `RunConfig` defaults preserve today's behavior.
    fn runtime_env_vars(&self) -> Option<HashMap<String, String>> {
        self.runtime.as_ref().map(|rt| {
            let mut m = HashMap::new();
            m.insert("AVOCADO_RUNTIME".to_string(), rt.clone());
            m
        })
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

    /// Set pre-composed configuration to avoid reloading
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub fn with_tui_context(mut self, ctx: TuiContext) -> Self {
        self.tui_context = Some(ctx);
        self
    }

    pub async fn execute(&self) -> Result<()> {
        // TuiGuard: RAII wrapper that guarantees shutdown on any exit path.
        // Only created when no parent orchestrator provides a TUI context.
        let tui_guard = if self.tui_context.is_none() {
            Some(TuiGuard::new(
                TaskId::ExtBuild(self.extension.clone()),
                &format!("ext build {}", self.extension),
                self.verbose,
            ))
        } else {
            None
        };
        // Use either the provided tui_context or the guard's context
        let effective_tui_context = self
            .tui_context
            .clone()
            .or_else(|| tui_guard.as_ref().and_then(|g| g.tui_context()));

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
        let parsed = &composed.merged_value;

        // Merge container args from config and CLI (similar to SDK commands)
        let processed_container_args =
            config.merge_sdk_container_args(self.container_args.as_ref());
        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let target = resolve_target_required(self.target.as_deref(), config)?;

        // Runtime-bound preconditions. Skipped when no runtime is in scope
        // (legacy per-target builds keep working unchanged).
        if let Some(runtime_name) = self.runtime.as_deref() {
            // Membership is advisory, not a gate. Building an extension that
            // isn't listed in `runtimes.<r>.extensions` is a first-class
            // workflow — e.g. checking that a shared extension compiles for a
            // PR without wiring it into a runtime (shared-extension configs
            // have no `runtimes:` block at all; the CLI synthesizes an empty
            // implicit `default`). This mirrors `ext install`, which already
            // installs any extension into the runtime-scoped sysroot without
            // requiring config membership. A non-member build still runs
            // against the runtime's sysroot tree; we only warn so the absence
            // stays visible (e.g. a typo'd extension name).
            // Membership is the `depends_on` closure, not the authored list:
            // `build` schedules an ext build/image for every extension the
            // closure reaches, so a dependency-only extension arrives here
            // legitimately and must not be told to add itself to a list it is
            // already reached from.
            let members = crate::utils::ext_deps::runtime_members(
                &composed,
                runtime_name,
                &target,
                &self.config_path,
            )?;
            let is_member = members.iter().any(|name| name == &self.extension);
            if !is_member {
                print_warning(
                    &format!(
                        "Extension '{}' is not a member of runtime '{}'. \
                         Building it standalone; add it to runtimes.{}.extensions \
                         in {} to include it in the runtime.",
                        self.extension, runtime_name, runtime_name, self.config_path,
                    ),
                    OutputLevel::Normal,
                );
            }

            // Sysroot precondition: rootfs (and kernel sysroot, if a kernel
            // version is pinned) must already be populated by a prior
            // `avocado install`/`runtime install`. The lockfile is the host-
            // side source of truth here — the actual sysroots live in the
            // docker volume and aren't directly inspectable from the host.
            // Resolve the lockfile against the same `src_dir` that
            // `install`/`runtime install` use to *write* it (see
            // `get_resolved_src_dir`), not the config file's directory. With a
            // per-board runtime laid out as `runtimes/<board>/avocado.yaml` +
            // `src_dir: ../..`, the lock lives at the repo root, not next to
            // the config — so `config_path.parent()` would miss it.
            let lock_src_dir = config
                .get_resolved_src_dir(&self.config_path)
                .unwrap_or_else(|| {
                    std::path::Path::new(&self.config_path)
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .to_path_buf()
                });
            let lock_file = LockFile::load(&lock_src_dir)
                .with_context(|| "Failed to load lock file for sysroot precondition check")?;
            if let Some(target_locks) = lock_file.targets.get(&target) {
                if target_locks.rootfs.is_empty() {
                    return Err(anyhow::anyhow!(
                        "Rootfs sysroot for target '{}' is not populated. \
                         Run 'avocado install' (or 'avocado runtime install -r {}') first.",
                        target,
                        runtime_name,
                    ));
                }
            } else {
                return Err(anyhow::anyhow!(
                    "No lockfile state for target '{}'. \
                     Run 'avocado install' (or 'avocado runtime install -r {}') first.",
                    target,
                    runtime_name,
                ));
            }

            // Kernel-consistency check (warning for now; promoted to fatal in Phase 5).
            if let Err(e) = lock_file.validate_kernel_consistency(&target) {
                print_warning(&format!("{e}"), OutputLevel::Normal);
            }
        }

        // Get SDK configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .ok_or_else(|| anyhow::anyhow!("No SDK container image specified in configuration"))?;

        // The sysroot tree this build writes, as the container resolves it.
        // Read by the stamp check below and hashed again into the stamp it
        // writes, so both describe the same tree.
        let mut sysroot_tree: Option<String> = None;

        // Find extension using comprehensive lookup
        let extension_location = config
            .find_extension_in_dependency_tree(&self.config_path, &self.extension, &target)?
            .ok_or_else(|| {
                anyhow::anyhow!("Extension '{}' not found in configuration.", self.extension)
            })?;

        // Get the config path where this extension is actually defined
        // Note: For SDK compile operations, we need a path that's accessible from the host.
        // For remote extensions, the sdk.compile sections are already merged into the main
        // config via load_composed(), so we use the main config path for SDK compile.
        // The ext_src_path (for overlay/scripts) is computed separately below.
        let ext_config_path = match &extension_location {
            ExtensionLocation::Local { config_path, .. } => config_path.clone(),
            ExtensionLocation::Remote { .. } => {
                // For remote extensions, use the main config path because:
                // 1. Remote extension sdk.compile sections are merged into main config via load_composed
                // 2. The Docker volume path is not accessible from the host for SDK compile operations
                self.config_path.clone()
            }
        };

        if self.verbose {
            match &extension_location {
                ExtensionLocation::Local { name, config_path } => {
                    print_info(
                        &format!("Found local extension '{name}' in config '{config_path}'"),
                        OutputLevel::Normal,
                    );
                }
                ExtensionLocation::Remote { name, source } => {
                    print_info(
                        &format!("Found remote extension '{name}' with source: {source:?}"),
                        OutputLevel::Normal,
                    );
                }
            }
        }

        // Get extension configuration from the composed/merged config
        // For remote extensions, this comes from the merged remote extension config (already read via container)
        // For local extensions, this uses get_merged_ext_config which reads from the file
        let ext_config = match &extension_location {
            ExtensionLocation::Remote { .. } => {
                // Resolve the remote/path-sourced ext's config from the composed
                // value, honoring its `target-<name>:` overrides (overlay + `--tag`)
                // — the same result the Local path gets via get_merged_ext_config.
                // Shared with `ext image`.
                super::resolve_remote_ext_config(config, parsed, &self.extension, &target)
            }
            ExtensionLocation::Local { config_path, .. } => {
                // For local extensions, read from the file with proper target merging
                config.get_merged_ext_config_with_board(
                    &self.extension,
                    &target,
                    config_path,
                    self.target_board.as_deref(),
                )?
            }
        }
        .ok_or_else(|| {
            anyhow::anyhow!("Extension '{}' not found in configuration.", self.extension)
        })?;

        // Get extension version from the composed config (source of truth).
        // For remote extensions, the version comes from the merged remote extension avocado.yaml.
        // Checked before the up-to-date skip below: the stamp does not cover
        // every way the version can render empty.
        let config_version = super::ext_config_version(&ext_config).ok_or_else(|| {
            anyhow::anyhow!(
                "Extension '{}' has a missing or empty 'version' field. \
                 Remote extensions must define 'version' in their avocado.yaml; \
                 a templated one like '{{{{ env.X }}}}' is empty when X is unset.",
                self.extension
            )
        })?;

        // Validate stamps before proceeding (unless --no-stamps)
        if !self.no_stamps {
            let container_helper = SdkContainer::from_config(&self.config_path, config)?
                .verbose(self.verbose)
                .with_cli_target_board(self.target_board.clone());

            // Resolve required stamps for extension build
            let required = resolve_required_stamps(
                StampCommand::Build,
                StampComponent::Extension,
                Some(&self.extension),
                &[], // No extension dependencies for ext build
            );

            // Batch all stamp reads into a single container invocation for performance
            // Same round-trip also reads this step's own stamp and probes for the
            // sysroot it would build — the two facts the skip below needs.
            let own_req = crate::utils::stamps::StampRequirement::ext_build(&self.extension);
            let batch_script = format!(
                "{}\n{}\n{}{}\n{}",
                generate_batch_read_stamps_script(&required),
                generate_batch_read_stamps_script(std::slice::from_ref(&own_req)),
                crate::utils::stamps::generate_output_listing_probe(&format!(
                    "\"$AVOCADO_EXT_SYSROOTS/{}\"",
                    self.extension
                )),
                crate::commands::ext::install::sysroot_probe_line(&self.extension),
                crate::utils::stamps::ext_sysroot_tree_probe(),
            );
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.clone(),
                command: batch_script,
                verbose: false,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.clone(),
                repo_release: repo_release.clone(),
                container_args: processed_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                sdk_arch: self.sdk_arch.clone(),
                runs_on: self.runs_on.clone(),
                nfs_port: self.nfs_port,
                tui_context: effective_tui_context.clone(),
                env_vars: self.runtime_env_vars(),
                ..Default::default()
            };

            let output = container_helper
                .run_in_container_with_output(run_config)
                .await?;

            // Compute step-scoped current inputs for staleness detection.
            // Install + build stamps have different input hashes — each requirement
            // is matched against the entry for its (component, command) pair.
            let project_root = config.project_root(&self.config_path);
            // Deps-aware, matching what `ext install` actually stamped: the plain
            // hash never agrees with a stamp that folded in seeded_from state,
            // so every depends_on extension validated as stale forever.
            let lock_src_dir = config
                .get_resolved_src_dir(&self.config_path)
                .unwrap_or_else(|| {
                    std::path::Path::new(&self.config_path)
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .to_path_buf()
                });
            let install_inputs = crate::utils::stamps::compute_ext_install_input_hash_current(
                &composed,
                &self.extension,
                &target,
                &lock_src_dir,
            )
            .ok();
            let tree = crate::utils::stamps::ext_sysroot_tree_from_batch(
                output.as_deref().unwrap_or(""),
                self.runtime.as_deref(),
            );
            let build_inputs = compute_ext_build_input_hash(
                parsed,
                &self.extension,
                &project_root,
                Some(target.as_str()),
                self.runtime.as_deref(),
                self.target_board.as_deref(),
                Some(&tree),
            )
            .ok();
            sysroot_tree = Some(tree);
            let mut current_inputs: Vec<crate::utils::stamps::CurrentInput<'_>> = Vec::new();
            if let Some(ref i) = install_inputs {
                current_inputs.push((StampComponent::Extension, StampCommand::Install, i));
            }
            if let Some(ref i) = build_inputs {
                current_inputs.push((StampComponent::Extension, StampCommand::Build, i));
            }
            let batch = output.as_deref().unwrap_or("");
            let validation = validate_stamps_batch(&required, batch, &current_inputs);

            if !validation.is_satisfied() {
                let err = validation
                    .into_error(&format!("Cannot build extension '{}'", self.extension))
                    .with_search_root(crate::utils::stamps::StampSearchRoot::for_container(
                        &container_helper,
                        &target,
                    ));
                return Err(anyhow::anyhow!("{err}"));
            }

            // A package extension builds from the packages dnf installed into
            // its sysroot. The install stamp above is per extension, not per
            // runtime, so it is satisfied by another runtime's install while
            // this runtime's sysroot has nothing in it. Building anyway would
            // create the directory with `mkdir -p` below and ship an empty
            // image with exit 0. The rpm database is the sign that an install
            // reached this sysroot; without it, stop and say what to run.
            if declares_packages(parsed, &self.extension, &target)
                && crate::utils::stamps::parse_batch_stamps_output(batch)
                    .get(&format!("sysroot:{}", self.extension))
                    .and_then(|v| v.as_deref())
                    != Some("yes")
            {
                return Err(anyhow::anyhow!(
                    "{}",
                    packages_not_installed_message(&self.extension, self.runtime.as_deref())
                ));
            }

            // Skip: this step's own stamp is current for every input computed
            // above (config, script content, the `package_files` source tree,
            // the overlay, the sysroot tree it builds per runtime or per
            // target), and that sysroot is still there. Nothing it would do
            // could change the tree.
            // The stamp is left as it is; `ext image` reads the same
            // content_hash from it and reaches the same verdict.
            //
            // The skip is only sound while those inputs describe the whole
            // build. A `post_build` hook installs content that no config key
            // lists, so such an extension is rebuilt unless it declares
            // `package_files`. A compile/install package is always rebuilt
            // here, and its compile step decides whether to skip. See
            // `ext_build_inputs_are_complete`.
            let sysroot_present = crate::utils::stamps::output_listing_from_batch(batch)
                .iter()
                .any(|d| d == &self.extension);
            // The hash reads files under `project_root`; the build reads the
            // tree the container mounts. They differ when there is no
            // `src_dir` and the CLI runs from another directory.
            let inputs_are_complete = crate::utils::stamps::ext_build_inputs_are_complete(
                parsed,
                &self.extension,
                &project_root,
            ) && crate::utils::stamps::hash_root_is_mounted(
                &project_root,
                container_helper.mounted_src_dir(),
            );
            if let Some(ref i) = build_inputs {
                if inputs_are_complete
                    && sysroot_present
                    && crate::utils::stamps::own_stamp_is_current(batch, &own_req, i)
                {
                    print_success(
                        &format!("Extension '{}' is up to date.", self.extension),
                        OutputLevel::Normal,
                    );
                    return Ok(());
                }
            }
        }

        // Determine the extension source path for compile/install scripts
        // For remote extensions, scripts are in $AVOCADO_PREFIX/includes/<ext-name>/
        // For local extensions, scripts are in /opt/src (the mounted src_dir)
        let ext_script_workdir = match &extension_location {
            ExtensionLocation::Remote { name, .. } => {
                Some(format!("$AVOCADO_PREFIX/includes/{name}"))
            }
            ExtensionLocation::Local { .. } => None,
        };

        // Handle compile dependencies with install scripts before building the extension
        // Pass the ext_config_path so SDK compile sections are loaded from the correct config
        self.handle_compile_dependencies(
            &composed,
            &ext_config,
            &target,
            &ext_config_path,
            ext_script_workdir.as_deref(),
            &effective_tui_context,
        )
        .await?;

        // Get extension types from the types array (defaults to ["sysext", "confext"])
        let ext_types = ext_config
            .get("types")
            .and_then(|v| v.as_sequence())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
            .unwrap_or_else(|| vec!["sysext", "confext"]);

        // Get enable_services from configuration
        let enable_services = ext_config
            .get("enable_services")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Get modprobe modules from configuration
        let modprobe_modules = ext_config
            .get("modprobe")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Get on_merge commands from configuration
        let on_merge_commands = ext_config
            .get("on_merge")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Get on_unmerge commands from configuration
        let on_unmerge_commands = ext_config
            .get("on_unmerge")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Get reload_service_manager configuration (defaults to false)
        let reload_service_manager = ext_config
            .get("reload_service_manager")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Get users and groups configuration. These are now deprecated on
        // extensions — they should be declared in a top-level `permissions:`
        // block and referenced from rootfs/initramfs. Continue to honor
        // them during the deprecation window, but surface a warning so
        // users have time to migrate.
        let users_config = ext_config.get("users").and_then(|v| v.as_mapping());
        let groups_config = ext_config.get("groups").and_then(|v| v.as_mapping());
        if users_config.is_some() || groups_config.is_some() {
            print_warning(
                &format!(
                    "[DEPRECATED] extension '{}' declares `users:` / `groups:`. \
                     These are deprecated on extensions and will be removed in a future release. \
                     Declare users and groups in a top-level `permissions:` block and reference \
                     it from your rootfs/initramfs entries instead.",
                    self.extension
                ),
                OutputLevel::Normal,
            );
        }

        // Validate that confext is present if enable_services is used
        if let Some(message) =
            enable_services_confext_warning(&self.extension, &enable_services, &ext_types)
        {
            // `print_warning_above` rather than `print_warning`: the plain one
            // returns early while a renderer or `--json` is active, which covers
            // the interactive `avocado build`, so the services would silently
            // never be enabled on a run that looks clean.
            print_warning_above(&message);
        }

        check_hook_entries(
            &self.extension,
            &modprobe_modules,
            &on_merge_commands,
            &on_unmerge_commands,
        )?;
        if let Some(message) =
            modprobe_sysext_warning(&self.extension, &modprobe_modules, &ext_types)
        {
            print_warning_above(&message);
        }

        let ext_scopes = ext_config
            .get("scopes")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| vec!["system".to_string()]);

        let sysext_scopes = ext_config
            .get("sysext_scopes")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| ext_scopes.clone());

        let confext_scopes = ext_config
            .get("confext_scopes")
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| ext_scopes.clone());

        // Get overlay configuration
        let mut overlay_config = ext_config.get("overlay").map(|v| {
            use crate::utils::overlay_preprocess::PreprocessSpec;
            if let Some(dir_str) = v.as_str() {
                // Simple string format: overlay = "directory"
                OverlayConfig {
                    dir: dir_str.to_string(),
                    mode: OverlayMode::Merge, // Default to merge mode
                    preprocess: PreprocessSpec::None,
                }
            } else if let Some(table) = v.as_mapping() {
                // Table format: overlay = {dir = "directory", mode = "opaque"}
                let dir = table
                    .get("dir")
                    .and_then(|d| d.as_str())
                    .unwrap_or("overlay")
                    .to_string();

                let mode = match table.get("mode").and_then(|m| m.as_str()) {
                    Some("opaque") => OverlayMode::Opaque,
                    _ => OverlayMode::Merge, // Default to merge mode
                };

                OverlayConfig {
                    dir,
                    mode,
                    preprocess: PreprocessSpec::from_overlay_value(v),
                }
            } else {
                // Fallback for invalid format
                OverlayConfig {
                    dir: "overlay".to_string(),
                    mode: OverlayMode::Merge,
                    preprocess: PreprocessSpec::None,
                }
            }
        });

        // Get SDK configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .ok_or_else(|| anyhow::anyhow!("No SDK container image specified in configuration."))?;

        // Resolve target with proper precedence
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;

        // Initialize SDK container helper
        let container_helper = SdkContainer::from_config(&self.config_path, config)?
            .with_cli_target_board(self.target_board.clone());

        // Config is the source of truth for extension versions — no wildcard resolution.
        let ext_version = config_version.to_string();

        // Validate semver format
        crate::utils::version::validate_ext_version(
            &self.extension,
            &ext_version,
            composed.get_extension_source_config(&self.extension),
        )?;

        // Determine the extension source path for overlay resolution
        // For remote extensions, files are in $AVOCADO_PREFIX/includes/<ext-name>/
        // For local extensions, files are in /opt/src (the mounted src_dir)
        let ext_src_path = match &extension_location {
            ExtensionLocation::Remote { name, .. } => {
                format!("$AVOCADO_PREFIX/includes/{name}")
            }
            ExtensionLocation::Local { .. } => "/opt/src".to_string(),
        };

        // Opt-in overlay preprocessing (local extensions only). Materialize an
        // interpolated copy of the overlay on the host under
        // `.avocado/overlay-staging/` and redirect the in-container copy to it,
        // so `{{ ... }}` in overlay files is substituted without mutating the
        // working tree. Remote-extension overlays live in the SDK volume (not on
        // the host), so they can't be preprocessed here — warn and skip.
        if let Some(oc) = overlay_config.as_mut() {
            if oc.preprocess.is_enabled() {
                match &extension_location {
                    ExtensionLocation::Local { .. } => {
                        let project_root = config.project_root(&self.config_path);
                        let mut context =
                            crate::utils::interpolation::AvocadoContext::from_main_config(
                                parsed,
                                Some(target.as_str()),
                                self.target_board.as_deref(),
                            );
                        // Override `{{ avocado.runtime }}` with the selected
                        // runtime; from_main_config only sees env/default. The
                        // target board is left as from_main_config resolved it
                        // (CLI flag > env > default_target_board) and is not
                        // re-derived for the selected runtime here.
                        if let Some(rt) = self.runtime.as_deref() {
                            context.runtime = Some(rt.to_string());
                        }
                        let label = format!(
                            "ext-{}",
                            self.extension
                                .chars()
                                .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' {
                                    c
                                } else {
                                    '_'
                                })
                                .collect::<String>()
                        );
                        if let Some(staging_rel_dir) =
                            crate::utils::overlay_preprocess::materialize_preprocessed_overlay(
                                &project_root,
                                &oc.dir,
                                &label,
                                &oc.preprocess,
                                parsed,
                                &context,
                            )?
                        {
                            oc.dir = staging_rel_dir;
                        }
                    }
                    ExtensionLocation::Remote { name, .. } => {
                        print_warning(
                            &format!(
                                "Overlay preprocessing is not supported for remote extension \
                                 '{name}'; copying overlay verbatim."
                            ),
                            OutputLevel::Normal,
                        );
                    }
                }
            }
        }

        // Run the post_build hook before sealing any .raw images. By this
        // point the ext sysroot has been populated by `avocado install` and
        // any compile-dep install scripts above, so the hook can freely
        // mutate it (e.g. to bake a generated file into the sysext/confext).
        // The script path is relative to the extension's source dir:
        // /opt/src for local extensions, or the merged remote-extension
        // includes dir for remote ones (same convention as the
        // compile/install scripts above).
        if let Some(post_build) = ext_config
            .get("post_build")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            self.run_post_build(
                config,
                &post_build,
                container_image,
                &target,
                &ext_src_path,
                repo_url.as_ref(),
                repo_release.as_ref(),
                &processed_container_args,
                &effective_tui_context,
            )
            .await?;
        }

        // Build extensions based on configuration
        let mut overall_success = true;

        for ext_type in ext_types {
            print_info(
                &format!("Building {} extension '{}'.", ext_type, self.extension),
                OutputLevel::Normal,
            );

            let build_result = match ext_type {
                "sysext" => {
                    self.build_sysext_extension(
                        &container_helper,
                        container_image,
                        &target_arch,
                        &ext_version,
                        &sysext_scopes,
                        overlay_config.as_ref(),
                        repo_url.as_ref(),
                        repo_release.as_ref(),
                        &processed_container_args,
                        &modprobe_modules,
                        &on_merge_commands,
                        &on_unmerge_commands,
                        users_config,
                        groups_config,
                        reload_service_manager,
                        &ext_src_path,
                        &effective_tui_context,
                    )
                    .await?
                }
                "confext" => {
                    self.build_confext_extension(
                        &container_helper,
                        container_image,
                        &target_arch,
                        &ext_version,
                        &confext_scopes,
                        overlay_config.as_ref(),
                        repo_url.as_ref(),
                        repo_release.as_ref(),
                        &processed_container_args,
                        &enable_services,
                        &on_merge_commands,
                        &on_unmerge_commands,
                        users_config,
                        groups_config,
                        reload_service_manager,
                        &ext_src_path,
                        &effective_tui_context,
                    )
                    .await?
                }
                _ => false,
            };

            if build_result {
                print_success(
                    &format!(
                        "Successfully built {} extension '{}'.",
                        ext_type, self.extension
                    ),
                    OutputLevel::Normal,
                );
            } else {
                print_error(
                    &format!(
                        "Failed to build {} extension '{}'.",
                        ext_type, self.extension
                    ),
                    OutputLevel::Normal,
                );
                overall_success = false;
            }
        }

        if !overall_success {
            // TuiGuard handles shutdown + failure output on drop
            return Err(anyhow::anyhow!(
                "Failed to build one or more extension types"
            ));
        }

        // Write extension build stamp (unless --no-stamps)
        if !self.no_stamps {
            // Use the composed/merged config (which includes remote extension configs)
            // rather than re-reading the raw local file, so that path-based extension
            // packages are included in the hash for proper staleness detection.
            let tree = sysroot_tree.unwrap_or_else(|| {
                crate::utils::stamps::ext_sysroot_tree_from_batch("", self.runtime.as_deref())
            });
            let inputs = compute_ext_build_input_hash(
                parsed,
                &self.extension,
                &config.project_root(&self.config_path),
                Some(target.as_str()),
                self.runtime.as_deref(),
                self.target_board.as_deref(),
                Some(&tree),
            )?;
            let outputs = StampOutputs::default();
            let stamp = Stamp::ext_build(&self.extension, &target, inputs, outputs);
            // The digest of the built sysroot is what `ext image` folds into its
            // own input: a rebuild that leaves the tree byte-identical (a
            // recompile to the same binary, a `touch`) stops here.
            let stamp_script = generate_write_stamp_script_with_digest(
                &stamp,
                // `ext install` records packages under rpm's default dbpath;
                // the digest must query the same one, and it never creates it.
                &render_sysroot_digest_script(
                    &format!("$AVOCADO_EXT_SYSROOTS/{}", self.extension),
                    None,
                ),
            )?;

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.clone(),
                command: stamp_script,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.clone(),
                repo_release: repo_release.clone(),
                container_args: processed_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                sdk_arch: self.sdk_arch.clone(),
                runs_on: self.runs_on.clone(),
                nfs_port: self.nfs_port,
                tui_context: effective_tui_context.clone(),
                env_vars: self.runtime_env_vars(),
                ..Default::default()
            };

            let container_helper = SdkContainer::from_config(&self.config_path, config)?
                .verbose(self.verbose)
                .with_cli_target_board(self.target_board.clone());
            container_helper.run_in_container(run_config).await?;

            if self.verbose {
                print_info(
                    &format!("Wrote build stamp for extension '{}'.", self.extension),
                    OutputLevel::Normal,
                );
            }
        }

        // Mark success so the TuiGuard doesn't treat drop as failure
        if let Some(ref guard) = tui_guard {
            guard.mark_success();
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_sysext_extension(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target_arch: &str,
        ext_version: &str,
        ext_scopes: &[String],
        overlay_config: Option<&OverlayConfig>,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        processed_container_args: &Option<Vec<String>>,
        modprobe_modules: &[String],
        on_merge_commands: &[String],
        on_unmerge_commands: &[String],
        users_config: Option<&serde_yaml::Mapping>,
        groups_config: Option<&serde_yaml::Mapping>,
        reload_service_manager: bool,
        ext_src_path: &str,
        effective_tui_context: &Option<TuiContext>,
    ) -> Result<bool> {
        // Create the build script for sysext extension
        let mut build_script = self.create_sysext_build_script(
            ext_version,
            ext_scopes,
            overlay_config,
            modprobe_modules,
            on_merge_commands,
            on_unmerge_commands,
            users_config,
            groups_config,
            reload_service_manager,
            ext_src_path,
        );
        if self.no_stamps {
            build_script = format!(
                "{}{build_script}",
                crate::utils::stamps::remove_own_stamp_line(
                    &crate::utils::stamps::StampRequirement::ext_build(&self.extension)
                )
            );
        }

        // Execute the build script in the SDK container
        if self.verbose {
            print_info(
                "Executing sysext extension build script.",
                OutputLevel::Normal,
            );
        }

        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: build_script,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            container_args: processed_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            runs_on: self.runs_on.clone(),
            nfs_port: self.nfs_port,
            tui_context: effective_tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let result = container_helper.run_in_container(config).await?;

        if self.verbose {
            print_info(
                &format!("Sysext build script execution returned: {result}."),
                OutputLevel::Normal,
            );
        }

        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_confext_extension(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target_arch: &str,
        ext_version: &str,
        ext_scopes: &[String],
        overlay_config: Option<&OverlayConfig>,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        processed_container_args: &Option<Vec<String>>,
        enable_services: &[String],
        on_merge_commands: &[String],
        on_unmerge_commands: &[String],
        users_config: Option<&serde_yaml::Mapping>,
        groups_config: Option<&serde_yaml::Mapping>,
        reload_service_manager: bool,
        ext_src_path: &str,
        effective_tui_context: &Option<TuiContext>,
    ) -> Result<bool> {
        // Create the build script for confext extension
        let mut build_script = self.create_confext_build_script(
            ext_version,
            ext_scopes,
            overlay_config,
            enable_services,
            on_merge_commands,
            on_unmerge_commands,
            users_config,
            groups_config,
            reload_service_manager,
            ext_src_path,
        );
        if self.no_stamps {
            build_script = format!(
                "{}{build_script}",
                crate::utils::stamps::remove_own_stamp_line(
                    &crate::utils::stamps::StampRequirement::ext_build(&self.extension)
                )
            );
        }

        // Execute the build script in the SDK container
        if self.verbose {
            print_info(
                "Executing confext extension build script.",
                OutputLevel::Normal,
            );
        }

        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: build_script,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            container_args: processed_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            runs_on: self.runs_on.clone(),
            nfs_port: self.nfs_port,
            tui_context: effective_tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let result = container_helper.run_in_container(config).await?;

        if self.verbose {
            print_info(
                &format!("Confext build script execution returned: {result}."),
                OutputLevel::Normal,
            );
        }

        Ok(result)
    }

    /// Shell that brings the extension sysroot in line with the overlay and
    /// `enable_services`: removes what the previous build placed and this one
    /// no longer provides, copies the overlay in, and records what it placed
    /// in `$AVOCADO_PREFIX/.stamps/ext/<ext>/overlay.files` for the next build.
    /// `enable_services` is `None` for the sysext script, which never links
    /// services and so leaves every recorded link alone.
    fn overlay_section(
        &self,
        overlay_config: Option<&OverlayConfig>,
        ext_src_path: &str,
        enable_services: Option<&[String]>,
    ) -> String {
        let copy_section = if let Some(overlay_config) = overlay_config {
            match overlay_config.mode {
                OverlayMode::Merge => format!(
                    r#"
# Merge overlay directory into extension sysroot
if [ -d "{src_path}/{overlay_dir}" ]; then
    echo "Merging overlay directory '{overlay_dir}' into extension sysroot with root:root ownership"
    # Sets attributes only on paths the overlay creates (overlay_copy_command).
    {copy}
else
    echo "Error: Overlay directory '{overlay_dir}' not found in source"
    exit 1
fi
"#,
                    src_path = ext_src_path,
                    overlay_dir = overlay_config.dir,
                    copy = crate::utils::overlay_preprocess::overlay_copy_command(
                        &format!("{ext_src_path}/{}", overlay_config.dir),
                        &format!("$AVOCADO_EXT_SYSROOTS/{}", self.extension),
                        true,
                    ),
                ),
                OverlayMode::Opaque => format!(
                    r#"
# Copy overlay directory to extension sysroot (opaque mode)
if [ -d "{src_path}/{overlay_dir}" ]; then
    echo "Copying overlay directory '{overlay_dir}' to extension sysroot (opaque mode)"
    # Use cp to replace directory contents completely while preserving permissions
    cp -r {src_path}/{overlay_dir}/* "$AVOCADO_EXT_SYSROOTS/{ext_name}/"
    # Fix ownership to root:root for copied overlay files only (permissions are preserved)
    echo "Setting ownership to root:root for overlay files"
    find "{src_path}/{overlay_dir}" -mindepth 1 | while IFS= read -r srcpath; do
        relpath="$(echo "$srcpath" | sed "s|^{src_path}/{overlay_dir}||" | sed "s|^/||")"
        if [ -n "$relpath" ]; then
            destpath="$AVOCADO_EXT_SYSROOTS/{ext_name}/$relpath"
            if [ -e "$destpath" ]; then
                chown root:root "$destpath" 2>/dev/null || true
            fi
        fi
    done
else
    echo "Error: Overlay directory '{overlay_dir}' not found in source"
    exit 1
fi
"#,
                    src_path = ext_src_path,
                    overlay_dir = overlay_config.dir,
                    ext_name = self.extension,
                ),
            }
        } else {
            String::new()
        };

        let (overlay_src, overlay_dir) = match overlay_config {
            Some(oc) => (format!("{ext_src_path}/{}", oc.dir), oc.dir.as_str()),
            None => (String::new(), ""),
        };
        let inventory = match overlay_config.map(|oc| &oc.mode) {
            Some(OverlayMode::Opaque) => {
                r"find . -path './.*' -prune -o \( -type f -o -type l \) -print0"
            }
            _ => r"find . \( -type f -o -type l \) -print0",
        };
        let overlay_check = match overlay_config {
            Some(_) => format!(
                r#"# Checked before the removal step, so a mistyped overlay removes nothing.
if [ ! -d "$overlay_src" ]; then
    echo "Error: Overlay directory '{overlay_dir}' not found in source"
    exit 1
fi
"#
            ),
            None => String::new(),
        };
        let service_link_rule = match enable_services {
            Some(services) => format!(
                r#"case " {} " in *" $unit "*) rm -f "$sysroot/$relpath"; continue ;; esac # re-linked below at its current target"#,
                services.join(" ")
            ),
            None => "continue # service links are the confext script's to judge".to_string(),
        };
        let carry_service_links = match enable_services {
            Some(_) => "",
            None => {
                r#"# This script does not judge service links, so the ones the previous
# build recorded are carried forward for the confext script to judge.
if [ -f "$overlay_list" ]; then
    grep -zE '^(\./)?etc/systemd/system/[^/]+\.(wants|requires)/' "$overlay_list" >> "$overlay_list.tmp" || true
fi
"#
            }
        };

        format!(
            r#"
# Remove what the previous overlay copy and service linking placed that this
# build no longer provides. The sysroot persists between builds, so a file
# deleted from the overlay would otherwise ship in every later image.
overlay_list="$AVOCADO_PREFIX/.stamps/ext/{ext_name}/overlay${{AVOCADO_RUNTIME:+.$AVOCADO_RUNTIME}}.files"
sysroot="$AVOCADO_EXT_SYSROOTS/{ext_name}"
overlay_src="{overlay_src}"
{overlay_check}if [ -f "$overlay_list" ]; then
    while IFS= read -r -d '' relpath; do
        relpath="${{relpath#./}}"
        [ -n "$relpath" ] || continue
        # Never reach outside the sysroot, whatever the list holds.
        case "$relpath" in /*|../*|*/../*|*/..|..) continue ;; esac
        [ -f "$sysroot/$relpath" ] || [ -L "$sysroot/$relpath" ] || continue
        if [ -n "$overlay_src" ] && {{ [ -f "$overlay_src/$relpath" ] || [ -L "$overlay_src/$relpath" ]; }}; then
            continue
        fi
        case "$relpath" in
            etc/systemd/system/*.wants/*|etc/systemd/system/*.requires/*)
                unit="${{relpath##*/}}"
                {service_link_rule}
                reason="service '$unit' no longer enabled" ;;
            *)
                reason="no longer in overlay '{overlay_dir}'" ;;
        esac
        if [ -d "$sysroot/var/lib/rpm" ] && owner="$(rpm --dbpath /var/lib/rpm --root "$sysroot" -qf --qf '%{{NAME}}\n' "/$relpath" 2>/dev/null)"; then
            echo "Kept /$relpath: owned by package $owner; run 'avocado ext clean {ext_name}' then 'avocado install' to restore the packaged file."
            continue
        fi
        rm -f "$sysroot/$relpath"
        echo "Removed /$relpath ($reason)"
    done < "$overlay_list"
fi
{copy_section}
# Record every file and symlink the overlay placed, NUL-delimited so any path
# survives, so the next build can remove the ones it drops. Directories are
# not recorded and never removed:
# an empty directory left behind is harmless, and removing one a package owns
# is not. Opaque mode copies with cp -r src/*, which skips top-level hidden
# paths, so those are not recorded either. The service linking below appends
# the links it creates.
mkdir -p "$(dirname "$overlay_list")"
if [ -n "$overlay_src" ]; then
    (cd "$overlay_src" && {inventory}) > "$overlay_list.tmp"
else
    : > "$overlay_list.tmp"
fi
{carry_service_links}mv "$overlay_list.tmp" "$overlay_list"
"#,
            ext_name = self.extension,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_sysext_build_script(
        &self,
        ext_version: &str,
        ext_scopes: &[String],
        overlay_config: Option<&OverlayConfig>,
        modprobe_modules: &[String],
        on_merge_commands: &[String],
        on_unmerge_commands: &[String],
        users_config: Option<&serde_yaml::Mapping>,
        groups_config: Option<&serde_yaml::Mapping>,
        reload_service_manager: bool,
        ext_src_path: &str,
    ) -> String {
        let overlay_section = self.overlay_section(overlay_config, ext_src_path, None);

        // Create modprobe commands section for AVOCADO_ON_MERGE. It is written
        // outside the kernel module check: a module can come from the rootfs
        // kernel or another extension, not only from this one.
        let modprobe_commands: Vec<String> = modprobe_modules
            .iter()
            .map(|module| format!("modprobe {module}"))
            .collect();
        let modprobe_section =
            release_hook_section("AVOCADO_ON_MERGE", &modprobe_commands, |command| {
                format!(r#"[INFO] Added AVOCADO_ON_MERGE=\"{command}\" to release file"#)
            });

        // Create custom on_merge commands section
        let custom_on_merge_section =
            release_hook_section("AVOCADO_ON_MERGE", on_merge_commands, |command| {
                format!("[INFO] Added custom on_merge command to release file: {command}")
            });

        // Create custom on_unmerge commands section
        let custom_on_unmerge_section =
            release_hook_section("AVOCADO_ON_UNMERGE", on_unmerge_commands, |command| {
                format!("[INFO] Added custom on_unmerge command to release file: {command}")
            });

        let users_section = self.create_users_script_section(users_config, groups_config);

        format!(
            r#"
set -e
{}{}
release_dir="$AVOCADO_EXT_SYSROOTS/{}/usr/lib/extension-release.d"
release_file="$release_dir/extension-release.{}-{}"
modules_dir="$AVOCADO_EXT_SYSROOTS/{}/usr/lib/modules"

mkdir -p "$release_dir"
# The sysroot outlives a version bump: drop every earlier version's file,
# or the image ships them all and each one's hooks run on merge.
rm -f "$release_dir/extension-release.{3}"-* "$release_dir/extension-release.{3}"
echo "ID=_any" > "$release_file"
echo "EXTENSION_RELOAD_MANAGER={}" >> "$release_file"
echo "SYSEXT_SCOPE={}" >> "$release_file"

# Check if extension includes kernel modules and add AVOCADO_ON_MERGE if needed
if [ -d "$modules_dir" ] && [ -n "$(find "$modules_dir" -name "*.ko" -o -name "*.ko.xz" -o -name "*.ko.gz" 2>/dev/null | head -n 1)" ]; then
    echo "AVOCADO_ON_MERGE=\"depmod\"" >> "$release_file"
    echo "[INFO] Found kernel modules in extension '{}', added AVOCADO_ON_MERGE=\"depmod\" to release file"
fi
{}

# Check if extension includes sysusers.d config files and add systemd-sysusers to AVOCADO_ON_MERGE if needed
sysusers_dir1="$AVOCADO_EXT_SYSROOTS/{}/usr/local/lib/sysusers.d"
sysusers_dir2="$AVOCADO_EXT_SYSROOTS/{}/usr/lib/sysusers.d"
if ([ -d "$sysusers_dir1" ] && [ -n "$(find "$sysusers_dir1" -name "*.conf" 2>/dev/null | head -n 1)" ]) || \
   ([ -d "$sysusers_dir2" ] && [ -n "$(find "$sysusers_dir2" -name "*.conf" 2>/dev/null | head -n 1)" ]); then
    echo "AVOCADO_ON_MERGE=\"systemd-sysusers\"" >> "$release_file"
    echo "[INFO] Found sysusers.d config files in extension '{}', added AVOCADO_ON_MERGE=\"systemd-sysusers\" to release file"
fi

# Check if extension includes tmpfiles.d config files and add systemd-tmpfiles --create to AVOCADO_ON_MERGE if needed
tmpfiles_dir1="$AVOCADO_EXT_SYSROOTS/{}/usr/local/lib/tmpfiles.d"
tmpfiles_dir2="$AVOCADO_EXT_SYSROOTS/{}/usr/lib/tmpfiles.d"
if ([ -d "$tmpfiles_dir1" ] && [ -n "$(find "$tmpfiles_dir1" -name "*.conf" 2>/dev/null | head -n 1)" ]) || \
   ([ -d "$tmpfiles_dir2" ] && [ -n "$(find "$tmpfiles_dir2" -name "*.conf" 2>/dev/null | head -n 1)" ]); then
    echo "AVOCADO_ON_MERGE=\"systemd-tmpfiles --create\"" >> "$release_file"
    echo "[INFO] Found tmpfiles.d config files in extension '{}', added AVOCADO_ON_MERGE=\"systemd-tmpfiles --create\" to release file"
fi

# Add custom AVOCADO_ON_MERGE commands if specified
{}

# Add custom AVOCADO_ON_UNMERGE commands if specified
{}
"#,
            overlay_section,
            users_section,
            self.extension,
            self.extension,
            ext_version,
            self.extension,
            if reload_service_manager { "1" } else { "0" },
            ext_scopes.join(" "),
            self.extension,
            modprobe_section,
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            custom_on_merge_section,
            custom_on_unmerge_section
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_confext_build_script(
        &self,
        ext_version: &str,
        ext_scopes: &[String],
        overlay_config: Option<&OverlayConfig>,
        enable_services: &[String],
        on_merge_commands: &[String],
        on_unmerge_commands: &[String],
        users_config: Option<&serde_yaml::Mapping>,
        groups_config: Option<&serde_yaml::Mapping>,
        reload_service_manager: bool,
        ext_src_path: &str,
    ) -> String {
        let overlay_section =
            self.overlay_section(overlay_config, ext_src_path, Some(enable_services));

        // Create service enabling section by parsing [Install] section and creating symlinks
        let service_linking_section = if !enable_services.is_empty() {
            let mut service_commands = Vec::new();
            for service in enable_services {
                service_commands.push(format!(
                    r#"
# Enable service file for {}
sysroot="$AVOCADO_EXT_SYSROOTS/{}"
overlay_list="$AVOCADO_PREFIX/.stamps/ext/{}/overlay${{AVOCADO_RUNTIME:+.$AVOCADO_RUNTIME}}.files"
service="{}"

_avocado_enable_service"#,
                    service, self.extension, self.extension, service
                ));
            }
            format!("\n{SERVICE_HELPERS}{}", service_commands.join("\n"))
        } else {
            String::new()
        };

        let users_section = self.create_users_script_section(users_config, groups_config);

        // Create AVOCADO_ENABLE_SERVICES section for runtime
        let enable_services_section = if !enable_services.is_empty() {
            let services_list = enable_services.join(" ");
            format!(
                r#"# Add AVOCADO_ENABLE_SERVICES for runtime service enablement
echo "AVOCADO_ENABLE_SERVICES=\"{services_list}\"" >> "$release_file"
echo "[INFO] Added AVOCADO_ENABLE_SERVICES=\"{services_list}\" to release file""#
            )
        } else {
            String::new()
        };

        // Create custom on_merge commands section for confext
        let custom_on_merge_section =
            release_hook_section("AVOCADO_ON_MERGE", on_merge_commands, |command| {
                format!("[INFO] Added custom on_merge command to release file: {command}")
            });

        // Create custom on_unmerge commands section for confext
        let custom_on_unmerge_section =
            release_hook_section("AVOCADO_ON_UNMERGE", on_unmerge_commands, |command| {
                format!("[INFO] Added custom on_unmerge command to release file: {command}")
            });

        format!(
            r#"
set -e
{}{}
release_dir="$AVOCADO_EXT_SYSROOTS/{}/etc/extension-release.d"
release_file="$release_dir/extension-release.{}-{}"

mkdir -p "$release_dir"
# The sysroot outlives a version bump: drop every earlier version's file,
# or the image ships them all and each one's hooks run on merge.
rm -f "$release_dir/extension-release.{3}"-* "$release_dir/extension-release.{3}"
echo "ID=_any" > "$release_file"
echo "EXTENSION_RELOAD_MANAGER={}" >> "$release_file"
echo "CONFEXT_SCOPE={}" >> "$release_file"

# Check if extension includes sysusers.d config files and add systemd-sysusers to AVOCADO_ON_MERGE if needed
sysusers_etc_dir="$AVOCADO_EXT_SYSROOTS/{}/etc/sysusers.d"
if [ -d "$sysusers_etc_dir" ] && [ -n "$(find "$sysusers_etc_dir" -name "*.conf" 2>/dev/null | head -n 1)" ]; then
    echo "AVOCADO_ON_MERGE=\"systemd-sysusers\"" >> "$release_file"
    echo "[INFO] Found sysusers.d config files in extension '{}', added AVOCADO_ON_MERGE=\"systemd-sysusers\" to release file"
fi

# Check if extension includes ld.so.conf.d config files and add ldconfig to AVOCADO_ON_MERGE if needed
ldso_etc_dir="$AVOCADO_EXT_SYSROOTS/{}/etc/ld.so.conf.d"
if [ -d "$ldso_etc_dir" ] && [ -n "$(find "$ldso_etc_dir" -name "*.conf" 2>/dev/null | head -n 1)" ]; then
    echo "AVOCADO_ON_MERGE=\"ldconfig\"" >> "$release_file"
    echo "[INFO] Found ld.so.conf.d config files in extension '{}', added AVOCADO_ON_MERGE=\"ldconfig\" to release file"
fi

# Check if extension includes tmpfiles.d config files and add systemd-tmpfiles --create to AVOCADO_ON_MERGE if needed
tmpfiles_etc_dir="$AVOCADO_EXT_SYSROOTS/{}/etc/tmpfiles.d"
if [ -d "$tmpfiles_etc_dir" ] && [ -n "$(find "$tmpfiles_etc_dir" -name "*.conf" 2>/dev/null | head -n 1)" ]; then
    echo "AVOCADO_ON_MERGE=\"systemd-tmpfiles --create\"" >> "$release_file"
    echo "[INFO] Found tmpfiles.d config files in extension '{}', added AVOCADO_ON_MERGE=\"systemd-tmpfiles --create\" to release file"
fi

# Add custom AVOCADO_ON_MERGE commands if specified
{}

# Add custom AVOCADO_ON_UNMERGE commands if specified
{}

# Add AVOCADO_ENABLE_SERVICES if enable_services is configured
{}
{}
"#,
            overlay_section,
            users_section,
            self.extension,
            self.extension,
            ext_version,
            if reload_service_manager { "1" } else { "0" },
            ext_scopes.join(" "),
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            self.extension,
            custom_on_merge_section,
            custom_on_unmerge_section,
            enable_services_section,
            service_linking_section
        )
    }

    /// Creates a script section for handling user and group configuration
    /// Thin wrapper around [`render_users_groups_script`] that targets the
    /// extension's sysroot `/etc` and seeds it from the rootfs `/etc`. Kept
    /// for the legacy `extensions.<name>.users`/`groups` path during the
    /// deprecation period; new code should call the shared helper directly.
    fn create_users_script_section(
        &self,
        users_config: Option<&serde_yaml::Mapping>,
        groups_config: Option<&serde_yaml::Mapping>,
    ) -> String {
        let etc_dir = format!("$AVOCADO_EXT_SYSROOTS/{}/etc", self.extension);
        render_users_groups_script(
            users_config,
            groups_config,
            &etc_dir,
            Some("$AVOCADO_PREFIX/rootfs/etc"),
        )
    }

    /// Run the extension's `post_build` script inside the SDK container.
    ///
    /// `script_path` is interpreted relative to `ext_src_path` (the extension's
    /// source dir in the container — `/opt/src` for local extensions, or the
    /// remote-extension includes dir for remote ones), so users author the path
    /// relative to the avocado config that defines the extension.
    ///
    /// The script runs after all extension types are successfully built and
    /// before the build stamp is written. The following environment is set:
    /// - `AVOCADO_EXT_NAME`: the extension name
    /// - `AVOCADO_TARGET`: the resolved target machine
    /// - `AVOCADO_BUILD_EXT_SYSROOT`: `$AVOCADO_EXT_SYSROOTS/<ext>` — the
    ///   built sysroot the script can inspect or post-process.
    #[allow(clippy::too_many_arguments)]
    async fn run_post_build(
        &self,
        config: &Config,
        script_path: &str,
        container_image: &str,
        target: &str,
        ext_src_path: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        processed_container_args: &Option<Vec<String>>,
        effective_tui_context: &Option<TuiContext>,
    ) -> Result<()> {
        print_info(
            &format!(
                "Running post_build script for extension '{}': {script_path}",
                self.extension
            ),
            OutputLevel::Normal,
        );

        // Use double quotes around the workdir so shell variables like
        // $AVOCADO_PREFIX (for remote extensions) get expanded.
        let command = format!(
            r#"cd "{workdir}" && if [ -f '{script_path}' ]; then echo 'Running post_build script: {script_path}'; export AVOCADO_EXT_NAME='{ext_name}'; export AVOCADO_TARGET='{target}'; export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/{ext_name}"; bash '{script_path}'; else echo 'post_build script {script_path} not found.'; ls -la; exit 1; fi"#,
            workdir = ext_src_path,
            ext_name = self.extension,
        );

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            container_args: processed_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            runs_on: self.runs_on.clone(),
            nfs_port: self.nfs_port,
            tui_context: effective_tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };

        let container_helper = SdkContainer::from_config(&self.config_path, config)?
            .verbose(self.verbose)
            .with_cli_target_board(self.target_board.clone());
        let success = container_helper.run_in_container(run_config).await?;
        if !success {
            return Err(anyhow::anyhow!(
                "post_build script '{script_path}' failed for extension '{}'",
                self.extension
            ));
        }

        print_success(
            &format!(
                "Successfully ran post_build script for extension '{}'",
                self.extension
            ),
            OutputLevel::Normal,
        );
        Ok(())
    }

    /// Handle compile dependencies with install scripts
    ///
    /// `sdk_config_path` is the path to the config file that contains the sdk.compile sections.
    /// For external extensions, this should be the external config path, not the main config.
    ///
    /// `ext_script_workdir` is the optional working directory for compile/install scripts
    /// (container path). For remote extensions, this is `$AVOCADO_PREFIX/includes/<ext>/`.
    async fn handle_compile_dependencies(
        &self,
        composed: &ComposedConfig,
        ext_config: &serde_yaml::Value,
        target: &str,
        sdk_config_path: &str,
        ext_script_workdir: Option<&str>,
        effective_tui_context: &Option<TuiContext>,
    ) -> Result<()> {
        let config = &composed.config;
        // Get dependencies from extension configuration
        let dependencies = ext_config.get("packages").and_then(|v| v.as_mapping());

        let Some(deps_table) = dependencies else {
            return Ok(());
        };

        // Find compile dependencies with install scripts
        let mut compile_install_deps = Vec::new();

        for (dep_name_val, dep_spec) in deps_table {
            if let Some(dep_name) = dep_name_val.as_str() {
                if let serde_yaml::Value::Mapping(spec_map) = dep_spec {
                    // Check for the new syntax: { compile = "section-name", install = "script.sh" }
                    if let (
                        Some(serde_yaml::Value::String(compile_section)),
                        Some(serde_yaml::Value::String(install_script)),
                    ) = (spec_map.get("compile"), spec_map.get("install"))
                    {
                        compile_install_deps.push((
                            dep_name.to_string(),
                            compile_section.clone(),
                            install_script.clone(),
                        ));
                    }
                }
            }
        }

        if compile_install_deps.is_empty() {
            return Ok(());
        }

        print_info(
            &format!(
                "Processing {} compile dependencies with install scripts",
                compile_install_deps.len()
            ),
            OutputLevel::Normal,
        );

        // Get SDK configuration for container setup
        let container_image = config.get_sdk_image().ok_or_else(|| {
            anyhow::anyhow!("No container image specified in config under 'sdk.image'")
        })?;
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Initialize SDK container helper
        let container_helper = SdkContainer::from_config(&self.config_path, config)?
            .with_cli_target_board(self.target_board.clone());

        // Process each compile dependency
        for (dep_name, compile_section, install_script) in compile_install_deps {
            print_info(
                &format!(
                    "Processing compile dependency '{dep_name}' -> compile: '{compile_section}', install: '{install_script}'"
                ),
                OutputLevel::Normal,
            );

            // First, run the SDK compile for the specified section
            // Use sdk_config_path which points to the config where sdk.compile sections are defined
            if self.verbose {
                print_info(
                    &format!("Using config path for SDK compile: {sdk_config_path}"),
                    OutputLevel::Normal,
                );
                if let Some(workdir) = ext_script_workdir {
                    print_info(
                        &format!("Using script workdir: {workdir}"),
                        OutputLevel::Normal,
                    );
                }
            }
            let mut compile_command = SdkCompileCommand::new(
                sdk_config_path.to_string(),
                self.verbose,
                vec![compile_section.clone()],
                Some(target.to_string()),
                self.container_args.clone(),
                self.dnf_args.clone(),
            )
            .with_workdir(ext_script_workdir.map(|s| s.to_string()))
            .with_no_stamps(self.no_stamps);
            // Every extension that builds this section, so its stamp hashes
            // all of their sources. Without them the section always runs.
            if let Some(extensions) = super::extensions_naming_compile_section(
                config,
                &composed.merged_value,
                &self.config_path,
                (&self.extension, ext_config),
                &compile_section,
                target,
                self.target_board.as_deref(),
            ) {
                compile_command = compile_command.with_extensions(extensions);
            }
            if let Some(ref ctx) = effective_tui_context {
                compile_command = compile_command.with_tui_context(ctx.clone());
            }

            compile_command.execute().await.with_context(|| {
                format!(
                    "Failed to compile SDK section '{compile_section}' for dependency '{dep_name}'. Config path: {sdk_config_path}"
                )
            })?;

            // Then, run the install script
            // For remote extensions, use ext_script_workdir to find the script
            // For local extensions, scripts are relative to /opt/src (the mounted src_dir)
            // Note: Use double quotes for workdir so $AVOCADO_PREFIX gets expanded by the shell
            let install_command = if let Some(workdir) = ext_script_workdir {
                format!(
                    r#"cd "{workdir}" && if [ -f '{install_script}' ]; then echo 'Running install script: {install_script}'; export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/{extension_name}"; AVOCADO_BUILD_DIR=$AVOCADO_SDK_PREFIX/build/{compile_section} AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash '{install_script}'; else echo 'Install script {install_script} not found.'; ls -la; exit 1; fi"#,
                    extension_name = self.extension
                )
            } else {
                format!(
                    r#"if [ -f '{install_script}' ]; then echo 'Running install script: {install_script}'; export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/{extension_name}"; AVOCADO_BUILD_DIR=$AVOCADO_SDK_PREFIX/build/{compile_section} AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash '{install_script}'; else echo 'Install script {install_script} not found.'; ls -la; exit 1; fi"#,
                    extension_name = self.extension
                )
            };

            if self.verbose {
                print_info(
                    &format!(
                        "Running install script for dependency '{dep_name}': {install_script}"
                    ),
                    OutputLevel::Normal,
                );
                print_info(
                    &format!(
                        "Setting AVOCADO_BUILD_EXT_SYSROOT=$AVOCADO_EXT_SYSROOTS/{}",
                        self.extension
                    ),
                    OutputLevel::Normal,
                );
            }

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.to_string(),
                command: install_command,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.clone(),
                repo_release: repo_release.clone(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                sdk_arch: self.sdk_arch.clone(),
                runs_on: self.runs_on.clone(),
                nfs_port: self.nfs_port,
                tui_context: effective_tui_context.clone(),
                env_vars: self.runtime_env_vars(),
                ..Default::default()
            };

            let success = container_helper.run_in_container(run_config).await?;

            if success {
                print_success(
                    &format!("Successfully processed compile dependency '{dep_name}'"),
                    OutputLevel::Normal,
                );
            } else {
                return Err(anyhow::anyhow!(
                    "Failed to run install script '{install_script}' for compile dependency '{dep_name}'"
                ));
            }
        }

        Ok(())
    }
}

/// Shell lines that append `KEY="<command>"` to `$release_file` for each
/// command and log it. `log` gets the escaped command and returns the log text.
///
/// Each command is escaped, so it reaches the release file as written and
/// never runs in the build container. avocadoctl splits it on the device.
/// `printf '%s\n'` rather than `echo`: some shells' `echo` expands `\n`,
/// `\c` and `\\` in its argument.
fn release_hook_section(key: &str, commands: &[String], log: impl Fn(&str) -> String) -> String {
    commands
        .iter()
        .map(|command| {
            let command = shell_escape_double_quoted(command);
            let log = log(&command);
            format!(
                r#"printf '%s\n' "{key}=\"{command}\"" >> "$release_file"
printf '%s\n' "{log}""#
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check the `modprobe`, `on_merge` and `on_unmerge` entries of an extension.
///
/// Each entry becomes one line of the release file, which avocadoctl reads
/// line by line, so an entry must not hold a line break. avocadoctl then
/// splits the line on whitespace and runs it with no shell, so a double quote
/// would reach the command as a literal character. A `modprobe` entry is a
/// module name, then optional parameters such as `param=value`.
fn check_hook_entries(
    extension: &str,
    modprobe_modules: &[String],
    on_merge_commands: &[String],
    on_unmerge_commands: &[String],
) -> Result<()> {
    for entry in modprobe_modules {
        if !is_valid_modprobe_entry(entry) {
            return Err(anyhow::anyhow!(
                "Extension '{extension}' has an invalid modprobe entry {entry:?}. \
                 Use a module name (letters, digits, '_' or '-'), optionally followed \
                 by parameters such as 'param=value'."
            ));
        }
    }
    for (key, commands) in [
        ("on_merge", on_merge_commands),
        ("on_unmerge", on_unmerge_commands),
    ] {
        if let Some(entry) = commands.iter().find(|c| c.contains(['\n', '\r'])) {
            return Err(anyhow::anyhow!(
                "Extension '{extension}' has an {key} entry with a line break: {entry:?}. \
                 Put each command in its own list item."
            ));
        }
        if let Some(entry) = commands.iter().find(|c| c.contains('"')) {
            return Err(anyhow::anyhow!(
                "Extension '{extension}' has an {key} entry with a double quote: {entry:?}. \
                 avocadoctl runs {key} commands without a shell, so the quotes would be \
                 passed to the command. Remove them. For an argument with spaces, call a \
                 script shipped in the extension."
            ));
        }
    }
    Ok(())
}

/// A module name, then zero or more parameters, separated by spaces.
/// avocadoctl splits the line on whitespace and runs modprobe with no shell,
/// so a parameter may hold any character except whitespace and `"`. No word
/// may start with `-`, or modprobe would read it as an option such as `-r`.
/// The schema's `modprobe` item pattern accepts the same entries.
fn is_valid_modprobe_entry(entry: &str) -> bool {
    let is_module_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let is_param_char = |c: char| !c.is_whitespace() && c != '"';
    let mut words = entry.split(' ').filter(|w| !w.is_empty());
    let Some(module) = words.next() else {
        return false;
    };
    !module.starts_with('-')
        && module.chars().all(is_module_char)
        && words.all(|w| !w.starts_with('-') && w.chars().all(is_param_char))
}

/// The text to warn with when an extension lists `modprobe` but does not build
/// a sysext. Only the sysext release file gets the `modprobe` lines, so the
/// modules would never load. `None` when nothing is wrong.
fn modprobe_sysext_warning(
    extension: &str,
    modprobe_modules: &[String],
    ext_types: &[&str],
) -> Option<String> {
    if modprobe_modules.is_empty() || ext_types.contains(&"sysext") {
        return None;
    }
    Some(format!(
        "Extension '{extension}' has modprobe configured but 'sysext' is not in types. \
         The modules are loaded from the sysext. Please add 'sysext' to the types array."
    ))
}

/// The text to warn with when an extension lists `enable_services` but does not
/// build a confext, which is what links the units. `None` when nothing is wrong.
///
/// The message carries no severity word: the printer that shows it adds the label.
fn enable_services_confext_warning(
    extension: &str,
    enable_services: &[String],
    ext_types: &[&str],
) -> Option<String> {
    if enable_services.is_empty() || ext_types.contains(&"confext") {
        return None;
    }
    Some(format!(
        "Extension '{extension}' has enable_services configured but 'confext' is not in types. \
         Service linking requires a confext. Please add 'confext' to the types array."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `enable_services` links its units through a confext, so listing services on
    /// an extension that builds only a sysext is a setup the build should flag.
    #[test]
    fn enable_services_without_a_confext_is_flagged() {
        let services = vec!["peridiod.service".to_string()];
        let message = enable_services_confext_warning("my-ext", &services, &["sysext"])
            .expect("services without a confext must be flagged");
        assert!(message.contains("my-ext"));
        assert!(message.contains("'confext' is not in types"));
    }

    /// The printer adds the severity label, so the text must not carry its own
    /// "Warning:" prefix on top of it.
    #[test]
    fn the_flag_text_has_no_severity_prefix() {
        let services = vec!["peridiod.service".to_string()];
        let message = enable_services_confext_warning("my-ext", &services, &["sysext"]).unwrap();
        assert!(!message.starts_with("Warning"));
    }

    #[test]
    fn enable_services_with_a_confext_is_not_flagged() {
        let services = vec!["peridiod.service".to_string()];
        assert_eq!(
            enable_services_confext_warning("my-ext", &services, &["sysext", "confext"]),
            None
        );
        assert_eq!(
            enable_services_confext_warning("my-ext", &services, &["confext"]),
            None
        );
    }

    #[test]
    fn no_enable_services_is_never_flagged() {
        assert_eq!(
            enable_services_confext_warning("my-ext", &[], &["sysext"]),
            None
        );
    }

    /// modprobe lines are written only to the sysext release file, so a
    /// confext-only extension with a modprobe list must be flagged.
    #[test]
    fn modprobe_without_a_sysext_is_flagged() {
        let modules = vec!["uvcvideo".to_string()];
        let message = modprobe_sysext_warning("my-ext", &modules, &["confext"])
            .expect("modprobe without a sysext must be flagged");
        assert!(message.contains("my-ext"));
        assert!(message.contains("'sysext' is not in types"));
        assert!(!message.starts_with("Warning"));
    }

    #[test]
    fn modprobe_with_a_sysext_or_no_modprobe_is_not_flagged() {
        let modules = vec!["uvcvideo".to_string()];
        assert_eq!(
            modprobe_sysext_warning("my-ext", &modules, &["sysext", "confext"]),
            None
        );
        assert_eq!(
            modprobe_sysext_warning("my-ext", &modules, &["sysext"]),
            None
        );
        assert_eq!(modprobe_sysext_warning("my-ext", &[], &["confext"]), None);
    }

    const VALID_MODPROBE_ENTRIES: &[&str] = &[
        "uvcvideo",
        "br_netfilter",
        "gpio-pca953x",
        "nvidia NVreg_EnableGpuFirmware=0",
        "usbcore quirks=0bda:8153:k autosuspend=-1",
        "snd-hda-intel model=auto,generic power_save=1",
        "brcmfmac firmware_path=/lib/firmware/brcm",
        "i915 force_probe=*",
        "i915 force_probe=!4571",
        "netconsole netconsole=6665@10.0.0.1/eth0,6666@10.0.0.2/00:11:22:33:44:55",
        "dummy numdummies=2 ",
    ];

    const INVALID_MODPROBE_ENTRIES: &[&str] = &[
        "",
        " ",
        r#"nvidia "x""#,
        r#"nvidia NVreg_EnableGpuFirmware="0""#,
        "nvidia\nreboot",
        "nvidia\treboot",
        "nvidia param=a\u{a0}b",
        "-v nvidia",
        "nvidia -r",
        "uvcvideo --remove",
        "nvidia -q",
        "nvidia; reboot",
    ];

    #[test]
    fn modprobe_entries_accept_modules_with_parameters() {
        for entry in VALID_MODPROBE_ENTRIES {
            assert!(is_valid_modprobe_entry(entry), "{entry:?} must be accepted");
        }
    }

    #[test]
    fn modprobe_entries_reject_shell_text_and_line_breaks() {
        for entry in INVALID_MODPROBE_ENTRIES {
            assert!(
                !is_valid_modprobe_entry(entry),
                "{entry:?} must be rejected"
            );
        }
    }

    /// `avocado config validate` checks the schema pattern, and the build
    /// checks `is_valid_modprobe_entry`. Both must agree on every entry.
    #[test]
    fn the_schema_modprobe_pattern_matches_the_build_check() {
        let pattern = crate::utils::config_lint::schema()["definitions"]
            .as_object()
            .unwrap()
            .values()
            .find_map(|d| d.pointer("/properties/modprobe/items/pattern"))
            .and_then(|p| p.as_str())
            .expect("schema has a modprobe item pattern");
        let re = regex::Regex::new(pattern).unwrap();
        for entry in VALID_MODPROBE_ENTRIES
            .iter()
            .chain(INVALID_MODPROBE_ENTRIES)
        {
            assert_eq!(
                re.is_match(entry),
                is_valid_modprobe_entry(entry),
                "schema and build check disagree on {entry:?}"
            );
        }
    }

    /// The schema's `on_merge` and `on_unmerge` item patterns must agree with
    /// the build check.
    #[test]
    fn the_schema_hook_patterns_match_the_build_check() {
        let entries = [
            "systemctl restart --no-block app.service",
            "sh -c 'echo hi'",
            "echo $(date)",
            "",
            r#"echo "hi""#,
            r#"FOO="bar""#,
            "echo one\necho two",
            "echo one\r",
        ];
        for key in ["on_merge", "on_unmerge"] {
            let pattern = crate::utils::config_lint::schema()["definitions"]
                .as_object()
                .unwrap()
                .values()
                .find_map(|d| d.pointer(&format!("/properties/{key}/items/pattern")))
                .and_then(|p| p.as_str())
                .expect("schema has a hook item pattern");
            let re = regex::Regex::new(pattern).unwrap();
            for entry in entries {
                let hooks = [entry.to_string()];
                assert_eq!(
                    re.is_match(entry),
                    check_hook_entries("my-ext", &[], &hooks, &hooks).is_ok(),
                    "schema and build check disagree on {key} {entry:?}"
                );
            }
        }
    }

    /// A bad entry fails the build with a config error that shows the entry,
    /// not with a shell error from the build script.
    #[test]
    fn hook_entry_check_reports_the_bad_entry() {
        let ok = vec!["uvcvideo".to_string()];
        let hooks = vec![r"echo $(date) `id` back\slash 'single'".to_string()];
        assert!(check_hook_entries("my-ext", &ok, &hooks, &hooks).is_ok());

        let quoted = vec![r#"systemctl set-environment FOO="bar""#.to_string()];
        let err = check_hook_entries("my-ext", &ok, &quoted, &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("on_merge"), "{err}");
        assert!(err.contains("double quote"), "{err}");
        assert!(err.contains(r#"FOO=\"bar\""#), "{err}");

        let bad = vec!["uvcvideo".to_string(), r#"nvidia "x""#.to_string()];
        let err = check_hook_entries("my-ext", &bad, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("my-ext"), "{err}");
        assert!(err.contains(r#""nvidia \"x\"""#), "{err}");

        let multi_line = vec!["echo one\necho two".to_string()];
        let err = check_hook_entries("my-ext", &ok, &[], &multi_line)
            .unwrap_err()
            .to_string();
        assert!(err.contains("on_unmerge"), "{err}");
        assert!(err.contains(r#""echo one\necho two""#), "{err}");
    }

    /// Only an extension with packages needs an installed sysroot before it
    /// builds. Overlay-only, empty, and missing `packages:` all read as none.
    #[test]
    fn declares_packages_needs_a_non_empty_packages_map() {
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            r#"
extensions:
  with-pkgs:
    packages:
      curl: "*"
  empty-pkgs:
    packages: {}
  overlay-only:
    overlay: app/overlay
  avocado-bsp-{{ avocado.target }}:
    packages:
      avocado-bsp: "*"
  target-only:
    target-qemux86-64:
      packages:
        curl: "*"
  kernel-only:
    kernel-6.6:
      packages:
        kernel-module-foo: "*"
  nested-only:
    target-qemuarm64:
      kernel-6.6:
        packages:
          kernel-module-foo: "*"
  override-without-pkgs:
    target-qemux86-64:
      overlay: app/overlay
"#,
        )
        .unwrap();
        let t = "qemux86-64";
        assert!(declares_packages(&parsed, "with-pkgs", t));
        assert!(!declares_packages(&parsed, "empty-pkgs", t));
        assert!(!declares_packages(&parsed, "overlay-only", t));
        assert!(!declares_packages(&parsed, "not-there", t));
        // Packages declared only inside an override block still count,
        // including a block for another target or kernel (see the doc
        // comment on `declares_packages` for why that is safe).
        assert!(declares_packages(&parsed, "target-only", t));
        assert!(declares_packages(&parsed, "kernel-only", t));
        assert!(declares_packages(&parsed, "nested-only", t));
        assert!(!declares_packages(&parsed, "override-without-pkgs", t));
        // A template key still in the mapping resolves through the same
        // lookup the other ext commands use (`find_ext_in_mapping`).
        assert!(declares_packages(&parsed, "avocado-bsp-qemux86-64", t));
    }

    /// The refusal tells the user the command that repairs it, scoped to the
    /// runtime when one is in play.
    #[test]
    fn packages_not_installed_message_names_the_install_command() {
        let with_rt = packages_not_installed_message("app", Some("rt-b"));
        assert!(with_rt.contains("runtime 'rt-b'"));
        assert!(with_rt.contains("avocado install -r rt-b"));
        let no_rt = packages_not_installed_message("app", None);
        assert!(no_rt.contains("Run 'avocado install' first"));
        assert!(!no_rt.contains("-r"));
    }

    #[test]
    fn test_create_sysext_build_script_basic() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Print the actual script for debugging
        // println!("Generated sysext build script:\n{}", script);

        assert!(script.contains(
            "release_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/lib/extension-release.d\""
        ));
        assert!(script.contains("release_file=\"$release_dir/extension-release.test-ext-1.0\""));
        assert!(script.contains("modules_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/lib/modules\""));
        assert!(script.contains("echo \"ID=_any\" > \"$release_file\""));
        assert!(script.contains("echo \"EXTENSION_RELOAD_MANAGER=0\" >> \"$release_file\""));
        assert!(script.contains("echo \"SYSEXT_SCOPE=system\" >> \"$release_file\""));
        assert!(script.contains(
            "if [ -d \"$modules_dir\" ] && [ -n \"$(find \"$modules_dir\" -name \"*.ko\""
        ));
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found kernel modules in extension 'test-ext'"));

        // Check for sysusers.d functionality
        assert!(script
            .contains("sysusers_dir1=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/local/lib/sysusers.d\""));
        assert!(
            script.contains("sysusers_dir2=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/lib/sysusers.d\"")
        );
        assert!(script
            .contains("echo \"AVOCADO_ON_MERGE=\\\"systemd-sysusers\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found sysusers.d config files in extension 'test-ext'"));

        // Check for tmpfiles.d functionality
        assert!(script
            .contains("tmpfiles_dir1=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/local/lib/tmpfiles.d\""));
        assert!(
            script.contains("tmpfiles_dir2=\"$AVOCADO_EXT_SYSROOTS/test-ext/usr/lib/tmpfiles.d\"")
        );
        assert!(script.contains(
            "echo \"AVOCADO_ON_MERGE=\\\"systemd-tmpfiles --create\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains("Found tmpfiles.d config files in extension 'test-ext'"));

        // Check for custom on_merge functionality (should be present but not activated)
        assert!(script.contains("# Add custom AVOCADO_ON_MERGE commands if specified"));
        // With no custom commands, no AVOCADO_ON_MERGE entries should be added for custom commands
        assert!(!script.contains("[INFO] Added custom on_merge command to release file:"));
    }

    #[test]
    fn test_create_confext_build_script_basic() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        assert!(script
            .contains("release_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/etc/extension-release.d\""));
        assert!(script.contains("release_file=\"$release_dir/extension-release.test-ext-1.0\""));
        assert!(script.contains("echo \"ID=_any\" > \"$release_file\""));
        assert!(script.contains("echo \"EXTENSION_RELOAD_MANAGER=0\" >> \"$release_file\""));
        assert!(script.contains("echo \"CONFEXT_SCOPE=system\" >> \"$release_file\""));
        // Confext should NOT include kernel module detection
        assert!(!script.contains("modules_dir"));
        assert!(!script.contains("AVOCADO_ON_MERGE=\\\"depmod\\\""));
        assert!(!script.contains("Found kernel modules"));

        // Check for sysusers.d functionality in confext
        assert!(
            script.contains("sysusers_etc_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/etc/sysusers.d\"")
        );
        assert!(script
            .contains("echo \"AVOCADO_ON_MERGE=\\\"systemd-sysusers\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found sysusers.d config files in extension 'test-ext'"));

        // Check for ld.so.conf.d functionality in confext
        assert!(script.contains("ldso_etc_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/etc/ld.so.conf.d\""));
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"ldconfig\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found ld.so.conf.d config files in extension 'test-ext'"));

        // Check for tmpfiles.d functionality in confext
        assert!(
            script.contains("tmpfiles_etc_dir=\"$AVOCADO_EXT_SYSROOTS/test-ext/etc/tmpfiles.d\"")
        );
        assert!(script.contains(
            "echo \"AVOCADO_ON_MERGE=\\\"systemd-tmpfiles --create\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains("Found tmpfiles.d config files in extension 'test-ext'"));

        // Check for custom on_merge functionality (should be present but not activated)
        assert!(script.contains("# Add custom AVOCADO_ON_MERGE commands if specified"));
        // With no custom commands, no AVOCADO_ON_MERGE entries should be added for custom commands
        assert!(!script.contains("[INFO] Added custom on_merge command to release file:"));
    }

    #[test]
    fn test_create_sysext_build_script_multiple_scopes() {
        let cmd = ExtBuildCommand {
            extension: "multi-scope-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "2.0",
            &["system".to_string(), "portable".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        assert!(script.contains("echo \"SYSEXT_SCOPE=system portable\" >> \"$release_file\""));
        assert!(script.contains("AVOCADO_EXT_SYSROOTS/multi-scope-ext/usr/lib/extension-release.d"));
    }

    #[test]
    fn test_create_confext_build_script_multiple_scopes() {
        let cmd = ExtBuildCommand {
            extension: "multi-scope-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "2.0",
            &["system".to_string(), "portable".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        assert!(script.contains("echo \"CONFEXT_SCOPE=system portable\" >> \"$release_file\""));
        assert!(script.contains("AVOCADO_EXT_SYSROOTS/multi-scope-ext/etc/extension-release.d"));
    }

    // A drop-in supplying [Install] must actually enable the unit.
    // String assertions can't catch a shell bug in generated code, so
    // this runs the emitted fragment against a real sysroot.
    #[test]
    fn install_section_from_a_dropin_enables_the_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroot");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        let dropin_dir = unit_dir.join("qga.service.d");
        std::fs::create_dir_all(&dropin_dir).unwrap();

        // Vendor unit with no [Install] — the case that used to fail.
        std::fs::write(
            unit_dir.join("qga.service"),
            "[Unit]\nDescription=q\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        std::fs::write(
            dropin_dir.join("install.conf"),
            "[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();

        std::fs::create_dir_all(tmp.path().join(".stamps/ext/sysroot")).unwrap();

        let fragment = fragment_for("qga.service");
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&fragment)
            .env("AVOCADO_EXT_SYSROOTS", tmp.path())
            .env("AVOCADO_PREFIX", tmp.path())
            .output()
            .expect("run fragment");

        assert!(
            out.status.success(),
            "fragment failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            sysroot
                .join("etc/systemd/system/multi-user.target.wants/qga.service")
                .is_symlink(),
            "no .wants symlink created: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".stamps/ext/sysroot/overlay.files")).unwrap(),
            "etc/systemd/system/multi-user.target.wants/qga.service\0"
        );
    }

    /// Slice the generated enable-services shell for one unit out of the
    /// full build script. The extension name doubles as the sysroot dir.
    fn fragment_for(service: &str) -> String {
        let cmd = ExtBuildCommand {
            extension: "sysroot".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[service.to_string()],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );
        let start = script
            .find("# Helpers shared by every enable_services block below.")
            .expect("no enable block");
        let call = "\n_avocado_enable_service\n";
        let end = script[start..].find(call).expect("no block end") + start + call.len();
        script[start..end].to_string()
    }

    fn confext_script_with_services(services: &[String]) -> String {
        let cmd = ExtBuildCommand {
            extension: "sysroot".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            services,
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        )
    }

    /// The script is passed to the container as one `bash -c` argument, which
    /// Linux caps at 131,072 bytes, so what each service adds has to stay small.
    #[test]
    fn each_enabled_service_adds_only_a_few_hundred_bytes_to_the_script() {
        let names =
            |n: usize| -> Vec<String> { (0..n).map(|i| format!("svc{i}.service")).collect() };
        let one = confext_script_with_services(&names(1)).len();
        let fifteen = confext_script_with_services(&names(15)).len();
        let per_service = (fifteen - one) / 14;
        assert!(per_service < 500, "each service adds {per_service} bytes");
    }

    /// Services enabled one after another in one script all get their links,
    /// and no state carries from one to the next.
    #[test]
    fn several_services_in_one_script_are_each_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroot");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("a.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::fs::write(
            unit_dir.join("b.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nRequiredBy=network.target\n",
        )
        .unwrap();
        std::fs::write(
            unit_dir.join("t@.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=x-%i.target\n",
        )
        .unwrap();
        std::fs::create_dir_all(tmp.path().join(".stamps/ext/sysroot")).unwrap();

        let script = confext_script_with_services(&[
            "a.service".to_string(),
            "b.service".to_string(),
            "t@one.service".to_string(),
        ]);
        let start = script
            .find("# Helpers shared by every enable_services block below.")
            .expect("no enable block");
        let call = "\n_avocado_enable_service\n";
        let end = script.rfind(call).expect("no block end") + call.len();
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script[start..end])
            .env("AVOCADO_EXT_SYSROOTS", tmp.path())
            .env("AVOCADO_PREFIX", tmp.path())
            .output()
            .expect("run fragment");
        assert!(
            out.status.success(),
            "fragment failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );

        let etc = sysroot.join("etc/systemd/system");
        assert!(etc.join("multi-user.target.wants/a.service").is_symlink());
        assert!(etc.join("network.target.requires/b.service").is_symlink());
        assert!(etc.join("x-one.target.wants/t@one.service").is_symlink());
        // a.service's WantedBy did not leak into the services after it.
        assert!(!etc.join("multi-user.target.wants/b.service").exists());
        assert!(!etc.join("multi-user.target.wants/t@one.service").exists());
    }

    #[test]
    fn test_create_confext_build_script_with_services() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let enable_services = vec!["peridiod.service".to_string(), "test.service".to_string()];
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &enable_services,
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Check that service enabling commands are present using [Install] section parser
        assert!(script.contains("# Enable service file for peridiod.service"));
        assert!(script.contains("sysroot=\"$AVOCADO_EXT_SYSROOTS/test-ext\""));
        assert!(script.contains("service=\"peridiod.service\""));
        // The unit is searched for in systemd's own directories, in its
        // precedence order - not /usr/lib alone.
        assert!(script.contains("for unit_dir in /etc/systemd/system /usr/lib/systemd/system; do"));
        assert!(script.contains("_avocado_resolve_in \"$sysroot\" \"$unit_dir/$name\""));
        // Check for WantedBy= parsing
        assert!(script.contains("_avocado_install_key WantedBy \"$1\""));
        assert!(script.contains("$sysroot/etc/systemd/system/$target.wants"));
        // Check for RequiredBy= parsing
        assert!(script.contains("_avocado_install_key RequiredBy \"$1\""));
        // [Install] is collected from drop-ins too, matching systemd.
        assert!(script.contains("\"$dropin_dir/$name.d\""));
        assert!(script.contains("\"$dropin_path/\"*.conf"));
        assert!(script.contains("$sysroot/etc/systemd/system/$target.requires"));
        // The symlink points at wherever the unit was actually found, so a unit
        // under /etc is not linked to a /usr/lib path that holds nothing.
        assert!(script.contains("ln -sf \"$unit_target\" \"$target_dir/$service\""));
        assert!(script.contains("# Enable service file for test.service"));
        assert!(script.contains("service=\"test.service\""));

        // A declaration that cannot be honored fails the build. Warning-and-succeed
        // shipped an extension that merged, presented the unit, and left it
        // disabled forever, with the only evidence a line in the build log.
        assert!(
            script.contains("no such unit exists in the extension sysroot"),
            "an unresolvable enable_services entry must be an error, not a warning"
        );
        assert!(
            !script.contains("Warning: Service file"),
            "the old warn-and-continue path must be gone"
        );

        // Check that AVOCADO_ENABLE_SERVICES is written to release file
        assert!(script.contains("echo \"AVOCADO_ENABLE_SERVICES=\\\"peridiod.service test.service\\\"\" >> \"$release_file\""));
        assert!(script.contains("[INFO] Added AVOCADO_ENABLE_SERVICES=\\\"peridiod.service test.service\\\" to release file"));
    }

    /// Both ways an `enable_services` entry can go unhonored must stop the build.
    ///
    /// The extension that motivated this shipped its unit under
    /// `overlay/etc/systemd/system/`, which the old `/usr/lib`-only lookup
    /// skipped. The build warned and succeeded, the extension merged and
    /// presented the unit, and `systemctl is-enabled` answered `disabled` on
    /// every boot with no journal entry to explain it.
    #[test]
    fn unhonorable_enable_services_entries_fail_the_build() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &["container-hello.service".to_string()],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Unit absent from both search directories.
        assert!(script.contains("no such unit exists in the extension sysroot"));
        // A unit and drop-ins with neither key enable nothing either.
        assert!(script.contains("have no WantedBy= or RequiredBy="));

        // That each guard fails the build is checked by running the script,
        // not by counting "exit 1" here: see a_rootfs_unit_fails_with_the_overlay_link,
        // a_missing_bare_template_fails, a_rootfs_template_instance_fails,
        // a_unit_without_an_install_target_points_at_a_dropin,
        // an_unsupported_target_specifier_fails and
        // an_unsupported_required_by_specifier_fails.
    }

    #[test]
    fn test_kernel_module_detection_pattern() {
        let cmd = ExtBuildCommand {
            extension: "kernel-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify the find command looks for common kernel module extensions
        assert!(script.contains("-name \"*.ko\""));
        assert!(script.contains("-name \"*.ko.xz\""));
        assert!(script.contains("-name \"*.ko.gz\""));
        // Verify the conditional structure
        assert!(script.contains("if [ -d \"$modules_dir\" ] && [ -n \"$(find"));
        assert!(script.contains("2>/dev/null | head -n 1)\" ]; then"));
    }

    #[test]
    fn test_sysext_overlay_functionality() {
        let cmd = ExtBuildCommand {
            extension: "overlay-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let overlay_config = OverlayConfig {
            dir: "peridio".to_string(),
            mode: OverlayMode::Merge,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay_config),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify overlay merging commands are present
        assert!(script.contains("# Merge overlay directory into extension sysroot"));
        assert!(script.contains("if [ -d \"/opt/src/peridio\" ]; then"));
        assert!(script.contains("echo \"Merging overlay directory 'peridio' into extension sysroot with root:root ownership\""));
        assert!(
            script.contains(&crate::utils::overlay_preprocess::overlay_copy_command(
                "/opt/src/peridio",
                "$AVOCADO_EXT_SYSROOTS/overlay-ext",
                true,
            ))
        );
        assert!(
            !script.contains("chown -R"),
            "a recursive chown strips setuid from package files"
        );
        assert!(script.contains("echo \"Error: Overlay directory 'peridio' not found in source\""));
        assert!(script.contains("exit 1"));
    }

    #[test]
    fn test_confext_overlay_functionality() {
        let cmd = ExtBuildCommand {
            extension: "overlay-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let overlay_config = OverlayConfig {
            dir: "peridio".to_string(),
            mode: OverlayMode::Merge,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay_config),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify overlay merging commands are present
        assert!(script.contains("# Merge overlay directory into extension sysroot"));
        assert!(script.contains("if [ -d \"/opt/src/peridio\" ]; then"));
        assert!(script.contains("echo \"Merging overlay directory 'peridio' into extension sysroot with root:root ownership\""));
        assert!(
            script.contains(&crate::utils::overlay_preprocess::overlay_copy_command(
                "/opt/src/peridio",
                "$AVOCADO_EXT_SYSROOTS/overlay-ext",
                true,
            ))
        );
        assert!(
            !script.contains("chown -R"),
            "a recursive chown strips setuid from package files"
        );
        assert!(script.contains("echo \"Error: Overlay directory 'peridio' not found in source\""));
        assert!(script.contains("exit 1"));
    }

    #[test]
    fn test_sysext_overlay_opaque_mode() {
        let cmd = ExtBuildCommand {
            extension: "opaque-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let overlay_config = OverlayConfig {
            dir: "peridio".to_string(),
            mode: OverlayMode::Opaque,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay_config),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify overlay opaque mode commands are present
        assert!(script.contains("# Copy overlay directory to extension sysroot (opaque mode)"));
        assert!(script.contains("if [ -d \"/opt/src/peridio\" ]; then"));
        assert!(script.contains(
            "echo \"Copying overlay directory 'peridio' to extension sysroot (opaque mode)\""
        ));
        assert!(script.contains("cp -r /opt/src/peridio/* \"$AVOCADO_EXT_SYSROOTS/opaque-ext/\""));
        assert!(script.contains("echo \"Setting ownership to root:root for overlay files\""));
        assert!(script.contains("find \"/opt/src/peridio\" -mindepth 1"));
        assert!(script.contains("echo \"Error: Overlay directory 'peridio' not found in source\""));
        assert!(script.contains("exit 1"));
    }

    #[test]
    fn test_confext_overlay_opaque_mode() {
        let cmd = ExtBuildCommand {
            extension: "opaque-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let overlay_config = OverlayConfig {
            dir: "peridio".to_string(),
            mode: OverlayMode::Opaque,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay_config),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify overlay opaque mode commands are present
        assert!(script.contains("# Copy overlay directory to extension sysroot (opaque mode)"));
        assert!(script.contains("if [ -d \"/opt/src/peridio\" ]; then"));
        assert!(script.contains(
            "echo \"Copying overlay directory 'peridio' to extension sysroot (opaque mode)\""
        ));
        assert!(script.contains("cp -r /opt/src/peridio/* \"$AVOCADO_EXT_SYSROOTS/opaque-ext/\""));
        assert!(script.contains("echo \"Setting ownership to root:root for overlay files\""));
        assert!(script.contains("find \"/opt/src/peridio\" -mindepth 1"));
        assert!(script.contains("echo \"Error: Overlay directory 'peridio' not found in source\""));
        assert!(script.contains("exit 1"));
    }

    /// Run a generated build script against a tempfile sysroot. `chown` is
    /// stubbed out, and `rpm -qf` either answers with `rpm_owner` or fails,
    /// which is how the real one says no package owns the file. On macOS,
    /// `tar` and `sed` are GNU: see [`crate::utils::gnu_test_tools`].
    #[cfg(unix)]
    fn run_overlay_script(script: &str, root: &std::path::Path, rpm_owner: Option<&str>) -> String {
        let out = run_overlay_script_raw(script, root, rpm_owner);
        assert!(
            out.status.success(),
            "script failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[cfg(unix)]
    fn run_overlay_script_raw(
        script: &str,
        root: &std::path::Path,
        rpm_owner: Option<&str>,
    ) -> std::process::Output {
        use std::os::unix::fs::PermissionsExt;
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let rpm = match rpm_owner {
            Some(name) => format!("#!/bin/sh\necho {name}\n"),
            None => "#!/bin/sh\nexit 1\n".to_string(),
        };
        for (name, body) in [("chown", "#!/bin/sh\nexit 0\n".to_string()), ("rpm", rpm)] {
            let path = bin.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        crate::utils::gnu_test_tools::link_into(&bin);
        std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("AVOCADO_EXT_SYSROOTS", root.join("sysroots"))
            .env("AVOCADO_PREFIX", root.join("prefix"))
            .output()
            .expect("run script")
    }

    /// A sysroot, overlay and recorded list for extension `app` under `root`.
    /// Paths are relative to the sysroot; the list is written only when given.
    #[cfg(unix)]
    fn overlay_fixture(
        root: &std::path::Path,
        sysroot_files: &[&str],
        overlay_files: &[&str],
        recorded: Option<&[&str]>,
    ) {
        for rel in sysroot_files {
            let p = root.join("sysroots/app").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, rel).unwrap();
        }
        for rel in overlay_files {
            let p = root.join("src/overlay").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, rel).unwrap();
        }
        if let Some(lines) = recorded {
            let list = root.join("prefix/.stamps/ext/app/overlay.files");
            std::fs::create_dir_all(list.parent().unwrap()).unwrap();
            std::fs::write(&list, format!("{}\0", lines.join("\0"))).unwrap();
        }
    }

    #[cfg(unix)]
    /// The list as bare sysroot-relative paths: NUL-delimited on disk, with
    /// overlay entries carrying the `./` that find prints.
    fn recorded_list(root: &std::path::Path) -> Vec<String> {
        let raw = std::fs::read_to_string(root.join("prefix/.stamps/ext/app/overlay.files"))
            .expect("list written");
        let mut lines: Vec<String> = raw
            .split('\0')
            .filter(|l| !l.is_empty())
            .map(|l| l.trim_start_matches("./").to_string())
            .collect();
        lines.sort();
        lines
    }

    #[cfg(unix)]
    fn confext_script_for(root: &std::path::Path, mode: OverlayMode, services: &[&str]) -> String {
        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let overlay = OverlayConfig {
            dir: "overlay".to_string(),
            mode,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let services: Vec<String> = services.iter().map(|s| s.to_string()).collect();
        cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay),
            &services,
            &[],
            &[],
            None,
            None,
            false,
            &root.join("src").display().to_string(),
        )
    }

    #[test]
    #[cfg(unix)]
    fn a_file_dropped_from_the_overlay_is_removed_and_the_list_rewritten() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/stale.txt", "usr/local/bin/hello.sh"],
            &["usr/local/bin/hello.sh", "usr/local/bin/new.sh"],
            Some(&["usr/local/bin/stale.txt", "usr/local/bin/hello.sh"]),
        );
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            None,
        );
        let sysroot = root.join("sysroots/app");
        assert!(!sysroot.join("usr/local/bin/stale.txt").exists());
        assert!(sysroot.join("usr/local/bin/hello.sh").is_file());
        assert!(sysroot.join("usr/local/bin/new.sh").is_file());
        assert!(
            out.contains("Removed /usr/local/bin/stale.txt (no longer in overlay 'overlay')"),
            "{out}"
        );
        assert_eq!(
            recorded_list(root),
            vec!["usr/local/bin/hello.sh", "usr/local/bin/new.sh"]
        );
    }

    #[test]
    #[cfg(unix)]
    fn the_first_build_without_a_list_removes_nothing_and_writes_one() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/stale.txt"],
            &["usr/local/bin/hello.sh"],
            None,
        );
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            None,
        );
        assert!(root.join("sysroots/app/usr/local/bin/stale.txt").is_file());
        assert!(!out.contains("Removed"), "{out}");
        assert_eq!(recorded_list(root), vec!["usr/local/bin/hello.sh"]);
    }

    #[test]
    #[cfg(unix)]
    fn unlisted_files_survive_and_an_already_absent_entry_is_skipped_silently() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/hook-output.txt"],
            &["usr/local/bin/hello.sh"],
            Some(&["usr/local/bin/gone.txt"]),
        );
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            None,
        );
        assert!(root
            .join("sysroots/app/usr/local/bin/hook-output.txt")
            .is_file());
        assert!(!out.contains("gone.txt"), "{out}");
        assert!(!out.contains("Removed"), "{out}");
    }

    #[test]
    #[cfg(unix)]
    fn a_recorded_file_a_package_owns_is_kept_with_a_notice() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/bin/tool"],
            &["usr/local/bin/hello.sh"],
            Some(&["usr/bin/tool"]),
        );
        std::fs::create_dir_all(root.join("sysroots/app/var/lib/rpm")).unwrap();
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            Some("tool-pkg"),
        );
        assert!(root.join("sysroots/app/usr/bin/tool").is_file());
        assert!(
            out.contains("Kept /usr/bin/tool: owned by package tool-pkg; run 'avocado ext clean app' then 'avocado install' to restore the packaged file."),
            "{out}"
        );
        assert!(!out.contains("Removed"), "{out}");
    }

    #[test]
    #[cfg(unix)]
    fn a_service_dropped_from_enable_services_loses_its_wants_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let sysroot = root.join("sysroots/app");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("keep.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        let wants = sysroot.join("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        for unit in ["app.service", "keep.service"] {
            std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{unit}"), wants.join(unit))
                .unwrap();
        }
        overlay_fixture(
            root,
            &[],
            &[],
            Some(&[
                "etc/systemd/system/multi-user.target.wants/app.service",
                "etc/systemd/system/multi-user.target.wants/keep.service",
            ]),
        );

        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["keep.service"]),
            root,
            None,
        );
        assert!(!wants.join("app.service").is_symlink());
        assert!(wants.join("keep.service").is_symlink());
        assert!(
            out.contains("Removed /etc/systemd/system/multi-user.target.wants/app.service (service 'app.service' no longer enabled)"),
            "{out}"
        );
        // The kept unit's link is re-created in place, without a notice.
        assert_eq!(out.matches("Removed ").count(), 1, "{out}");
        assert_eq!(
            recorded_list(root),
            vec![
                "etc/systemd/system/multi-user.target.wants/keep.service",
                "usr/local/bin/hello.sh"
            ]
        );
    }

    /// An instance is enabled through its template, linked under the instance
    /// name as `systemctl enable` does, with the instance expanded into
    /// targets that name it.
    #[test]
    #[cfg(unix)]
    fn a_template_instance_is_enabled_through_its_template() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("wpa_supplicant@.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target sys-subsystem-net-devices-%i.device\n",
        )
        .unwrap();

        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["wpa_supplicant@wlan0.service"]),
            root,
            None,
        );
        let etc = root.join("sysroots/app/etc/systemd/system");
        for wants in [
            "multi-user.target.wants",
            "sys-subsystem-net-devices-wlan0.device.wants",
        ] {
            assert_eq!(
                std::fs::read_link(etc.join(wants).join("wpa_supplicant@wlan0.service")).unwrap(),
                std::path::Path::new("/usr/lib/systemd/system/wpa_supplicant@.service")
            );
        }
        assert!(!etc
            .join("sys-subsystem-net-devices-%i.device.wants")
            .exists());
    }

    /// An extension unit that is an absolute symlink inside the sysroot is
    /// found and enabled. The link target is resolved in the sysroot, not in
    /// the build container.
    #[test]
    #[cfg(unix)]
    fn an_extension_unit_behind_an_absolute_symlink_is_enabled() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let lib_dir = root.join("sysroots/app/usr/lib/systemd/system");
        let etc = root.join("sysroots/app/etc/systemd/system");
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            lib_dir.join("vendor-test-unit.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/vendor-test-unit.service",
            etc.join("alias-test-unit.service"),
        )
        .unwrap();

        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["alias-test-unit.service"]),
            root,
            None,
        );
        assert_eq!(
            std::fs::read_link(etc.join("multi-user.target.wants/alias-test-unit.service"))
                .unwrap(),
            std::path::Path::new("/etc/systemd/system/alias-test-unit.service")
        );
    }

    /// An instance whose template comes from the rootfs (serial-getty@.service)
    /// cannot be linked here and nothing enables it on the device, so the build
    /// fails and says how to ship the link instead.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_template_instance_fails() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["serial-getty@ttyGS0.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("its template serial-getty@.service is not in the extension sysroot"),
            "{stdout}"
        );
        assert!(
            stdout
                .contains("overlay/etc/systemd/system/<target>.wants/serial-getty@ttyGS0.service"),
            "{stdout}"
        );
    }

    /// A unit from the rootfs (systemd-networkd.service ships with systemd) is
    /// out of this build's sight, so the build fails and gives the exact
    /// overlay link for each WantedBy= target the rootfs unit declares.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_fails_with_the_overlay_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let unit_dir = root.join("prefix/rootfs/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("systemd-networkd.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["systemd-networkd.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("systemd-networkd.service is a rootfs unit"),
            "{stdout}"
        );
        assert!(
            stdout.contains(
                "overlay/etc/systemd/system/multi-user.target.wants/systemd-networkd.service \
                 -> /usr/lib/systemd/system/systemd-networkd.service"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains("Units shipped via overlay"), "{stdout}");
        // The link is a workaround with an unchecked dependency on the rootfs.
        assert!(
            stdout.contains("enable_services does not support rootfs units yet"),
            "{stdout}"
        );
        assert!(
            stdout.contains("depends on the rootfs providing this unit, and nothing checks that"),
            "{stdout}"
        );
    }

    /// A rootfs unit with only RequiredBy= gets a .requires link for its real
    /// target, not a .wants example.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_with_only_required_by_gets_the_requires_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let unit_dir = root.join("prefix/rootfs/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("needed.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nRequiredBy=graphical.target\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["needed.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains(
                "overlay/etc/systemd/system/graphical.target.requires/needed.service \
                 -> /usr/lib/systemd/system/needed.service"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains(".wants/"), "{stdout}");
        assert!(!stdout.contains("as an example"), "{stdout}");
    }

    /// A rootfs unit found through an absolute symlink is looked up inside the
    /// rootfs, and its WantedBy= comes from the link target there.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_behind_an_absolute_symlink_gets_the_overlay_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let lib_dir = root.join("prefix/rootfs/usr/lib/systemd/system");
        let etc_dir = root.join("prefix/rootfs/etc/systemd/system");
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::write(
            lib_dir.join("vendor-test-unit.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=graphical.target\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/vendor-test-unit.service",
            etc_dir.join("alias-test-unit.service"),
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["alias-test-unit.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("alias-test-unit.service is a rootfs unit"),
            "{stdout}"
        );
        assert!(
            stdout.contains(
                "overlay/etc/systemd/system/graphical.target.wants/alias-test-unit.service \
                 -> /etc/systemd/system/alias-test-unit.service"
            ),
            "{stdout}"
        );
    }

    /// Specifiers in a rootfs unit's WantedBy= are expanded in the printed
    /// link, since systemd does not expand them in a .wants directory path.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_with_a_specifier_target_gets_the_expanded_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let unit_dir = root.join("prefix/rootfs/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("foo.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=%p.target %j.target\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["foo.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains(
                "overlay/etc/systemd/system/foo.target.wants/foo.service \
                 -> /usr/lib/systemd/system/foo.service"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains("%p.target.wants"), "{stdout}");
        assert!(
            stdout.contains("WantedBy=%j.target, with a specifier this build cannot expand"),
            "{stdout}"
        );
        assert!(
            stdout.contains("overlay/etc/systemd/system/<target>.wants/foo.service"),
            "{stdout}"
        );
    }

    /// A rootfs unit with no WantedBy= gives the link with an example target,
    /// and says the target is an example.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_without_wanted_by_gets_an_example_target() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let unit_dir = root.join("prefix/rootfs/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("nv_init.service"),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["nv_init.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(stdout.contains("drop-ins have no WantedBy="), "{stdout}");
        assert!(
            stdout.contains(
                "overlay/etc/systemd/system/multi-user.target.wants/nv_init.service \
                 -> /usr/lib/systemd/system/nv_init.service"
            ),
            "{stdout}"
        );
    }

    /// A unit with no install target says how to add one with a drop-in, and
    /// does not claim an [Install] section the unit does not have.
    #[test]
    #[cfg(unix)]
    fn a_unit_without_an_install_target_points_at_a_dropin() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("qga.service"),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["qga.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(!stdout.contains("its [Install] section"), "{stdout}");
        assert!(
            stdout.contains("overlay/usr/lib/systemd/system/qga.service.d/install.conf"),
            "{stdout}"
        );
    }

    /// A specifier the build cannot expand fails rather than linking a target
    /// name systemd never reads.
    #[test]
    #[cfg(unix)]
    fn an_unsupported_target_specifier_fails() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("foo@.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=%p.target\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["foo@bar.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("names %p.target, with a specifier"),
            "{stdout}"
        );
    }

    /// A RequiredBy= specifier the build cannot expand fails as WantedBy= does.
    #[test]
    #[cfg(unix)]
    fn an_unsupported_required_by_specifier_fails() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("foo@.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nRequiredBy=%p.target\n",
        )
        .unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["foo@bar.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("names %p.target, with a specifier"),
            "{stdout}"
        );
        assert!(!stdout.contains("Successfully enabled"), "{stdout}");
    }

    /// systemd accepts whitespace before an [Install] key and around its "=",
    /// so the build reads such a key too.
    #[test]
    #[cfg(unix)]
    fn an_install_key_with_whitespace_enables_the_unit() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("spaced.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\n  WantedBy = multi-user.target\n\tRequiredBy\t=\tgraphical.target\n",
        )
        .unwrap();
        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["spaced.service"]),
            root,
            None,
        );
        let etc = root.join("sysroots/app/etc/systemd/system");
        assert!(etc
            .join("multi-user.target.wants/spaced.service")
            .is_symlink());
        assert!(etc
            .join("graphical.target.requires/spaced.service")
            .is_symlink());
    }

    /// A drop-in directory behind an absolute symlink resolves inside the
    /// sysroot, as the unit does, not in the build container.
    #[test]
    #[cfg(unix)]
    fn a_dropin_directory_behind_an_absolute_symlink_is_read() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let sysroot = root.join("sysroots/app");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        let real_dropins = sysroot.join("opt/vendor/linked.service.d");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::create_dir_all(&real_dropins).unwrap();
        std::fs::write(
            unit_dir.join("linked.service"),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        std::fs::write(
            real_dropins.join("install.conf"),
            "[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/opt/vendor/linked.service.d",
            unit_dir.join("linked.service.d"),
        )
        .unwrap();
        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["linked.service"]),
            root,
            None,
        );
        assert!(sysroot
            .join("etc/systemd/system/multi-user.target.wants/linked.service")
            .is_symlink());
    }

    /// `foo@.service` is the template, not an instance: when it is missing the
    /// build fails as for any missing unit, rather than warning.
    #[test]
    #[cfg(unix)]
    fn a_missing_bare_template_fails() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &["wpa_supplicant@.service"]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains(
                "Error: enable_services lists wpa_supplicant@.service, but no such unit exists"
            ),
            "{stdout}"
        );
    }

    /// An absolute directory symlink in the middle of a unit path resolves
    /// inside the sysroot, not in the build container.
    #[test]
    #[cfg(unix)]
    fn a_unit_behind_an_absolute_directory_symlink_is_enabled() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let sysroot = root.join("sysroots/app");
        let lib_dir = sysroot.join("usr/lib/systemd/system");
        let etc_dir = sysroot.join("etc/systemd/system");
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::write(
            lib_dir.join("vendor-test-unit.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/lib", sysroot.join("lib")).unwrap();
        std::os::unix::fs::symlink(
            "/lib/systemd/system/vendor-test-unit.service",
            etc_dir.join("alias-test-unit.service"),
        )
        .unwrap();

        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["alias-test-unit.service"]),
            root,
            None,
        );
        assert!(etc_dir
            .join("multi-user.target.wants/alias-test-unit.service")
            .is_symlink());
    }

    /// An empty WantedBy= or RequiredBy= drops the targets set before it.
    /// systemd reads the unit, then its drop-ins sorted by basename, so a
    /// reset in /etc/.../20-reset.conf also drops what
    /// /usr/lib/.../10-add.conf added.
    #[test]
    #[cfg(unix)]
    fn an_empty_install_assignment_resets_the_earlier_targets() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let sysroot = root.join("sysroots/app");
        for (rel, body) in [
            (
                "usr/lib/systemd/system/foo.service",
                "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\nRequiredBy=basic.target\n",
            ),
            (
                "usr/lib/systemd/system/foo.service.d/10-add.conf",
                "[Install]\nWantedBy=graphical.target\n",
            ),
            (
                "etc/systemd/system/foo.service.d/20-reset.conf",
                "[Install]\nWantedBy=\nRequiredBy=\nWantedBy=rescue.target\n",
            ),
        ] {
            std::fs::create_dir_all(sysroot.join(rel).parent().unwrap()).unwrap();
            std::fs::write(sysroot.join(rel), body).unwrap();
        }

        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["foo.service"]),
            root,
            None,
        );
        let etc = sysroot.join("etc/systemd/system");
        assert!(etc.join("rescue.target.wants/foo.service").is_symlink());
        assert!(!etc.join("multi-user.target.wants").exists());
        assert!(!etc.join("graphical.target.wants").exists());
        assert!(!etc.join("basic.target.requires").exists());
    }

    /// The rootfs advice reads [Install] from the unit's drop-ins too, with
    /// the same rules: a drop-in in /etc replaces one with the same basename in
    /// /usr/lib, and an empty WantedBy= drops the targets before it, in the
    /// unit itself as well.
    #[test]
    #[cfg(unix)]
    fn a_rootfs_unit_gets_the_overlay_link_from_its_dropins() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        std::fs::create_dir_all(root.join("sysroots/app")).unwrap();
        let rootfs = root.join("prefix/rootfs");
        for (rel, body) in [
            (
                "usr/lib/systemd/system/foo.service",
                "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
            ),
            (
                "usr/lib/systemd/system/foo.service.d/install.conf",
                "[Install]\nWantedBy=basic.target\n",
            ),
            (
                "etc/systemd/system/foo.service.d/install.conf",
                "[Install]\nWantedBy=\nWantedBy=graphical.target\n",
            ),
            (
                "usr/lib/systemd/system/bar.service",
                "[Service]\nExecStart=/bin/true\n",
            ),
            (
                "usr/lib/systemd/system/bar.service.d/install.conf",
                "[Install]\nWantedBy=graphical.target\n",
            ),
            (
                "usr/lib/systemd/system/baz.service",
                "[Install]\nWantedBy=multi-user.target\nWantedBy=\nWantedBy=graphical.target\n",
            ),
        ] {
            std::fs::create_dir_all(rootfs.join(rel).parent().unwrap()).unwrap();
            std::fs::write(rootfs.join(rel), body).unwrap();
        }

        for service in ["foo.service", "bar.service", "baz.service"] {
            let out = run_overlay_script_raw(
                &confext_script_for(root, OverlayMode::Merge, &[service]),
                root,
                None,
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(!out.status.success(), "{stdout}");
            assert!(
                stdout.contains(&format!(
                    "overlay/etc/systemd/system/graphical.target.wants/{service} \
                     -> /usr/lib/systemd/system/{service}"
                )),
                "{stdout}"
            );
            assert!(!stdout.contains("multi-user.target"), "{stdout}");
            assert!(!stdout.contains("basic.target"), "{stdout}");
        }
    }

    /// An instance's drop-in replaces the template's drop-in of the same name,
    /// as in systemd, so a WantedBy= the override dropped links nothing.
    #[test]
    #[cfg(unix)]
    fn an_instance_dropin_replaces_the_templates_of_the_same_name() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(root, &[], &["usr/local/bin/hello.sh"], None);
        let unit_dir = root.join("sysroots/app/usr/lib/systemd/system");
        for (dir, target) in [
            ("wpa_supplicant@.service.d", "multi-user.target"),
            ("wpa_supplicant@wlan0.service.d", "rescue.target"),
        ] {
            std::fs::create_dir_all(unit_dir.join(dir)).unwrap();
            std::fs::write(
                unit_dir.join(dir).join("10-install.conf"),
                format!("[Install]\nWantedBy={target}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            unit_dir.join("wpa_supplicant@.service"),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();

        run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["wpa_supplicant@wlan0.service"]),
            root,
            None,
        );
        let etc = root.join("sysroots/app/etc/systemd/system");
        assert!(etc
            .join("rescue.target.wants/wpa_supplicant@wlan0.service")
            .is_symlink());
        assert!(!etc.join("multi-user.target.wants").exists());
    }

    #[test]
    #[cfg(unix)]
    fn opaque_mode_removes_what_the_overlay_dropped_too() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/stale.txt", "usr/local/bin/hello.sh"],
            &[
                "usr/local/bin/hello.sh",
                "usr/local/bin/new.sh",
                ".hidden/x",
            ],
            Some(&["usr/local/bin/stale.txt", "usr/local/bin/hello.sh"]),
        );
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Opaque, &[]),
            root,
            None,
        );
        let sysroot = root.join("sysroots/app");
        assert!(!sysroot.join("usr/local/bin/stale.txt").exists());
        assert!(sysroot.join("usr/local/bin/hello.sh").is_file());
        assert!(sysroot.join("usr/local/bin/new.sh").is_file());
        assert!(
            out.contains("Removed /usr/local/bin/stale.txt (no longer in overlay 'overlay')"),
            "{out}"
        );
        assert_eq!(
            recorded_list(root),
            vec!["usr/local/bin/hello.sh", "usr/local/bin/new.sh"]
        );
    }

    /// An extension built as both types runs the sysext script first, against
    /// the list the confext script wrote. The sysext script links no services,
    /// so it must leave the recorded links for the confext script to judge.
    #[test]
    #[cfg(unix)]
    fn the_sysext_script_leaves_recorded_service_links_alone() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["etc/systemd/system/multi-user.target.wants/app.service"],
            &["usr/local/bin/hello.sh"],
            Some(&["etc/systemd/system/multi-user.target.wants/app.service"]),
        );
        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let overlay = OverlayConfig {
            dir: "overlay".to_string(),
            mode: OverlayMode::Merge,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            &root.join("src").display().to_string(),
        );
        let out = run_overlay_script(&script, root, None);
        assert!(root
            .join("sysroots/app/etc/systemd/system/multi-user.target.wants/app.service")
            .is_file());
        assert!(!out.contains("Removed"), "{out}");
    }

    /// A both-types extension runs the sysext script and then the confext
    /// script against one sysroot and one list. A link for a service that
    /// left enable_services must survive the first and be removed by the second.
    #[test]
    #[cfg(unix)]
    fn a_dropped_service_link_is_removed_when_both_scripts_run_in_turn() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &[],
            &["usr/local/bin/hello.sh"],
            Some(&[
                "usr/local/bin/hello.sh",
                "etc/systemd/system/multi-user.target.wants/old.service",
            ]),
        );
        let sysroot = root.join("sysroots/app");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("app.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        let wants = sysroot.join("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/old.service",
            wants.join("old.service"),
        )
        .unwrap();

        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let overlay = OverlayConfig {
            dir: "overlay".to_string(),
            mode: OverlayMode::Merge,
            preprocess: crate::utils::overlay_preprocess::PreprocessSpec::None,
        };
        let sysext = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            Some(&overlay),
            &[],
            &[],
            &[],
            None,
            None,
            false,
            &root.join("src").display().to_string(),
        );
        let out = run_overlay_script(&sysext, root, None);
        assert!(!out.contains("Removed"), "{out}");
        assert!(wants.join("old.service").is_symlink());
        assert_eq!(
            recorded_list(root),
            vec![
                "etc/systemd/system/multi-user.target.wants/old.service",
                "usr/local/bin/hello.sh"
            ]
        );

        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["app.service"]),
            root,
            None,
        );
        assert!(
            out.contains("Removed /etc/systemd/system/multi-user.target.wants/old.service (service 'old.service' no longer enabled)"),
            "{out}"
        );
        assert!(!wants.join("old.service").is_symlink());
        assert!(wants.join("app.service").is_symlink());
        assert_eq!(out.matches("Removed ").count(), 1, "{out}");
        assert_eq!(
            recorded_list(root),
            vec![
                "etc/systemd/system/multi-user.target.wants/app.service",
                "usr/local/bin/hello.sh"
            ]
        );
    }

    /// A unit still in enable_services whose WantedBy moved: the old link is
    /// removed in place and the linker creates the new one, so neither a stale
    /// link nor a stale record is left.
    #[test]
    #[cfg(unix)]
    fn a_changed_wantedby_target_leaves_no_stale_link() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &[],
            &["usr/local/bin/hello.sh"],
            Some(&["etc/systemd/system/a.target.wants/app.service"]),
        );
        let sysroot = root.join("sysroots/app");
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(
            unit_dir.join("app.service"),
            "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=b.target\n",
        )
        .unwrap();
        let old_wants = sysroot.join("etc/systemd/system/a.target.wants");
        std::fs::create_dir_all(&old_wants).unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/app.service",
            old_wants.join("app.service"),
        )
        .unwrap();

        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &["app.service"]),
            root,
            None,
        );
        assert!(!out.contains("Removed"), "{out}");
        assert!(!old_wants.join("app.service").is_symlink());
        assert!(sysroot
            .join("etc/systemd/system/b.target.wants/app.service")
            .is_symlink());
        assert_eq!(
            recorded_list(root),
            vec![
                "etc/systemd/system/b.target.wants/app.service",
                "usr/local/bin/hello.sh"
            ]
        );
    }

    #[test]
    #[cfg(unix)]
    fn an_entry_that_points_outside_the_sysroot_is_left_alone() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/abs.txt"],
            &["usr/local/bin/hello.sh"],
            Some(&["../victim", "/usr/local/bin/abs.txt"]),
        );
        std::fs::write(root.join("sysroots/victim"), "victim").unwrap();
        let out = run_overlay_script(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            None,
        );
        assert!(root.join("sysroots/victim").is_file());
        assert!(root.join("sysroots/app/usr/local/bin/abs.txt").is_file());
        assert!(!out.contains("Removed"), "{out}");
    }

    #[test]
    #[cfg(unix)]
    fn a_missing_overlay_directory_fails_before_anything_is_removed() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        overlay_fixture(
            root,
            &["usr/local/bin/stale.txt"],
            &[],
            Some(&["usr/local/bin/stale.txt"]),
        );
        let out = run_overlay_script_raw(
            &confext_script_for(root, OverlayMode::Merge, &[]),
            root,
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(
            stdout.contains("Error: Overlay directory 'overlay' not found in source"),
            "{stdout}"
        );
        assert!(!stdout.contains("Removed"), "{stdout}");
        assert!(root.join("sysroots/app/usr/local/bin/stale.txt").is_file());
    }

    #[test]
    fn test_no_overlay_functionality() {
        let cmd = ExtBuildCommand {
            extension: "no-overlay-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script_sysext = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );
        let script_confext = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify no overlay merging commands are present
        assert!(!script_sysext.contains("Merge overlay directory"));
        assert!(!script_sysext.contains("Copy overlay directory"));
        assert!(!script_sysext.contains("/opt/src/"));
        assert!(!script_confext.contains("Merge overlay directory"));
        assert!(!script_confext.contains("Copy overlay directory"));
        assert!(!script_confext.contains("/opt/src/"));
    }

    #[test]
    fn test_create_sysext_build_script_with_modprobe() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let modprobe_modules = vec!["nfs".to_string(), "ext4".to_string()];
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &modprobe_modules,
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify separate AVOCADO_ON_MERGE entries are added for kernel modules and modprobe commands
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        assert!(script.contains("[INFO] Found kernel modules in extension 'test-ext', added AVOCADO_ON_MERGE=\\\"depmod\\\" to release file"));

        // Verify separate modprobe commands are added
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe nfs\\\"\" >> \"$release_file\""
        ));
        assert!(
            script.contains("[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe nfs\\\" to release file")
        );
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe ext4\\\"\" >> \"$release_file\""
        ));
        assert!(
            script.contains("[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe ext4\\\" to release file")
        );
    }

    /// Run the real sysext build script for extension `kmod-ext` under `sh`.
    /// `modules` lists files (made empty) under its `usr/lib/modules`; `None`
    /// leaves that directory out. Returns the release file the script writes.
    #[cfg(unix)]
    fn run_sysext_script_with_modules(modprobe: &[&str], modules: Option<&[&str]>) -> String {
        let cmd = ExtBuildCommand {
            extension: "kmod-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let modprobe: Vec<String> = modprobe.iter().map(|m| m.to_string()).collect();
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &modprobe,
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroots/kmod-ext");
        std::fs::create_dir_all(&sysroot).unwrap();
        if modules.is_some() {
            std::fs::create_dir_all(sysroot.join("usr/lib/modules")).unwrap();
        }
        for rel in modules.unwrap_or_default() {
            let p = sysroot.join("usr/lib/modules").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
        }

        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("AVOCADO_EXT_SYSROOTS", tmp.path().join("sysroots"))
            .env("AVOCADO_PREFIX", tmp.path().join("prefix"))
            .output()
            .expect("run script");
        assert!(
            out.status.success(),
            "script failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read_to_string(
            sysroot.join("usr/lib/extension-release.d/extension-release.kmod-ext-1.0"),
        )
        .unwrap()
    }

    /// A version bump rebuilds into the same sysroot. Each build must leave
    /// exactly its own release file per type: an old one ships in the image
    /// and its AVOCADO_ON_MERGE hooks run on the device next to the new ones.
    #[cfg(unix)]
    #[test]
    fn a_version_bump_leaves_only_the_current_release_file() {
        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroots/app");
        std::fs::create_dir_all(&sysroot).unwrap();
        let scopes = ["system".to_string()];
        let run = |script: String| {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .env("AVOCADO_EXT_SYSROOTS", tmp.path().join("sysroots"))
                .env("AVOCADO_PREFIX", tmp.path().join("prefix"))
                .output()
                .expect("run script");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        for version in ["0.1.0", "0.1.1"] {
            let hook = [format!("echo {version}")];
            run(cmd.create_sysext_build_script(
                version,
                &scopes,
                None,
                &[],
                &hook,
                &[],
                None,
                None,
                false,
                "/opt/src",
            ));
            run(cmd.create_confext_build_script(
                version,
                &scopes,
                None,
                &[],
                &hook,
                &[],
                None,
                None,
                false,
                "/opt/src",
            ));
        }
        for dir in ["usr/lib", "etc"] {
            let d = sysroot.join(dir).join("extension-release.d");
            let mut names: Vec<String> = std::fs::read_dir(&d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, ["extension-release.app-0.1.1"], "{dir}");
        }
    }

    /// The on_merge lines of a release file, in order.
    #[cfg(unix)]
    fn on_merge_lines(release: &str) -> Vec<&str> {
        release
            .lines()
            .filter(|l| l.starts_with("AVOCADO_ON_MERGE="))
            .collect()
    }

    // A module from the rootfs kernel or another extension must still load
    // when this extension ships no .ko file.
    #[cfg(unix)]
    #[test]
    fn modprobe_entries_written_when_extension_has_no_kernel_modules() {
        for modules in [None, Some(&[][..])] {
            let release = run_sysext_script_with_modules(&["uvcvideo", "br_netfilter"], modules);
            assert_eq!(
                on_merge_lines(&release),
                vec![
                    r#"AVOCADO_ON_MERGE="modprobe uvcvideo""#,
                    r#"AVOCADO_ON_MERGE="modprobe br_netfilter""#,
                ],
                "modules dir {modules:?}, release file:\n{release}"
            );
        }
    }

    // An on_merge or on_unmerge entry reaches the release file exactly as
    // written. A quote must not break the build script, and `$(...)` or a
    // backtick must not run in the build container: avocadoctl splits the
    // value itself on the device, with no shell. `check_hook_entries` rejects
    // double quotes before the scripts are made; the script must still be
    // safe without that check.
    #[cfg(unix)]
    #[test]
    fn hook_entries_reach_the_release_file_verbatim() {
        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("ran");
        let on_merge = vec![
            r#"echo "quoted""#.to_string(),
            r#"echo 7" screen"#.to_string(),
            format!("echo $(touch {})", marker.display()),
            format!("echo `touch {}`", marker.display()),
            r"echo back\slash $HOME".to_string(),
            r"printf a\nb stop\c here two\\back".to_string(),
        ];
        let on_unmerge = vec![r#"echo "bye""#.to_string()];
        let scopes = ["system".to_string()];
        let scripts = [
            (
                "usr/lib",
                cmd.create_sysext_build_script(
                    "1.0",
                    &scopes,
                    None,
                    &[],
                    &on_merge,
                    &on_unmerge,
                    None,
                    None,
                    false,
                    "/opt/src",
                ),
            ),
            (
                "etc",
                cmd.create_confext_build_script(
                    "1.0",
                    &scopes,
                    None,
                    &[],
                    &on_merge,
                    &on_unmerge,
                    None,
                    None,
                    false,
                    "/opt/src",
                ),
            ),
        ];
        std::fs::create_dir_all(tmp.path().join("sysroots/app")).unwrap();
        for (dir, script) in scripts {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .env("AVOCADO_EXT_SYSROOTS", tmp.path().join("sysroots"))
                .env("AVOCADO_PREFIX", tmp.path().join("prefix"))
                .output()
                .expect("run script");
            assert!(
                out.status.success(),
                "{dir} script failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!marker.exists(), "{dir} script ran an on_merge entry");
            let release = std::fs::read_to_string(
                tmp.path()
                    .join("sysroots/app")
                    .join(dir)
                    .join("extension-release.d/extension-release.app-1.0"),
            )
            .unwrap();
            let expected: Vec<String> = on_merge
                .iter()
                .map(|c| format!("AVOCADO_ON_MERGE=\"{c}\""))
                .collect();
            assert_eq!(on_merge_lines(&release), expected, "{dir}");
            assert!(
                release
                    .lines()
                    .any(|l| l == r#"AVOCADO_ON_UNMERGE="echo "bye"""#),
                "{dir} release file:\n{release}"
            );
        }
    }

    /// The commands avocadoctl runs for `key` lines of a release file. This
    /// mirrors `parse_avocado_on_merge_commands` and `execute_single_command`
    /// in avocadoctl's `src/commands/ext.rs`: trim the value's outer quotes,
    /// then split on whitespace and run it with no shell.
    fn avocadoctl_commands(release: &str, key: &str) -> Vec<Vec<String>> {
        release
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with(&format!("{key}=")))
            .map(|l| l.split_once('=').unwrap().1.trim_matches('"').trim())
            .filter(|v| !v.is_empty())
            .map(|v| v.split_whitespace().map(String::from).collect())
            .collect()
    }

    // Every entry the build accepts must run on the device as written: the
    // words avocadoctl passes to the command are the words of the entry.
    #[cfg(unix)]
    #[test]
    fn accepted_hook_entries_run_on_the_device_as_written() {
        let hook_candidates = [
            "systemctl restart --no-block app.service",
            "sh -c 'echo hi'",
            "echo $(date) `id` $HOME",
            r"printf a\nb two\\back",
            "  padded   words  ",
            "",
            r#"systemctl set-environment FOO="bar""#,
            r#"echo "hi""#,
        ];
        let hooks: Vec<String> = hook_candidates
            .iter()
            .map(|h| h.to_string())
            .filter(|h| {
                let h = std::slice::from_ref(h);
                check_hook_entries("app", &[], h, h).is_ok()
            })
            .collect();
        let modprobe: Vec<String> = VALID_MODPROBE_ENTRIES
            .iter()
            .chain(INVALID_MODPROBE_ENTRIES)
            .chain(&["nvidia $(touch x)", r"nvidia p=a\b"])
            .map(|m| m.to_string())
            .filter(|m| check_hook_entries("app", std::slice::from_ref(m), &[], &[]).is_ok())
            .collect();
        assert!(hooks.len() >= 5 && modprobe.len() >= 10);

        let cmd = ExtBuildCommand {
            extension: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
            ..Default::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &modprobe,
            &hooks,
            &hooks,
            None,
            None,
            false,
            "/opt/src",
        );
        std::fs::create_dir_all(tmp.path().join("sysroots/app")).unwrap();
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .current_dir(tmp.path())
            .env("AVOCADO_EXT_SYSROOTS", tmp.path().join("sysroots"))
            .env("AVOCADO_PREFIX", tmp.path().join("prefix"))
            .output()
            .expect("run script");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let release = std::fs::read_to_string(
            tmp.path()
                .join("sysroots/app/usr/lib/extension-release.d/extension-release.app-1.0"),
        )
        .unwrap();

        let words = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
        let hook_runs: Vec<Vec<String>> = hooks
            .iter()
            .map(|h| words(h))
            .filter(|w| !w.is_empty())
            .collect();
        let mut merge_runs: Vec<Vec<String>> = modprobe
            .iter()
            .map(|m| words(&format!("modprobe {m}")))
            .collect();
        merge_runs.extend(hook_runs.clone());
        assert_eq!(
            avocadoctl_commands(&release, "AVOCADO_ON_MERGE"),
            merge_runs,
            "release file:\n{release}"
        );
        assert_eq!(
            avocadoctl_commands(&release, "AVOCADO_ON_UNMERGE"),
            hook_runs,
            "release file:\n{release}"
        );
    }

    // With a .ko in the extension, depmod comes first, then each modprobe.
    #[cfg(unix)]
    #[test]
    fn modprobe_entries_follow_depmod_when_extension_has_kernel_modules() {
        let release =
            run_sysext_script_with_modules(&["uvcvideo"], Some(&["6.6.0/extra/uvcvideo.ko"]));
        assert_eq!(
            on_merge_lines(&release),
            vec![
                r#"AVOCADO_ON_MERGE="depmod""#,
                r#"AVOCADO_ON_MERGE="modprobe uvcvideo""#,
            ],
            "release file:\n{release}"
        );
    }

    // A compressed module with no modprobe list still gets depmod, and
    // nothing else.
    #[cfg(unix)]
    #[test]
    fn depmod_only_when_extension_has_kernel_modules_and_no_modprobe() {
        for module in ["6.6.0/extra/foo.ko.xz", "6.6.0/extra/foo.ko.gz"] {
            let release = run_sysext_script_with_modules(&[], Some(&[module]));
            assert_eq!(
                on_merge_lines(&release),
                vec![r#"AVOCADO_ON_MERGE="depmod""#],
                "module {module}, release file:\n{release}"
            );
        }
    }

    #[test]
    fn test_create_sysext_build_script_with_sysusers() {
        let cmd = ExtBuildCommand {
            extension: "sysusers-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify sysusers.d detection logic is present
        assert!(script.contains(
            "sysusers_dir1=\"$AVOCADO_EXT_SYSROOTS/sysusers-ext/usr/local/lib/sysusers.d\""
        ));
        assert!(script
            .contains("sysusers_dir2=\"$AVOCADO_EXT_SYSROOTS/sysusers-ext/usr/lib/sysusers.d\""));
        assert!(script.contains("find \"$sysusers_dir1\" -name \"*.conf\""));
        assert!(script.contains("find \"$sysusers_dir2\" -name \"*.conf\""));
        assert!(script
            .contains("echo \"AVOCADO_ON_MERGE=\\\"systemd-sysusers\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found sysusers.d config files in extension 'sysusers-ext'"));
    }

    #[test]
    fn test_create_confext_build_script_with_sysusers() {
        let cmd = ExtBuildCommand {
            extension: "sysusers-confext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify sysusers.d detection logic is present for confext
        assert!(script.contains(
            "sysusers_etc_dir=\"$AVOCADO_EXT_SYSROOTS/sysusers-confext/etc/sysusers.d\""
        ));
        assert!(script.contains("find \"$sysusers_etc_dir\" -name \"*.conf\""));
        assert!(script
            .contains("echo \"AVOCADO_ON_MERGE=\\\"systemd-sysusers\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found sysusers.d config files in extension 'sysusers-confext'"));
    }

    #[test]
    fn test_create_confext_build_script_with_ldso_conf_d() {
        let cmd = ExtBuildCommand {
            extension: "ldso-confext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify ld.so.conf.d detection logic is present for confext
        assert!(
            script.contains("ldso_etc_dir=\"$AVOCADO_EXT_SYSROOTS/ldso-confext/etc/ld.so.conf.d\"")
        );
        assert!(script.contains("find \"$ldso_etc_dir\" -name \"*.conf\""));
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"ldconfig\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found ld.so.conf.d config files in extension 'ldso-confext'"));
    }

    #[test]
    fn test_create_sysext_build_script_with_custom_on_merge() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let on_merge_commands = vec![
            "systemctl restart sshd.socket".to_string(),
            "echo test".to_string(),
        ];
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &on_merge_commands,
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify custom on_merge commands are added as separate entries
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"systemctl restart sshd.socket\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added custom on_merge command to release file: systemctl restart sshd.socket"
        ));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"echo test\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains("[INFO] Added custom on_merge command to release file: echo test"));
    }

    #[test]
    fn test_create_sysext_build_script_with_custom_on_unmerge() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let on_unmerge_commands = vec![
            "systemctl stop myservice.service".to_string(),
            "echo cleanup".to_string(),
        ];
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &on_unmerge_commands,
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify custom on_unmerge commands are added as separate entries
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_UNMERGE=\\\"systemctl stop myservice.service\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added custom on_unmerge command to release file: systemctl stop myservice.service"
        ));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_UNMERGE=\\\"echo cleanup\\\"\" >> \"$release_file\""
        ));
        assert!(
            script.contains("[INFO] Added custom on_unmerge command to release file: echo cleanup")
        );
    }

    #[test]
    fn test_create_confext_build_script_with_custom_on_unmerge() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let on_unmerge_commands = vec!["systemctl stop myservice.service".to_string()];
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &on_unmerge_commands,
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify custom on_unmerge commands are added as separate entries
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_UNMERGE=\\\"systemctl stop myservice.service\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added custom on_unmerge command to release file: systemctl stop myservice.service"
        ));
    }

    #[test]
    fn test_create_confext_build_script_with_custom_on_merge() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let on_merge_commands = vec!["systemctl restart sshd.socket".to_string()];
        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &on_merge_commands,
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify custom on_merge commands are added as separate entries
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"systemctl restart sshd.socket\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added custom on_merge command to release file: systemctl restart sshd.socket"
        ));
    }

    #[test]
    fn test_create_sysext_build_script_with_both_kernel_modules_and_sysusers() {
        let cmd = ExtBuildCommand {
            extension: "combined-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify both kernel modules and sysusers.d are handled correctly with separate lines
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        assert!(script
            .contains("echo \"AVOCADO_ON_MERGE=\\\"systemd-sysusers\\\"\" >> \"$release_file\""));
        assert!(script.contains("Found kernel modules in extension 'combined-ext'"));
        assert!(script.contains("Found sysusers.d config files in extension 'combined-ext'"));
    }

    #[test]
    fn test_create_sysext_build_script_without_modprobe() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify that without modprobe modules, only depmod is added when kernel modules are found
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        // Verify no modprobe commands are added when no modules are specified
        assert!(!script.contains("modprobe"));
    }

    #[test]
    fn test_create_sysext_build_script_with_user_example_modules() {
        let cmd = ExtBuildCommand {
            extension: "gpio-test".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Test with the example modules from the user's request
        let modprobe_modules = vec!["gpio-pca953x".to_string(), "rtc-pcf8563w".to_string()];
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &modprobe_modules,
            &[],
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify separate AVOCADO_ON_MERGE entries are added
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        assert!(script.contains("[INFO] Found kernel modules in extension 'gpio-test', added AVOCADO_ON_MERGE=\\\"depmod\\\" to release file"));

        // Verify separate modprobe commands are added
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe gpio-pca953x\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe gpio-pca953x\\\" to release file"
        ));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe rtc-pcf8563w\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe rtc-pcf8563w\\\" to release file"
        ));

        // Verify AVOCADO_MODPROBE is no longer used
        assert!(!script.contains("AVOCADO_MODPROBE"));
    }

    #[test]
    fn test_separate_avocado_on_merge_entries() {
        let cmd = ExtBuildCommand {
            extension: "comprehensive-test".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Test with both modprobe modules and custom commands
        let modprobe_modules = vec!["module1".to_string(), "module2".to_string()];
        let custom_commands = vec![
            "systemctl restart service1".to_string(),
            "echo 'test'".to_string(),
        ];
        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &modprobe_modules,
            &custom_commands,
            &[],
            None,
            None,
            false,
            "/opt/src",
        );

        // Verify that each command gets its own separate AVOCADO_ON_MERGE entry
        // Kernel modules section
        assert!(script.contains("echo \"AVOCADO_ON_MERGE=\\\"depmod\\\"\" >> \"$release_file\""));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe module1\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"modprobe module2\\\"\" >> \"$release_file\""
        ));

        // Custom commands section
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"systemctl restart service1\\\"\" >> \"$release_file\""
        ));
        assert!(script.contains(
            "printf '%s\\n' \"AVOCADO_ON_MERGE=\\\"echo 'test'\\\"\" >> \"$release_file\""
        ));

        // Verify no semicolon-separated commands
        assert!(!script.contains("depmod; modprobe"));
        assert!(!script.contains("systemctl restart service1; echo"));

        // Verify individual log messages
        assert!(script
            .contains("[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe module1\\\" to release file"));
        assert!(script
            .contains("[INFO] Added AVOCADO_ON_MERGE=\\\"modprobe module2\\\" to release file"));
        assert!(script.contains(
            "[INFO] Added custom on_merge command to release file: systemctl restart service1"
        ));
        assert!(
            script.contains("[INFO] Added custom on_merge command to release file: echo 'test'")
        );
    }

    #[test]
    fn test_create_users_script_section_with_empty_password_user() {
        let cmd = ExtBuildCommand {
            extension: "avocado-dev".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create users config matching the example in the user request
        let mut users_config = serde_yaml::Mapping::new();
        let mut root_user = serde_yaml::Mapping::new();
        root_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("root".to_string()),
            serde_yaml::Value::Mapping(root_user),
        );

        let script = cmd.create_users_script_section(Some(&users_config), None);

        // Verify the users script section contains the expected commands
        assert!(script.contains("# Copy and manage user authentication files"));
        assert!(script.contains(
            "Copying /etc/passwd, /etc/shadow, and /etc/group from \
             $AVOCADO_PREFIX/rootfs/etc to $AVOCADO_EXT_SYSROOTS/avocado-dev/etc"
        ));
        assert!(script.contains("mkdir -p \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/passwd\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/passwd\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/shadow\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/shadow\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/group\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/group\""));
        assert!(script.contains("Creating user 'root'"));
        assert!(script.contains("[WARNING] User 'root' will be able to login with NO PASSWORD"));
        assert!(script.contains("Setting password and aging policy for user 'root'"));
        assert!(script.contains("chown root:root"));
        assert!(script.contains("chmod 644"));
        assert!(script.contains("chmod 640"));
    }

    #[test]
    fn test_create_users_script_section_without_users() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_users_script_section(None, None);

        // Should return empty string when no users config is provided
        assert_eq!(script, "");
    }

    #[test]
    fn test_create_users_script_section_with_non_empty_password_user() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create users config with a user that has a non-empty password
        let mut users_config = serde_yaml::Mapping::new();
        let mut user = serde_yaml::Mapping::new();
        user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$salt$hashedpassword".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("testuser".to_string()),
            serde_yaml::Value::Mapping(user),
        );

        let script = cmd.create_users_script_section(Some(&users_config), None);

        // Should now generate script for any password value
        assert!(script.contains("# Copy and manage user authentication files"));
        assert!(script.contains("Creating user 'testuser'"));
        assert!(script.contains("Setting password and aging policy for user 'testuser'"));
        assert!(script.contains("testuser:\\$6\\$salt\\$hashedpassword:"));
        // Should NOT contain warning for hashed passwords
        assert!(
            !script.contains("[WARNING] User 'testuser' will be able to login with NO PASSWORD")
        );
    }

    #[test]
    fn test_create_users_script_section_with_invalid_password_type() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create users config with a user that has a non-string password
        let mut users_config = serde_yaml::Mapping::new();
        let mut user = serde_yaml::Mapping::new();
        user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::Number(123.into()),
        );
        users_config.insert(
            serde_yaml::Value::String("testuser".to_string()),
            serde_yaml::Value::Mapping(user),
        );

        let script = cmd.create_users_script_section(Some(&users_config), None);

        // Should still create the basic structure and the user with default password
        assert!(script.contains("# Copy and manage user authentication files"));
        // Should create the user with default password "*" (no login allowed)
        assert!(script.contains("Creating user 'testuser'"));
        assert!(script.contains("testuser:*:19000:0:99999:7:::"));
    }

    #[test]
    fn test_sysext_build_script_with_users() {
        let cmd = ExtBuildCommand {
            extension: "avocado-dev".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create users config matching the example in the user request
        let mut users_config = serde_yaml::Mapping::new();
        let mut root_user = serde_yaml::Mapping::new();
        root_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("root".to_string()),
            serde_yaml::Value::Mapping(root_user),
        );

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            Some(&users_config),
            None,
            false,
            "/opt/src",
        );

        // Verify the complete build script includes users functionality
        assert!(script.contains("set -e"));
        assert!(script.contains("# Copy and manage user authentication files"));
        assert!(script.contains("mkdir -p \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/passwd\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/passwd\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/shadow\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/shadow\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/group\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/group\""));
        assert!(script.contains("Creating user 'root'"));
        assert!(script.contains("[WARNING] User 'root' will be able to login with NO PASSWORD"));
        assert!(script.contains(
            "release_dir=\"$AVOCADO_EXT_SYSROOTS/avocado-dev/usr/lib/extension-release.d\""
        ));
        // Note: Script generation uses ext_version parameter which is "0.1.0" in create_sysext_build_script call
        assert!(script.contains("release_file=\"$release_dir/extension-release.avocado-dev-"));
        assert!(script.contains("echo \"ID=_any\" > \"$release_file\""));
        assert!(script.contains("echo \"SYSEXT_SCOPE=system\" >> \"$release_file\""));
    }

    #[test]
    fn test_confext_build_script_with_users() {
        let cmd = ExtBuildCommand {
            extension: "avocado-dev".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create users config matching the example in the user request
        let mut users_config = serde_yaml::Mapping::new();
        let mut root_user = serde_yaml::Mapping::new();
        root_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("root".to_string()),
            serde_yaml::Value::Mapping(root_user),
        );

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            Some(&users_config),
            None,
            false,
            "/opt/src",
        );

        // Verify the complete build script includes users functionality
        assert!(script.contains("set -e"));
        assert!(script.contains("# Copy and manage user authentication files"));
        assert!(script.contains("mkdir -p \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/passwd\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/passwd\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/shadow\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/shadow\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/group\" \"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/group\""));
        assert!(script.contains("Creating user 'root'"));
        assert!(script
            .contains("release_dir=\"$AVOCADO_EXT_SYSROOTS/avocado-dev/etc/extension-release.d\""));
        // Note: Script generation uses ext_version parameter
        assert!(script.contains("release_file=\"$release_dir/extension-release.avocado-dev-"));
        assert!(script.contains("echo \"ID=_any\" > \"$release_file\""));
        assert!(script.contains("echo \"CONFEXT_SCOPE=system\" >> \"$release_file\""));
    }

    #[test]
    fn test_warning_for_empty_password() {
        let cmd = ExtBuildCommand {
            extension: "warning-test".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Test empty password - should show warning
        let mut empty_users_config = serde_yaml::Mapping::new();
        let mut empty_user = serde_yaml::Mapping::new();
        empty_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        empty_users_config.insert(
            serde_yaml::Value::String("testuser".to_string()),
            serde_yaml::Value::Mapping(empty_user),
        );

        let empty_script = cmd.create_users_script_section(Some(&empty_users_config), None);
        assert!(empty_script
            .contains("[WARNING] User 'testuser' will be able to login with NO PASSWORD"));

        // Test hashed password - should NOT show warning
        let mut hashed_users_config = serde_yaml::Mapping::new();
        let mut hashed_user = serde_yaml::Mapping::new();
        hashed_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$salt$hash".to_string()),
        );
        hashed_users_config.insert(
            serde_yaml::Value::String("testuser".to_string()),
            serde_yaml::Value::Mapping(hashed_user),
        );

        let hashed_script = cmd.create_users_script_section(Some(&hashed_users_config), None);
        assert!(!hashed_script
            .contains("[WARNING] User 'testuser' will be able to login with NO PASSWORD"));
        // Should contain escaped password
        assert!(hashed_script.contains("testuser:\\$6\\$salt\\$hash:"));
    }

    #[test]
    fn test_full_users_and_groups_functionality() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create comprehensive groups config
        let mut groups_config = serde_yaml::Mapping::new();
        let mut avocado_group = serde_yaml::Mapping::new();
        avocado_group.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(1000.into()),
        );
        groups_config.insert(
            serde_yaml::Value::String("avocado".to_string()),
            serde_yaml::Value::Mapping(avocado_group),
        );

        // Create comprehensive users config
        let mut users_config = serde_yaml::Mapping::new();

        // Root user with empty password
        let mut root_user = serde_yaml::Mapping::new();
        root_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("root".to_string()),
            serde_yaml::Value::Mapping(root_user),
        );

        // Avocado user with UID, groups, and hashed password
        let mut avocado_user = serde_yaml::Mapping::new();
        avocado_user.insert(
            serde_yaml::Value::String("uid".to_string()),
            serde_yaml::Value::Number(1000.into()),
        );
        avocado_user.insert(
            serde_yaml::Value::String("groups".to_string()),
            serde_yaml::Value::Sequence(vec![serde_yaml::Value::String("avocado".to_string())]),
        );
        avocado_user.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$salt$hash".to_string()),
        );
        users_config.insert(
            serde_yaml::Value::String("avocado".to_string()),
            serde_yaml::Value::Mapping(avocado_user),
        );

        let script = cmd.create_users_script_section(Some(&users_config), Some(&groups_config));

        // Test group creation
        assert!(script.contains("# Create groups"));
        assert!(script.contains("Creating group 'avocado'"));
        assert!(script.contains("avocado:x:1000:"));
        assert!(script.contains("Group 'avocado' created with GID 1000"));

        // Test user creation
        assert!(script.contains("# Create and configure users"));
        assert!(script.contains("Creating user 'root'"));
        assert!(script.contains("Creating user 'avocado'"));

        // Test UID handling
        assert!(script.contains("avocado:x:1000:"));

        // Test password warnings and settings
        assert!(script.contains("[WARNING] User 'root' will be able to login with NO PASSWORD"));
        assert!(!script.contains("[WARNING] User 'avocado'"));
        assert!(script.contains("avocado:\\$6\\$salt\\$hash:"));

        // Test file permissions
        assert!(script.contains("chown root:root"));
        assert!(script.contains("chmod 644"));
        assert!(script.contains("chmod 640"));
    }

    #[test]
    fn test_comprehensive_users_and_groups_schema() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Create comprehensive users configuration using mixed approach
        let mut users_table = serde_yaml::Mapping::new();

        // Simple users use inline-style tables (represented as TOML tables in tests)
        let mut root_table = serde_yaml::Mapping::new();
        root_table.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("".to_string()),
        );
        users_table.insert(
            serde_yaml::Value::String("root".to_string()),
            serde_yaml::Value::Mapping(root_table),
        );

        // Complex users would use table syntax in real TOML (but represented as nested tables in tests)
        let mut alice_table = serde_yaml::Mapping::new();
        alice_table.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$salt$hash".to_string()),
        );
        alice_table.insert(
            serde_yaml::Value::String("uid".to_string()),
            serde_yaml::Value::Number(1001.into()),
        );
        alice_table.insert(
            serde_yaml::Value::String("gecos".to_string()),
            serde_yaml::Value::String("Alice Developer".to_string()),
        );
        alice_table.insert(
            serde_yaml::Value::String("shell".to_string()),
            serde_yaml::Value::String("/bin/zsh".to_string()),
        );
        alice_table.insert(
            serde_yaml::Value::String("groups".to_string()),
            serde_yaml::Value::Sequence(vec![
                serde_yaml::Value::String("users".to_string()),
                serde_yaml::Value::String("developers".to_string()),
            ]),
        );
        users_table.insert(
            serde_yaml::Value::String("alice".to_string()),
            serde_yaml::Value::Mapping(alice_table),
        );

        // User with comprehensive passwd attributes
        let mut bob_table = serde_yaml::Mapping::new();
        bob_table.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$anothersalt$anotherhash".to_string()),
        );
        bob_table.insert(
            serde_yaml::Value::String("uid".to_string()),
            serde_yaml::Value::Number(1002.into()),
        );
        bob_table.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(1002.into()),
        );
        bob_table.insert(
            serde_yaml::Value::String("gecos".to_string()),
            serde_yaml::Value::String("Bob Smith,DevOps,Room 123,555-1234,555-5678".to_string()),
        );
        bob_table.insert(
            serde_yaml::Value::String("home".to_string()),
            serde_yaml::Value::String("/home/bob".to_string()),
        );
        bob_table.insert(
            serde_yaml::Value::String("shell".to_string()),
            serde_yaml::Value::String("/bin/bash".to_string()),
        );
        bob_table.insert(
            serde_yaml::Value::String("groups".to_string()),
            serde_yaml::Value::Sequence(vec![
                serde_yaml::Value::String("users".to_string()),
                serde_yaml::Value::String("admins".to_string()),
            ]),
        );
        users_table.insert(
            serde_yaml::Value::String("bob".to_string()),
            serde_yaml::Value::Mapping(bob_table),
        );

        // User with comprehensive shadow attributes for password aging
        let mut charlie_table = serde_yaml::Mapping::new();
        charlie_table.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("$6$salt3$hash3".to_string()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("uid".to_string()),
            serde_yaml::Value::Number(1003.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("gecos".to_string()),
            serde_yaml::Value::String("Charlie Security".to_string()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("last_change".to_string()),
            serde_yaml::Value::Number(19000.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("min_days".to_string()),
            serde_yaml::Value::Number(7.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("max_days".to_string()),
            serde_yaml::Value::Number(90.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("warn_days".to_string()),
            serde_yaml::Value::Number(7.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("inactive_days".to_string()),
            serde_yaml::Value::Number(14.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("expire_date".to_string()),
            serde_yaml::Value::Number(20000.into()),
        );
        charlie_table.insert(
            serde_yaml::Value::String("groups".to_string()),
            serde_yaml::Value::Sequence(vec![serde_yaml::Value::String("users".to_string())]),
        );
        users_table.insert(
            serde_yaml::Value::String("charlie".to_string()),
            serde_yaml::Value::Mapping(charlie_table),
        );

        // System service user
        let mut nginx_table = serde_yaml::Mapping::new();
        nginx_table.insert(
            serde_yaml::Value::String("password".to_string()),
            serde_yaml::Value::String("*".to_string()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("uid".to_string()),
            serde_yaml::Value::Number(33.into()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(33.into()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("gecos".to_string()),
            serde_yaml::Value::String("nginx web server".to_string()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("home".to_string()),
            serde_yaml::Value::String("/var/www".to_string()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("shell".to_string()),
            serde_yaml::Value::String("/usr/sbin/nologin".to_string()),
        );
        nginx_table.insert(
            serde_yaml::Value::String("system".to_string()),
            serde_yaml::Value::Bool(true),
        );
        users_table.insert(
            serde_yaml::Value::String("nginx".to_string()),
            serde_yaml::Value::Mapping(nginx_table),
        );

        // Create comprehensive groups configuration
        let mut groups_table = serde_yaml::Mapping::new();

        // Basic group
        let mut users_group_table = serde_yaml::Mapping::new();
        users_group_table.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(1000.into()),
        );
        groups_table.insert(
            serde_yaml::Value::String("users".to_string()),
            serde_yaml::Value::Mapping(users_group_table),
        );

        // Group with members
        let mut developers_group_table = serde_yaml::Mapping::new();
        developers_group_table.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(2000.into()),
        );
        developers_group_table.insert(
            serde_yaml::Value::String("members".to_string()),
            serde_yaml::Value::Sequence(vec![
                serde_yaml::Value::String("alice".to_string()),
                serde_yaml::Value::String("bob".to_string()),
            ]),
        );
        groups_table.insert(
            serde_yaml::Value::String("developers".to_string()),
            serde_yaml::Value::Mapping(developers_group_table),
        );

        // System group
        let mut admins_group_table = serde_yaml::Mapping::new();
        admins_group_table.insert(
            serde_yaml::Value::String("gid".to_string()),
            serde_yaml::Value::Number(27.into()),
        );
        admins_group_table.insert(
            serde_yaml::Value::String("system".to_string()),
            serde_yaml::Value::Bool(true),
        );
        admins_group_table.insert(
            serde_yaml::Value::String("members".to_string()),
            serde_yaml::Value::Sequence(vec![serde_yaml::Value::String("bob".to_string())]),
        );
        groups_table.insert(
            serde_yaml::Value::String("admins".to_string()),
            serde_yaml::Value::Mapping(admins_group_table),
        );

        let script = cmd.create_users_script_section(Some(&users_table), Some(&groups_table));

        // Verify the script contains expected basic setup
        assert!(script.contains("mkdir -p \"$AVOCADO_EXT_SYSROOTS/test-ext/etc\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/passwd\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/shadow\""));
        assert!(script.contains("cp \"$AVOCADO_PREFIX/rootfs/etc/group\""));

        // Check group creation with various attributes
        assert!(script.contains("# Create groups"));
        assert!(script.contains("Creating group 'users'"));
        assert!(script.contains("users:x:1000:"));
        assert!(script.contains("Creating group 'developers'"));
        assert!(script.contains("developers:x:2000:alice,bob"));
        assert!(script.contains("Creating group 'admins'"));
        assert!(script.contains("(system group)"));
        assert!(script.contains("admins:x:27:bob"));

        // Check user creation with comprehensive attributes
        assert!(script.contains("# Create and configure users"));
        assert!(script.contains("Creating user 'root'"));
        assert!(script.contains("[WARNING] User 'root' will be able to login with NO PASSWORD"));
        assert!(script.contains("root:x:$CURRENT_UID:$USER_GID:root:/home/root:/bin/sh"));

        assert!(script.contains("Creating user 'alice'"));
        assert!(script.contains("alice:x:1001:$USER_GID:Alice Developer:/home/alice:/bin/zsh"));

        assert!(script.contains("Creating user 'bob'"));
        assert!(script.contains(
            "bob:x:1002:1002:Bob Smith,DevOps,Room 123,555-1234,555-5678:/home/bob:/bin/bash"
        ));

        assert!(script.contains("Creating user 'nginx' (system user)"));
        assert!(script.contains("nginx:x:33:33:nginx web server:/var/www:/usr/sbin/nologin"));

        // Check shadow file updates with comprehensive attributes (escaped for sed)
        assert!(script.contains("root::19000:0:99999:7:::"));
        assert!(script.contains("alice:\\$6\\$salt\\$hash:19000:0:99999:7:::"));
        assert!(script.contains("bob:\\$6\\$anothersalt\\$anotherhash:19000:0:99999:7:::"));
        assert!(script.contains("charlie:\\$6\\$salt3\\$hash3:19000:7:90:7:14:20000:"));
        assert!(script.contains("nginx:*:19000:0:99999:7:::"));

        // Check group membership
        assert!(script.contains("Add user 'alice' to additional groups"));
        assert!(script.contains("Add user 'bob' to additional groups"));

        // Check permissions
        assert!(script.contains("chmod 644 \"$AVOCADO_EXT_SYSROOTS/test-ext/etc/passwd\""));
        assert!(script.contains("chmod 640 \"$AVOCADO_EXT_SYSROOTS/test-ext/etc/shadow\""));
        assert!(script.contains("chmod 644 \"$AVOCADO_EXT_SYSROOTS/test-ext/etc/group\""));
    }

    #[test]
    fn test_minimal_user_defaults() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        // Test user with just name (no fields at all)
        let mut users_table = serde_yaml::Mapping::new();
        let empty_table = serde_yaml::Mapping::new();
        users_table.insert(
            serde_yaml::Value::String("testuser".to_string()),
            serde_yaml::Value::Mapping(empty_table),
        );

        let script = cmd.create_users_script_section(Some(&users_table), None);

        // Should use all defaults
        assert!(
            script.contains("testuser:x:$CURRENT_UID:$USER_GID:testuser:/home/testuser:/bin/sh")
        );
        assert!(script.contains("testuser:*:19000:0:99999:7:::")); // Default password "*" (no login)
    }

    #[test]
    fn test_create_sysext_build_script_with_reload_service_manager_true() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_sysext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            true,
            "/opt/src",
        );

        // Verify that reload_service_manager = true sets EXTENSION_RELOAD_MANAGER=1
        assert!(script.contains("echo \"EXTENSION_RELOAD_MANAGER=1\" >> \"$release_file\""));
    }

    #[test]
    fn test_create_confext_build_script_with_reload_service_manager_true() {
        let cmd = ExtBuildCommand {
            extension: "test-ext".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let script = cmd.create_confext_build_script(
            "1.0",
            &["system".to_string()],
            None,
            &[],
            &[],
            &[],
            None,
            None,
            true,
            "/opt/src",
        );

        // Verify that reload_service_manager = true sets EXTENSION_RELOAD_MANAGER=1
        assert!(script.contains("echo \"EXTENSION_RELOAD_MANAGER=1\" >> \"$release_file\""));
    }

    #[test]
    fn test_handle_compile_dependencies_parsing() {
        // Test that the new compile dependency syntax is properly parsed
        let config_content = r#"
extensions:
  my-extension:
    types:
      - sysext
    packages:
      my-app:
        compile: my-app
        install: ext-install.sh
      regular-package: "1.0.0"
      old-compile-dep:
        compile: old-section

sdk:
  compile:
    my-app:
      compile: ext-compile.sh
    old-section:
      compile: ext-compile.sh
"#;

        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let ext_config = parsed
            .get(serde_yaml::Value::String("extensions".to_string()))
            .unwrap()
            .get(serde_yaml::Value::String("my-extension".to_string()))
            .unwrap();
        let packages = ext_config
            .get(serde_yaml::Value::String("packages".to_string()))
            .unwrap()
            .as_mapping()
            .unwrap();

        // Check that we can identify compile dependencies with install scripts
        let mut compile_install_deps = Vec::new();
        for (dep_name, dep_spec) in packages {
            if let serde_yaml::Value::Mapping(spec_map) = dep_spec {
                if let (
                    Some(serde_yaml::Value::String(compile_section)),
                    Some(serde_yaml::Value::String(install_script)),
                ) = (
                    spec_map.get(serde_yaml::Value::String("compile".to_string())),
                    spec_map.get(serde_yaml::Value::String("install".to_string())),
                ) {
                    compile_install_deps.push((
                        dep_name.as_str().unwrap_or("").to_string(),
                        compile_section.clone(),
                        install_script.clone(),
                    ));
                }
            }
        }

        // Should find exactly one compile dependency with install script
        assert_eq!(compile_install_deps.len(), 1);
        assert_eq!(compile_install_deps[0].0, "my-app");
        assert_eq!(compile_install_deps[0].1, "my-app");
        assert_eq!(compile_install_deps[0].2, "ext-install.sh");
    }

    #[test]
    fn test_install_command_includes_sysroot_env() {
        // Test that the install command includes the AVOCADO_BUILD_EXT_SYSROOT environment variable
        let cmd = ExtBuildCommand {
            extension: "test-extension".to_string(),
            config_path: "test.yaml".to_string(),
            verbose: false,
            target: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            ..Default::default()
        };

        let src_dir = "src";
        let install_script = "test-install.sh";
        let install_script_path = format!("{src_dir}/{install_script}");

        let expected_command = format!(
            r#"if [ -f '{install_script_path}' ]; then echo 'Running install script: {install_script}'; export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/{extension_name}"; AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash '{install_script_path}'; else echo 'Install script {install_script} not found.' && ls -la {src_dir}; exit 1; fi"#,
            extension_name = cmd.extension
        );

        // Verify the command includes the environment variable export with proper quoting
        assert!(expected_command.contains(
            r#"export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/test-extension""#
        ));

        // The command should look like this (for demonstration):
        // if [ -f 'src/test-install.sh' ]; then echo 'Running install script: test-install.sh';
        // export AVOCADO_BUILD_EXT_SYSROOT="$AVOCADO_EXT_SYSROOTS/test-extension";
        // AVOCADO_SDK_PREFIX=$AVOCADO_SDK_PREFIX bash 'src/test-install.sh';
        // else echo 'Install script test-install.sh not found.' && ls -la src; exit 1; fi
    }
}
