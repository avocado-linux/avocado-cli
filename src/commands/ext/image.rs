use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::find_ext_in_mapping;
use crate::utils::config::{ComposedConfig, Config, ExtensionLocation};
use crate::utils::container::{RunConfig, SdkContainer, TuiContext};
use crate::utils::lockfile::LockFile;
use crate::utils::output::{
    print_info, print_success, print_warning, print_warning_above, OutputLevel,
};
use crate::utils::stamps::{
    compute_ext_build_input_hash, compute_ext_image_input_hash, generate_batch_read_stamps_script,
    generate_write_stamp_script_with_digest, render_file_digest_script, resolve_required_stamps,
    validate_stamps_batch, CurrentInput, Stamp, StampCommand, StampComponent, StampOutputs,
};
use crate::utils::target::resolve_target_required;
use crate::utils::tui::{TaskId, TuiGuard};

/// Revision of what `ext image` does that no stamp input shows, hashed into
/// the ext image stamp (see `ROOTFS_IMAGE_FORMAT_REVISION`). Bump it so a
/// cached image built by an older CLI is imaged again. 1: the image step checks
/// for OS identity files (see [`check_identity_files`]).
pub const EXT_IMAGE_FORMAT_REVISION: u32 = 1;

/// Release files that identify the base OS or the initrd. An extension that
/// ships one can change how systemd and avocadoctl see the device.
const OS_IDENTITY_PATHS: [&str; 4] = [
    "etc/initrd-release",
    "etc/os-release",
    "usr/lib/os-release",
    "usr/lib/initrd-release",
];

/// Where an OS identity file in an extension sysroot came from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IdentitySource {
    Overlay,
    Package(String),
    Unknown,
}

/// One [`OS_IDENTITY_PATHS`] entry found in an extension sysroot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IdentityFile {
    path: String,
    source: IdentitySource,
}

/// What [`check_identity_files`] found: errors stop the image, warnings do not.
#[derive(Debug, Default)]
struct IdentityCheck {
    errors: Vec<String>,
    warnings: Vec<String>,
}

/// Shell that prints one `AVOCADO_OS_IDENTITY <path> <source>` line for each
/// [`OS_IDENTITY_PATHS`] entry in the extension sysroot. `-L` also catches a
/// dangling symlink, which mkfs copies as a link. The source is `overlay` when
/// the last `ext build` recorded the file in its overlay list, else
/// `package=<name>` from the sysroot rpmdb (as the ext build overlay cleanup
/// does), else `unknown`. The overlay list comes first: `ext install` seeds the
/// rpmdb from the rootfs, which lists `os-release` as the owner of
/// /etc/os-release and /usr/lib/os-release even when the overlay placed them.
fn identity_probe_script(ext_name: &str) -> String {
    format!(
        r#"sysroot="$AVOCADO_EXT_SYSROOTS/{ext_name}"
overlay_list="$AVOCADO_PREFIX/.stamps/ext/{ext_name}/overlay${{AVOCADO_RUNTIME:+.$AVOCADO_RUNTIME}}.files"
for rel in {paths}; do
    [ -e "$sysroot/$rel" ] || [ -L "$sysroot/$rel" ] || continue
    if [ -f "$overlay_list" ] && tr '\0' '\n' < "$overlay_list" | grep -qxF -e "./$rel" -e "$rel"; then
        source=overlay
    elif [ -d "$sysroot/var/lib/rpm" ] && owner="$(rpm --dbpath /var/lib/rpm --root "$sysroot" -qf --qf '%{{NAME}}\n' "/$rel" 2>/dev/null)" && [ -n "$owner" ]; then
        source="package=$(echo "$owner" | head -n 1)"
    else
        source=unknown
    fi
    echo "AVOCADO_OS_IDENTITY $rel $source"
done"#,
        paths = OS_IDENTITY_PATHS.join(" ")
    )
}

/// Reads the lines [`identity_probe_script`] prints and ignores the rest.
fn parse_identity_probe(output: &str) -> Vec<IdentityFile> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().strip_prefix("AVOCADO_OS_IDENTITY ")?.split(' ');
            let path = parts.next()?.to_string();
            let source = match parts.next()? {
                "overlay" => IdentitySource::Overlay,
                "unknown" => IdentitySource::Unknown,
                other => IdentitySource::Package(other.strip_prefix("package=")?.to_string()),
            };
            Some(IdentityFile { path, source })
        })
        .collect()
}

/// Sysext scopes as `ext build` writes them into SYSEXT_SCOPE.
fn ext_sysext_scopes(ext_config: &serde_yaml::Value) -> Vec<String> {
    let list = |key: &str| {
        ext_config
            .get(key)
            .and_then(|v| v.as_sequence())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
    };
    list("sysext_scopes")
        .or_else(|| list("scopes"))
        .unwrap_or_else(|| vec!["system".to_string()])
}

/// Decides what each OS identity file does to the build, from what systemd
/// merges (systemd v258):
///
/// - `usr/lib/os-release`: systemd-sysext and systemd-confext refuse the whole
///   extension (`extension_has_forbidden_content()`). Error for every type.
/// - `etc/initrd-release` in a confext: merged over /etc, so systemd's
///   `in_initrd()`, the unit conditions and avocadoctl all treat the running
///   system as the initrd. Error.
/// - `usr/lib/initrd-release` in a sysext with the `initrd` scope: merged over
///   the initrd's own file, which /etc/initrd-release can link to. Error.
/// - `etc/os-release` in a confext: replaces the OS identity while merged.
///   A user can want this (for example `PRETTY_NAME`), so only a warning.
///
/// A sysext merges /usr and /opt only, so its etc/ files are not checked.
fn check_identity_files(
    ext_name: &str,
    ext_types: &[&str],
    sysext_scopes: &[String],
    found: &[IdentityFile],
) -> IdentityCheck {
    let confext = ext_types.contains(&"confext");
    let initrd_sysext =
        ext_types.contains(&"sysext") && sysext_scopes.iter().any(|s| s == "initrd");
    let mut check = IdentityCheck::default();
    for file in found {
        let (from, fix) = match &file.source {
            IdentitySource::Overlay => (
                "from the overlay".to_string(),
                "remove the file from the extension overlay".to_string(),
            ),
            IdentitySource::Package(name) => (
                format!("from package '{name}'"),
                format!(
                    "remove package '{name}' from the extension packages, \
                     or the package that requires it"
                ),
            ),
            IdentitySource::Unknown => (
                "owner unknown".to_string(),
                "remove the file from the extension packages or overlay".to_string(),
            ),
        };
        let path = &file.path;
        let reason = match path.as_str() {
            "usr/lib/os-release" => "systemd refuses to merge an extension that contains this file",
            "etc/initrd-release" if confext => {
                "a merged confext puts this file in /etc, and systemd and avocadoctl then \
                 treat the running system as the initrd"
            }
            "usr/lib/initrd-release" if initrd_sysext => {
                "a sysext merged in the initrd replaces the initrd identity file"
            }
            "etc/os-release" if confext => {
                check.warnings.push(format!(
                    "Extension '{ext_name}' contains /{path} ({from}). While the confext is \
                     merged, it replaces the OS /etc/os-release, which systemd uses to match \
                     extensions to the OS. The image keeps the file. If this is not on \
                     purpose, {fix}."
                ));
                continue;
            }
            _ => continue,
        };
        check
            .errors
            .push(format!("/{path} ({from}): {reason}. Fix: {fix}."));
    }
    check
}

/// The error for the [`IdentityCheck::errors`] of one extension.
fn identity_error(ext_name: &str, errors: &[String]) -> anyhow::Error {
    anyhow::anyhow!(
        "Extension '{ext_name}' contains files that identify the base OS, and these break \
         the extension on a device:\n  - {}",
        errors.join("\n  - ")
    )
}

pub struct ExtImageCommand {
    extension: String,
    config_path: String,
    verbose: bool,
    target: Option<String>,
    /// Target board override for `{{ avocado.target.board }}` (feeds the
    /// stamp input hash so a board switch invalidates the image).
    target_board: Option<String>,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
    no_stamps: bool,
    runs_on: Option<String>,
    nfs_port: Option<u16>,
    sdk_arch: Option<String>,
    output_dir: Option<String>,
    /// Runtime context. Same semantics as `ExtBuildCommand::runtime`:
    /// gates on membership + populated rootfs/kernel sysroots and
    /// propagates `AVOCADO_RUNTIME` to the container so the entrypoint
    /// scopes `$AVOCADO_EXT_SYSROOTS` to the runtime tree.
    runtime: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
    pub tui_context: Option<TuiContext>,
}

impl ExtImageCommand {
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
            output_dir: None,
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

    /// Set the runtime context. See `ExtBuildCommand::with_runtime` for
    /// shared semantics.
    pub fn with_runtime(mut self, runtime: Option<String>) -> Self {
        self.runtime = runtime;
        self
    }

    /// Build the container `env_vars` map carrying `AVOCADO_RUNTIME`,
    /// merging with any caller-provided extras.
    fn merge_runtime_env(
        &self,
        extra: &Option<HashMap<String, String>>,
    ) -> Option<HashMap<String, String>> {
        match (self.runtime.as_ref(), extra.as_ref()) {
            (None, None) => None,
            (None, Some(e)) => Some(e.clone()),
            (Some(rt), None) => {
                let mut m = HashMap::new();
                m.insert("AVOCADO_RUNTIME".to_string(), rt.clone());
                Some(m)
            }
            (Some(rt), Some(e)) => {
                let mut m = e.clone();
                m.insert("AVOCADO_RUNTIME".to_string(), rt.clone());
                Some(m)
            }
        }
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

    /// Set host output directory to copy the image to after creation
    pub fn with_output_dir(mut self, output_dir: Option<String>) -> Self {
        self.output_dir = output_dir;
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
        let tui_guard = if self.tui_context.is_none() {
            Some(TuiGuard::new(
                TaskId::ExtImage(self.extension.clone()),
                &format!("ext image {}", self.extension),
                self.verbose,
            ))
        } else {
            None
        };
        let effective_tui_context = self
            .tui_context
            .clone()
            .or_else(|| tui_guard.as_ref().and_then(|g| g.tui_context()));

        // Use provided config or load fresh
        let composed = match &self.composed_config {
            Some(cc) => Arc::clone(cc),
            None => Arc::new(
                Config::load_composed(&self.config_path, self.target.as_deref()).with_context(
                    || format!("Failed to load composed config from {}", self.config_path),
                )?,
            ),
        };
        let config = &composed.config;
        let parsed = &composed.merged_value;

        // Merge container args from config and CLI
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let target = resolve_target_required(self.target.as_deref(), config)?;

        // Runtime-bound preconditions. Skipped when no runtime is in scope
        // (legacy per-target image runs keep working unchanged).
        if let Some(runtime_name) = self.runtime.as_deref() {
            // Membership is advisory, not a gate — see `ExtBuildCommand::execute`
            // for the rationale. Imaging a non-member extension standalone (to
            // verify it builds for a PR, with no `runtimes:` block in a shared-
            // extension config) is a supported workflow; warn but proceed.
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
                         Imaging it standalone; add it to runtimes.{}.extensions \
                         in {} to include it in the runtime.",
                        self.extension, runtime_name, runtime_name, self.config_path,
                    ),
                    OutputLevel::Normal,
                );
            }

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

            if let Err(e) = lock_file.validate_kernel_consistency(&target) {
                print_warning(&format!("{e}"), OutputLevel::Normal);
            }
        }

        // Get SDK configuration from interpolated config (needed for stamp validation)
        let container_image = config
            .get_sdk_image()
            .ok_or_else(|| anyhow::anyhow!("No SDK container image specified in configuration."))?;

        // Resolve the effective filesystem for this extension early — needed for stamp hashing.
        // If the extension explicitly sets `filesystem`, use that; otherwise inherit from rootfs.
        let rootfs_fs = crate::utils::config::rootfs_filesystem(
            config.resolve_rootfs(parsed, &target, None)?.as_ref(),
        );
        let effective_fs = parsed
            .get("extensions")
            .and_then(|e| e.get(&self.extension))
            .and_then(|ext| ext.get("filesystem"))
            .and_then(|v| v.as_str())
            .unwrap_or(&rootfs_fs);

        // Validate stamps before proceeding (unless --no-stamps)
        // `ext build`'s recorded output digest, read from the same batch stamp read
        // that validates preconditions, and folded into this step's input hash at
        // both the check and the write.
        let mut build_content_hash: Option<String> = None;
        // The skip's two facts, from the same batch read: is this step's own
        // stamp current for the inputs computed now, and which of this
        // extension's images already exist. Both stay at their defaults under
        // `--no-stamps`, so nothing skips.
        let mut own_stamp_current = false;
        let mut existing_outputs: Vec<String> = Vec::new();
        if !self.no_stamps {
            let container_helper = SdkContainer::from_config(&self.config_path, config)?
                .verbose(self.verbose)
                .with_cli_target_board(self.target_board.clone());

            // Resolve required stamps for extension image
            let required = resolve_required_stamps(
                StampCommand::Image,
                StampComponent::Extension,
                Some(&self.extension),
                &[], // No extension dependencies for ext image
            );

            // Batch all stamp reads into a single container invocation for performance.
            // The same round-trip also reads this step's OWN stamp and lists the
            // images already in output/extensions/ for this extension — the two
            // facts the skip below needs. The version is not known yet here, so
            // the listing is matched against the exact filename once it is.
            let own_req = crate::utils::stamps::StampRequirement::ext_image(&self.extension);
            let batch_script = format!(
                "{}\n{}\n{}\n{}",
                generate_batch_read_stamps_script(&required),
                generate_batch_read_stamps_script(std::slice::from_ref(&own_req)),
                crate::utils::stamps::generate_output_listing_probe(&format!(
                    "\"$AVOCADO_PREFIX/output/extensions/{n}-\"*.raw \"$AVOCADO_PREFIX/output/extensions/{n}-\"*.kab",
                    n = self.extension
                )),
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
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                runs_on: self.runs_on.clone(),
                nfs_port: self.nfs_port,
                sdk_arch: self.sdk_arch.clone(),
                tui_context: effective_tui_context.clone(),
                env_vars: self.merge_runtime_env(&None),
                ..Default::default()
            };

            let output = container_helper
                .run_in_container_with_output(run_config)
                .await?;

            // Compute step-scoped current inputs. Each Extension stamp
            // (install / build / image) has its own narrow hash; pass all
            // three so validate_stamps_batch can match each requirement
            // against the matching step's hash.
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
            // Hashed against the tree this run would image, so a build stamp
            // written for another runtime's tree is stale here.
            let sysroot_tree = crate::utils::stamps::ext_sysroot_tree_from_batch(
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
                Some(&sysroot_tree),
            )
            .ok();
            build_content_hash = crate::utils::stamps::content_hash_from_batch(
                output.as_deref().unwrap_or(""),
                &crate::utils::stamps::StampRequirement::ext_build(&self.extension),
            );
            let image_inputs = compute_ext_image_input_hash(
                parsed,
                &self.extension,
                Some(effective_fs),
                &project_root,
                Some(target.as_str()),
                self.runtime.as_deref(),
                self.target_board.as_deref(),
                build_content_hash.as_deref(),
            )
            .ok();
            let batch = output.as_deref().unwrap_or("");
            if let Some(ref i) = image_inputs {
                own_stamp_current = crate::utils::stamps::own_stamp_is_current(batch, &own_req, i);
            }
            existing_outputs = crate::utils::stamps::output_listing_from_batch(batch);

            let mut current_inputs: Vec<CurrentInput<'_>> = Vec::new();
            if let Some(ref i) = install_inputs {
                current_inputs.push((StampComponent::Extension, StampCommand::Install, i));
            }
            if let Some(ref i) = build_inputs {
                current_inputs.push((StampComponent::Extension, StampCommand::Build, i));
            }
            if let Some(ref i) = image_inputs {
                current_inputs.push((StampComponent::Extension, StampCommand::Image, i));
            }
            let validation =
                validate_stamps_batch(&required, output.as_deref().unwrap_or(""), &current_inputs);

            if !validation.is_satisfied() {
                validation
                    .into_error(&format!(
                        "Cannot create image for extension '{}'",
                        self.extension
                    ))
                    .with_search_root(crate::utils::stamps::StampSearchRoot::for_container(
                        &container_helper,
                        &target,
                    ))
                    .print_and_exit();
            }
        }

        // Determine extension location by checking the composed (interpolated) config
        // This is more reliable than find_extension_in_dependency_tree which reads the raw file
        // and may not find templated extension names like "avocado-bsp-{{ avocado.target }}"
        let extension_location = {
            // First check if extension exists in the composed config's ext section
            // Use find_ext_in_mapping to handle template keys like "avocado-bsp-{{ avocado.target }}"
            let ext_in_composed = find_ext_in_mapping(parsed, &self.extension, &target);

            if let Some(ext_config) = ext_in_composed {
                // Check if it has a source: field (indicating remote extension)
                if ext_config.get("source").is_some() {
                    // Parse the source to get ExtensionSource
                    let source = Config::parse_extension_source(&self.extension, ext_config)?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Extension '{}' has source field but failed to parse it",
                                self.extension
                            )
                        })?;
                    ExtensionLocation::Remote {
                        name: self.extension.clone(),
                        source,
                    }
                } else {
                    // Local extension defined in main config
                    ExtensionLocation::Local {
                        name: self.extension.clone(),
                        config_path: self.config_path.clone(),
                    }
                }
            } else {
                // Fall back to comprehensive lookup for external extensions
                config
                    .find_extension_in_dependency_tree(&self.config_path, &self.extension, &target)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Extension '{}' not found in configuration.",
                            self.extension
                        )
                    })?
            }
        };

        // Get the config path where this extension is actually defined
        let _ext_config_path = match &extension_location {
            ExtensionLocation::Local { config_path, .. } => config_path.clone(),
            ExtensionLocation::Remote { name, .. } => {
                // Remote extensions are installed to $AVOCADO_PREFIX/includes/<name>/
                let ext_install_path =
                    config.get_extension_install_path(&self.config_path, name, &target);
                ext_install_path
                    .join("avocado.yaml")
                    .to_string_lossy()
                    .to_string()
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
                if self.verbose {
                    if let Some(ext_map) = parsed.get("extensions").and_then(|e| e.as_mapping()) {
                        let ext_names: Vec<_> = ext_map.keys().filter_map(|k| k.as_str()).collect();
                        eprintln!("[DEBUG] Available extensions in composed config: {ext_names:?}");
                    }
                }
                // Resolve the remote/path-sourced ext's config from the composed
                // value, honoring its `target-<name>:` overrides (overlay + `--tag`)
                // — the same result the Local path gets via get_merged_ext_config.
                // Shared with `ext build`.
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

        if self.verbose {
            eprintln!(
                "[DEBUG] Final ext_config for '{}':\n{}",
                self.extension,
                serde_yaml::to_string(&ext_config).unwrap_or_default()
            );
        }

        // Get extension version from the composed config (source of truth).
        // For remote extensions, the version comes from the merged remote extension avocado.yaml.
        let config_version = ext_config
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Extension '{}' has a missing or empty 'version' field",
                    self.extension
                )
            })?;

        // Get extension types from the types array (defaults to ["sysext", "confext"])
        let ext_types = ext_config
            .get("types")
            .and_then(|v| v.as_sequence())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
            .unwrap_or_else(|| vec!["sysext", "confext"]);

        // Use the effective filesystem resolved earlier (from ext config or rootfs default).
        // The per-extension `filesystem` key can still override via ext_config, but
        // effective_fs already accounts for that from the raw parsed YAML.
        let filesystem = ext_config
            .get("filesystem")
            .and_then(|v| v.as_str())
            .unwrap_or(effective_fs);

        match filesystem {
            "squashfs" | "erofs" | "erofs-lz4" | "erofs-zst" => {}
            other => {
                return Err(anyhow::anyhow!(
                    "Extension '{}' has invalid filesystem type '{}'. Must be 'squashfs', 'erofs', 'erofs-lz4', or 'erofs-zst'.",
                    self.extension,
                    other
                ));
            }
        }

        // Resolve image type: "raw" (default) or "kab" (KAB-wrapped signed image)
        let image_type = crate::utils::config::get_ext_image_type(&ext_config)
            .unwrap_or_else(|| "raw".to_string());
        let image_args = crate::utils::config::get_ext_image_args(&ext_config);
        let verity = crate::utils::config::get_ext_image_verity(&ext_config)
            .with_context(|| format!("Extension '{}'", self.extension))?;

        match image_type.as_str() {
            "raw" | "kab" => {}
            other => {
                return Err(anyhow::anyhow!(
                    "Extension '{}' has invalid image type '{}'. Must be 'raw' or 'kab'.",
                    self.extension,
                    other
                ));
            }
        }

        // If image type is kab, validate keyset file from KAB_KEYSET_FILE env var
        let kab_keyset_host_path = if image_type == "kab" {
            let keyset_path = std::env::var("KAB_KEYSET_FILE").map_err(|_| {
                anyhow::anyhow!(
                    "Extension '{}' has image type 'kab' but KAB_KEYSET_FILE environment variable is not set. \
                     Set it to the path of your KAB signing keyset file.",
                    self.extension,
                )
            })?;
            if !std::path::Path::new(&keyset_path).is_file() {
                return Err(anyhow::anyhow!(
                    "KAB_KEYSET_FILE points to '{}' but the file does not exist.",
                    keyset_path,
                ));
            }
            Some(keyset_path)
        } else {
            None
        };

        // Use resolved target (from CLI/env) if available, otherwise fall back to config
        let _config_target = parsed
            .get("runtimes")
            .and_then(|runtime| runtime.as_mapping())
            .and_then(|runtime_table| {
                if runtime_table.len() == 1 {
                    runtime_table.values().next()
                } else {
                    None
                }
            })
            .and_then(|runtime_config| runtime_config.get("target"))
            .and_then(|target| target.as_str())
            .map(|s| s.to_string());
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;

        // Initialize SDK container helper
        let container_helper = SdkContainer::new();

        // Config is the source of truth for extension versions — no wildcard resolution.
        let ext_version = config_version.to_string();

        // Validate semver format
        crate::utils::version::validate_ext_version(
            &self.extension,
            &ext_version,
            composed.get_extension_source_config(&self.extension),
        )?;

        // Create a single image for the extension
        // The runtime will decide whether to use it as sysext, confext, or both
        print_info(
            &format!(
                "Creating image for extension '{}' (types: {}).",
                self.extension,
                ext_types.join(", ")
            ),
            OutputLevel::Normal,
        );

        let source_date_epoch = config.source_date_epoch.unwrap_or(0);

        // Get var_files patterns — these files go on the var partition and are excluded from the .raw image
        let var_files = crate::utils::config::get_ext_var_files(&ext_config);

        // If KAB, add keyset bind-mount and env var to container args
        let mut kab_container_args = merged_container_args.clone();
        let mut kab_env_vars: Option<std::collections::HashMap<String, String>> = None;
        if let Some(ref keyset_path) = kab_keyset_host_path {
            let extra_args = vec![
                "-v".to_string(),
                format!("{keyset_path}:/tmp/kab.keyset:ro"),
            ];
            match kab_container_args {
                Some(ref mut args) => args.extend(extra_args),
                None => kab_container_args = Some(extra_args),
            }
            let mut env = std::collections::HashMap::new();
            env.insert("KAB_KEYSET_FILE".to_string(), "/tmp/kab.keyset".to_string());
            kab_env_vars = Some(env);
        }

        let image_ext = if image_type == "kab" { "kab" } else { "raw" };
        let image_filename = format!("{}-{}.{}", self.extension, ext_version, image_ext);

        // Skip: the stamp this step wrote last time is current for every input
        // computed above — config, on-disk content, and `ext build`'s output
        // digest — and the image it wrote is still there. Nothing this step
        // would do could produce different bytes. `--out` still delivers the
        // existing file below; the stamp is left as it is.
        let up_to_date = own_stamp_current && existing_outputs.iter().any(|f| f == &image_filename);
        if up_to_date {
            print_success(
                &format!(
                    "Image for extension '{}-{}' is up to date.",
                    self.extension, ext_version
                ),
                OutputLevel::Normal,
            );
        }

        // OS identity files, checked against the sysroot this run would image.
        // A skipped run was checked when its image was made: the format
        // revision in the stamp makes images from before the check rebuild.
        if !up_to_date {
            let probe_config = RunConfig {
                container_image: container_image.to_string(),
                target: target.clone(),
                command: identity_probe_script(&self.extension),
                verbose: false,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.clone(),
                repo_release: repo_release.clone(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                runs_on: self.runs_on.clone(),
                nfs_port: self.nfs_port,
                sdk_arch: self.sdk_arch.clone(),
                tui_context: effective_tui_context.clone(),
                env_vars: self.merge_runtime_env(&None),
                ..Default::default()
            };
            let probe = SdkContainer::from_config(&self.config_path, config)?
                .verbose(self.verbose)
                .with_cli_target_board(self.target_board.clone())
                .run_in_container_with_output(probe_config)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Failed to check extension '{}' for OS identity files",
                        self.extension
                    )
                })?;
            let check = check_identity_files(
                &self.extension,
                &ext_types,
                &ext_sysext_scopes(&ext_config),
                &parse_identity_probe(&probe),
            );
            for warning in &check.warnings {
                print_warning_above(warning);
            }
            if !check.errors.is_empty() {
                return Err(identity_error(&self.extension, &check.errors));
            }
        }

        let result = up_to_date
            || self
                .create_image(
                    &container_helper,
                    container_image,
                    &target_arch,
                    &ext_version,
                    &ext_types.join(","), // Pass types for potential future use
                    repo_url.as_ref(),
                    repo_release.as_ref(),
                    &kab_container_args,
                    source_date_epoch,
                    filesystem,
                    &var_files,
                    &effective_tui_context,
                    &image_type,
                    image_args.as_deref(),
                    verity,
                    &kab_env_vars,
                )
                .await?;

        if result {
            let container_image_path =
                format!("/opt/_avocado/{target_arch}/output/extensions/{image_filename}");

            // Copy image to host if --out specified
            if let Some(output_dir) = &self.output_dir {
                let cwd = std::env::current_dir().context("Failed to get current directory")?;
                let volume_manager = crate::utils::volume::VolumeManager::new(
                    container_helper.container_tool.clone(),
                    self.verbose,
                );
                let volume_state = volume_manager.get_or_create_volume(&cwd).await?;
                self.copy_image_to_host(
                    &container_helper.container_tool,
                    &volume_state.volume_name,
                    &container_image_path,
                    output_dir,
                    &image_filename,
                    container_image,
                )
                .await?;
                print_success(
                    &format!(
                        "{} image for extension '{}-{}': {}",
                        if up_to_date {
                            "Delivered up-to-date"
                        } else {
                            "Successfully created"
                        },
                        self.extension,
                        ext_version,
                        PathBuf::from(output_dir).join(&image_filename).display()
                    ),
                    OutputLevel::Normal,
                );
            } else if !up_to_date {
                // The skip already reported "up to date"; don't follow it with
                // a summary claiming the image was created.
                print_success(
                    &format!(
                        "Successfully created image for extension '{}-{}' (types: {}).",
                        self.extension,
                        ext_version,
                        ext_types.join(", ")
                    ),
                    OutputLevel::Normal,
                );
            }

            // Write extension image stamp (unless --no-stamps). A skipped run
            // leaves the stamp that justified the skip.
            if !self.no_stamps && !up_to_date {
                let inputs = compute_ext_image_input_hash(
                    parsed,
                    &self.extension,
                    Some(filesystem),
                    &config.project_root(&self.config_path),
                    Some(target.as_str()),
                    self.runtime.as_deref(),
                    self.target_board.as_deref(),
                    build_content_hash.as_deref(),
                )?;
                let outputs = StampOutputs::default();
                let stamp = Stamp::ext_image(&self.extension, &target, inputs, outputs);
                // The image's sha256 is what `runtime build` folds for this
                // extension — the same value the manifest records for it.
                let stamp_script = generate_write_stamp_script_with_digest(
                    &stamp,
                    &render_file_digest_script(&format!(
                        "$AVOCADO_PREFIX/output/extensions/{image_filename}"
                    )),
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
                    container_args: merged_container_args.clone(),
                    dnf_args: self.dnf_args.clone(),
                    sdk_arch: self.sdk_arch.clone(),
                    tui_context: effective_tui_context.clone(),
                    env_vars: self.merge_runtime_env(&None),
                    ..Default::default()
                };

                let container_helper = SdkContainer::from_config(&self.config_path, config)?
                    .verbose(self.verbose)
                    .with_cli_target_board(self.target_board.clone());
                container_helper.run_in_container(run_config).await?;

                if self.verbose {
                    print_info(
                        &format!("Wrote image stamp for extension '{}'.", self.extension),
                        OutputLevel::Normal,
                    );
                }
            }
        } else {
            return Err(anyhow::anyhow!(
                "Failed to create extension image for '{}-{}'",
                self.extension,
                ext_version
            ));
        }

        if let Some(ref guard) = tui_guard {
            guard.mark_success();
        }

        Ok(())
    }

    async fn copy_image_to_host(
        &self,
        container_tool: &str,
        volume_name: &str,
        container_image_path: &str,
        output_dir: &str,
        image_filename: &str,
        _container_image: &str,
    ) -> Result<()> {
        if self.verbose {
            print_info(
                &format!("Copying image to host: {output_dir}/{image_filename}"),
                OutputLevel::Normal,
            );
        }

        let host_output_dir = if output_dir.starts_with('/') {
            PathBuf::from(output_dir)
        } else {
            std::env::current_dir()?.join(output_dir)
        };
        std::fs::create_dir_all(&host_output_dir)?;

        let temp_container_id = self
            .create_temp_container(container_tool, volume_name)
            .await?;

        let docker_cp_source = format!("{temp_container_id}:{container_image_path}");
        let docker_cp_dest = host_output_dir.join(image_filename);

        let output = crate::utils::engine::command(container_tool)
            .args(["cp", &docker_cp_source, docker_cp_dest.to_str().unwrap()])
            .output()
            .await
            .context("Failed to run docker cp")?;

        let _ = crate::utils::engine::command(container_tool)
            .args(["rm", "-f", &temp_container_id])
            .output()
            .await;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("Failed to copy image to host: {stderr}"));
        }

        Ok(())
    }

    async fn create_temp_container(
        &self,
        container_tool: &str,
        volume_name: &str,
    ) -> Result<String> {
        let output = crate::utils::engine::command(container_tool)
            .args([
                "create",
                "--rm",
                "-v",
                &format!("{volume_name}:/opt/_avocado"),
                "busybox",
                "true",
            ])
            .output()
            .await
            .context("Failed to create temp container")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("Failed to create temp container: {stderr}"));
        }

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_image(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target_arch: &str,
        ext_version: &str,
        extension_type: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        merged_container_args: &Option<Vec<String>>,
        source_date_epoch: u64,
        filesystem: &str,
        var_files: &[String],
        effective_tui_context: &Option<TuiContext>,
        image_type: &str,
        image_args: Option<&str>,
        verity: bool,
        extra_env_vars: &Option<std::collections::HashMap<String, String>>,
    ) -> Result<bool> {
        // Create the build script
        let mut build_script = self.create_build_script(
            ext_version,
            extension_type,
            source_date_epoch,
            filesystem,
            var_files,
            image_type,
            image_args,
            verity,
        );
        if self.no_stamps {
            build_script = format!(
                "{}{build_script}",
                crate::utils::stamps::remove_own_stamp_line(
                    &crate::utils::stamps::StampRequirement::ext_image(&self.extension)
                )
            );
        }

        // Execute the build script in the SDK container
        if self.verbose {
            print_info("Executing image build script.", OutputLevel::Normal);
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
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            runs_on: self.runs_on.clone(),
            nfs_port: self.nfs_port,
            sdk_arch: self.sdk_arch.clone(),
            tui_context: effective_tui_context.clone(),
            env_vars: self.merge_runtime_env(extra_env_vars),
            ..Default::default()
        };
        let result = container_helper.run_in_container(config).await?;

        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_build_script(
        &self,
        ext_version: &str,
        _extension_type: &str,
        source_date_epoch: u64,
        filesystem: &str,
        var_files: &[String],
        image_type: &str,
        image_args: Option<&str>,
        verity: bool,
    ) -> String {
        // Build exclude flags for var_files patterns (these go on the var partition, not in the .raw image)
        let var_excludes = var_files
            .iter()
            .map(|pattern| {
                // Strip trailing /** or /* glob suffixes to get the directory path for exclusion
                let clean = pattern.trim_end_matches("/**").trim_end_matches("/*");
                clean.to_string()
            })
            .collect::<Vec<_>>();

        // Package-manager bookkeeping, always excluded, ahead of the var_files
        // patterns. dnf leaves this in every extension installroot, and `ext
        // install` / `ext dnf` additionally seed var/lib/rpm from the rootfs so
        // dependencies resolve against what the rootfs already provides. On a
        // qemux86-64 build that is 13.4M of a 22M sysroot for
        // avocado-ext-tunnels, against an 8.2M /usr payload.
        //
        // Nothing on target can read it: systemd-sysext/confext merge /usr,
        // /opt and /etc, never /var. And it is what stops the images being
        // reproducible across a reinstall — the rpmdb stamps INSTALLTIME and
        // INSTALLTID per package, var/lib/dnf/history.sqlite records the
        // transaction, and var/cache/dnf holds generated repodata and solvfiles.
        //
        // Excluded at image time rather than deleted, because `ext image` runs
        // mkfs directly against the live sysroot (no work copy, unlike the
        // rootfs and initramfs paths) and later `ext dnf` / `ext install` calls
        // still resolve against that rpmdb.
        // The same list the sysroot digest prunes, so the digest and the image
        // agree about what the image carries — a path pruned from one but
        // shipped by the other is content no stamp ever sees.
        let excludes: Vec<String> = crate::utils::stamps::package_state_paths()
            .into_iter()
            .map(str::to_string)
            .chain(var_excludes)
            .collect();

        let mkfs_command = match filesystem {
            "erofs" | "erofs-lz4" | "erofs-zst" => {
                let compress_flag = match filesystem {
                    "erofs-lz4" => "\n  -z lz4hc \\",
                    "erofs-zst" => "\n  -z zstd \\",
                    _ => "",
                };
                // Always non-empty: the package-state paths above are
                // unconditional, so there is no no-excludes case to handle.
                let exclude_section = excludes
                    .iter()
                    .map(|p| format!("\n  --exclude-path={p} \\"))
                    .collect::<String>();
                format!(
                    r#"# Create erofs image
mkfs.erofs \
  -T "$SOURCE_DATE_EPOCH" \
  -U 00000000-0000-0000-0000-000000000000 \
  ${{AVOCADO_EROFS_BLOCK_SIZE:+-b "$AVOCADO_EROFS_BLOCK_SIZE"}} \
  -x -1 \
  --all-root \{compress_flag}{exclude_section}
  "$OUTPUT_FILE" \
  "$AVOCADO_EXT_SYSROOTS/$EXT_NAME""#
                )
            }
            _ => {
                // Always non-empty, as in the erofs arm.
                //
                // mksquashfs takes everything after the first `-e` as
                // filenames, so the later `-e` tokens are read as paths that do
                // not exist and ignored. It works, but not for the reason the
                // shape suggests.
                //
                // Note `-reproducible` does NOT normalize ownership the way
                // erofs's `--all-root` does -- a live run reports
                // `Number of uids 1: <builduser>`. So squashfs ext images still
                // vary by build user. Fixing that means adding `-all-root`
                // here, which changes image contents and belongs in its own
                // change.
                let exclude_section = excludes
                    .iter()
                    .map(|p| format!(" \\\n  -e \"{p}\""))
                    .collect::<String>();
                format!(
                    r#"# Create squashfs image
mksquashfs \
  "$AVOCADO_EXT_SYSROOTS/$EXT_NAME" \
  "$OUTPUT_FILE" \
  -noappend \
  -no-xattrs \
  -reproducible{exclude_section}"#
                )
            }
        };

        // dm-verity hash tree over the finished filesystem image, before any
        // KAB wrapping: the KAB layer is this same file byte-for-byte (copied
        // in as layer.img), and avocadoctl mounts it through the same
        // systemd-dissect call with --root-hash/--verity-data, so one tree
        // serves both image types. Sidecars sit next to the image under the
        // same stem (.verity = hash tree, .roothash = hex root hash); the
        // runtime build copies them alongside and puts the root hash in the
        // manifest. Salt and superblock UUID are fixed so the tree and the root
        // hash are both reproducible for identical image bytes - the manifest,
        // not the sidecar, is the trust anchor, so a public salt costs nothing.
        // (--no-superblock is not an option: systemd-dissect reads salt,
        // algorithm and block sizes from the superblock.)
        let verity_step = if verity {
            r#"
# --- dm-verity ---
echo "Computing dm-verity hash tree..."
VERITY_FILE="${OUTPUT_FILE%.raw}.verity"
ROOTHASH_FILE="${OUTPUT_FILE%.raw}.roothash"
rm -f "$VERITY_FILE" "$ROOTHASH_FILE"
veritysetup format     --salt=0000000000000000000000000000000000000000000000000000000000000000     --uuid=00000000-0000-0000-0000-000000000000     --root-hash-file="$ROOTHASH_FILE" "$OUTPUT_FILE" "$VERITY_FILE" > /dev/null
echo "dm-verity root hash: $(cat "$ROOTHASH_FILE")"
"#
        } else {
            // Verity off: make sure no sidecar from an earlier verity-on build of
            // this extension survives next to the fresh image.
            r#"
rm -f "${OUTPUT_FILE%.raw}.verity" "${OUTPUT_FILE%.raw}.roothash"
"#
        };

        let kab_wrapping = if image_type == "kab" {
            let kab_args = image_args
                .unwrap_or(r#"-b -t kos.layer -v "$EXT_VERSION" --tag "$AVOCADO_TARGET""#);
            format!(
                r#"
# --- KAB wrapping ---
echo "Wrapping extension as KAB..."
KAB_TMPDIR=$(mktemp -d)
trap 'rm -rf "$KAB_TMPDIR"' EXIT

# Copy .raw as layer.img
cp "$OUTPUT_FILE" "$KAB_TMPDIR/layer.img"

# Create descriptor.json with build metadata
cat > "$KAB_TMPDIR/descriptor.json" << DESCEOF
{{"kos":{{"build":{{"source":"$EXT_NAME-$EXT_VERSION"}}}}}}
DESCEOF

# Create zip archive (store mode — image is already compressed)
(cd "$KAB_TMPDIR" && zip -Z store tmp.zip layer.img descriptor.json)

# Run kabtool to sign and package
KAB_OUTPUT="$OUTPUT_DIR/$EXT_NAME-$EXT_VERSION.kab"
rm -f "$KAB_OUTPUT"
kabtool {kab_args} \
    -k "$KAB_KEYSET_FILE" \
    -z "$KAB_TMPDIR/tmp.zip" "$KAB_TMPDIR/output.kab"
cp "$KAB_TMPDIR/output.kab" "$KAB_OUTPUT"

# Remove intermediate .raw, keep .kab
rm -f "$OUTPUT_FILE"

rm -rf "$KAB_TMPDIR"
trap - EXIT

echo "Created KAB extension image: $KAB_OUTPUT"
"#
            )
        } else {
            String::new()
        };

        format!(
            r#"
set -e

# Common variables
EXT_NAME="{}"
EXT_VERSION="{}"
OUTPUT_DIR="$AVOCADO_PREFIX/output/extensions"
OUTPUT_FILE="$OUTPUT_DIR/$EXT_NAME-$EXT_VERSION.raw"

# Create output directory
mkdir -p $OUTPUT_DIR

# Remove existing file if it exists
rm -f "$OUTPUT_FILE"

# Check if extension directory exists
if [ ! -d "$AVOCADO_EXT_SYSROOTS/$EXT_NAME" ]; then
    echo "Extension sysroot does not exist: $AVOCADO_EXT_SYSROOTS/$EXT_NAME."
    exit 1
fi

# Ensure reproducible timestamps
export SOURCE_DATE_EPOCH={source_date_epoch}

{mkfs_command}

echo "Created extension image: $OUTPUT_FILE"
{verity_step}{kab_wrapping}"#,
            self.extension,
            ext_version,
            source_date_epoch = source_date_epoch,
            mkfs_command = mkfs_command,
            verity_step = verity_step,
            kab_wrapping = kab_wrapping,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verity_step_emitted_only_when_requested() {
        let cmd = ExtImageCommand::new(
            "test-ext".to_string(),
            "avocado.yaml".to_string(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        );
        let with = cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, true);
        assert!(
            with.contains("veritysetup format"),
            "verity requested but no veritysetup step"
        );
        assert!(
            with.contains(".roothash"),
            "root hash file must be produced for the manifest"
        );
        // The tree is built on the .raw before any KAB wrapping would run, so the
        // step must precede the KAB section and come after the image is created.
        let created = with.find("Created extension image").unwrap();
        assert!(with.find("veritysetup format").unwrap() > created);
        let without =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);
        assert!(
            !without.contains("veritysetup"),
            "verity step must be opt-in"
        );
    }

    fn make_cmd(extension: &str) -> ExtImageCommand {
        ExtImageCommand::new(
            extension.to_string(),
            "avocado.yaml".to_string(),
            false,
            None,
            None,
            None,
        )
    }

    /// Extension images mount on the same kernel as the rootfs, so they need
    /// the same erofs block size (see the rootfs image test of the same name).
    #[test]
    fn test_create_build_script_erofs_takes_block_size_from_sdk() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);
        assert!(
            script.contains(r#"${AVOCADO_EROFS_BLOCK_SIZE:+-b "$AVOCADO_EROFS_BLOCK_SIZE"}"#),
            "mkfs.erofs must take the SDK's erofs block size"
        );
    }

    #[test]
    fn test_create_build_script_erofs_contains_reproducible_flags() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);

        assert!(
            script.contains("mkfs.erofs"),
            "script should invoke mkfs.erofs"
        );
        assert!(
            script.contains("-U 00000000-0000-0000-0000-000000000000"),
            "script should include nil UUID flag"
        );
        assert!(
            script.contains("-x -1"),
            "script should include -x -1 flag to disable xattr inlining"
        );
        assert!(
            script.contains("--all-root"),
            "script should include --all-root flag"
        );
    }

    #[test]
    fn test_create_build_script_erofs_lz4_includes_compression() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs-lz4", &[], "raw", None, false);

        assert!(
            script.contains("mkfs.erofs"),
            "erofs-lz4 should invoke mkfs.erofs"
        );
        assert!(
            script.contains("-z lz4hc"),
            "erofs-lz4 should include -z lz4hc compression flag"
        );
        assert!(
            !script.contains("-z zstd"),
            "erofs-lz4 should not include zstd compression"
        );
    }

    #[test]
    fn test_create_build_script_erofs_zst_includes_compression() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs-zst", &[], "raw", None, false);

        assert!(
            script.contains("mkfs.erofs"),
            "erofs-zst should invoke mkfs.erofs"
        );
        assert!(
            script.contains("-z zstd"),
            "erofs-zst should include -z zstd compression flag"
        );
        assert!(
            !script.contains("-z lz4hc"),
            "erofs-zst should not include lz4 compression"
        );
    }

    #[test]
    fn test_create_build_script_erofs_uncompressed_no_z_flag() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);

        assert!(
            script.contains("mkfs.erofs"),
            "erofs should invoke mkfs.erofs"
        );
        assert!(
            !script.contains("-z "),
            "plain erofs should not include any -z compression flag"
        );
    }

    #[test]
    fn test_create_build_script_squashfs_contains_reproducible_flags() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "squashfs", &[], "raw", None, false);

        assert!(
            script.contains("mksquashfs"),
            "script should invoke mksquashfs"
        );
        assert!(
            script.contains("-noappend"),
            "script should include -noappend flag"
        );
        assert!(
            script.contains("-no-xattrs"),
            "script should include -no-xattrs flag"
        );
        assert!(
            script.contains("-reproducible"),
            "script should include -reproducible flag"
        );
        assert!(
            !script.contains("mkfs.erofs"),
            "script should not invoke mkfs.erofs"
        );
    }

    #[test]
    fn test_create_build_script_defaults_to_squashfs() {
        let cmd = make_cmd("my-ext");
        // Passing "squashfs" simulates the default behavior
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "squashfs", &[], "raw", None, false);

        assert!(
            script.contains("mksquashfs"),
            "default filesystem should use mksquashfs"
        );
    }

    /// Package-manager state must never reach an extension image.
    ///
    /// Regression: verified present in shipped images — `rpmdb.sqlite` and the
    /// SQLite file magic both grep out of `config-dev-0.1.0.raw` and
    /// `avocado-ext-tunnels-2024.1.0.raw`. It was 13.4M of a 22M sysroot against
    /// an 8.2M /usr payload, unreadable on target (sysext/confext merge /usr,
    /// /opt and /etc, never /var), and unreproducible across a reinstall because
    /// the rpmdb stamps INSTALLTIME/INSTALLTID per package.
    ///
    /// Excluded rather than deleted: `ext image` runs mkfs against the live
    /// sysroot, which later `ext dnf` / `ext install` calls resolve against.
    #[test]
    fn test_pkg_state_excluded_from_erofs_image() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);

        for path in ["var/lib/rpm", "var/lib/dnf", "var/cache/dnf"] {
            assert!(
                script.contains(&format!("--exclude-path={path}")),
                "{path} must be excluded from the erofs image"
            );
        }
    }

    #[test]
    fn test_pkg_state_excluded_from_squashfs_image() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "squashfs", &[], "raw", None, false);

        for path in ["var/lib/rpm", "var/lib/dnf", "var/cache/dnf"] {
            assert!(
                script.contains(&format!("-e \"{path}\"")),
                "{path} must be excluded from the squashfs image"
            );
        }
    }

    /// The always-excluded paths are additive — a project's own `var_files`
    /// patterns must still be excluded alongside them, not replaced by them.
    #[test]
    fn test_var_files_excludes_survive_alongside_pkg_state() {
        let cmd = make_cmd("my-ext");
        let var_files = vec!["var/lib/myapp/**".to_string()];
        let script = cmd.create_build_script(
            "1.0.0", "sysext", 0, "erofs", &var_files, "raw", None, false,
        );

        assert!(
            script.contains("--exclude-path=var/lib/myapp"),
            "configured var_files patterns must still be excluded"
        );
        assert!(
            script.contains("--exclude-path=var/lib/rpm"),
            "package-manager excludes must not displace var_files excludes"
        );
    }

    #[test]
    fn test_create_build_script_source_date_epoch_default() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "erofs", &[], "raw", None, false);

        assert!(
            script.contains("export SOURCE_DATE_EPOCH=0"),
            "script should set SOURCE_DATE_EPOCH=0 when default is used"
        );
        assert!(
            script.contains("-T \"$SOURCE_DATE_EPOCH\""),
            "script should pass SOURCE_DATE_EPOCH to mkfs.erofs via -T"
        );
    }

    #[test]
    fn test_create_build_script_source_date_epoch_custom() {
        let cmd = make_cmd("my-ext");
        let script = cmd.create_build_script(
            "1.0.0",
            "sysext",
            1700000000,
            "erofs",
            &[],
            "raw",
            None,
            false,
        );

        assert!(
            script.contains("export SOURCE_DATE_EPOCH=1700000000"),
            "script should set SOURCE_DATE_EPOCH to the custom value"
        );
        assert!(
            !script.contains("SOURCE_DATE_EPOCH=0"),
            "script should not contain the default value when a custom one is set"
        );
    }

    #[test]
    fn test_create_build_script_extension_name_and_version() {
        let cmd = make_cmd("test-extension");
        let script =
            cmd.create_build_script("2.3.4", "sysext", 0, "squashfs", &[], "raw", None, false);

        assert!(
            script.contains("EXT_NAME=\"test-extension\""),
            "script should contain the extension name"
        );
        assert!(
            script.contains("EXT_VERSION=\"2.3.4\""),
            "script should contain the extension version"
        );
    }

    #[test]
    fn test_create_build_script_output_path() {
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "squashfs", &[], "raw", None, false);

        assert!(
            script.contains("OUTPUT_FILE=\"$OUTPUT_DIR/$EXT_NAME-$EXT_VERSION.raw\""),
            "script should set the output file with .raw extension"
        );
    }

    #[test]
    fn test_create_build_script_squashfs_var_files_excludes() {
        let cmd = make_cmd("my-ext");
        let var_files = vec![
            "var/lib/docker/**".to_string(),
            "var/lib/myapp/data".to_string(),
        ];
        let script = cmd.create_build_script(
            "1.0.0", "sysext", 0, "squashfs", &var_files, "raw", None, false,
        );

        assert!(
            script.contains("-e \"var/lib/docker\""),
            "squashfs script should exclude var/lib/docker"
        );
        assert!(
            script.contains("-e \"var/lib/myapp/data\""),
            "squashfs script should exclude var/lib/myapp/data"
        );
    }

    #[test]
    fn test_create_build_script_erofs_var_files_excludes() {
        let cmd = make_cmd("my-ext");
        let var_files = vec!["var/lib/docker/**".to_string()];
        let script = cmd.create_build_script(
            "1.0.0", "sysext", 0, "erofs", &var_files, "raw", None, false,
        );

        assert!(
            script.contains("--exclude-path=var/lib/docker"),
            "erofs script should exclude var/lib/docker"
        );
    }

    #[test]
    fn test_no_var_files_leaves_only_the_pkg_state_excludes() {
        // Was `test_create_build_script_no_var_files_no_excludes`, which asserted
        // that no var_files meant no excludes at all. The package-manager paths
        // are now always excluded, so the surviving guarantee is the narrower
        // one: nothing beyond them is excluded when no var_files are configured.
        let cmd = make_cmd("my-ext");
        let script =
            cmd.create_build_script("1.0.0", "sysext", 0, "squashfs", &[], "raw", None, false);

        let expected = crate::utils::stamps::package_state_paths();
        assert_eq!(
            script.matches("-e \"").count(),
            expected.len(),
            "only the package-state paths should be excluded"
        );
        for path in expected {
            assert!(
                script.contains(&format!("-e \"{path}\"")),
                "excludes {path}"
            );
        }
    }

    fn found(path: &str, source: IdentitySource) -> IdentityFile {
        IdentityFile {
            path: path.to_string(),
            source,
        }
    }

    fn pkg(name: &str) -> IdentitySource {
        IdentitySource::Package(name.to_string())
    }

    fn system() -> Vec<String> {
        vec!["system".to_string()]
    }

    /// A merged confext puts etc/ over the running /etc, so etc/initrd-release
    /// makes systemd's in_initrd() and avocadoctl treat the running system as
    /// the initrd. The build fails and says where the file came from.
    #[test]
    fn test_identity_check_fails_for_etc_initrd_release_in_a_confext() {
        let files = [found("etc/initrd-release", pkg("os-release-initrd"))];
        let check = check_identity_files("my-ext", &["confext"], &system(), &files);
        assert_eq!(check.errors.len(), 1, "{check:?}");
        assert!(check.warnings.is_empty(), "{check:?}");
        let err = &check.errors[0];
        assert!(err.contains("/etc/initrd-release"), "{err}");
        assert!(err.contains("package 'os-release-initrd'"), "{err}");
        assert!(err.contains("initrd"), "{err}");
        assert!(
            err.contains("remove package 'os-release-initrd'"),
            "the message says how to fix it: {err}"
        );
    }

    /// systemd refuses a whole sysext or confext that contains
    /// usr/lib/os-release (extension_has_forbidden_content), so it fails for
    /// every extension type.
    #[test]
    fn test_identity_check_fails_for_usr_lib_os_release_in_any_extension() {
        let files = [found("usr/lib/os-release", IdentitySource::Overlay)];
        for types in [
            &["sysext"][..],
            &["confext"][..],
            &["sysext", "confext"][..],
        ] {
            let check = check_identity_files("my-ext", types, &system(), &files);
            assert_eq!(check.errors.len(), 1, "{types:?}: {check:?}");
            let err = &check.errors[0];
            assert!(err.contains("/usr/lib/os-release"), "{err}");
            assert!(err.contains("overlay"), "{err}");
        }
    }

    /// etc/os-release in a confext replaces the OS identity while merged, but
    /// a user can ship it on purpose (PRETTY_NAME), so it only warns.
    #[test]
    fn test_identity_check_warns_for_etc_os_release_in_a_confext() {
        let files = [found("etc/os-release", IdentitySource::Unknown)];
        let check = check_identity_files("my-ext", &["sysext", "confext"], &system(), &files);
        assert!(check.errors.is_empty(), "{check:?}");
        assert_eq!(check.warnings.len(), 1, "{check:?}");
        let warning = &check.warnings[0];
        assert!(warning.contains("'my-ext'"), "{warning}");
        assert!(warning.contains("/etc/os-release"), "{warning}");
    }

    /// A sysext merges /usr and /opt only, so its etc/ files never reach the
    /// device's /etc.
    #[test]
    fn test_identity_check_ignores_etc_files_in_a_sysext_only_extension() {
        let files = [
            found("etc/initrd-release", pkg("os-release-initrd")),
            found("etc/os-release", pkg("os-release")),
        ];
        let check = check_identity_files("my-ext", &["sysext"], &system(), &files);
        assert!(check.errors.is_empty(), "{check:?}");
        assert!(check.warnings.is_empty(), "{check:?}");
    }

    /// usr/lib/initrd-release only matters when a sysext merges in the initrd,
    /// where /etc/initrd-release can be a symlink to it.
    #[test]
    fn test_identity_check_fails_for_usr_lib_initrd_release_only_in_an_initrd_sysext() {
        let files = [found("usr/lib/initrd-release", IdentitySource::Unknown)];
        let initrd = vec!["initrd".to_string()];
        let check = check_identity_files("my-ext", &["sysext"], &initrd, &files);
        assert_eq!(check.errors.len(), 1, "{check:?}");
        assert!(check.errors[0].contains("/usr/lib/initrd-release"));

        let check = check_identity_files("my-ext", &["sysext"], &system(), &files);
        assert!(check.errors.is_empty(), "system scope: {check:?}");
        let check = check_identity_files("my-ext", &["confext"], &initrd, &files);
        assert!(
            check.errors.is_empty(),
            "confext does not merge /usr: {check:?}"
        );
    }

    #[test]
    fn test_identity_check_is_quiet_when_nothing_is_found() {
        let check = check_identity_files("my-ext", &["sysext", "confext"], &system(), &[]);
        assert!(check.errors.is_empty() && check.warnings.is_empty());
    }

    #[test]
    fn test_identity_error_lists_every_file() {
        let files = [
            found("etc/initrd-release", IdentitySource::Overlay),
            found("usr/lib/os-release", pkg("os-release")),
        ];
        let check = check_identity_files("my-ext", &["confext"], &system(), &files);
        let err = identity_error("my-ext", &check.errors).to_string();
        assert!(err.contains("'my-ext'"), "{err}");
        assert!(err.contains("/etc/initrd-release"), "{err}");
        assert!(err.contains("/usr/lib/os-release"), "{err}");
    }

    #[test]
    fn test_parse_identity_probe() {
        let out = "noise from the entrypoint\n\
                   AVOCADO_OS_IDENTITY etc/initrd-release package=os-release-initrd\n\
                   AVOCADO_OS_IDENTITY usr/lib/os-release overlay\n\
                   AVOCADO_OS_IDENTITY etc/os-release unknown\n";
        assert_eq!(
            parse_identity_probe(out),
            vec![
                found("etc/initrd-release", pkg("os-release-initrd")),
                found("usr/lib/os-release", IdentitySource::Overlay),
                found("etc/os-release", IdentitySource::Unknown),
            ]
        );
    }

    #[test]
    fn test_sysext_scopes_follow_the_build() {
        let parse = |y: &str| ext_sysext_scopes(&serde_yaml::from_str(y).unwrap());
        assert_eq!(parse("version: '1'"), vec!["system"]);
        assert_eq!(parse("scopes: [initrd]"), vec!["initrd"]);
        assert_eq!(
            parse("scopes: [system]\nsysext_scopes: [initrd, system]"),
            vec!["initrd", "system"]
        );
    }

    /// Runs the probe in `bash` against a fake sysroot. `rpm` is stubbed to
    /// answer `rpm_owner`, or to fail (no owner), as in the ext build tests.
    #[cfg(unix)]
    fn run_identity_probe(root: &std::path::Path, rpm_owner: Option<&str>) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let rpm = match rpm_owner {
            Some(name) => format!("#!/bin/sh\necho {name}\n"),
            None => "#!/bin/sh\nexit 1\n".to_string(),
        };
        let path = bin.join("rpm");
        std::fs::write(&path, rpm).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(identity_probe_script("my-ext"))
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
            .expect("run probe");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn write(root: &std::path::Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_identity_probe_reports_each_file_and_its_source() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroots/my-ext");
        write(&sysroot, "etc/os-release", "ID=avocado\n");
        write(&sysroot, "usr/lib/os-release", "ID=avocado\n");
        // The initramfs layout: etc/initrd-release is a symlink. A dangling
        // one counts too, because mkfs copies the link itself.
        std::os::unix::fs::symlink("../usr/lib/missing", sysroot.join("etc/initrd-release"))
            .unwrap();
        write(&sysroot, "etc/myapp.conf", "key=value\n");
        write(&sysroot, "usr/lib/myapp/os-release", "not the OS file\n");
        std::fs::create_dir_all(sysroot.join("var/lib/rpm")).unwrap();
        // ext build records what the overlay placed, NUL-delimited.
        write(
            dir.path(),
            "prefix/.stamps/ext/my-ext/overlay.files",
            "./etc/myapp.conf\0./usr/lib/os-release\0",
        );

        let out = run_identity_probe(dir.path(), Some("os-release"));
        assert_eq!(
            parse_identity_probe(&out),
            vec![
                found("etc/initrd-release", pkg("os-release")),
                found("etc/os-release", pkg("os-release")),
                found("usr/lib/os-release", IdentitySource::Overlay),
            ],
            "{out}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_identity_probe_without_owner_or_rpmdb() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroots/my-ext");
        write(&sysroot, "usr/lib/initrd-release", "ID=avocado\n");
        let out = run_identity_probe(dir.path(), Some("ignored-without-rpmdb"));
        assert_eq!(
            parse_identity_probe(&out),
            vec![found("usr/lib/initrd-release", IdentitySource::Unknown)],
            "{out}"
        );

        std::fs::create_dir_all(sysroot.join("var/lib/rpm")).unwrap();
        let out = run_identity_probe(dir.path(), None);
        assert_eq!(
            parse_identity_probe(&out),
            vec![found("usr/lib/initrd-release", IdentitySource::Unknown)],
            "{out}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_identity_probe_is_quiet_for_a_normal_extension() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroots/my-ext");
        write(&sysroot, "etc/myapp.conf", "key=value\n");
        write(
            &sysroot,
            "usr/lib/extension-release.d/extension-release.my-ext",
            "ID=_any\n",
        );
        assert!(parse_identity_probe(&run_identity_probe(dir.path(), None)).is_empty());
    }
}
