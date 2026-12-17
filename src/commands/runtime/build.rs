use crate::commands::initramfs::image::generate_initramfs_build_script;
use crate::commands::rootfs::image::{generate_rootfs_build_script, NAMESPACE_UUID};
use crate::commands::rootfs::install::{
    compute_sysroot_install_inputs, sysroot_packages, SysrootStampContext,
};
use crate::commands::sbom::generate::stage_kab_sboms;
use crate::commands::sdk::SdkCompileCommand;
use crate::utils::config::{get_post_install, rootfs_filesystem};
use crate::utils::snapshot::pinned_releasever;
use crate::utils::{
    config::{ComposedConfig, Config, ImageConfig},
    container::{RunConfig, SdkContainer, TuiContext},
    kab_wrap::sbom_path,
    lockfile::{LockFile, SysrootType},
    output::{print_error, print_info, print_success, print_warning, OutputLevel},
    permissions::{mapping_from_map, render_users_groups_script},
    runs_on::RunsOnContext,
    runtime_extension::ResolvedExtension,
    stamps::{
        compute_runtime_build_input_hash, compute_runtime_install_input_hash,
        generate_batch_read_stamps_script, generate_write_stamp_script,
        resolve_required_stamps_for_runtime_build, validate_stamps_batch, CurrentInput, Stamp,
        StampCommand, StampComponent, StampInputs, StampOutputs,
    },
    target::resolve_target_required,
    tui::{TaskId, TuiGuard},
    update_repo,
};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Python helper spliced into the build script's manifest and os_bundle blocks:
/// places an image under `lib/avocado/images/` by hardlink, falling back to a
/// copy. Every image already lives on the same volume as var-staging, the
/// destination name is content-addressed, and nothing edits these files in
/// place, so a link is a copy that costs no I/O. Brace-free on purpose — it
/// is interpolated into `format!` strings.
pub(crate) const LINK_OR_COPY_PY: &str = r#"def link_or_copy(src, dst):
    # Same name means same bytes by construction, but an interrupted earlier
    # build can leave a short file under the right name; replace, never trust.
    if os.path.lexists(dst):
        os.remove(dst)
    # Link the file, not a symlink to it. The kernel is staged as
    # kernel/<kver>/Image -> bzImage-<kver>, a relative symlink; whether os.link
    # follows that depends on the platform's python, and a hard link to the
    # symlink lands in images/ as a dangling relative link. copy2 followed it;
    # so must this.
    real = os.path.realpath(src)
    try:
        os.link(real, dst)
    except OSError:
        shutil.copy2(real, dst)
"#;
/// Which sysroot image sections a runtime build may replace with a reuse stub:
/// the host found the section's stamp current for every input, install digest
/// included. The gate still checks in-container that the image and its
/// `.exports` exist, so a current stamp over a missing image still rebuilds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SysrootImageReuse {
    pub rootfs: bool,
    pub initramfs: bool,
}

pub struct RuntimeBuildCommand {
    runtime_name: String,
    config_path: String,
    verbose: bool,
    target: Option<String>,
    /// Reaches overlay interpolation, so the install stamps' hashes fold it
    /// in — a build blind to it reads the sysroot as stale.
    target_board: Option<String>,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
    no_stamps: bool,
    runs_on: Option<String>,
    nfs_port: Option<u16>,
    sdk_arch: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
    pub tui_context: Option<TuiContext>,
}

/// Free-function body of [`RuntimeBuildCommand::sysroot_install_inputs`], so
/// `avocado build`'s pre-flight compares the same hashes this build does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sysroot_install_inputs(
    config: &Config,
    parsed: &serde_yaml::Value,
    config_path: &str,
    target_board: Option<&str>,
    dnf_args: Option<&[String]>,
    target_arch: &str,
    repo_url: Option<&String>,
    repo_release: Option<&String>,
) -> Result<Vec<(StampComponent, StampInputs)>> {
    let src_dir = config.project_root(config_path);
    let lock_file = LockFile::load(&src_dir)?;

    // An install exports the pin through AVOCADO_RELEASEVER before
    // reading `repo_release`; build resolves nothing, so it reads the pin
    // from the lock. The pin must win over the live value.
    let pinned = pinned_releasever(config, &lock_file, target_arch);
    let repo_release = pinned.as_deref().or(repo_release.map(String::as_str));

    let mut inputs = Vec::new();
    for (component, sysroot_type) in [
        (StampComponent::Rootfs, SysrootType::Rootfs),
        (StampComponent::Initramfs, SysrootType::Initramfs),
    ] {
        let Some(packages) = sysroot_packages(config, &sysroot_type, target_arch, Some(parsed))?
        else {
            continue;
        };
        if let Some(computed) = compute_sysroot_install_inputs(
            &SysrootStampContext {
                sysroot_type: &sysroot_type,
                config,
                parsed,
                src_dir: &src_dir,
                target: target_arch,
                target_board,
                repo_url: repo_url.map(String::as_str),
                repo_release,
                dnf_args,
                lock_file: &lock_file,
            },
            &packages,
        )? {
            inputs.push((component, computed));
        }
    }
    Ok(inputs)
}

impl RuntimeBuildCommand {
    pub fn new(
        runtime_name: String,
        config_path: String,
        verbose: bool,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            runtime_name,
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

    /// Set pre-composed configuration to avoid reloading
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub fn with_tui_context(mut self, ctx: TuiContext) -> Self {
        self.tui_context = Some(ctx);
        self
    }

    /// Build a one-entry `env_vars` map carrying `AVOCADO_RUNTIME` for the
    /// container entrypoint. The runtime name is intrinsic to this command
    /// (every `runtime build` is for a specific runtime), so this is always
    /// populated.
    fn runtime_env_vars(&self) -> Option<std::collections::HashMap<String, String>> {
        let mut m = std::collections::HashMap::new();
        m.insert("AVOCADO_RUNTIME".to_string(), self.runtime_name.clone());
        Some(m)
    }

    pub async fn execute(&mut self) -> Result<()> {
        // Create standalone TUI if not provided by parent orchestrator
        let name = self.runtime_name.clone();
        let tui_guard = if self.tui_context.is_none() {
            Some(TuiGuard::new(
                TaskId::RuntimeBuild(name.clone()),
                &format!("runtime build {}", name),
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
        let parsed = &composed.merged_value;

        // Merge container args from config and CLI with environment variable expansion
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();

        // Get SDK configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .context("No SDK container image specified in configuration")?;

        // Get runtime configuration
        let runtime_config = parsed
            .get("runtimes")
            .context("No runtime configuration found")?;

        // Check if runtime exists
        let runtime_spec = runtime_config.get(&self.runtime_name).with_context(|| {
            format!("Runtime '{}' not found in configuration", self.runtime_name)
        })?;

        // Get target from runtime config
        let _config_target = runtime_spec
            .get("target")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Resolve target architecture
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;

        // Initialize SDK container helper
        let container_helper =
            SdkContainer::from_config(&self.config_path, config)?.verbose(self.verbose);

        // Create shared RunsOnContext if running on remote host
        let mut runs_on_context: Option<RunsOnContext> = if let Some(ref runs_on) = self.runs_on {
            Some(
                container_helper
                    .create_runs_on_context(runs_on, self.nfs_port, container_image, self.verbose)
                    .await?,
            )
        } else {
            None
        };

        // Execute the build and ensure cleanup
        let result = self
            .execute_build_internal(
                config,
                parsed,
                &composed,
                container_image,
                &target_arch,
                &merged_container_args,
                repo_url.as_ref(),
                repo_release.as_ref(),
                &container_helper,
                runs_on_context.as_ref(),
            )
            .await;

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

    /// The rootfs and initramfs install stamps' current input hashes, built
    /// through the helper the install writes with so the two cannot drift.
    ///
    /// Errors propagate rather than degrading to an existence check: an
    /// unreadable lock or overlay would otherwise let a stale sysroot
    /// validate, which is the failure this comparison exists to catch.
    ///
    /// `--dnf-args` is the one input a build cannot recover — the stamp
    /// records what the *install* was passed — so this passes its own, and a
    /// mismatch clears with a plain `avocado install`.
    fn sysroot_install_inputs(
        &self,
        config: &Config,
        parsed: &serde_yaml::Value,
        target_arch: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
    ) -> Result<Vec<(StampComponent, StampInputs)>> {
        sysroot_install_inputs(
            config,
            parsed,
            &self.config_path,
            self.target_board.as_deref(),
            self.dnf_args.as_deref(),
            target_arch,
            repo_url,
            repo_release,
        )
    }

    /// What the runtime build hash reads: extension boot settings resolved
    /// for the target, and `rootfs` as the node this runtime's image step
    /// reads.
    fn build_hash_view(
        &self,
        config: &Config,
        parsed: &serde_yaml::Value,
        target_arch: &str,
    ) -> Result<serde_yaml::Value> {
        let mut view = crate::utils::device_tree_overlay::with_boot_settings_for_target(
            config,
            parsed,
            target_arch,
        );
        let rootfs = config.resolve_rootfs(parsed, target_arch, Some(&self.runtime_name))?;
        if let (Some(rootfs), Some(map)) = (rootfs, view.as_mapping_mut()) {
            map.insert("rootfs".into(), rootfs.node);
        }
        Ok(view)
    }

    fn sysroot_image_inputs(
        &self,
        composed: &ComposedConfig,
        section: &str,
        target_arch: &str,
        install_digest: &str,
    ) -> Result<Option<StampInputs>> {
        let config = &composed.config;
        let parsed = &composed.merged_value;
        let project_root = config.project_root(&self.config_path);
        let resolved = if section == "rootfs" {
            config
                .resolve_rootfs(parsed, target_arch, Some(&self.runtime_name))?
                .map(|r| r.node)
        } else {
            config.resolve_image_section(parsed, section, target_arch)
        };
        let Some(resolved) = resolved else {
            return Ok(None);
        };
        let inputs = crate::utils::stamps::compute_sysroot_image_input_hash(
            section,
            &resolved,
            install_digest,
            parsed,
            Some(&self.runtime_name),
            &project_root,
        )?;
        Ok(Some(inputs))
    }

    /// Internal implementation of the build logic
    #[allow(clippy::too_many_arguments)]
    async fn execute_build_internal(
        &self,
        config: &crate::utils::config::Config,
        parsed: &serde_yaml::Value,
        composed: &Arc<ComposedConfig>,
        container_image: &str,
        target_arch: &str,
        merged_container_args: &Option<Vec<String>>,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        container_helper: &SdkContainer,
        runs_on_context: Option<&RunsOnContext>,
    ) -> Result<()> {
        // Each required extension's recorded image digest, read from the batch
        // stamp read below and folded into this build's input hash at both the
        // check and the write.
        let mut upstream_image_hashes: std::collections::BTreeMap<String, String> =
            Default::default();
        // Sysroot image reuse decisions and the inputs their stamps are written
        // with, both from the same batch read. Defaults (no reuse, nothing to
        // write) hold under `--no-stamps`.
        let mut image_reuse = SysrootImageReuse::default();
        let mut image_inputs: Vec<(&str, crate::utils::stamps::StampInputs)> = Vec::new();

        // Validate stamps before proceeding (unless --no-stamps)
        if !self.no_stamps {
            // Get detailed extension dependencies for this runtime
            // This distinguishes between local, external, and versioned extensions
            let ext_deps = config.get_runtime_extension_dependencies_detailed(
                &self.runtime_name,
                target_arch,
                &self.config_path,
            )?;

            // Resolve required stamps for runtime build
            // - Local/External extensions: require install + build
            // - Versioned extensions: require install only (prebuilt from package repo)
            let required = resolve_required_stamps_for_runtime_build(&self.runtime_name, &ext_deps);

            // Batch all stamp reads into a single container invocation for
            // performance. The same round-trip reads the two image stamps
            // this runtime owns, so it can decide whether to rebuild them.
            let image_reqs = image_stamp_requirements(&self.runtime_name);
            let batch_script = format!(
                "{}\n{}",
                generate_batch_read_stamps_script(&required),
                generate_batch_read_stamps_script(&image_reqs),
            );
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.to_string(),
                command: batch_script,
                verbose: false,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.cloned(),
                repo_release: repo_release.cloned(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                // runs_on handled by shared context
                sdk_arch: self.sdk_arch.clone(),
                tui_context: self.tui_context.clone(),
                env_vars: self.runtime_env_vars(),
                ..Default::default()
            };

            let output = container_helper
                .run_in_container_with_output(run_config)
                .await?;

            // Compute current inputs for staleness detection so that changes to
            // extension packages (e.g. from path-based sources) are detected.
            // SDK/compile-deps and extension stamps stay existence-only —
            // their content hashes were checked when they were written.
            // Use get_merged_runtime_config to match how the install stamp was created.
            let merged_runtime = config
                .get_merged_runtime_config(&self.runtime_name, target_arch, &self.config_path)
                .ok()
                .flatten();
            let project_root = config.project_root(&self.config_path);
            let install_inputs = merged_runtime
                .as_ref()
                .and_then(|mr| compute_runtime_install_input_hash(mr, &self.runtime_name).ok());
            let batch = output.as_deref().unwrap_or("");
            upstream_image_hashes = crate::utils::stamps::ext_content_hashes_from_batch(
                batch,
                ext_deps.iter().map(|d| d.name().to_string()),
            );

            // The rootfs / initramfs image sections: current when their stamp
            // matches the resolved image config plus the install step's digest.
            // Their own digests join the runtime build's inputs — the build's
            // manifest and bundle are downstream of both images.
            for (section, req, flag) in [
                ("rootfs", &image_reqs[0], &mut image_reuse.rootfs),
                ("initramfs", &image_reqs[1], &mut image_reuse.initramfs),
            ] {
                let install_req = if section == "rootfs" {
                    crate::utils::stamps::StampRequirement::rootfs_install()
                } else {
                    crate::utils::stamps::StampRequirement::initramfs_install()
                };
                let Some(install_digest) =
                    crate::utils::stamps::content_hash_from_batch(batch, &install_req)
                else {
                    continue; // install stamp absent or pre-digest: never reuse
                };
                let Some(inputs) =
                    self.sysroot_image_inputs(composed, section, target_arch, &install_digest)?
                else {
                    continue;
                };
                *flag = crate::utils::stamps::own_stamp_is_current(batch, req, &inputs);
                if let Some(h) = crate::utils::stamps::content_hash_from_batch(batch, req) {
                    upstream_image_hashes.insert(format!("{section}.image"), h);
                }
                image_inputs.push((section, inputs));
            }
            let build_view = self.build_hash_view(config, parsed, target_arch)?;
            let build_inputs = merged_runtime.as_ref().and_then(|mr| {
                compute_runtime_build_input_hash(
                    mr,
                    &self.runtime_name,
                    &build_view,
                    &project_root,
                    &upstream_image_hashes,
                )
                .ok()
            });
            let sysroot_inputs =
                self.sysroot_install_inputs(config, parsed, target_arch, repo_url, repo_release)?;

            let mut current_inputs: Vec<CurrentInput<'_>> = Vec::new();
            if let Some(ref i) = install_inputs {
                current_inputs.push((StampComponent::Runtime, StampCommand::Install, i));
            }
            if let Some(ref i) = build_inputs {
                current_inputs.push((StampComponent::Runtime, StampCommand::Build, i));
            }
            for (component, inputs) in &sysroot_inputs {
                current_inputs.push((*component, StampCommand::Install, inputs));
            }
            let validation =
                validate_stamps_batch(&required, output.as_deref().unwrap_or(""), &current_inputs);

            if !validation.is_satisfied() {
                validation
                    .into_error(&format!("Cannot build runtime '{}'", self.runtime_name))
                    .with_search_root(crate::utils::stamps::StampSearchRoot::for_container(
                        container_helper,
                        target_arch,
                    ))
                    .print_and_exit();
            }
        }

        print_info(
            &format!("Building runtime images for '{}'", self.runtime_name),
            OutputLevel::Normal,
        );

        // Check for kernel configuration in the merged runtime config
        let merged_runtime =
            config.get_merged_runtime_config(&self.runtime_name, target_arch, &self.config_path)?;
        let kernel_config = match merged_runtime.as_ref() {
            Some(v) => {
                Config::runtime_kernel_selection(&self.runtime_name, v, config.kernel.as_ref())?
                    .config
            }
            None => None,
        };

        // Handle kernel cross-compilation if kernel.compile is configured
        if let Some(ref kc) = kernel_config {
            if let (Some(ref compile_section), Some(ref install_script)) =
                (&kc.compile, &kc.install)
            {
                print_info(
                    &format!(
                        "Compiling kernel via sdk.compile.{compile_section} for runtime '{}'",
                        self.runtime_name
                    ),
                    OutputLevel::Normal,
                );

                // Step 1: Run the SDK compile section
                let compile_command = SdkCompileCommand::new(
                    self.config_path.clone(),
                    self.verbose,
                    vec![compile_section.clone()],
                    Some(target_arch.to_string()),
                    self.container_args.clone(),
                    self.dnf_args.clone(),
                )
                .with_sdk_arch(self.sdk_arch.clone());

                compile_command.execute().await.with_context(|| {
                    format!(
                        "Failed to compile kernel SDK section '{compile_section}' for runtime '{}'",
                        self.runtime_name
                    )
                })?;

                // Step 2: Run the kernel install script in the SDK container
                // The install script copies kernel artifacts to $AVOCADO_RUNTIME_BUILD_DIR
                let runtime_build_dir = format!(
                    "/opt/_avocado/{}/runtimes/{}",
                    target_arch, self.runtime_name
                );
                let install_cmd = format!(
                    r#"mkdir -p "{runtime_build_dir}" && if [ -f '{install_script}' ]; then echo 'Running kernel install script: {install_script}'; export AVOCADO_RUNTIME_BUILD_DIR="{runtime_build_dir}"; export AVOCADO_BUILD_DIR="$AVOCADO_SDK_PREFIX/build/{compile_section}"; bash '{install_script}'; else echo 'Kernel install script {install_script} not found.'; ls -la; exit 1; fi"#
                );

                if self.verbose {
                    print_info(
                        &format!("Running kernel install script: {install_script}"),
                        OutputLevel::Normal,
                    );
                }

                let run_config = RunConfig {
                    container_image: container_image.to_string(),
                    target: target_arch.to_string(),
                    command: install_cmd,
                    verbose: self.verbose,
                    source_environment: true,
                    interactive: false,
                    repo_url: repo_url.cloned(),
                    repo_release: repo_release.cloned(),
                    container_args: merged_container_args.clone(),
                    dnf_args: self.dnf_args.clone(),
                    sdk_arch: self.sdk_arch.clone(),
                    tui_context: self.tui_context.clone(),
                    env_vars: self.runtime_env_vars(),
                    ..Default::default()
                };

                let install_result =
                    run_container_command(container_helper, run_config, runs_on_context)
                        .await
                        .context("Failed to run kernel install script")?;

                if !install_result {
                    return Err(anyhow::anyhow!(
                        "Kernel install script '{}' failed for runtime '{}'",
                        install_script,
                        self.runtime_name
                    ));
                }

                print_success(
                    &format!(
                        "Kernel compiled and installed for runtime '{}'",
                        self.runtime_name
                    ),
                    OutputLevel::Normal,
                );
            }
        }

        // Handle sdk-compile entries declared under runtimes.<name>.packages.
        // Mirrors the extension `packages.<dep>.{compile,install}` form: each
        // entry runs the named sdk.compile section, then runs an install
        // script with $AVOCADO_RUNTIME_BUILD_DIR + $AVOCADO_BUILD_DIR set so
        // it can drop artifacts (e.g. a custom u-boot bundle) into the
        // runtime build dir, overriding upstream-installed artifacts.
        if let Some(merged) = merged_runtime.as_ref() {
            let compile_entries = collect_runtime_compile_entries(merged);
            for entry in &compile_entries {
                print_info(
                    &format!(
                        "Compiling '{}' via sdk.compile.{} for runtime '{}'",
                        entry.name, entry.compile_section, self.runtime_name
                    ),
                    OutputLevel::Normal,
                );

                let compile_command = SdkCompileCommand::new(
                    self.config_path.clone(),
                    self.verbose,
                    vec![entry.compile_section.clone()],
                    Some(target_arch.to_string()),
                    self.container_args.clone(),
                    self.dnf_args.clone(),
                )
                .with_sdk_arch(self.sdk_arch.clone());

                compile_command.execute().await.with_context(|| {
                    format!(
                        "Failed to compile sdk section '{}' for runtime package '{}'",
                        entry.compile_section, entry.name
                    )
                })?;

                let runtime_build_dir = format!(
                    "/opt/_avocado/{}/runtimes/{}",
                    target_arch, self.runtime_name
                );
                let install_cmd = format!(
                    r#"mkdir -p "{runtime_build_dir}" && if [ -f '{install_script}' ]; then echo 'Running install script: {install_script}'; export AVOCADO_RUNTIME_BUILD_DIR="{runtime_build_dir}"; export AVOCADO_BUILD_DIR="$AVOCADO_SDK_PREFIX/build/{compile_section}"; bash '{install_script}'; else echo 'Install script {install_script} not found.'; ls -la; exit 1; fi"#,
                    install_script = entry.install_script,
                    compile_section = entry.compile_section,
                );

                let run_config = RunConfig {
                    container_image: container_image.to_string(),
                    target: target_arch.to_string(),
                    command: install_cmd,
                    verbose: self.verbose,
                    source_environment: true,
                    interactive: false,
                    repo_url: repo_url.cloned(),
                    repo_release: repo_release.cloned(),
                    container_args: merged_container_args.clone(),
                    dnf_args: self.dnf_args.clone(),
                    sdk_arch: self.sdk_arch.clone(),
                    tui_context: self.tui_context.clone(),
                    env_vars: self.runtime_env_vars(),
                    ..Default::default()
                };

                let install_result =
                    run_container_command(container_helper, run_config, runs_on_context)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed to run install script for runtime package '{}'",
                                entry.name
                            )
                        })?;

                if !install_result {
                    return Err(anyhow::anyhow!(
                        "Install script '{}' failed for runtime package '{}'",
                        entry.install_script,
                        entry.name
                    ));
                }

                print_success(
                    &format!(
                        "Compiled and installed '{}' for runtime '{}'",
                        entry.name, self.runtime_name
                    ),
                    OutputLevel::Normal,
                );
            }
        }

        // Collect extensions with versions for AVOCADO_EXT_LIST
        // This ensures the build scripts know exactly which extension versions to use
        let resolved_extensions = self
            .collect_runtime_extensions(
                parsed,
                composed,
                config,
                &self.runtime_name,
                target_arch,
                &self.config_path,
                container_image,
                merged_container_args.clone(),
            )
            .await?;

        // Build var image
        let mut build_script = self.create_build_script(
            config,
            parsed,
            target_arch,
            &resolved_extensions,
            image_reuse,
        )?;
        if self.no_stamps {
            build_script = format!(
                "{}{build_script}",
                crate::utils::stamps::remove_own_stamp_line(
                    &crate::utils::stamps::StampRequirement::runtime_build(&self.runtime_name)
                )
            );
        }

        if self.verbose {
            print_info(
                "Executing complete image build script.",
                OutputLevel::Normal,
            );
        }

        // Get stone include paths if configured
        let mut env_vars = std::collections::HashMap::new();

        // AVOCADO_RUNTIME tells the container entrypoint to scope
        // $AVOCADO_EXT_SYSROOTS to runtimes/<r>/extensions (and create the
        // legacy compat symlink). Always set for runtime build since the
        // runtime name is intrinsic.
        env_vars.insert("AVOCADO_RUNTIME".to_string(), self.runtime_name.clone());

        // Set AVOCADO_EXT_LIST with versioned extension names
        if !resolved_extensions.is_empty() {
            env_vars.insert(
                "AVOCADO_EXT_LIST".to_string(),
                resolved_extensions
                    .iter()
                    .map(|ext| ext.versioned_name())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }

        // Set AVOCADO_VERBOSE=1 when verbose mode is enabled
        if self.verbose {
            env_vars.insert("AVOCADO_VERBOSE".to_string(), "1".to_string());
        }

        // Kernel command line, for the platform build hook.
        //
        // Exported at BUILD time, not just provision time, because a target
        // whose boot path is a Unified Kernel Image has to bake the command
        // line into the UKI -- and that UKI must exist before `stone bundle`
        // if it is to be a manifest artifact, hence OTA-updatable and
        // uploadable, rather than something only a physical reflash can
        // change.
        crate::utils::container::inject_kernel_cmdline(
            &mut env_vars,
            config,
            &self.runtime_name,
            target_arch,
            Some(parsed),
            merged_runtime.as_ref(),
        )?;

        // Reproducibility stamp. This run executes the rootfs and initramfs
        // image sections, so one insert covers both. Extension images are NOT
        // built here -- this run only copies their pre-built artifacts, and
        // `ext image` exports the epoch inside its own script.
        crate::utils::container::inject_source_date_epoch(&mut env_vars, config.source_date_epoch);

        // Where a re-keyed bootloader lands, searched before anything else.
        // `avocado-build-<target>` appends the runtime dir last, so a re-keyed
        // image shadows the BSP's copy of the same name without either being
        // written over. Absolute rather than `$AVOCADO_PREFIX/...`: the recipe
        // scripts reading this value do not re-expand shell variables in it.
        let rekeyed_dir = format!(
            "/opt/_avocado/{target_arch}/runtimes/{}/rekeyed",
            self.runtime_name
        );
        // Then the rootfs dm-verity tree (rootfs.image.verity), which shadows
        // the zero placeholder the BSP installs under the same name.
        let rootfs_verity_dir = format!(
            "/opt/_avocado/{target_arch}/runtimes/{}/rootfs-verity",
            self.runtime_name
        );
        let stone_paths = match config.get_stone_include_paths_for_runtime(
            &self.runtime_name,
            target_arch,
            &self.config_path,
        )? {
            Some(configured) => format!("{rekeyed_dir}:{rootfs_verity_dir}:{configured}"),
            None => format!("{rekeyed_dir}:{rootfs_verity_dir}"),
        };
        env_vars.insert("AVOCADO_STONE_INCLUDE_PATHS".to_string(), stone_paths);

        // Get stone manifest if configured
        if let Some(stone_manifest) = config.get_stone_manifest_for_runtime(
            &self.runtime_name,
            target_arch,
            &self.config_path,
        )? {
            env_vars.insert("AVOCADO_STONE_MANIFEST".to_string(), stone_manifest);
        }

        // Set AVOCADO_RUNTIME_BUILD_DIR
        env_vars.insert(
            "AVOCADO_RUNTIME_BUILD_DIR".to_string(),
            format!(
                "/opt/_avocado/{}/runtimes/{}",
                target_arch, self.runtime_name
            ),
        );

        // Set AVOCADO_DISTRO_VERSION if configured
        if let Some(distro_version) = config.get_distro_version() {
            env_vars.insert("AVOCADO_DISTRO_VERSION".to_string(), distro_version.clone());
        }

        // Set kernel-related environment variables for the avocado-build hook
        if let Some(ref kc) = kernel_config {
            if kc.compile.is_some() {
                env_vars.insert("AVOCADO_KERNEL_SOURCE".to_string(), "compile".to_string());
            } else if let Some(ref package) = kc.package {
                env_vars.insert("AVOCADO_KERNEL_SOURCE".to_string(), "package".to_string());
                env_vars.insert("AVOCADO_KERNEL_PACKAGE".to_string(), package.clone());
            }
        }

        // Runtime type: `kos` triggers AMF signing with the same keyset
        // that signs the component KABs. Anything else (or missing)
        // skips signing and behaves exactly like before.
        let is_kos_runtime = merged_runtime
            .as_ref()
            .is_some_and(crate::utils::config::is_kos_runtime);

        // The runtime build container needs access to the KAB signing
        // keyset when EITHER of these is true:
        //   1. rootfs / initramfs / kernel has `image.type: kab` — kabtool
        //      wraps the artifact during the build.
        //   2. The runtime is `type: kos` — the manifest itself gets signed
        //      with the same keyset right after it's written.
        // Mirror ext/image.rs's plumbing: validate KAB_KEYSET_FILE on the
        // host, bind-mount it into the container at /tmp/kab.keyset, and
        // set the env var inside.
        let kab_keyset_host_path: Option<String> = {
            let rootfs = config.resolve_rootfs(parsed, target_arch, Some(&self.runtime_name))?;
            let any_kab = [
                rootfs.as_ref().map(|r| &r.node),
                parsed.get("initramfs"),
                parsed.get("kernel"),
            ]
            .into_iter()
            .any(|node| {
                node.and_then(crate::utils::config::get_ext_image_type)
                    .as_deref()
                    == Some("kab")
            });
            if any_kab || is_kos_runtime {
                let reason = if is_kos_runtime {
                    "is `type: kos` (AMF will be signed)"
                } else {
                    "has `image: { type: kab }` on rootfs, initramfs, or kernel"
                };
                let keyset_path = std::env::var("KAB_KEYSET_FILE").map_err(|_| {
                    anyhow::anyhow!(
                        "Runtime '{}' {} but the KAB_KEYSET_FILE environment variable is not set. \
                         Set it to the path of your KAB signing keyset file.",
                        self.runtime_name,
                        reason,
                    )
                })?;
                if !std::path::Path::new(&keyset_path).is_file() {
                    return Err(anyhow::anyhow!(
                        "KAB_KEYSET_FILE points to '{}' but the file does not exist.",
                        keyset_path,
                    ));
                }
                env_vars.insert("KAB_KEYSET_FILE".to_string(), "/tmp/kab.keyset".to_string());
                Some(keyset_path)
            } else {
                None
            }
        };

        // FIT signing key for the boot image assembled below (FIT machines
        // only), from `runtimes.<r>.signing.fit_key`: an RSA PEM key in the
        // signing-key registry, materialized as the FIT.key/FIT.crt pair the
        // feed's FIT template names (key-name-hint "FIT") in a private temp dir
        // that is bind-mounted read-only at /tmp/fit-keys. `signing.fit_unsigned`
        // is the explicit opt-out; without either the FIT is left as the feed
        // built it (or the build fails, when verity needs the FIT rebuilt).
        for stale in ["AVOCADO_FIT_KEY_DIR", "AVOCADO_FIT_UNSIGNED"] {
            if std::env::var_os(stale).is_some() {
                print_info(
                    &format!(
                        "{stale} is no longer read; set runtimes.{}.signing.fit_key (or fit_unsigned: true) in avocado.yaml instead.",
                        self.runtime_name
                    ),
                    OutputLevel::Normal,
                );
            }
        }
        let (fit_key_name, fit_unsigned) = config.get_runtime_fit_signing(&self.runtime_name);
        if fit_key_name.is_some() && fit_unsigned {
            return Err(anyhow::anyhow!(
                "runtime '{}' sets both signing.fit_key and signing.fit_unsigned; pick one.",
                self.runtime_name
            ));
        }
        if fit_unsigned {
            env_vars.insert("AVOCADO_FIT_UNSIGNED".to_string(), "1".to_string());
        }
        let fit_keys_tempdir: Option<tempfile::TempDir> = match fit_key_name {
            Some(ref name) => {
                let (key, cert, algorithm) = crate::utils::signing_keys::pem_key_files(name)?;
                // mkimage's algo string for the FIT signature nodes and for
                // fdt_add_pubkey: "<hash>,<rsaNNNN>".
                env_vars.insert(
                    "AVOCADO_FIT_ALGO".to_string(),
                    format!("sha256,{algorithm}"),
                );
                let dir = tempfile::Builder::new()
                    .prefix("avocado-fit-keys-")
                    .tempdir()
                    .context("Failed to create a temp dir for the FIT signing key")?;
                std::fs::copy(&key, dir.path().join("FIT.key"))
                    .with_context(|| format!("Failed to stage {}", key.display()))?;
                std::fs::copy(&cert, dir.path().join("FIT.crt"))
                    .with_context(|| format!("Failed to stage {}", cert.display()))?;
                env_vars.insert(
                    "AVOCADO_FIT_KEY_DIR".to_string(),
                    "/tmp/fit-keys".to_string(),
                );
                Some(dir)
            }
            None => None,
        };
        let fit_keydir_host_path: Option<String> = fit_keys_tempdir
            .as_ref()
            .map(|d| d.path().to_string_lossy().into_owned());
        if fit_keys_tempdir.is_some()
            && config.get_runtime_fit_key_in_bootloader(&self.runtime_name)
        {
            env_vars.insert("AVOCADO_FIT_KEY_IN_BOOTLOADER".to_string(), "1".to_string());
        }

        // The in-container sign_amf shell helper checks
        // $AVOCADO_AMF_KOS. Only kos runtimes set it; everyone else
        // treats sign_amf as a no-op.
        if is_kos_runtime {
            env_vars.insert("AVOCADO_AMF_KOS".to_string(), "1".to_string());
        } else if std::env::var("KAB_KEYSET_FILE").is_ok() {
            print_info(
                &format!(
                    "KAB_KEYSET_FILE is set but runtime '{}' is not `type: kos`; AMF signing is disabled for this runtime.",
                    self.runtime_name
                ),
                OutputLevel::Normal,
            );
        }

        let env_vars = if env_vars.is_empty() {
            None
        } else {
            Some(env_vars)
        };

        let build_container_args = build_container_args(
            merged_container_args,
            kab_keyset_host_path.as_deref(),
            fit_keydir_host_path.as_deref(),
        );

        // The KABs this script wraps are the ones it picks up an SBOM for.
        let kabs: Vec<_> = ["rootfs", "initramfs"]
            .into_iter()
            .filter(|name| build_script.contains(&sbom_path(name)))
            .map(|name| (name, format!("/{target_arch}/{name}")))
            .collect();
        if !kabs.is_empty() {
            stage_kab_sboms(
                container_helper,
                &self.config_path,
                composed,
                target_arch,
                self.container_args.clone(),
                self.sdk_arch.clone(),
                &kabs,
            )
            .await?;
        }

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: build_script,
            verbose: self.verbose,
            source_environment: true, // need environment for build
            interactive: false,       // build script runs non-interactively
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            container_args: build_container_args,
            dnf_args: self.dnf_args.clone(),
            env_vars,
            // runs_on handled by shared context
            sdk_arch: self.sdk_arch.clone(),
            tui_context: self.tui_context.clone(),
            ..Default::default()
        };
        let complete_result = run_container_command(container_helper, run_config, runs_on_context)
            .await
            .context("Failed to build complete image")?;

        if !complete_result {
            return Err(anyhow::anyhow!("Failed to build complete image"));
        }

        print_success(
            &format!("Successfully built runtime '{}'", self.runtime_name),
            OutputLevel::Normal,
        );

        // Run post_build hook if configured on the runtime. The script path is
        // relative to /opt/src (the main avocado.yaml's src dir) — runtimes
        // are only defined in the local config, so there's no remote source
        // path to consider here.
        if let Some(post_build) = merged_runtime
            .as_ref()
            .and_then(|rt| rt.get("post_build"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            self.run_post_build(
                &post_build,
                container_image,
                target_arch,
                repo_url,
                repo_release,
                merged_container_args,
                container_helper,
                runs_on_context,
                config.source_date_epoch,
            )
            .await?;
        }

        // Write runtime build stamp (unless --no-stamps)
        if !self.no_stamps {
            let merged_runtime = config
                .get_merged_runtime_config(&self.runtime_name, target_arch, &self.config_path)?
                .unwrap_or_default();
            let inputs = compute_runtime_build_input_hash(
                &merged_runtime,
                &self.runtime_name,
                &self.build_hash_view(config, parsed, target_arch)?,
                &config.project_root(&self.config_path),
                &upstream_image_hashes,
            )?;
            let stamp = Stamp::runtime_build(
                &self.runtime_name,
                target_arch,
                inputs,
                StampOutputs::default(),
            );
            let mut stamp_script = generate_write_stamp_script(&stamp)?;

            // The sysroot image stamps ride in the same container run. Written
            // only for a section that actually ran — a reused image keeps the
            // stamp that justified reusing it — and only if the image exists:
            // a project with no rootfs sysroot builds no rootfs image and gets
            // no stamp for one. The digest is the image's sha256, the value
            // the manifest records for it.
            for (section, image_inputs) in &image_inputs {
                let reused = if *section == "rootfs" {
                    image_reuse.rootfs
                } else {
                    image_reuse.initramfs
                };
                let filesystem = if *section == "rootfs" {
                    rootfs_filesystem(
                        config
                            .resolve_rootfs(parsed, target_arch, Some(&self.runtime_name))?
                            .as_ref(),
                    )
                } else {
                    config.get_initramfs_filesystem()
                };
                if reused {
                    continue;
                }
                let image = format!(
                    "$AVOCADO_PREFIX/runtimes/{}/avocado-image-{section}-{target_arch}.{filesystem}",
                    self.runtime_name
                );
                let image_stamp = image_stamp(
                    section,
                    &self.runtime_name,
                    target_arch,
                    image_inputs.clone(),
                );
                stamp_script.push_str(&format!(
                    "\nif [ -f \"{image}\" ]; then\n{}\nfi\n",
                    crate::utils::stamps::generate_write_stamp_script_with_digest(
                        &image_stamp,
                        &crate::utils::stamps::render_file_digest_script(&image),
                    )?
                ));
            }

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.to_string(),
                command: stamp_script,
                verbose: self.verbose,
                source_environment: true,
                interactive: false,
                repo_url: repo_url.cloned(),
                repo_release: repo_release.cloned(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                // runs_on handled by shared context
                sdk_arch: self.sdk_arch.clone(),
                tui_context: self.tui_context.clone(),
                env_vars: self.runtime_env_vars(),
                ..Default::default()
            };

            let stamp_ok =
                run_container_command(container_helper, run_config, runs_on_context).await?;
            if !stamp_ok {
                return Err(anyhow::anyhow!(
                    "Failed to write build stamp for runtime '{}'",
                    self.runtime_name
                ));
            }

            if self.verbose {
                print_info(
                    &format!("Wrote build stamp for runtime '{}'.", self.runtime_name),
                    OutputLevel::Normal,
                );
            }
        }

        // Generate TUF delegation staging and write into the build volume.
        // Deliberately nonfatal: many projects have no signing configuration,
        // so build must succeed without staging; a Level-2 project whose
        // staging fails here surfaces a self-explaining error at deploy or
        // upload time instead. The skip notice routes through the active
        // renderer when one exists — print_* is suppressed in TUI/JSON
        // modes, so it would otherwise vanish exactly where builds usually
        // run. TUI queues it above the task region; JSON mode writes it to
        // stderr without corrupting the NDJSON stream.
        if let Err(e) = self
            .generate_tuf_staging(
                config,
                container_image,
                target_arch,
                merged_container_args,
                repo_url,
                repo_release,
                container_helper,
                runs_on_context,
            )
            .await
        {
            let msg = format!("Skipping TUF delegation staging: {e:#}");
            // Verbose JSON builds create no renderer, and print_info is
            // suppressed in JSON mode, so this routes through the shared notice
            // sink to reach stderr without touching the NDJSON stdout stream.
            crate::utils::output::print_notice_above(&msg, |line| {
                print_info(line, OutputLevel::Normal)
            });
        }

        Ok(())
    }

    /// Generate a shell script that enumerates built artifacts, computes their SHA-256
    /// hashes and sizes, and outputs structured JSON for TUF metadata signing.
    fn create_hash_collection_script(&self) -> String {
        format!(
            r#"
set -e

RUNTIME_NAME="{runtime_name}"
VAR_STAGING="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging"
IMAGES_DIR="$VAR_STAGING/lib/avocado/images"

# Find the active manifest (prefer active symlink over find)
ACTIVE_LINK="$VAR_STAGING/lib/avocado/active"
RUNTIME_UUID=""
if [ -L "$ACTIVE_LINK" ]; then
    ACTIVE_TARGET=$(readlink "$ACTIVE_LINK")
    MANIFEST_FILE="$VAR_STAGING/lib/avocado/$ACTIVE_TARGET/manifest.json"
    # Extract UUID from path like "runtimes/<uuid>"
    RUNTIME_UUID=$(basename "$ACTIVE_TARGET")
fi
if [ -z "$MANIFEST_FILE" ] || [ ! -f "$MANIFEST_FILE" ]; then
    MANIFEST_FILE=$(find "$VAR_STAGING/lib/avocado/runtimes" -name manifest.json -type f 2>/dev/null | head -n 1)
    if [ -n "$MANIFEST_FILE" ]; then
        RUNTIME_UUID=$(basename "$(dirname "$MANIFEST_FILE")")
    fi
fi
if [ -z "$MANIFEST_FILE" ] || [ ! -f "$MANIFEST_FILE" ]; then
    echo "ERROR: No manifest.json found in $VAR_STAGING/lib/avocado/runtimes/" >&2
    exit 1
fi
if [ -z "$RUNTIME_UUID" ]; then
    echo "ERROR: Could not determine runtime UUID from active symlink" >&2
    exit 1
fi

# Start building JSON output
echo -n '{{"targets":['

FIRST=true

# Hash the manifest
HASH=$(sha256sum "$MANIFEST_FILE" | awk '{{print $1}}')
SIZE=$(stat -c '%s' "$MANIFEST_FILE")
echo -n '{{"name":"manifest.json","sha256":"'"$HASH"'","size":'"$SIZE"'}}'
FIRST=false

# Image entries (.raw and .kab), read from the manifest rather than re-hashed —
# see manifest_image_targets_snippet. Every entry is comma-prefixed; the
# manifest.json entry above is always first.
{image_targets}

echo -n ']'

# Include root.json if present (Level 2 / Sideload). Absent at Level 1.
ROOT_JSON_FILE="$VAR_STAGING/lib/avocado/metadata/root.json"
if [ -f "$ROOT_JSON_FILE" ]; then
    ROOT_JSON_ESCAPED=$(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read()))" "$ROOT_JSON_FILE")
    echo -n ',"root_json":'
    echo -n "$ROOT_JSON_ESCAPED"
fi

echo -n ',"runtime_uuid":"'"$RUNTIME_UUID"'"'
echo -n '}}'
"#,
            runtime_name = self.runtime_name,
            image_targets =
                crate::utils::update_repo::manifest_image_targets_snippet(&["raw", "kab"]),
        )
    }

    /// Collect artifact hashes from the build volume, sign TUF metadata, and write the
    /// delegation files into `lib/avocado/tuf-staging/` inside the build volume so that
    /// `avocado connect upload` can include them without a separate `avocado deploy` step.
    #[allow(clippy::too_many_arguments)]
    async fn generate_tuf_staging(
        &self,
        config: &crate::utils::config::Config,
        container_image: &str,
        target_arch: &str,
        merged_container_args: &Option<Vec<String>>,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        container_helper: &SdkContainer,
        runs_on_context: Option<&RunsOnContext>,
    ) -> Result<()> {
        // Resolve signing keys. At Level 0 (Connect, no local key), skip TUF staging entirely.
        let signing_key_name = config.get_runtime_signing_key_name(&self.runtime_name);
        let content_key_name = config.get_runtime_content_key_name(&self.runtime_name);
        let is_connect = config
            .connect
            .as_ref()
            .and_then(|c| c.org.as_ref())
            .is_some();

        let mut resolved_signing_key_name = signing_key_name.clone();
        let mut signer =
            crate::utils::update_signing::resolve_signing_key(signing_key_name.as_deref())?;

        // Determine build level based on key configuration:
        // - Level 0: Connect project, no signing key, no content key → server manages everything
        // - Level 1: Connect project, content key only → CLI signs delegation, server signs rest
        // - Level 2: Connect project, signing key (+ optional content key) → CLI signs everything
        // - Sideload: no Connect, auto-generate dev key if needed
        let content_signer = crate::utils::update_signing::resolve_content_key(
            content_key_name.as_deref(),
            None, // Don't fall back to signing key yet — check Level 1 first
        )?;

        if let (None, Some(content_signer)) = (&signer, content_signer) {
            if is_connect {
                // Level 1: content key only, server manages root/targets/snapshot/timestamp
                print_info(
                    "Connect Level 1: generating content delegation (server manages root signing)",
                    OutputLevel::Normal,
                );
                return self
                    .run_content_only_staging(
                        config,
                        container_image,
                        target_arch,
                        merged_container_args,
                        repo_url,
                        repo_release,
                        container_helper,
                        runs_on_context,
                        &content_signer,
                    )
                    .await;
            }
        }

        if signer.is_none() {
            if is_connect {
                // Level 0: no signing key, no content key — server manages everything
                print_info(
                    "Connect Level 0: skipping TUF staging (server manages signing)",
                    OutputLevel::Normal,
                );
                return Ok(());
            } else {
                // Auto-generate a development signing key for local builds
                let dev_key_name = crate::utils::signing_keys::ensure_dev_signing_key()?;
                signer = crate::utils::update_signing::resolve_signing_key(Some(&dev_key_name))?;
                resolved_signing_key_name = Some(dev_key_name);
            }
        }
        let signer = signer.unwrap();

        // Level 2 or Sideload: resolve content signer (falls back to signing key)
        let content_signer = crate::utils::update_signing::resolve_content_key(
            content_key_name.as_deref(),
            resolved_signing_key_name.as_deref(),
        )?
        .unwrap_or_else(|| {
            // Sideload: no content key, reuse signing key for content delegation
            // This is handled by the caller providing the same key
            unreachable!("signing key is set, so content key resolution should return Some")
        });

        // Phase 1: Collect artifact hashes from inside the build volume.
        let hash_script = self.create_hash_collection_script();
        let hash_run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: hash_script,
            verbose: false,
            source_environment: true,
            interactive: false,
            container_args: merged_container_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            tui_context: self.tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let hash_result =
            run_container_command_capture(container_helper, hash_run_config, runs_on_context)
                .await?;
        if !hash_result.success {
            if self.verbose {
                crate::utils::container::print_failure_notice(&format!(
                    "Full container stderr:\n{}",
                    hash_result.stderr
                ));
            }
            anyhow::bail!(crate::utils::container::container_failure_message(
                "Hash collection failed in the SDK container",
                &hash_result.stderr,
            ));
        }
        let hash_output = hash_result.stdout.trim().to_string();

        let collection: update_repo::HashCollectionOutput =
            serde_json::from_str(&hash_output).context("Failed to parse hash collection output")?;

        // Phase 2: Generate and sign TUF metadata on the host.
        let repo_metadata = update_repo::generate_repo_metadata(
            &collection.targets,
            &collection.runtime_uuid,
            &signer,
            &content_signer,
        )?;

        // Phase 3: Write signed files into the build volume via a container run.
        let copy_run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            verbose: false,
            source_environment: true,
            interactive: false,
            container_args: merged_container_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            tui_context: self.tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        stage_into_volume(
            container_helper,
            &self.runtime_name,
            &collection.runtime_uuid,
            &repo_metadata.targets_json,
            &repo_metadata.delegated_targets_json,
            "delegation",
            |command| {
                run_container_command(
                    container_helper,
                    RunConfig {
                        command,
                        ..copy_run_config
                    },
                    runs_on_context,
                )
            },
        )
        .await?;

        print_info(
            &format!(
                "Generated deployment delegation staging for runtime '{}'.",
                self.runtime_name
            ),
            OutputLevel::Normal,
        );

        Ok(())
    }

    /// Level 1: generate only the content delegation metadata (no root/snapshot/timestamp).
    /// The server manages those roles; the CLI only signs the delegated-targets file.
    #[allow(clippy::too_many_arguments)]
    async fn run_content_only_staging(
        &self,
        _config: &crate::utils::config::Config,
        container_image: &str,
        target_arch: &str,
        merged_container_args: &Option<Vec<String>>,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        container_helper: &SdkContainer,
        runs_on_context: Option<&RunsOnContext>,
        content_signer: &crate::utils::update_signing::TufSigner,
    ) -> Result<()> {
        // Phase 1: Collect artifact hashes from inside the build volume.
        let hash_script = self.create_hash_collection_script();
        let hash_run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command: hash_script,
            verbose: false,
            source_environment: true,
            interactive: false,
            container_args: merged_container_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            tui_context: self.tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let hash_result =
            run_container_command_capture(container_helper, hash_run_config, runs_on_context)
                .await?;
        if !hash_result.success {
            if self.verbose {
                crate::utils::container::print_failure_notice(&format!(
                    "Full container stderr:\n{}",
                    hash_result.stderr
                ));
            }
            anyhow::bail!(crate::utils::container::container_failure_message(
                "Hash collection failed in the SDK container",
                &hash_result.stderr,
            ));
        }
        let hash_output = hash_result.stdout.trim().to_string();

        let collection: update_repo::HashCollectionOutput =
            serde_json::from_str(&hash_output).context("Failed to parse hash collection output")?;

        // Phase 2: Generate content-only metadata (delegation + unsigned targets carrier).
        let metadata = update_repo::generate_content_only_metadata(
            &collection.targets,
            &collection.runtime_uuid,
            content_signer,
        )?;

        // Phase 3: Write files into the build volume.
        let copy_run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            verbose: false,
            source_environment: true,
            interactive: false,
            container_args: merged_container_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            tui_context: self.tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        stage_into_volume(
            container_helper,
            &self.runtime_name,
            &collection.runtime_uuid,
            &metadata.targets_json,
            &metadata.delegated_targets_json,
            "content delegation",
            |command| {
                run_container_command(
                    container_helper,
                    RunConfig {
                        command,
                        ..copy_run_config
                    },
                    runs_on_context,
                )
            },
        )
        .await?;

        print_info(
            &format!(
                "Generated content delegation staging for runtime '{}' (Level 1).",
                self.runtime_name
            ),
            OutputLevel::Normal,
        );

        Ok(())
    }

    fn create_build_script(
        &self,
        config: &Config,
        parsed: &serde_yaml::Value,
        target_arch: &str,
        resolved_extensions: &[ResolvedExtension],
        image_reuse: SysrootImageReuse,
    ) -> Result<String> {
        // Get merged runtime configuration including target-specific dependencies
        let merged_runtime = config
            .get_merged_runtime_config(&self.runtime_name, target_arch, &self.config_path)?
            .with_context(|| {
                format!(
                    "Runtime '{}' not found or has no configuration for target '{}'",
                    self.runtime_name, target_arch
                )
            })?;

        // What this board can deliver, checked against the boot settings this
        // runtime declares. It leads the script so a mismatch fails the build
        // before any image work, not after the rootfs, initramfs and FIT.
        let capability_check_section = {
            let parsed = crate::utils::device_tree_overlay::with_boot_settings_for_target(
                config,
                parsed,
                target_arch,
            );
            let overlays =
                crate::utils::device_tree_overlay::collect_for_runtime(&merged_runtime, &parsed)?;
            let boot_config =
                crate::utils::device_tree_overlay::collect_boot_config(&merged_runtime, &parsed)?;
            crate::utils::device_tree_overlay::render_capability_check(&overlays, &boot_config)
        };

        // Extract extension names from the `extensions` array
        let mut required_extensions = HashSet::new();
        let _extension_type_overrides: HashMap<String, Vec<String>> = HashMap::new();

        // Names the runtime config explicitly marked `enabled: false`,
        // stored as interpolated names so they match the entries in
        // `resolved_extensions` (used to look up manifest entries below).
        // Flows through into the manifest's `enabled` field so avocadoctl
        // skips activation at refresh time.
        let mut disabled_extensions: HashSet<String> = HashSet::new();

        // Collect extensions from the new `extensions` array format
        if let Some(extensions) = merged_runtime
            .get("extensions")
            .and_then(|e| e.as_sequence())
        {
            for ext in extensions {
                if let Some(spec) =
                    crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(ext)
                {
                    if !spec.enabled {
                        let interpolated =
                            crate::utils::interpolation::interpolate_name(&spec.name, target_arch);
                        disabled_extensions.insert(interpolated);
                    }
                    required_extensions.insert(spec.name);
                }
            }
        }

        // Recursively discover all extension dependencies (including nested external extensions)
        let all_required_extensions = self.find_all_extension_dependencies(
            config,
            parsed,
            &required_extensions,
            target_arch,
        )?;

        // Map extension name -> "<name>-<version>" artifact basename. The
        // resolver hands us the name and version separately, so this is a
        // straight index, not a parse.
        let ext_version_map: HashMap<&str, String> = resolved_extensions
            .iter()
            .map(|ext| (ext.name.as_str(), ext.versioned_name()))
            .collect();

        // Bare names for the OTA tail, which indexes `extensions.<name>` in the
        // parsed config for Docker priming and subvolume resolution.
        let ext_names: Vec<String> = resolved_extensions
            .iter()
            .map(|ext| ext.name.clone())
            .collect();

        // Build copy commands for required extensions
        let mut copy_commands = Vec::new();
        let mut processed_extensions = HashSet::new();

        // Process local extensions defined in [ext.*] sections
        if let Some(ext_config) = parsed.get("extensions").and_then(|v| v.as_mapping()) {
            for (ext_name_val, ext_data) in ext_config {
                if let Some(ext_name) = ext_name_val.as_str() {
                    if all_required_extensions.contains(ext_name) {
                        let ext_version = crate::commands::ext::effective_ext_version(
                            config,
                            parsed,
                            ext_name,
                            target_arch,
                        )
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Extension '{ext_name}' has a missing or empty 'version' field. \
                                 A templated one like '{{{{ env.X }}}}' is empty when X is unset."
                            )
                        })?;

                        let ext_suffix = crate::utils::config::get_ext_image_type(ext_data)
                            .map(|t| {
                                if t == "kab" {
                                    "kab".to_string()
                                } else {
                                    "raw".to_string()
                                }
                            })
                            .unwrap_or_else(|| "raw".to_string());
                        copy_commands.push(format!(
                            r#"
if [ -f "$AVOCADO_PREFIX/output/extensions/{ext_name}-{ext_version}.{ext_suffix}" ]; then
    cp -f --reflink=auto "$AVOCADO_PREFIX/output/extensions/{ext_name}-{ext_version}.{ext_suffix}" "$RUNTIME_EXT_DIR/{ext_name}-{ext_version}.{ext_suffix}"
    echo "  Copied: {ext_name}-{ext_version}.{ext_suffix}"
    # dm-verity sidecars (image.verity: true): hash tree + root hash travel with
    # the image; stale ones from an earlier build never survive here.
    for sc in verity roothash; do
        rm -f "$RUNTIME_EXT_DIR/{ext_name}-{ext_version}.$sc"
        [ -f "$AVOCADO_PREFIX/output/extensions/{ext_name}-{ext_version}.$sc" ] && cp -f --reflink=auto "$AVOCADO_PREFIX/output/extensions/{ext_name}-{ext_version}.$sc" "$RUNTIME_EXT_DIR/{ext_name}-{ext_version}.$sc"
    done
fi"#
                        ));
                        processed_extensions.insert(ext_name.to_string());
                    }
                }
            }
        }

        // Process external/versioned extensions (those required but not defined locally)
        for ext_name in &all_required_extensions {
            if !processed_extensions.contains(ext_name) {
                if let Some(versioned_name) = ext_version_map.get(ext_name.as_str()) {
                    copy_commands.push(format!(
                        r#"
if [ -f "$AVOCADO_PREFIX/output/extensions/{versioned_name}.raw" ]; then
    cp -f --reflink=auto "$AVOCADO_PREFIX/output/extensions/{versioned_name}.raw" "$RUNTIME_EXT_DIR/{versioned_name}.raw"
    echo "  Copied: {versioned_name}.raw"
    for sc in verity roothash; do
        rm -f "$RUNTIME_EXT_DIR/{versioned_name}.$sc"
        [ -f "$AVOCADO_PREFIX/output/extensions/{versioned_name}.$sc" ] && cp -f --reflink=auto "$AVOCADO_PREFIX/output/extensions/{versioned_name}.$sc" "$RUNTIME_EXT_DIR/{versioned_name}.$sc"
    done
else
    echo "ERROR: Extension image not found: $AVOCADO_PREFIX/output/extensions/{versioned_name}.raw"
    exit 1
fi"#
                    ));
                } else {
                    copy_commands.push(format!(
                        r#"
EXT_FILE=$(ls "$AVOCADO_PREFIX/output/extensions/{ext_name}"-*.raw 2>/dev/null | head -n 1)
if [ -n "$EXT_FILE" ]; then
    EXT_BASENAME=$(basename "$EXT_FILE")
    cp -f --reflink=auto "$EXT_FILE" "$RUNTIME_EXT_DIR/$EXT_BASENAME"
    echo "  Copied: $EXT_BASENAME"
    for sc in verity roothash; do
        rm -f "$RUNTIME_EXT_DIR/${{EXT_BASENAME%.raw}}.$sc"
        [ -f "${{EXT_FILE%.raw}}.$sc" ] && cp -f --reflink=auto "${{EXT_FILE%.raw}}.$sc" "$RUNTIME_EXT_DIR/${{EXT_BASENAME%.raw}}.$sc"
    done
fi"#
                    ));
                }
            }
        }

        let copy_section = if copy_commands.is_empty() {
            "# No extensions to copy".to_string()
        } else {
            copy_commands.join("\n")
        };

        // Generate build ID and timestamp for the manifest
        let build_id = uuid::Uuid::new_v4().to_string();
        let built_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        // Runtime version: use runtimes.<name>.version if declared, otherwise short UUID
        let runtime_version = config
            .get_runtime_version(&self.runtime_name)
            .unwrap_or_else(|| build_id[..8].to_string());

        // Build "name:version:image_type" triples for dynamic manifest generation.
        // The shell script resolves each image's id at build time: kabs take
        // their KAB header identifier, everything else uuid5(sha256).
        let ext_info_pairs: Vec<String> = resolved_extensions
            .iter()
            .map(|resolved| {
                let name = &resolved.name;
                let version = &resolved.version;
                // Look up image type and verity flag from parsed config. The
                // flag travels explicitly: the manifest step must not infer it
                // from sidecar presence (stale sidecars would attach a wrong
                // root_hash; a missing one would silently ship unverified).
                let ext_cfg = parsed.get("extensions").and_then(|e| e.get(name));
                let image_type = ext_cfg
                    .and_then(crate::utils::config::get_ext_image_type)
                    .unwrap_or_else(|| "raw".to_string());
                let verity = ext_cfg
                    .map(crate::utils::config::get_ext_image_verity)
                    .transpose()
                    .with_context(|| format!("Extension '{name}'"))?
                    .unwrap_or(false);
                Ok(format!(
                    "{name}:{version}:{image_type}:{}",
                    if verity { "verity" } else { "plain" }
                ))
            })
            .collect::<Result<Vec<String>>>()?;
        let ext_info_str = ext_info_pairs.join(" ");

        // Space-separated, interpolated names that should land as
        // `"enabled": false` in the manifest. Empty when no extension is
        // disabled — Python reads this into a set, default-empty.
        let ext_disabled_str: String = {
            let mut names: Vec<&String> = disabled_extensions.iter().collect();
            names.sort();
            names
                .into_iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        };

        // Resolve the rootfs / initramfs / kernel sections once, folding in
        // per-target `target-<name>:` overrides (e.g. a custom `--tag`) to match
        // the standalone `avocado <role> image` commands. Resolving once here
        // means every reader below (image type/args *and* `post_install`) sees
        // the same per-target node instead of the raw section. The rootfs is
        // the entry this runtime selects.
        let rootfs = config.resolve_rootfs(parsed, target_arch, Some(&self.runtime_name))?;
        let rootfs_section = rootfs.as_ref().map(|r| &r.node);
        let initramfs_section = config.resolve_image_section(parsed, "initramfs", target_arch);
        let kernel_section = config.resolve_image_section(parsed, "kernel", target_arch);

        // Extract `image:` type/args from an already-resolved section. Same
        // dynamic accessors as extensions — the helpers don't care about the
        // parent yaml node's identity.
        let resolve_img = |section: Option<&serde_yaml::Value>| -> (String, Option<String>) {
            let t = section
                .and_then(crate::utils::config::get_ext_image_type)
                .unwrap_or_else(|| "raw".to_string());
            let a = section.and_then(crate::utils::config::get_ext_image_args);
            (t, a)
        };
        let (rootfs_image_type, rootfs_image_args) = resolve_img(rootfs_section);
        let (initramfs_image_type, initramfs_image_args) = resolve_img(initramfs_section.as_ref());
        let (kernel_image_type, kernel_image_args) = resolve_img(kernel_section.as_ref());

        // Default kabtool args mirror ext/image.rs:879. Used when the
        // config provides `image: { type: kab }` without an explicit `args`.
        let default_kab_args =
            r#"-b -t kos.layer -v "$AVOCADO_RUNTIME_VERSION" --tag "$AVOCADO_TARGET""#;

        // No-op when image_type != "kab"; otherwise produce the shared
        // wrap fragment and let it default to `default_kab_args` when
        // the config didn't supply explicit args.
        let wrap_section =
            |label: &str, env_var: &str, image_type: &str, image_args: &Option<String>| -> String {
                if image_type != "kab" {
                    return String::new();
                }
                let args = image_args.as_deref().unwrap_or(default_kab_args);
                crate::utils::kab_wrap::generate_kab_wrap_script(
                    label,
                    env_var,
                    args,
                    "$AVOCADO_RUNTIME_VERSION",
                )
            };

        let rootfs_kab_wrap = wrap_section(
            "rootfs",
            "AVOCADO_ROOTFS_IMAGE",
            &rootfs_image_type,
            &rootfs_image_args,
        );
        let initramfs_kab_wrap = wrap_section(
            "initramfs",
            "AVOCADO_INITRAMFS_IMAGE",
            &initramfs_image_type,
            &initramfs_image_args,
        );
        let kernel_kab_wrap = wrap_section(
            "kernel",
            "AVOCADO_KERNEL_IMAGE",
            &kernel_image_type,
            &kernel_image_args,
        );

        let namespace_uuid = crate::utils::update_repo::AVOCADO_IMAGE_NAMESPACE.to_string();

        let manifest_section = format!(
            r#"
# Generate Avocado Runtime Manifest with content-addressable image IDs
IMAGES_DIR="$VAR_DIR/lib/avocado/images"
mkdir -p "$IMAGES_DIR"
BUILD_ID="{build_id}"
BUILT_AT="{built_at}"
RUNTIME_VERSION="{runtime_version}"
# Clean stale runtime manifests from previous builds
rm -rf "$VAR_DIR/lib/avocado/runtimes"
MANIFEST_DIR="$VAR_DIR/lib/avocado/runtimes/$BUILD_ID"
mkdir -p "$MANIFEST_DIR"

export AVOCADO_NS_UUID="{namespace_uuid}"
export AVOCADO_RT_EXT_DIR="$RUNTIME_EXT_DIR"
export AVOCADO_IMAGES_DIR="$IMAGES_DIR"
export AVOCADO_MANIFEST_PATH="$MANIFEST_DIR/manifest.json"
export AVOCADO_SPOT_HASHES_PATH="$MANIFEST_DIR/spot_hashes.json"
export AVOCADO_BUILD_ID="$BUILD_ID"
export AVOCADO_BUILT_AT="$BUILT_AT"
export AVOCADO_RUNTIME_NAME="{runtime_name}"
export AVOCADO_RUNTIME_VERSION="$RUNTIME_VERSION"
export AVOCADO_EXT_PAIRS="{ext_info_str}"
export AVOCADO_EXT_DISABLED="{ext_disabled_str}"
export AVOCADO_ROOTFS_IMAGE_TYPE="{rootfs_image_type}"
export AVOCADO_INITRAMFS_IMAGE_TYPE="{initramfs_image_type}"
export AVOCADO_KERNEL_IMAGE_TYPE="{kernel_image_type}"

# sign_amf <manifest-path>: sign the AMF at the given path with the
# KAB_KEYSET_FILE-pointed keyset. Idempotent — replaces any existing
# kos.auth block, preserving every other kos.* field. No-ops when
# AVOCADO_AMF_KOS != "1" (non-kos runtimes) or the keyset is
# unavailable. Called once after the manifest is written (so the btrfs
# image flashed onto fresh devices carries a signature), and again
# after the os_bundle patch, which `type: kos` runtimes skip.
sign_amf() {{
    AMF_SIGN_PATH="$1" python3 << 'SIGNEOF'
import json, os, base64, tempfile, subprocess, shutil

if os.environ.get("AVOCADO_AMF_KOS") != "1":
    raise SystemExit(0)

manifest_path = os.environ["AMF_SIGN_PATH"]
keyset_path = os.environ.get("KAB_KEYSET_FILE", "")
if not keyset_path or not os.path.isfile(keyset_path):
    print("AMF signing: KAB_KEYSET_FILE unset or missing; emitting unsigned manifest.")
    raise SystemExit(0)

workdir = tempfile.mkdtemp(prefix="amf-sign-")
try:
    # kabtool -x writes privateKey.der + certPath.p7b into cwd.
    subprocess.run(["kabtool", "-x", keyset_path], cwd=workdir, check=True)
    key_path = os.path.join(workdir, "privateKey.der")
    chain_path = os.path.join(workdir, "certPath.p7b")

    # certPath.p7b is a Java PkiPath SEQUENCE OF Certificate, NOT a
    # PKCS#7 SignedData (so openssl pkcs7 cannot read it). Split the
    # outer SEQUENCE into individual DER certs. PkiPath order is
    # root-adjacent first, leaf last; AMF convention places leaf first,
    # so we reverse.
    data = open(chain_path, "rb").read()
    def _tl(buf, off):
        tag, ln = buf[off], buf[off + 1]
        if ln & 0x80:
            n = ln & 0x7f
            ln = int.from_bytes(buf[off + 2:off + 2 + n], "big")
            return tag, ln, off + 2 + n
        return tag, ln, off + 2
    _, outer_len, body = _tl(data, 0)
    certs_der = []
    i = body
    while i < body + outer_len:
        _, clen, cbody = _tl(data, i)
        certs_der.append(data[i:cbody + clen])
        i = cbody + clen
    if not certs_der:
        raise RuntimeError("certPath.p7b contained no certificates")

    # Canonical form = manifest JSON with kos.auth removed; the "kos"
    # object itself is preserved (possibly empty) so the verifier and
    # signer compute identical bytes. Compact, insertion-order
    # preserved. An on-device verifier reproduces this form by stripping
    # kos.auth and recomputing the same bytes.
    with open(manifest_path, "r") as f:
        manifest = json.load(f)
    # Materialize "kos" so the canonical shape matches what the verifier
    # sees after stripping kos.auth from a signed manifest, even when no
    # other kos.* fields exist yet.
    manifest.setdefault("kos", {{}})
    canonical_manifest = dict(manifest)
    canonical_manifest["kos"] = {{
        kk: vv for kk, vv in manifest["kos"].items() if kk != "auth"
    }}
    canonical = json.dumps(canonical_manifest, separators=(",", ":"))
    canon_path = os.path.join(workdir, "canonical.json")
    with open(canon_path, "w") as f:
        f.write(canonical)

    # SHA256 + RSA PKCS#1 v1.5 — matches KAB signing.
    sig_path = os.path.join(workdir, "sig.bin")
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path,
         "-out", sig_path, canon_path],
        check=True,
    )
    sig_b64 = base64.b64encode(open(sig_path, "rb").read()).decode("ascii")
    certs_b64 = [base64.b64encode(c).decode("ascii") for c in reversed(certs_der)]

    # Mutate kos in place so any other kos.* fields the build set
    # earlier are preserved.
    manifest["kos"]["auth"] = {{
        "signature": sig_b64,
        "certificates": certs_b64,
    }}
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
    print("Signed AMF at " + manifest_path + ": leaf + " + str(len(certs_b64) - 1) + " intermediate cert(s).")
finally:
    shutil.rmtree(workdir, ignore_errors=True)
SIGNEOF
}}

echo "Computing content-addressable image IDs..."
python3 << 'PYEOF'
import json, hashlib, uuid, os, shutil, struct, sys, subprocess
{link_or_copy}

namespace = uuid.UUID(os.environ["AVOCADO_NS_UUID"])
runtime_ext_dir = os.environ["AVOCADO_RT_EXT_DIR"]
images_dir = os.environ["AVOCADO_IMAGES_DIR"]
manifest_path = os.environ["AVOCADO_MANIFEST_PATH"]
build_id = os.environ["AVOCADO_BUILD_ID"]
built_at = os.environ["AVOCADO_BUILT_AT"]
runtime_name = os.environ["AVOCADO_RUNTIME_NAME"]
runtime_version = os.environ["AVOCADO_RUNTIME_VERSION"]
ext_pairs_str = os.environ.get("AVOCADO_EXT_PAIRS", "")

# kos runtimes get extra fields for now
kos_amf = os.environ.get("AVOCADO_AMF_KOS") == "1"

# Drift-detect minihash carried per-component on kos AMFs. The leading
# digit identifies the protocol version so consumers can refuse hashes
# they don't know how to recompute.
#
# Protocol 1 mini_hash implementation:
#     head = file[0 .. min(BLOCK, size)]
#     tail = file[size - min(BLOCK, size) .. size]   # overlaps head when size <= BLOCK
#     size32 = (size & 0xFFFFFFFF) as little-endian 4 bytes
#     digest = SHA256(head || tail || size32)
#     mini_hash = "1" + hex(digest)
#
MINI_HASH_PROTO = "1"
MINI_HASH_BLOCK = 4096
# Streaming SHA256. Images can be tens of GB (customer extensions in
# particular); the previous hashlib.sha256(f.read()) form OOM-killed the
# python3 child on a 20 GB extension. Chunk size is a balance: large
# enough to keep syscall overhead negligible, small enough that resident
# set stays flat regardless of file size.
HASH_CHUNK = 1024 * 1024
def sha256_file(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(HASH_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()

# --- KAB header -------------------------------------------------------
# `kabtool -l` prints the signed header as aligned "Field : value" lines:
#
#     Identifier  : eb946c2d-a349-4fbf-995a-1809c0b9af62
#     Type        : kos.layer.rootfs
#     Tag         : raspberrypi4
#     Version     : 2026.9.0
#
# Parsed once per file and cached, because both the image id and the
# version come from it and kabtool is a subprocess per call.
_kab_header_cache = {{}}
def kab_header(filepath):
    fields = _kab_header_cache.get(filepath)
    if fields is not None:
        return fields
    out = subprocess.run(
        ["kabtool", "-l", filepath],
        check=True, capture_output=True, text=True,
    ).stdout
    fields = {{}}
    for line in out.splitlines():
        key, sep, val = line.partition(":")
        if sep:
            fields[key.strip()] = val.strip()
    _kab_header_cache[filepath] = fields
    return fields

# kabtool stamps every KAB it builds with a random UUIDv4 "Identifier"
# in the header and offers no build-time flag to pin it. For kab-typed
# images that identifier — not a uuid5(sha256) of the wrapped file — is
# the authoritative image id: it is what the KOS layer stack sees once
# the kab is registered. Read it back and use it as both the image_id
# and the on-disk filename, so the manifest, the filename, and the KAB
# header all agree.
def kab_identifier(filepath):
    val = kab_header(filepath).get("Identifier", "")
    if not val:
        raise ValueError("no Identifier field in kabtool -l output")
    return str(uuid.UUID(val))

def kab_header_version(filepath):
    """The `-v` value kabtool signed into the header; "" when it carries none."""
    try:
        return kab_header(filepath).get("Version", "")
    except Exception:
        return ""

def image_id_for(filepath, sha256, image_type):
    """kab -> KAB header identifier; anything else -> uuid5(namespace, sha256)."""
    if image_type != "kab":
        return str(uuid.uuid5(namespace, sha256))
    try:
        return kab_identifier(filepath)
    except Exception as exc:
        # Never fall back to a content-derived id here: that is exactly
        # the mismatch this lookup exists to prevent.
        raise SystemExit(
            "ERROR: could not read the KAB identifier from " + filepath + ": " + str(exc)
        )

def mini_hash(filepath):
    file_size = os.path.getsize(filepath)
    n = min(MINI_HASH_BLOCK, file_size)
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        if n > 0:
            head = f.read(n)
            h.update(head)
            # When file_size <= BLOCK, tail starts at 0 and is identical
            # to head — the reference impl hashes the body twice in that
            # regime; we match that exactly.
            f.seek(file_size - n)
            tail = f.read(n)
            h.update(tail)
    h.update(struct.pack("<I", file_size & 0xFFFFFFFF))
    return MINI_HASH_PROTO + h.hexdigest()

ext_pairs = ext_pairs_str.split() if ext_pairs_str else []

# Names the runtime config marked `enabled: false`. Emitted into the
# manifest entry as `"enabled": false` (omitted when default-true) so
# avocadoctl skips activation at refresh time.
ext_disabled = set(os.environ.get("AVOCADO_EXT_DISABLED", "").split())

extensions = []
for pair in ext_pairs:
    parts = pair.split(":", 3)
    name, version = parts[0], parts[1]
    image_type = parts[2] if len(parts) > 2 else "raw"
    verity = len(parts) > 3 and parts[3] == "verity"
    ext_suffix = ".kab" if image_type == "kab" else ".raw"
    img_file = os.path.join(runtime_ext_dir, name + "-" + version + ext_suffix)
    if not os.path.isfile(img_file):
        print("WARNING: Extension image not found: " + img_file)
        continue
    sha256 = sha256_file(img_file)
    size = os.path.getsize(img_file)
    image_id = image_id_for(img_file, sha256, image_type)
    dest = os.path.join(images_dir, image_id + ext_suffix)
    link_or_copy(img_file, dest)
    print("  Image: " + name + "-" + version + ext_suffix + " -> " + image_id + ext_suffix)
    entry = dict(name=name, version=version, image_id=image_id, sha256=sha256)
    # dm-verity, driven by the configured flag (never by sidecar presence): the
    # hash tree lands as <image_id>.verity, exactly where avocadoctl's
    # ManifestExtension::resolve_verity_path looks (image path with the
    # extension swapped), and the root hash goes in the manifest entry. Only
    # the manifest carries the hash, so a tampered sidecar cannot vouch for a
    # tampered image. With the flag set both sidecars are required - shipping
    # an unverified entry for an extension that asked for verity is the failure
    # this guards against; without it, sidecars are ignored.
    base = img_file[: -len(ext_suffix)]
    if verity:
        if not (os.path.isfile(base + ".verity") and os.path.isfile(base + ".roothash")):
            sys.exit("ERROR: extension " + name + "-" + version + " has image.verity: true but its hash tree "
                     "(.verity/.roothash) is missing next to " + img_file + " - rebuild it with `avocado ext image`")
        link_or_copy(base + ".verity", os.path.join(images_dir, image_id + ".verity"))
        with open(base + ".roothash") as rf:
            entry["root_hash"] = rf.read().strip()
        print("  Verity: " + name + "-" + version + " root hash " + entry["root_hash"][:16] + "...")
    if image_type != "raw":
        entry["image_type"] = image_type
    if name in ext_disabled:
        entry["enabled"] = False
    if kos_amf:
        entry["size"] = size
        entry["mini_hash"] = mini_hash(img_file)
    extensions.append(entry)

# rootfs / initramfs / kernel entries. Same id rules as extensions, via
# image_id_for(): kabs take their KAB header identifier, everything else
# is content-addressed as uuid5(namespace, sha256). Copied into
# images_dir under that id. Suffix follows image_type: ".kab" when the
# artifact was wrapped + signed by kabtool earlier in the build, ".raw"
# otherwise. Skipped when the corresponding image isn't built.
def add_image_entry(img_path, version, image_type):
    if not (img_path and os.path.isfile(img_path)):
        return None
    sha256 = sha256_file(img_path)
    size = os.path.getsize(img_path)
    image_id = image_id_for(img_path, sha256, image_type)
    suffix = ".kab" if image_type == "kab" else ".raw"
    # A kab states its own version in its signed header — the `-v` from the
    # image.args that built it — and that is the version the device sees once
    # the layer is registered. Prefer it over the os-release VERSION_ID passed
    # in, so the manifest entry and the artifact can never disagree. The
    # fallback still covers a kab built without `-v`, and every .raw component.
    if image_type == "kab":
        version = kab_header_version(img_path) or version
    dest = os.path.join(images_dir, image_id + suffix)
    link_or_copy(img_path, dest)
    print("  Image: " + os.path.basename(img_path) + " (" + version + ") -> " + image_id + suffix)
    entry = dict(version=version, image_id=image_id, sha256=sha256)
    if image_type == "kab":
        entry["image_type"] = "kab"
    if kos_amf:
        entry["size"] = size
        entry["mini_hash"] = mini_hash(img_path)
    return entry

# rootfs, initramfs, and kernel all ship from the same avocado distro
# release, so VERSION_ID is identical between their os-release files.
# Read once from the rootfs os-release (already present and used by the
# os_bundle patch later in the build). Apply to all three.
version_id = ""
os_release_path = os.path.join(os.environ.get("AVOCADO_PREFIX", ""), "rootfs/usr/lib/os-release")
if os.path.isfile(os_release_path):
    with open(os_release_path) as f:
        for line in f:
            if line.startswith("VERSION_ID="):
                version_id = line.strip().split("=", 1)[1].strip('"').strip("'")
                break

# All three image paths arrive via env vars set by shell (rootfs /
# initramfs by their build sub-scripts; kernel by a shell-side glob
# of $AVOCADO_PREFIX/kernel/*/Image). When `image.type: kab` is set
# in the runtime config, an earlier shell section has already
# rewritten the env var to point at the wrapped .kab.
rootfs_entry = add_image_entry(
    os.environ.get("AVOCADO_ROOTFS_IMAGE", ""),
    version_id,
    os.environ.get("AVOCADO_ROOTFS_IMAGE_TYPE", "raw"),
)
# rootfs.image.verity: record the root hash the signed FIT carries, so the
# manifest states what the device is expected to have verified at boot.
if rootfs_entry and os.environ.get("AVOCADO_ROOTFS_ROOTHASH"):
    rootfs_entry["root_hash"] = os.environ["AVOCADO_ROOTFS_ROOTHASH"]
initramfs_entry = add_image_entry(
    os.environ.get("AVOCADO_INITRAMFS_IMAGE", ""),
    version_id,
    os.environ.get("AVOCADO_INITRAMFS_IMAGE_TYPE", "raw"),
)
kernel_entry = add_image_entry(
    os.environ.get("AVOCADO_KERNEL_IMAGE", ""),
    version_id,
    os.environ.get("AVOCADO_KERNEL_IMAGE_TYPE", "raw"),
)

manifest = dict(
    manifest_version=2,
    id=build_id,
    built_at=built_at,
    runtime=dict(name=runtime_name, version=runtime_version),
)
if rootfs_entry:
    manifest["rootfs"] = rootfs_entry
if initramfs_entry:
    manifest["initramfs"] = initramfs_entry
if kernel_entry:
    manifest["kernel"] = kernel_entry
manifest["extensions"] = extensions

with open(manifest_path, "w") as f:
    json.dump(manifest, f, indent=2)
print("Created runtime manifest with " + str(len(extensions)) + " extension(s)")

# Clean up stale extension images (os_bundle cleanup happens after stone bundle)
current_image_files = set()
for ext in extensions:
    suffix = ".kab" if ext.get("image_type") == "kab" else ".raw"
    current_image_files.add(ext["image_id"] + suffix)
    if ext.get("root_hash"):
        current_image_files.add(ext["image_id"] + ".verity")
for entry in (rootfs_entry, initramfs_entry, kernel_entry):
    if entry:
        sfx = ".kab" if entry.get("image_type") == "kab" else ".raw"
        current_image_files.add(entry["image_id"] + sfx)
for fname in os.listdir(images_dir):
    if fname.endswith((".raw", ".kab", ".verity")) and fname not in current_image_files:
        stale_path = os.path.join(images_dir, fname)
        os.remove(stale_path)
        print("  Removed stale image: " + fname)

# Generate spot_hashes.json for fast integrity checking at merge time.
# Hashes file_size (8 LE bytes) + first N bytes + last N bytes of each image.
spot_check_bytes = int(os.environ.get("AVOCADO_SPOT_CHECK_BYTES", "4096"))
spot_hashes_path = os.environ.get("AVOCADO_SPOT_HASHES_PATH", "")

def compute_spot_hash(filepath, spot_size):
    import struct
    file_size = os.path.getsize(filepath)
    h = hashlib.sha256()
    h.update(struct.pack("<Q", file_size))
    with open(filepath, "rb") as f:
        if file_size == 0:
            pass
        elif file_size <= spot_size * 2:
            h.update(f.read())
        else:
            h.update(f.read(spot_size))
            f.seek(-spot_size, 2)
            h.update(f.read(spot_size))
    return h.hexdigest()

if spot_hashes_path:
    spot_hashes = {{}}
    for ext in extensions:
        suffix = ".kab" if ext.get("image_type") == "kab" else ".raw"
        fname = ext["image_id"] + suffix
        fpath = os.path.join(images_dir, fname)
        if os.path.isfile(fpath):
            spot_hashes[fname] = compute_spot_hash(fpath, spot_check_bytes)
    cache = dict(version=1, spot_check_bytes=spot_check_bytes, hashes=spot_hashes)
    with open(spot_hashes_path, "w") as f:
        json.dump(cache, f, indent=2)
    print("Created spot hash cache with " + str(len(spot_hashes)) + " image(s)")
PYEOF

# Sign the just-written manifest BEFORE mkfs.btrfs runs so the btrfs
# image flashed onto fresh devices already contains the signature.
# Skipped (no-op) when this isn't a `type: kos` runtime.
sign_amf "$AVOCADO_MANIFEST_PATH"

ln -sfn "runtimes/$BUILD_ID" "$VAR_DIR/lib/avocado/active"
echo "Created runtime manifest: runtimes/$BUILD_ID/manifest.json"
echo "Set active runtime -> runtimes/$BUILD_ID""#,
            runtime_name = self.runtime_name,
            rootfs_image_type = rootfs_image_type,
            initramfs_image_type = initramfs_image_type,
            kernel_image_type = kernel_image_type,
            link_or_copy = LINK_OR_COPY_PY,
        );

        // Generate update authority (root.json) for verified updates.
        // Level 0 (Connect, no signing key): skip — device gets root.json at claim time.
        // Level 2 (Connect + signing key): multi-key root.json with server key.
        // Sideload (signing key, no server): single-key root.json.
        let signing_key_name = config.get_runtime_signing_key_name(&self.runtime_name);
        let server_key = config.get_server_key_for_runtime(&self.runtime_name);
        let is_connect = config
            .connect
            .as_ref()
            .and_then(|c| c.org.as_ref())
            .is_some();

        let mut signer =
            crate::utils::update_signing::resolve_signing_key(signing_key_name.as_deref())?;

        // Fatal preflight, before any trust anchor or image is written: a
        // Connect project's signing and content keys must be ones Connect
        // takes. The later TUF staging step only warns on failure, so a check
        // there would let the build finish with an unusable anchor.
        // Connect only: a sideload build leaves a content-key problem to the
        // non-fatal staging step, as before.
        if is_connect {
            let content_signer = crate::utils::update_signing::resolve_content_key(
                config
                    .get_runtime_content_key_name(&self.runtime_name)
                    .as_deref(),
                None,
            )?;
            crate::utils::update_signing::ensure_connect_signers(
                true,
                &[signer.as_ref(), content_signer.as_ref()],
            )?;
        }

        // Auto-generate a development signing key if none configured and not a Connect project
        if signer.is_none() && !is_connect {
            let dev_key_name = crate::utils::signing_keys::ensure_dev_signing_key()?;
            signer = crate::utils::update_signing::resolve_signing_key(Some(&dev_key_name))?;
        }

        let update_authority_section = match (&signer, is_connect) {
            // Level 0/1: Connect project, no local signing key — device gets root.json at claim time
            (None, true) => {
                print_info(
                    "Connect Level 0: no trust anchor is baked into this image. The \
                     device receives its root.json from Connect at claim time and \
                     gets its updates through Connect. A plain `avocado deploy` of \
                     this build has no baked anchor to sign against.",
                    OutputLevel::Normal,
                );
                level0_clear_baked_anchor_script().to_string()
            }
            // Level 2: user's root key + Connect with server key
            (Some(signer), true) => {
                match &server_key {
                    Some(server_key_hex) => {
                        let keyid =
                            crate::utils::update_signing::compute_key_id_from_hex(server_key_hex);
                        print_info(
                            &format!(
                                "Generating root.json with Connect server key trust (keyid: {}...)",
                                &keyid[..16]
                            ),
                            OutputLevel::Normal,
                        );
                        // The anchor authorizes the server key for the metadata
                        // roles only when it differs from the local signing key.
                        // When a project sets `server_key` to the signing key's
                        // own public hex, every role collapses onto that one key
                        // and a plain local deploy is accepted, so skip the warning.
                        let server_key_matches_local = keyid == signer.key_id;
                        if let Some(warning) =
                            crate::utils::update_signing::baked_anchor_deploy_warning(
                                true,
                                true,
                                server_key_matches_local,
                            )
                        {
                            print_warning(warning, OutputLevel::Normal);
                        }
                        let root_json_content =
                            crate::utils::update_signing::generate_multi_key_root_json(
                                signer,
                                server_key_hex,
                                1,
                                3650, // 10-year expiry for Connect-managed devices
                            )?;
                        format!(
                            r#"
# Provision update authority (trust anchor for verified updates)
mkdir -p "$VAR_DIR/lib/avocado/metadata"

cat > "$VAR_DIR/lib/avocado/metadata/root.json" <<'ROOT_EOF'
{root_json_content}
ROOT_EOF

cp "$VAR_DIR/lib/avocado/metadata/root.json" "$VAR_DIR/lib/avocado/metadata/1.root.json"
echo "Provisioned update authority: metadata/root.json""#
                        )
                    }
                    None => {
                        anyhow::bail!(missing_connect_server_key_message());
                    }
                }
            }
            // Sideload: user's key for all roles, not a Connect project
            (Some(signer), false) => {
                let root_json_content = crate::utils::update_signing::generate_root_json(signer)?;
                format!(
                    r#"
# Provision update authority (trust anchor for verified updates)
mkdir -p "$VAR_DIR/lib/avocado/metadata"

cat > "$VAR_DIR/lib/avocado/metadata/root.json" <<'ROOT_EOF'
{root_json_content}
ROOT_EOF

cp "$VAR_DIR/lib/avocado/metadata/root.json" "$VAR_DIR/lib/avocado/metadata/1.root.json"
echo "Provisioned update authority: metadata/root.json""#
                )
            }
            // Unreachable: handled above by auto-generating a dev signing key
            (None, false) => unreachable!("dev signing key should have been auto-generated above"),
        };

        // Extension list from runtime config (used by var_files and subvolumes)
        let ext_list: Vec<&str> = merged_runtime
            .get("extensions")
            .and_then(|e| e.as_sequence())
            .map(|seq| seq.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();

        // Resolve subvolumes from extensions + runtime config
        let (resolved_subvolumes, subvol_warnings) =
            crate::utils::config::resolve_subvolumes(&ext_list, parsed, &merged_runtime)?;

        // Generate subvolume-related script sections
        let subvol_warnings_section = if subvol_warnings.is_empty() {
            String::new()
        } else {
            subvol_warnings
                .iter()
                .map(|w| format!("echo \"WARNING: {w}\""))
                .collect::<Vec<_>>()
                .join("\n")
        };

        // Generate mkdir commands for subvolume paths
        let subvol_mkdir_section = resolved_subvolumes
            .iter()
            .map(|s| format!("mkdir -p \"$VAR_DIR/{}\"", s.path))
            .collect::<Vec<_>>()
            .join("\n");

        // Generate post-creation section for nodatacow, per-subvolume compression, and quotas.
        // These require loop-mounting the btrfs image:
        //   nodatacow: chattr +C (requires e2fsprogs in SDK)
        //   compression: btrfs property set
        //   quotas: btrfs quota enable + btrfs qgroup limit

        // Extension var_files in the order they are applied: last in the
        // extensions list first (lowest priority), so the first-listed
        // extension is applied last and wins conflicts.
        let ext_var_files: Vec<(String, String)> = ext_list
            .iter()
            .rev()
            .flat_map(|ext_name| {
                parsed
                    .get("extensions")
                    .and_then(|e| e.get(*ext_name))
                    .map(crate::utils::config::get_ext_var_files)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|pattern| (ext_name.to_string(), pattern))
            })
            .collect();
        let var_files_section = ext_var_files_script(&ext_var_files);

        // Build runtime-level var_files section
        let runtime_var_files = crate::utils::config::get_runtime_var_files(&merged_runtime);
        let runtime_var_files_section = runtime_var_files_script(&runtime_var_files, "/opt/src");

        let var_files_copies = var_files_copies(&ext_var_files, &runtime_var_files, "/opt/src");
        let var_files_prune_section = var_files_prune_script(&var_files_copies);
        let var_files_record_section = var_files_record_script(&var_files_copies);

        // Helper closure: given the rootfs/initramfs ImageConfig the runtime
        // resolves to, render the users/groups script that will edit the
        // image's work dir /etc/{passwd,shadow,group} in place. Returns an
        // empty string when no permissions are configured on the image —
        // the base packages (avocado-pkg-rootfs / avocado-pkg-initramfs)
        // ship a generic passwd/shadow/group that we leave untouched.
        let render_perms = |image: Option<&ImageConfig>, etc_dir: &str| -> String {
            let Some(perms) = image.and_then(|img| config.resolve_image_permissions(img)) else {
                return String::new();
            };
            let users = mapping_from_map(perms.users.as_ref());
            let groups = mapping_from_map(perms.groups.as_ref());
            render_users_groups_script(users.as_ref(), groups.as_ref(), etc_dir, None)
        };

        // When the runtime doesn't declare its own `initramfs:` ref, fall back
        // to the top-level default entry. Without this fallback, projects that
        // only set permissions at the top level (the common case) silently get
        // no permissions baked into the work dir. The rootfs gets the same
        // fallback from `resolve_rootfs`.
        let resolved_initramfs = config
            .resolve_runtime_initramfs(&self.runtime_name)
            .or_else(|| config.initramfs_default());

        let rootfs_post_install = get_post_install(rootfs_section);
        let rootfs_permissions_section =
            render_perms(rootfs.as_ref().map(|r| &r.config), "$ROOTFS_WORK/etc");
        let rootfs_verity = rootfs_section
            .map(crate::utils::config::get_ext_image_verity)
            .transpose()
            .context("rootfs")?
            .unwrap_or(false);
        // The kernel the lock pins for the rootfs: the same pin that chose the
        // rootfs's modules, so it is the kernel the build hands to the hooks.
        let pinned_rootfs_kver = LockFile::load(&config.project_root(&self.config_path))
            .ok()
            .and_then(|lock| {
                lock.get_kernel_version(target_arch, &SysrootType::Rootfs)
                    .cloned()
            });
        let rootfs_fs = rootfs_filesystem(rootfs.as_ref());
        let rootfs_output = format!("$OUTPUT_DIR/avocado-image-rootfs-$TARGET_ARCH.{rootfs_fs}");
        let rootfs_build_section = crate::commands::rootfs::image::gate_image_section(
            &generate_rootfs_build_script(
                NAMESPACE_UUID,
                &rootfs_fs,
                rootfs_post_install.as_deref(),
                &rootfs_permissions_section,
                rootfs_verity,
            ),
            &rootfs_output,
            "ROOTFS_IMAGE_REUSE",
            "rootfs",
            image_reuse.rootfs,
            &crate::commands::rootfs::image::rootfs_image_sidecars(&rootfs_output, rootfs_verity)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        );
        let fit_section = generate_fit_assembly_script();

        let initramfs_post_install = get_post_install(initramfs_section.as_ref());
        let initramfs_permissions_section = render_perms(resolved_initramfs, "$INITRAMFS_WORK/etc");
        // Same source as the sysroot package union (Config::var_encrypt_runtimes,
        // from the composed YAML with target overrides resolved), so the marker
        // is written iff the initramfs sysroot for this target carries
        // cryptsetup-var. `runtimes.<r>.target` does not drive the build
        // target (--target > AVOCADO_TARGET > default_target does), so a
        // runtime opted in for its declared target but built for another one
        // would get no marker and no packages: a security opt-in silently
        // shipping plaintext. Refuse instead.
        let var_encrypt = |target: &str| {
            config
                .var_encrypt_runtimes(Some(parsed), target)
                .iter()
                .any(|n| n == &self.runtime_name)
        };
        // The shared scope rule - see config::runtime_in_scope. `default_target`
        // is not consulted: it says what to build, not which targets a runtime
        // belongs to.
        let declared_scope: Option<Vec<String>> = config
            .runtimes
            .as_ref()
            .and_then(|r| r.get(&self.runtime_name))
            .and_then(crate::utils::config::declared_runtime_scope);
        // Resolved for target_arch itself, deliberately bypassing the scope
        // filter in var_encrypt_runtimes: a `target-<x>:` override that opts in
        // for a target OUTSIDE the declared scope is invisible to that filter,
        // which drops the runtime before the override is ever resolved. Reading
        // it directly is the only way to see config that asks for encryption on
        // the target actually being built.
        let opts_in_for_this_target =
            config.var_encrypt_for_target(Some(parsed), &self.runtime_name, target_arch);
        // Only a runtime that opts in somewhere, yet is being built for a target
        // outside its scope, is a silent-plaintext risk: no marker would be
        // written and /var would come up plaintext despite the opt-in. An
        // unscoped runtime covers every target, so it can never land here.
        if let Some(scope) = declared_scope.filter(|s| !s.iter().any(|t| t == target_arch)) {
            if scope.iter().any(|t| var_encrypt(t)) {
                anyhow::bail!(
                    "Runtime '{}' sets var.encrypt but is scoped to {scope:?}, and is being \
                     built for '{target_arch}'. No encrypt marker is written outside that \
                     scope, so /var would come up plaintext despite the opt-in. Add \
                     '{target_arch}' to the runtime's `targets:` list, or build one of {scope:?}.",
                    self.runtime_name
                );
            }
            if opts_in_for_this_target {
                anyhow::bail!(
                    "Runtime '{}' opts in to var.encrypt for '{target_arch}' (a `target-{target_arch}:` \
                     override), but the runtime is scoped to {scope:?}, which does not include it. \
                     No encrypt marker is written outside the declared scope, so /var would come up \
                     plaintext despite the opt-in. Add '{target_arch}' to the runtime's `targets:` list.",
                    self.runtime_name
                );
            }
        }
        let initramfs_fs = config.get_initramfs_filesystem();
        let initramfs_build_section = crate::commands::rootfs::image::gate_image_section(
            &generate_initramfs_build_script(
                NAMESPACE_UUID,
                &initramfs_fs,
                initramfs_post_install.as_deref(),
                &initramfs_permissions_section,
                var_encrypt(target_arch),
                // Target-resolved, like var_encrypt above it: a `target-<name>`
                // override of var.hardware would otherwise be dropped and the
                // initramfs built with `auto`, losing the fail-closed policy.
                &config.get_runtime_var_hardware_for_target(
                    Some(parsed),
                    &self.runtime_name,
                    target_arch,
                ),
            ),
            &format!("$OUTPUT_DIR/avocado-image-initramfs-$TARGET_ARCH.{initramfs_fs}"),
            "INITRAMFS_IMAGE_REUSE",
            "initramfs",
            image_reuse.initramfs,
            &[],
        );

        let script = format!(
            r#"
# Set common variables. `export`ed so any post_install script (which we
# invoke as a child `bash` process from the build_section below)
# inherits them.
export RUNTIME_NAME="{runtime_name}"
export TARGET_ARCH="{target_arch}"
export RUNTIME_VERSION="{runtime_version}"

{capability_check_section}

VAR_DIR=$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging
{var_files_prune_section}
mkdir -p "$VAR_DIR/lib/avocado/images"
mkdir -p "$VAR_DIR/lib/avocado/runtimes"
{subvol_mkdir_section}
{subvol_warnings_section}

export OUTPUT_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME"
mkdir -p $OUTPUT_DIR

# Create runtime-specific extensions directory (staging area for image ID computation)
RUNTIME_EXT_DIR="$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/extensions"
mkdir -p "$RUNTIME_EXT_DIR"

# Clean up stale extensions to ensure fresh copies
echo "Cleaning up stale extensions..."
rm -f "$RUNTIME_EXT_DIR"/*.raw "$RUNTIME_EXT_DIR"/*.kab 2>/dev/null || true
# Re-keyed bootloader outputs from an earlier build. A build that does not
# re-key must not ship a bootloader closed to the previous key, so the whole
# directory goes. It is one the build owns: $OUTPUT_DIR itself is the runtime's
# dnf install root, and a BSP installs its bootloader straight into it --
# `avocado-img-bootfiles` ships /imx-boot and its variants there, and the same
# RPM ships the stone manifest naming them. Deleting by glob from this
# directory took the feed's own files with it and left the build validating a
# manifest against files it had just removed, unrecoverably: a reinstall is a
# no-op because dnf still considers the package installed.
rm -rf "$OUTPUT_DIR/rekeyed"
mkdir -p "$OUTPUT_DIR/rekeyed"
# The rootfs dm-verity tree's directory (rootfs/image.rs): emptied or
# refilled only by the rootfs section, which a current image skips, so not
# cleared here; it must exist before stone is handed it as an include path.
mkdir -p "$OUTPUT_DIR/rootfs-verity"

# Copy required extension images from global output/extensions to runtime-specific location
echo "Copying required extension images to runtime-specific directory..."
{copy_section}

# Build rootfs and initramfs images from package sysroots
{rootfs_build_section}
{initramfs_build_section}
{fit_section}

# The kernel image staged by `rootfs install` at $AVOCADO_PREFIX/kernel/<kver>/Image.
# Done in shell so the optional KAB wrap below can rewrite the env var
# uniformly across rootfs / initramfs / kernel.
{kernel_image_section}

# Read VERSION_ID from rootfs os-release for use as a stable version
# identifier in kab-wrap args (matches the version field that the AMF
# manifest will carry for rootfs/initramfs/kernel entries — i.e.
# whatever ends up in `manifest.<X>.version` is what the kab's signed
# -v value will be, so users can write
#   args: '-b -t kos.layer.kernel -v "$AVOCADO_OS_VERSION_ID" ...'
# without risk of drift between the kab and the manifest entry).
AVOCADO_OS_VERSION_ID=""
if [ -f "$AVOCADO_PREFIX/rootfs/usr/lib/os-release" ]; then
    AVOCADO_OS_VERSION_ID=$(grep '^VERSION_ID=' "$AVOCADO_PREFIX/rootfs/usr/lib/os-release" \
        | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")
fi
export AVOCADO_OS_VERSION_ID

# Optional KAB wrapping for rootfs / initramfs / kernel. Each block is
# emitted only when the corresponding `image.type: kab` is set in the
# config. Each rewrites $AVOCADO_<NAME>_IMAGE in place to point at the
# wrapped .kab so the manifest section reads the wrapped artifact.
{rootfs_kab_wrap}{initramfs_kab_wrap}{kernel_kab_wrap}
# Assemble var partition content and build var image
{var_files_section}
{runtime_var_files_section}
{var_files_record_section}
{manifest_section}
{update_authority_section}

# The OTA tail: the platform build hook, `stone bundle`, the os_bundle manifest
# patch and the re-sign after it. All of it produces or names OTA payload, so it
# belongs to `build` — an `avocado deploy` with none of this reports success and
# ships extensions onto an unchanged OS. The var image, which only `provision`
# consumes, is not here; see commands/runtime/var_image.rs.
{ota_tail_section}
"#,
            runtime_name = self.runtime_name,
            target_arch = target_arch,
            runtime_version = runtime_version,
            capability_check_section = capability_check_section,
            copy_section = copy_section,
            rootfs_build_section = rootfs_build_section,
            kernel_image_section = render_kernel_image_section(pinned_rootfs_kver.as_deref()),
            fit_section = fit_section,
            initramfs_build_section = initramfs_build_section,
            rootfs_kab_wrap = rootfs_kab_wrap,
            initramfs_kab_wrap = initramfs_kab_wrap,
            kernel_kab_wrap = kernel_kab_wrap,
            subvol_mkdir_section = subvol_mkdir_section,
            subvol_warnings_section = subvol_warnings_section,
            var_files_section = var_files_section,
            runtime_var_files_section = runtime_var_files_section,
            var_files_prune_section = var_files_prune_section,
            var_files_record_section = var_files_record_section,
            manifest_section = manifest_section,
            update_authority_section = update_authority_section,
            ota_tail_section = crate::commands::runtime::var_image::render_ota_tail(
                &crate::commands::runtime::var_image::VarImageContext {
                    runtime_name: &self.runtime_name,
                    target_arch,
                    config,
                    parsed,
                    merged_runtime: &merged_runtime,
                    // Names, not `<name>-<version>`: both consumers index
                    // `extensions.<name>` in the parsed config.
                    ext_list: &ext_names,
                },
            )?,
        );

        Ok(script)
    }

    /// Recursively find all extension dependencies, including nested external extensions
    fn find_all_extension_dependencies(
        &self,
        config: &crate::utils::config::Config,
        parsed: &serde_yaml::Value,
        direct_extensions: &HashSet<String>,
        target_arch: &str,
    ) -> Result<HashSet<String>> {
        let mut all_extensions = HashSet::new();
        let mut visited = HashSet::new();

        // Process each direct extension dependency
        for ext_name in direct_extensions {
            self.collect_extension_dependencies(
                config,
                parsed,
                ext_name,
                &mut all_extensions,
                &mut visited,
                target_arch,
            )?;
        }

        Ok(all_extensions)
    }

    /// Recursively collect all dependencies for a single extension
    fn collect_extension_dependencies(
        &self,
        _config: &crate::utils::config::Config,
        parsed: &serde_yaml::Value,
        ext_name: &str,
        all_extensions: &mut HashSet<String>,
        visited: &mut HashSet<String>,
        target_arch: &str,
    ) -> Result<()> {
        // Avoid infinite loops
        if visited.contains(ext_name) {
            return Ok(());
        }
        visited.insert(ext_name.to_string());

        // Add this extension to the result set
        all_extensions.insert(ext_name.to_string());

        // Read from the COMPOSED config, not a re-parse of the file on disk:
        // a remote extension's declaration (and therefore its edges) only
        // exists after composition merges it in, so the raw file made every
        // remote extension's dependencies invisible here.
        if let Some(ext_config) = parsed
            .get("extensions")
            .and_then(|e| e.as_mapping())
            .and_then(|table| table.get(ext_name))
        {
            // Legacy nested `extensions:` sequence.
            if let Some(nested_extensions) =
                ext_config.get("extensions").and_then(|e| e.as_sequence())
            {
                for nested_ext in nested_extensions {
                    if let Some(spec) =
                        crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry(
                            nested_ext,
                        )
                    {
                        self.collect_extension_dependencies(
                            _config,
                            parsed,
                            &spec.name,
                            all_extensions,
                            visited,
                            target_arch,
                        )?;
                    }
                }
            }

            // `depends_on` edges. The resolver includes these in the install
            // closure (they land in AVOCADO_EXT_PAIRS), so the copy selection
            // has to follow them too or an implied base is declared to the
            // manifest but its image never copied into the runtime directory —
            // manifest generation then warns and silently omits it.
            for dep_name in crate::utils::ext_deps::dependency_names(ext_config) {
                let interpolated =
                    crate::utils::interpolation::interpolate_name(&dep_name, target_arch);
                self.collect_extension_dependencies(
                    _config,
                    parsed,
                    &interpolated,
                    all_extensions,
                    visited,
                    target_arch,
                )?;
            }
        }

        Ok(())
    }

    /// Collect extensions required by this runtime with their resolved versions.
    ///
    /// Returns each extension as a [`ResolvedExtension`] — name and version kept
    /// apart, so a semver pre-release version (`0.0.0-SNAPSHOT`) survives. This
    /// ensures AVOCADO_EXT_LIST and the build script use exact versions from the
    /// configuration, not wildcards.
    ///
    /// The runtime's `extensions:` list is **author intent**, not the final set:
    /// each entry's `depends_on` closure is expanded here, so an author names
    /// only the extensions they care about and the platform bases those depend
    /// on come along automatically.
    ///
    /// Order is parent-first, dependencies flattened underneath — see
    /// [`crate::utils::ext_deps::DependencyGraph::resolve_runtime_list`]. This
    /// is merge-priority order, deliberately the opposite of install order.
    #[allow(clippy::too_many_arguments)]
    async fn collect_runtime_extensions(
        &self,
        parsed: &serde_yaml::Value,
        composed: &ComposedConfig,
        config: &crate::utils::config::Config,
        runtime_name: &str,
        target_arch: &str,
        config_path: &str,
        container_image: &str,
        container_args: Option<Vec<String>>,
    ) -> Result<Vec<ResolvedExtension>> {
        let merged_runtime =
            config.get_merged_runtime_config(runtime_name, target_arch, config_path)?;

        let mut extensions: Vec<ResolvedExtension> = Vec::new();

        // Read extensions from the new `extensions` array format
        let ext_list = merged_runtime
            .as_ref()
            .and_then(|value| value.get("extensions").and_then(|e| e.as_sequence()))
            .or_else(|| {
                parsed
                    .get("runtimes")
                    .and_then(|r| r.get(runtime_name))
                    .and_then(|runtime_value| runtime_value.get("extensions"))
                    .and_then(|e| e.as_sequence())
            });

        if let Some(ext_seq) = ext_list {
            // What the author actually wrote, in their order. Names are
            // interpolated so they match the dependency graph's keys.
            let authored: Vec<String> = ext_seq
                .iter()
                .filter_map(crate::utils::runtime_extension::RuntimeExtensionSpec::parse_entry)
                .map(|spec| crate::utils::interpolation::interpolate_name(&spec.name, target_arch))
                .collect();

            // Expand `depends_on`. Built from the composed config so a remote
            // extension that was never fetched is reported as such rather than
            // silently resolving as dependency-free.
            let graph =
                crate::utils::ext_deps::DependencyGraph::from_composed(composed, target_arch)?;

            // Validate the closure and surface advisory lints once, here,
            // where the runtime being built can be named.
            let closure = graph.resolve(&authored).with_context(|| {
                format!("Failed to resolve extension dependencies for runtime '{runtime_name}'")
            })?;
            for warning in graph.lint(&closure) {
                print_warning(&warning, OutputLevel::Normal);
            }

            // `closure` above already validated the graph, so order without
            // re-walking it.
            let resolved = graph.order_runtime_list(&authored);

            if self.verbose {
                let implied: Vec<&str> = resolved
                    .iter()
                    .filter(|e| !e.authored)
                    .map(|e| e.name.as_str())
                    .collect();
                if !implied.is_empty() {
                    print_info(
                        &format!(
                            "Runtime '{runtime_name}': pulled in {} dependency extension(s): {}",
                            implied.len(),
                            implied.join(", ")
                        ),
                        OutputLevel::Normal,
                    );
                }
            }

            for entry in resolved {
                let ext_name = entry.name.as_str();
                let version = self
                    .resolve_extension_version(
                        parsed,
                        config,
                        config_path,
                        ext_name,
                        container_image,
                        target_arch,
                        container_args.clone(),
                    )
                    .await?;
                extensions.push(ResolvedExtension::new(ext_name, version));
            }
        }

        // Deduplicate while preserving declaration order from the config.
        // The order in the extensions array determines merge priority in avocadoctl.
        let mut seen = std::collections::HashSet::new();
        extensions.retain(|ext| seen.insert(ext.clone()));

        Ok(extensions)
    }

    /// Resolve the version for an extension.
    ///
    /// Priority order:
    /// 1. Version from local `[ext]` section
    /// 2. Query RPM database for installed version (for repo-sourced extensions)
    #[allow(clippy::too_many_arguments)]
    async fn resolve_extension_version(
        &self,
        parsed: &serde_yaml::Value,
        config: &crate::utils::config::Config,
        _config_path: &str,
        ext_name: &str,
        container_image: &str,
        target_arch: &str,
        container_args: Option<Vec<String>>,
    ) -> Result<String> {
        // Try to get version from local [ext] section, as the target sees it:
        // the same version the copy step names the image by.
        let stated =
            crate::commands::ext::resolve_remote_ext_config(config, parsed, ext_name, target_arch)
                .filter(|ext_config| ext_config.get("version").is_some());
        if let Some(ext_config) = stated {
            match crate::commands::ext::ext_config_version(&ext_config) {
                // If version is "*", fall through to query RPM
                Some(version) if version == "*" => {}
                Some(version) => return Ok(version),
                // A version the config states but that came out empty is the
                // config's problem; asking RPM would only say to install it.
                None => {
                    return Err(anyhow::anyhow!(
                        "Extension '{ext_name}' has an empty 'version' field. \
                         A templated one like '{{{{ env.X }}}}' is empty when X is unset."
                    ))
                }
            }
        }

        // No version found in config - this is likely a package repository extension
        // Query RPM database for the installed version
        self.query_rpm_version(ext_name, container_image, target_arch, container_args)
            .await
    }

    /// Query RPM database for the actual installed version of an extension.
    ///
    /// This queries the RPM database in the extension's sysroot at $AVOCADO_EXT_SYSROOTS/{ext_name}
    /// to get the actual installed version. This ensures AVOCADO_EXT_LIST contains
    /// precise version information.
    async fn query_rpm_version(
        &self,
        ext_name: &str,
        container_image: &str,
        target: &str,
        container_args: Option<Vec<String>>,
    ) -> Result<String> {
        let container_helper = SdkContainer::new();

        let version_query_script = format!(
            r#"
set -e
# Query RPM version for extension from RPM database using the same config as installation
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/ext-rpm-config \
RPM_ETCCONFIGDIR=$DNF_SDK_TARGET_PREFIX \
rpm --root="$AVOCADO_EXT_SYSROOTS/{ext_name}" --dbpath=/var/lib/extension.d/rpm -q {ext_name} --queryformat '%{{VERSION}}'
"#
        );

        let version_query_config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: version_query_script,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            // runs_on handled by shared context
            container_args,
            sdk_arch: self.sdk_arch.clone(),
            tui_context: self.tui_context.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };

        match container_helper
            .run_in_container_with_output(version_query_config)
            .await
        {
            Ok(Some(actual_version)) => {
                // `%{VERSION}` is the RPM form, so invert it back to semver. Every
                // consumer of this value composes it with a name that was built
                // from the *config* version — `ext/image.rs` names the `.raw` that
                // way — so returning `1.0.0~rc.1` would have the caller demand an
                // artifact named after a version nothing produces.
                let trimmed_version =
                    crate::utils::version::from_rpm_version(actual_version.trim());
                if self.verbose {
                    print_info(
                        &format!(
                            "Resolved extension '{ext_name}' to version '{trimmed_version}' from RPM database"
                        ),
                        OutputLevel::Normal,
                    );
                }
                Ok(trimmed_version)
            }
            Ok(None) => Err(anyhow::anyhow!(
                "Failed to query version for extension '{ext_name}' from RPM database. \
                    Extension may not be installed yet. Run 'avocado install' first."
            )),
            Err(e) => Err(anyhow::anyhow!(
                "Failed to query version for extension '{ext_name}' from RPM database: {e}. \
                    Extension may not be installed yet. Run 'avocado install' first."
            )),
        }
    }

    /// Run the runtime's `post_build` script inside the SDK container.
    ///
    /// The script path is interpreted relative to `/opt/src` — the mounted
    /// source dir of the main avocado.yaml. Runtimes are only defined in the
    /// local config, so there's no remote-extension include path to consider.
    ///
    /// The script runs after the runtime image is successfully built and
    /// before the build stamp is written. The following environment is set:
    /// - `AVOCADO_RUNTIME_NAME`: the runtime name
    /// - `AVOCADO_TARGET`: the resolved target machine
    /// - `AVOCADO_RUNTIME_BUILD_DIR`: `/opt/_avocado/<target>/runtimes/<runtime>` —
    ///   the runtime build dir the script can inspect or post-process.
    #[allow(clippy::too_many_arguments)]
    async fn run_post_build(
        &self,
        script_path: &str,
        container_image: &str,
        target_arch: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        merged_container_args: &Option<Vec<String>>,
        container_helper: &SdkContainer,
        runs_on_context: Option<&RunsOnContext>,
        source_date_epoch: Option<u64>,
    ) -> Result<()> {
        print_info(
            &format!(
                "Running post_build script for runtime '{}': {script_path}",
                self.runtime_name
            ),
            OutputLevel::Normal,
        );

        let runtime_build_dir = format!(
            "/opt/_avocado/{}/runtimes/{}",
            target_arch, self.runtime_name
        );

        let command = format!(
            r#"if [ -f '{script_path}' ]; then echo 'Running post_build script: {script_path}'; export AVOCADO_RUNTIME_NAME='{runtime_name}'; export AVOCADO_TARGET='{target}'; export AVOCADO_RUNTIME_BUILD_DIR="{runtime_build_dir}"; bash '{script_path}'; else echo 'post_build script {script_path} not found.'; ls -la; exit 1; fi"#,
            runtime_name = self.runtime_name,
            target = target_arch,
        );

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.to_string(),
            command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: repo_url.cloned(),
            repo_release: repo_release.cloned(),
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            tui_context: self.tui_context.clone(),
            env_vars: {
                // post_build runs in its own container, so it needs its own
                // injection -- the build run's env does not reach it. A hook
                // that produces an artifact gets the same stamp the image
                // steps do, rather than silently building against wall clock.
                let mut env = self.runtime_env_vars().unwrap_or_default();
                crate::utils::container::inject_source_date_epoch(&mut env, source_date_epoch);
                Some(env)
            },
            ..Default::default()
        };

        let success = run_container_command(container_helper, run_config, runs_on_context).await?;
        if !success {
            return Err(anyhow::anyhow!(
                "post_build script '{script_path}' failed for runtime '{}'",
                self.runtime_name
            ));
        }

        print_success(
            &format!(
                "Successfully ran post_build script for runtime '{}'",
                self.runtime_name
            ),
            OutputLevel::Normal,
        );
        Ok(())
    }
}

/// One sdk-compile entry under `runtimes.<n>.packages.<name>` of the form
/// `{ compile: <section>, install: <script> }` (mirrors the extension
/// `packages.<dep>.{compile,install}` form). Each entry runs the named
/// `sdk.compile` section then runs an install script with
/// `$AVOCADO_RUNTIME_BUILD_DIR` and `$AVOCADO_BUILD_DIR` set so the script
/// can drop artifacts into the runtime build dir.
#[derive(Debug, Clone)]
struct RuntimeCompileEntry {
    name: String,
    compile_section: String,
    install_script: String,
}

/// Level 0/1 bakes no trust anchor, but var-staging persists across builds,
/// so a `root.json` from an earlier signed build would still ship in the var
/// image and the device would trust that old key instead of the one Connect
/// hands it at claim time. `tuf-staging` goes too: `connect upload` would send
/// its stale delegation. Level 1 rewrites `tuf-staging` after this script runs.
fn level0_clear_baked_anchor_script() -> &'static str {
    r#"# Level 0/1: root.json delivered at claim time (not baked into image)
rm -f "$VAR_DIR/lib/avocado/metadata/root.json" "$VAR_DIR/lib/avocado/metadata/1.root.json"
rm -rf "$VAR_DIR/lib/avocado/tuf-staging""#
}

/// The error when a runtime has `signing.key` in a Connect project but no
/// `connect.server_key`. The build only reaches it when `connect.org` is set,
/// so `connect server-key` finds the org itself and prints the value to copy.
/// `connect init` is not the remedy (it re-prompts and mints a new claim
/// token), and neither is `promote-root`, which changes who holds the
/// organization's root role and writes no setting.
fn missing_connect_server_key_message() -> String {
    "Signing key is configured but connect.server_key is missing.\n\
     A Connect project with a signing key needs the server key to build a multi-key root.json.\n\
     Set connect.server_key in avocado.yaml: run 'avocado connect server-key' and copy its\n\
     Public key value.\n\
     Or remove signing.key to use Level 0 (server-managed)."
        .to_string()
}

/// The rootfs and initramfs image stamps a runtime build reads. Each runtime
/// has its own images, so each has its own stamps: a stamp shared across
/// runtimes would let one runtime reuse a stale image because another runtime
/// rebuilt its own.
fn image_stamp_requirements(runtime_name: &str) -> [crate::utils::stamps::StampRequirement; 2] {
    [
        crate::utils::stamps::StampRequirement::rootfs_image(runtime_name),
        crate::utils::stamps::StampRequirement::initramfs_image(runtime_name),
    ]
}

/// The image stamp a runtime build writes for `section` ("rootfs" or
/// "initramfs"). The counterpart of [`image_stamp_requirements`].
fn image_stamp(
    section: &str,
    runtime_name: &str,
    target_arch: &str,
    inputs: crate::utils::stamps::StampInputs,
) -> Stamp {
    if section == "rootfs" {
        Stamp::rootfs_image(runtime_name, target_arch, inputs, StampOutputs::default())
    } else {
        Stamp::initramfs_image(runtime_name, target_arch, inputs, StampOutputs::default())
    }
}

/// Walk `runtimes.<n>.packages` and pull out the sdk-compile entries.
/// Order is the YAML iteration order so users can reason about staging
/// order (e.g. ATF before u-boot).
fn collect_runtime_compile_entries(merged_runtime: &serde_yaml::Value) -> Vec<RuntimeCompileEntry> {
    let Some(packages) = merged_runtime.get("packages").and_then(|v| v.as_mapping()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in packages {
        let Some(name) = k.as_str() else { continue };
        let Some(map) = v.as_mapping() else { continue };
        let compile = map
            .get(serde_yaml::Value::String("compile".to_string()))
            .and_then(|v| v.as_str());
        let install = map
            .get(serde_yaml::Value::String("install".to_string()))
            .and_then(|v| v.as_str());
        if let (Some(compile_section), Some(install_script)) = (compile, install) {
            out.push(RuntimeCompileEntry {
                name: name.to_string(),
                compile_section: compile_section.to_string(),
                install_script: install_script.to_string(),
            });
        }
    }
    out
}

/// A fresh staging directory under `root` for one copy into the volume.
/// Unique per call, so two builds sharing a `src_dir` cannot overwrite or
/// delete each other's files; removed when the handle drops. Returns the
/// handle and the directory's name.
fn tuf_staging_dir(root: &std::path::Path) -> Result<(tempfile::TempDir, String)> {
    let staging = tempfile::Builder::new()
        .prefix(".tuf-staging-")
        .tempdir_in(root)
        .context("Failed to create TUF staging temp directory")?;
    let name = staging
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .context("TUF staging temp directory has no name")?
        .to_string();
    Ok((staging, name))
}

/// Write the signed `targets.json` and delegated targets under the host
/// directory the container mounts at `/opt/src`, then hand `copy` the script
/// that moves them into the build volume. `copy` returns whether the
/// container run succeeded; a failed copy is an error naming the runtime.
async fn stage_into_volume<F, Fut>(
    container_helper: &SdkContainer,
    runtime_name: &str,
    runtime_uuid: &str,
    targets_json: &str,
    delegated_targets_json: &str,
    kind: &str,
    copy: F,
) -> Result<()>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    let (staging, staging_dir) = tuf_staging_dir(container_helper.mounted_src_dir())?;
    let tmp_dir = staging.path();
    let tmp_delegations = tmp_dir.join("delegations");
    std::fs::create_dir_all(&tmp_delegations)
        .context("Failed to create TUF staging temp directory")?;

    std::fs::write(tmp_dir.join("targets.json"), targets_json)
        .context("Failed to write targets.json to temp dir")?;
    std::fs::write(
        tmp_delegations.join(format!("runtime-{runtime_uuid}.json")),
        delegated_targets_json,
    )
    .context("Failed to write delegated targets to temp dir")?;

    let copy_script = format!(
        r#"set -euo pipefail
DEST="$AVOCADO_PREFIX/runtimes/{runtime_name}/var-staging/lib/avocado/tuf-staging"
mkdir -p "$DEST/delegations"
cp "/opt/src/{staging_dir}/targets.json" "$DEST/targets.json"
cp "/opt/src/{staging_dir}/delegations/runtime-{runtime_uuid}.json" \
   "$DEST/delegations/runtime-{runtime_uuid}.json"
"#
    );

    let copied = copy(copy_script).await?;

    // Clean up host temp files.
    drop(staging);

    if !copied {
        return Err(anyhow::anyhow!(
            "failed to copy the {kind} staging files into the build volume for runtime '{runtime_name}'"
        ));
    }
    Ok(())
}

/// Helper function to run a container command, using shared context if available
async fn run_container_command(
    container_helper: &SdkContainer,
    config: RunConfig,
    runs_on_context: Option<&RunsOnContext>,
) -> Result<bool> {
    if let Some(context) = runs_on_context {
        container_helper
            .run_in_container_with_context(&config, context)
            .await
    } else {
        container_helper.run_in_container(config).await
    }
}

/// Run a container command and keep the full result so callers can put the
/// script's stderr into their own error — required wherever the error must
/// self-explain in TUI/JSON modes, where printing side effects are
/// suppressed. Dispatches to the remote capture variant when a
/// RunsOnContext is active.
async fn run_container_command_capture(
    container_helper: &SdkContainer,
    config: RunConfig,
    runs_on_context: Option<&RunsOnContext>,
) -> Result<crate::utils::container::ContainerRunOutput> {
    if let Some(context) = runs_on_context {
        container_helper
            .run_in_container_capture_remote(&config, context)
            .await
    } else {
        container_helper.run_in_container_capture(config).await
    }
}

/// Assemble the boot FIT for machines that boot one (the feed ships the
/// `fit-image.its` it built its own `fitImage` from, plus `linux.bin` and the
/// dtbs it references, into the runtime dir). Re-using that template with the
/// PROJECT's initramfs is what makes `initramfs:` config reach a FIT machine
/// at all - the feed's fitImage carries the feed's initramfs. When the rootfs
/// is verity-protected the root hash is added to every configuration node as
/// `avocado,roothash`, which the U-Boot env reads back after the FIT has been
/// verified and folds into the kernel cmdline - so the hash is covered by the
/// FIT signature. `kernel.cmdline_extra` travels the same way, as
/// `avocado,cmdline-extra`, which the U-Boot env appends to bootargs: on a FIT
/// machine that is the only route the project's kernel arguments have. Signed with the project's key when AVOCADO_FIT_KEY_DIR is
/// set; otherwise the signature nodes are dropped and the FIT is unsigned.
/// No-op on machines without a FIT template.
pub fn generate_fit_assembly_script() -> String {
    r#"
# Boot FIT: rebuild the feed's fitImage with this runtime's initramfs (and the
# rootfs root hash when verity is on). Only on machines whose feed ships the
# fit-image.its template, and only when the result can be signed
# (AVOCADO_FIT_KEY_DIR) or an unsigned FIT is explicitly asked for
# (AVOCADO_FIT_UNSIGNED=1): a distro built with verified-boot embeds its key in
# U-Boot, and an unsigned FIT would not boot there. Without either, the feed's
# FIT is left alone - which also means this runtime's initramfs is not in it.
FIT_ITS="$OUTPUT_DIR/fit-image.its"
# kernel.cmdline_extra reaches the kernel only through a rebuilt FIT, and the
# FIT is only rebuilt around this runtime's initramfs: with no initramfs the
# value would be dropped without a word.
if [ -f "$FIT_ITS" ] && [ -f "$OUTPUT_DIR/linux.bin" ] && [ -z "${AVOCADO_INITRAMFS_IMAGE:-}" ] \
    && [ -n "${AVOCADO_KERNEL_CMDLINE_EXTRA:-}" ]; then
    echo "ERROR: kernel.cmdline_extra is set, which on this machine travels in the boot FIT, but this runtime built no initramfs to rebuild the FIT around. Install the initramfs packages, or drop kernel.cmdline_extra." >&2
    exit 1
fi
# The root hash reaches the kernel only through a rebuilt FIT, and the FIT is
# only rebuilt around this runtime's initramfs: with no initramfs the device
# would boot the feed's FIT, without the hash, unverified.
if [ -f "$FIT_ITS" ] && [ -f "$OUTPUT_DIR/linux.bin" ] && [ -z "${AVOCADO_INITRAMFS_IMAGE:-}" ] \
    && [ -n "${AVOCADO_ROOTFS_ROOTHASH:-}" ]; then
    echo "ERROR: rootfs.image.verity is on, which on this machine needs the boot FIT rebuilt with the root hash, but this runtime built no initramfs to rebuild the FIT around. Install the initramfs packages, or turn rootfs verity off." >&2
    exit 1
fi
if [ -f "$FIT_ITS" ] && [ -f "$OUTPUT_DIR/linux.bin" ] && [ -n "${AVOCADO_INITRAMFS_IMAGE:-}" ]; then
    if [ -z "${AVOCADO_FIT_KEY_DIR:-}" ] && [ "${AVOCADO_FIT_UNSIGNED:-0}" != "1" ]; then
        if [ -n "${AVOCADO_ROOTFS_ROOTHASH:-}" ]; then
            echo "ERROR: rootfs.image.verity is on, which needs the boot FIT rebuilt with the root hash, but no FIT signing key is configured. Set runtimes.<name>.signing.fit_key to an RSA key in the signing-key registry, or signing.fit_unsigned: true if this machine's U-Boot enforces no key." >&2
            exit 1
        fi
        if [ -n "${AVOCADO_KERNEL_CMDLINE_EXTRA:-}" ]; then
            echo "ERROR: kernel.cmdline_extra is set, which on this machine travels in the boot FIT, but no FIT signing key is configured. Set runtimes.<name>.signing.fit_key to an RSA key in the signing-key registry, or signing.fit_unsigned: true if this machine's U-Boot enforces no key." >&2
            exit 1
        fi
        echo "WARNING: boot FIT not rebuilt (no signing.fit_key, signing.fit_unsigned not set): the feed's fitImage, with the feed's initramfs, will be used." >&2
    else
        echo "Assembling boot FIT from $FIT_ITS..."
        FIT_WORK_ITS="$OUTPUT_DIR/fit-image.project.its"
        # The template's ramdisk node points at the distro build's initramfs by an
        # absolute path that does not exist here; point it at ours, and make
        # sure the rewrite actually matched.
        sed -E "s#/incbin/\(\"[^\"]*initramfs[^\"]*\"\)#/incbin/(\"$AVOCADO_INITRAMFS_IMAGE\")#" "$FIT_ITS" > "$FIT_WORK_ITS"
        grep -qF "/incbin/(\"$AVOCADO_INITRAMFS_IMAGE\")" "$FIT_WORK_ITS" \
            || { echo "ERROR: could not find the initramfs node to replace in $FIT_ITS" >&2; exit 1; }
        if [ -n "${AVOCADO_ROOTFS_ROOTHASH:-}" ]; then
            # One property per configuration node, right after its opening line.
            sed -i -E "s#^([[:space:]]*conf-[^[:space:]]+ \{)\$#\1\n\t\t\tavocado,roothash = \"$AVOCADO_ROOTFS_ROOTHASH\";#" "$FIT_WORK_ITS"
            grep -qF "avocado,roothash = \"$AVOCADO_ROOTFS_ROOTHASH\"" "$FIT_WORK_ITS" \
                || { echo "ERROR: no conf-* configuration node in $FIT_ITS to carry the rootfs root hash" >&2; exit 1; }
        fi
        if [ -n "${AVOCADO_KERNEL_CMDLINE_EXTRA:-}" ]; then
            # kernel.cmdline_extra: carried like the root hash, so the FIT
            # signature covers it, and appended to bootargs by the U-Boot env
            # (avocado,cmdline-extra). Refuse what a DTS string or this sed
            # replacement cannot hold, and a single quote, which U-Boot's hush
            # treats as a quote when it reparses the env's setenv line, rather
            # than write a different line.
            if printf '%s' "$AVOCADO_KERNEL_CMDLINE_EXTRA" | grep -q -e '["\\#&]' -e "'" \
                || [ "$(printf '%s' "$AVOCADO_KERNEL_CMDLINE_EXTRA" | wc -l)" -ne 0 ]; then
                echo "ERROR: kernel.cmdline_extra holds a character the boot FIT cannot carry (a double or single quote, backslash, '#', '&' or newline)" >&2
                exit 1
            fi
            sed -i -E "s#^([[:space:]]*conf-[^[:space:]]+ \{)\$#\1\n\t\t\tavocado,cmdline-extra = \"$AVOCADO_KERNEL_CMDLINE_EXTRA\";#" "$FIT_WORK_ITS"
            grep -qF "avocado,cmdline-extra = \"$AVOCADO_KERNEL_CMDLINE_EXTRA\"" "$FIT_WORK_ITS" \
                || { echo "ERROR: no conf-* configuration node in $FIT_ITS to carry kernel.cmdline_extra" >&2; exit 1; }
        fi
        FIT_SIGN_ARGS=""
        if [ -n "${AVOCADO_FIT_KEY_DIR:-}" ]; then
            FIT_SIGN_ARGS="-k $AVOCADO_FIT_KEY_DIR -r"
            # A feed built without verified-boot ships a template whose
            # configuration nodes carry no signature-* subnode, and mkimage -r
            # then signs nothing without complaint. Give every configuration
            # one (algo, key-name-hint "FIT", sign-images = the image
            # properties that configuration actually names) unless the
            # template already has them. The result is checked below.
            if ! grep -qE '^[[:space:]]*signature-[0-9]+ \{' "$FIT_WORK_ITS"; then
                awk -v algo="${AVOCADO_FIT_ALGO:-sha256,rsa2048}" '
                    /^[[:space:]]*conf-[^[:space:]]+ \{$/ { inconf=1; imgs=""; depth=0 }
                    inconf && /^[[:space:]]*(kernel|fdt|ramdisk|loadables) = / {
                        p=$1; imgs = imgs (imgs==""?"":", ") "\"" p "\""
                    }
                    inconf && /\{[[:space:]]*$/ { depth++ }
                    inconf && /^[[:space:]]*\};/ {
                        depth--
                        if (depth==0) {
                            print "\t\t\tsignature-1 {"
                            print "\t\t\t\talgo = \"" algo "\";"
                            print "\t\t\t\tkey-name-hint = \"FIT\";"
                            print "\t\t\t\tsign-images = " imgs ";"
                            print "\t\t\t};"
                            inconf=0
                        }
                    }
                    { print }
                ' "$FIT_WORK_ITS" > "$FIT_WORK_ITS.signed" && mv "$FIT_WORK_ITS.signed" "$FIT_WORK_ITS"
                grep -qE '^[[:space:]]*signature-1 \{' "$FIT_WORK_ITS" \
                    || { echo "ERROR: could not add signature nodes to the FIT configurations in $FIT_ITS" >&2; exit 1; }
            fi
        else
            # Explicitly unsigned: strip the signature nodes so mkimage does not look for a key.
            sed -i -E '/^[[:space:]]*signature-[0-9]+ \{/,/^[[:space:]]*\};/d' "$FIT_WORK_ITS"
        fi
        rm -f "$OUTPUT_DIR/fitImage"
        (cd "$OUTPUT_DIR" && mkimage -f "$FIT_WORK_ITS" $FIT_SIGN_ARGS "$OUTPUT_DIR/fitImage" > /dev/null) \
            || { echo "ERROR: mkimage failed to assemble the boot FIT" >&2; exit 1; }
        [ -s "$OUTPUT_DIR/fitImage" ] || { echo "ERROR: boot FIT was not produced" >&2; exit 1; }
        mkimage -l "$OUTPUT_DIR/fitImage" | grep -E 'Default Configuration|Sign algo' | head -2 | sed 's/^/  /'
        if [ -n "${AVOCADO_FIT_KEY_DIR:-}" ]; then
            # Prove the signature exists rather than trust mkimage's silence.
            mkimage -l "$OUTPUT_DIR/fitImage" | grep -q 'Sign algo' \
                || { echo "ERROR: boot FIT was built but carries no configuration signature" >&2; exit 1; }
        fi
        echo "Built boot FIT: $OUTPUT_DIR/fitImage${AVOCADO_FIT_KEY_DIR:+ (signed)}${AVOCADO_ROOTFS_ROOTHASH:+ (rootfs root hash embedded)}"
        # Make the bootloader enforce that key. The feed ships the procedure and
        # its inputs (imx-boot-tools/rekey-imx-boot.sh + rekey.env, i.MX8M); the
        # re-packed images take the feed's file names, but land in
        # $OUTPUT_DIR/rekeyed rather than beside the originals. Both the build
        # hook and the bundle step search that directory ahead of the runtime
        # dir, so stone's imx_boot* keys still resolve to the re-keyed images --
        # without the build ever writing into, or deleting from, a directory dnf
        # owns. A feed without the tooling is an error, not a silent distro
        # bootloader: a project that asked for its key in the bootloader must not
        # ship one that ignores it.
        if [ "${AVOCADO_FIT_KEY_IN_BOOTLOADER:-0}" = "1" ]; then
            REKEY="$OUTPUT_DIR/imx-boot-tools/rekey-imx-boot.sh"
            if [ ! -x "$REKEY" ]; then
                echo "ERROR: signing.fit_key_in_bootloader is on but this feed ships no imx-boot-tools/rekey-imx-boot.sh for $TARGET_ARCH. Set signing.fit_key_in_bootloader: false to keep the distro bootloader." >&2
                exit 1
            fi
            echo "Rebuilding the bootloader to enforce the FIT key..."
            "$REKEY" "$OUTPUT_DIR/imx-boot-tools" "$AVOCADO_FIT_KEY_DIR" "$OUTPUT_DIR/rekeyed" "${AVOCADO_FIT_ALGO:-sha256,rsa2048}" \
                || { echo "ERROR: bootloader re-key failed" >&2; exit 1; }
            # The keyed control DTB is what U-Boot will verify with; run that
            # verification here so a mismatch fails the build, not the boot.
            KEYED_DTB=$(ls "$OUTPUT_DIR/rekeyed"/u-boot-*.dtb.keyed 2>/dev/null | head -1)
            if [ -n "$KEYED_DTB" ] && command -v fit_check_sign >/dev/null 2>&1; then
                fit_check_sign -f "$OUTPUT_DIR/fitImage" -k "$KEYED_DTB" >/dev/null 2>&1 \
                    || { echo "ERROR: the re-keyed bootloader does not verify this runtime's boot FIT" >&2; exit 1; }
                echo "Bootloader re-keyed: fitImage verifies against $(basename "$KEYED_DTB")"
            fi
        fi
    fi
fi
"#
    .to_string()
}

/// Shell that copies runtime `var_files` from the project (`src_root`, which
/// is `/opt/src` in the container) into the var partition staging (`$VAR_DIR`).
fn runtime_var_files_script(
    mappings: &[crate::utils::config::VarFileMapping],
    src_root: &str,
) -> String {
    if mappings.is_empty() {
        return "# No runtime var_files to apply".to_string();
    }
    let commands: Vec<String> = mappings
        .iter()
        .map(|mapping| {
            format!(
                r#"
if [ -e "{src_root}/{source}" ]; then
    mkdir -p "$VAR_DIR/{dest}"
    # Project files show the host owner when /opt/src is a plain mount (the
    # avocado-vm), and mkfs.btrfs -r keeps owners. Make the project's copy
    # root's in a temp dir, then merge it: cp -a merges into an existing
    # dest, and files the project did not provide keep their owners.
    # No set -e here: an empty _vf_tmp would make the cp below target /.
    _vf_tmp=$(mktemp -d) || exit 1
    cp -a "{src_root}/{source}" "$_vf_tmp/"
    chown -hR root:root "$_vf_tmp"
    cp -a "$_vf_tmp/$(basename "{src_root}/{source}")" "$VAR_DIR/{dest}"
    rm -rf "$_vf_tmp"
    echo "  Copied runtime var_files: {source} -> {dest}"
else
    echo "WARNING: runtime var_files source not found: {src_root}/{source}"
fi"#,
                source = mapping.source,
                dest = mapping.dest
            )
        })
        .collect();
    format!(
        "echo \"Applying runtime var files to var partition...\"\n{}",
        commands.join("\n")
    )
}

/// The path an extension `var_files` pattern copies from (relative to the
/// extension sysroot), and the path under `$VAR_DIR` it copies to.
/// `var/lib/app/**` copies `var/lib/app` to `lib/app`, because `$VAR_DIR`
/// is `/var` on the target.
fn ext_var_files_paths(pattern: &str) -> (&str, &str) {
    let clean_pattern = pattern.trim_end_matches("/**").trim_end_matches("/*");
    let dest = clean_pattern.strip_prefix("var/").unwrap_or(clean_pattern);
    (clean_pattern, dest)
}

/// Shell that copies extension `var_files` from the extension sysroots into
/// the var partition staging (`$VAR_DIR`). `ext_var_files` holds
/// `(extension, pattern)` pairs in the order they are applied, so a later
/// pair wins a conflict.
fn ext_var_files_script(ext_var_files: &[(String, String)]) -> String {
    if ext_var_files.is_empty() {
        return "# No extension var_files to apply".to_string();
    }
    let commands: Vec<String> = ext_var_files
        .iter()
        .map(|(ext_name, pattern)| {
            let (clean_pattern, dest) = ext_var_files_paths(pattern);
            let not_found = if clean_pattern.contains(['*', '?', '[']) {
                format!(
                    "extension '{ext_name}' var_files pattern is not a directory or file in the sysroot (globs other than a trailing /** or /* are not supported): {pattern}"
                )
            } else {
                format!("extension '{ext_name}' var_files source not found: {clean_pattern}")
            };
            format!(
                r#"
if [ -d "$AVOCADO_EXT_SYSROOTS/{ext_name}/{clean_pattern}" ]; then
    echo "  Applying var files from extension '{ext_name}': {clean_pattern}/"
    mkdir -p "$VAR_DIR/{dest}"
    cp -a "$AVOCADO_EXT_SYSROOTS/{ext_name}/{clean_pattern}/." "$VAR_DIR/{dest}/"
elif [ -f "$AVOCADO_EXT_SYSROOTS/{ext_name}/{clean_pattern}" ]; then
    echo "  Applying var file from extension '{ext_name}': {clean_pattern}"
    mkdir -p "$(dirname "$VAR_DIR/{dest}")"
    cp -f "$AVOCADO_EXT_SYSROOTS/{ext_name}/{clean_pattern}" "$VAR_DIR/{dest}"
else
    echo "WARNING: {not_found}"
fi"#
            )
        })
        .collect();
    format!(
        "echo \"Applying extension var files to var partition...\"\n{}",
        commands.join("\n")
    )
}

/// One `var_files` copy into var staging. `placed` is the path under
/// `$VAR_DIR` that the copy creates or fills (empty when the copy fills var
/// staging itself), and `source` is the shell path (it may hold
/// `$AVOCADO_EXT_SYSROOTS`) whose content ends up there. `runtime` is true
/// for a runtime copy: it copies any existing source with `cp -a`, which
/// keeps a symlink as a link. An extension copy takes a directory's content
/// or a regular file only.
#[derive(Debug)]
struct VarFilesCopy {
    source: String,
    placed: String,
    runtime: bool,
}

impl VarFilesCopy {
    /// Shell test that is true when the copy step copies `source`. It is
    /// the same test the copy uses, so a dangling link is never copied.
    fn copied_test(&self) -> String {
        let source = &self.source;
        if self.runtime {
            format!("[ -e \"{source}\" ]")
        } else {
            format!("[ -d \"{source}\" ] || [ -f \"{source}\" ]")
        }
    }
}

/// Where `runtime_var_files_script` puts a runtime `var_files` source, under
/// `$VAR_DIR`. The copy goes to `<dest>/<basename of source>`, so a source
/// that ends in `.` (such as `seed/conf/.`) puts its content straight into
/// `dest`. `None` when the copy target cannot be known or leaves `dest`
/// (an empty source, `/`, or one that ends in `..`).
fn runtime_var_files_placed(source: &str, dest: &str) -> Option<String> {
    let base = source.trim_end_matches('/').rsplit('/').next()?;
    let dest = dest.trim_matches('/');
    match base {
        "" | ".." => None,
        "." => Some(dest.to_string()),
        _ if dest.is_empty() => Some(base.to_string()),
        _ => Some(format!("{dest}/{base}")),
    }
}

/// Every copy that `ext_var_files_script` and `runtime_var_files_script`
/// make, so the build can record what they placed and remove it again.
/// A copy whose target cannot be known is left out, so it is never recorded
/// or removed.
fn var_files_copies(
    ext_var_files: &[(String, String)],
    runtime_var_files: &[crate::utils::config::VarFileMapping],
    src_root: &str,
) -> Vec<VarFilesCopy> {
    let ext = ext_var_files.iter().map(|(ext_name, pattern)| {
        let (clean_pattern, dest) = ext_var_files_paths(pattern);
        VarFilesCopy {
            source: format!("$AVOCADO_EXT_SYSROOTS/{ext_name}/{clean_pattern}"),
            placed: dest.trim_matches('/').to_string(),
            runtime: false,
        }
    });
    let runtime = runtime_var_files.iter().filter_map(|mapping| {
        Some(VarFilesCopy {
            source: format!("{src_root}/{}", mapping.source),
            placed: runtime_var_files_placed(&mapping.source, &mapping.dest)?,
            runtime: true,
        })
    });
    ext.chain(runtime).collect()
}

/// Shell that removes from var staging what earlier `var_files` copies
/// placed and the current ones no longer provide. It reads the list that
/// `var_files_record_script` wrote, in
/// `$AVOCADO_PREFIX/.stamps/runtime/<runtime>/var-staging.files`, next to the
/// runtime's stamps so `avocado runtime clean` removes it with var staging.
/// It runs before anything else writes to `$VAR_DIR`.
fn var_files_prune_script(copies: &[VarFilesCopy]) -> String {
    let provides: String = copies
        .iter()
        .map(|copy| {
            let VarFilesCopy { source, placed, .. } = copy;
            // A copy into var staging itself provides any path its source has.
            let (pattern, path) = if placed.is_empty() {
                ("*".to_string(), format!("{source}/$1"))
            } else {
                (
                    format!("\"{placed}\"|\"{placed}\"/*"),
                    format!("{source}${{1#\"{placed}\"}}"),
                )
            };
            // The source must pass the copy step's test. Below it, a dangling
            // link counts: cp -a copies links inside a directory as links.
            let copied = copy.copied_test();
            format!(
                r#"
    case "$1" in
        {pattern})
            if {{ {copied}; }} && {{ [ -e "{path}" ] || [ -L "{path}" ]; }}; then
                return 0
            fi ;;
    esac"#
            )
        })
        .collect();
    format!(
        r#"
# Remove what earlier var_files copies placed in var staging that the current
# var_files no longer provide. Var staging persists between builds and the var
# image is made from it, so a removed file would otherwise reach the device.
# Only listed paths are touched: files that packages, provisioning or the
# manifest steps put in var staging are never listed. A directory goes only
# when it is empty.
var_files_list="$AVOCADO_PREFIX/.stamps/runtime/$RUNTIME_NAME/var-staging.files"
var_files_provides() {{{provides}
    return 1
}}
# True when a directory above the path in var staging is a symlink. Removal
# never goes through one, so it cannot reach files var_files did not place.
# The path itself may be a symlink: rm -f removes the link.
var_files_parent_is_link() {{
    parent="$1"
    while case "$parent" in */*) true ;; *) false ;; esac; do
        parent="${{parent%/*}}"
        [ -L "$VAR_DIR/$parent" ] && return 0
    done
    return 1
}}
if [ -f "$var_files_list" ]; then
    # Reverse order puts a directory's content before the directory.
    LC_ALL=C sort -rzu "$var_files_list" | while IFS= read -r -d '' relpath; do
        [ -n "$relpath" ] || continue
        # Never reach outside var staging, whatever the list holds.
        case "$relpath" in /*|.|..|../*|*/../*|*/..) continue ;; esac
        var_files_provides "$relpath" && continue
        var_files_parent_is_link "$relpath" && continue
        if [ -L "$VAR_DIR/$relpath" ] || {{ [ -e "$VAR_DIR/$relpath" ] && [ ! -d "$VAR_DIR/$relpath" ]; }}; then
            rm -f "$VAR_DIR/$relpath"
            echo "Removed /var/$relpath from var staging (no longer in var_files)"
        elif [ -d "$VAR_DIR/$relpath" ] && rmdir "$VAR_DIR/$relpath" 2>/dev/null; then
            echo "Removed empty directory /var/$relpath from var staging (no longer in var_files)"
        fi
    done
fi"#
    )
}

/// Shell that records every path the `var_files` copies placed in var
/// staging, for `var_files_prune_script` in the next build. The list is
/// NUL-delimited so any path survives. Runs after the copies.
fn var_files_record_script(copies: &[VarFilesCopy]) -> String {
    let entries: String = copies
        .iter()
        .map(|copy| {
            let VarFilesCopy {
                source,
                placed,
                runtime,
            } = copy;
            // Record only what the copy made: the same tests the copy uses
            // select the source, so a dangling link is never recorded. A
            // runtime copy keeps a symlink source as a link, so the link is
            // one entry and the files it points at are not listed.
            let copied = copy.copied_test();
            let tree = if *runtime {
                format!("[ -d \"{source}\" ] && [ ! -L \"{source}\" ]")
            } else {
                format!("[ -d \"{source}\" ]")
            };
            // Var staging itself is never listed, only what is copied into it.
            let (top, prefix) = if placed.is_empty() {
                (":".to_string(), String::new())
            } else {
                (format!("printf '%s\\0' \"{placed}\""), format!("{placed}/"))
            };
            format!(
                r#"
if ! {{ {copied}; }}; then
    :
elif {tree}; then
    {top}
    (cd "{source}" && find . -mindepth 1 -exec sh -c 'for p; do printf "%s\0" "$0${{p#./}}"; done' "{prefix}" {{}} +)
else
    {top}
fi >> "$var_files_list.tmp""#
            )
        })
        .collect();
    format!(
        r#"
# Record what the var_files copies placed, so the next build can remove what
# it no longer provides.
mkdir -p "$(dirname "$var_files_list")"
: > "$var_files_list.tmp"{entries}
mv "$var_files_list.tmp" "$var_files_list""#
    )
}

/// Shell that exports `AVOCADO_KERNEL_IMAGE` (and `AVOCADO_KERNEL_VERSION`)
/// for the build hooks, from the kernels `rootfs install` staged at
/// `$AVOCADO_PREFIX/kernel/<kver>/Image`.
///
/// That directory keeps one entry per kernel ever installed: a pin that moves
/// to a newer kernel, or a switch between a stock and an RT kernel, leaves the
/// old one there. Taking the first entry by name handed the hooks a kernel
/// other than the one whose modules are in the rootfs, and the board booted
/// with no modular driver. So the pinned kernel is selected by version, and a
/// pin whose kernel is not staged fails the build while others are. With no
/// pin, a single staged kernel is unambiguous; several are not. Nothing staged
/// leaves the variable unset, as for targets that stage no kernel.
pub(crate) fn render_kernel_image_section(pinned_kver: Option<&str>) -> String {
    match pinned_kver {
        Some(kver) => format!(
            r#"if [ -e "$AVOCADO_PREFIX/kernel/{kver}/Image" ]; then
    export AVOCADO_KERNEL_IMAGE="$AVOCADO_PREFIX/kernel/{kver}/Image"
    export AVOCADO_KERNEL_VERSION="{kver}"
elif ls "$AVOCADO_PREFIX"/kernel/*/Image >/dev/null 2>&1; then
    echo "[ERROR] the lock pins kernel {kver} for the rootfs, but $AVOCADO_PREFIX/kernel/{kver}/Image is not staged; run 'avocado install'" >&2
    exit 1
fi"#
        ),
        // A function, so `set --` does not replace the script's own arguments.
        None => r#"avocado_staged_kernel() {
    set -- "$AVOCADO_PREFIX"/kernel/*/Image
    if [ "$#" -gt 1 ]; then
        echo "[ERROR] several kernels are staged under $AVOCADO_PREFIX/kernel and no lock pins one; run 'avocado install'" >&2
        exit 1
    elif [ -e "$1" ]; then
        export AVOCADO_KERNEL_IMAGE="$1"
        export AVOCADO_KERNEL_VERSION="$(basename "$(dirname "$1")")"
    fi
}
avocado_staged_kernel"#
        .to_string(),
    }
}

/// The build container's args: the merged SDK args plus the signing key
/// mounts. No `--privileged` for `docker_images`: provision primes them.
fn build_container_args(
    merged: &Option<Vec<String>>,
    kab_keyset: Option<&str>,
    fit_keydir: Option<&str>,
) -> Option<Vec<String>> {
    if kab_keyset.is_none() && fit_keydir.is_none() {
        return merged.clone();
    }
    let mut args = merged.clone().unwrap_or_default();
    if let Some(keyset_path) = kab_keyset {
        args.push("-v".to_string());
        args.push(format!("{keyset_path}:/tmp/kab.keyset:ro"));
    }
    if let Some(keydir) = fit_keydir {
        args.push("-v".to_string());
        args.push(format!("{keydir}:/tmp/fit-keys:ro"));
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_server_key_error_names_the_setting_and_a_command_that_sets_it() {
        let msg = super::missing_connect_server_key_message();
        assert!(msg.contains("connect.server_key"), "{msg}");
        // The error only fires when connect.org is set, so `server-key` finds the
        // org itself; `connect init` would re-prompt and mint a new claim token.
        assert!(msg.contains("avocado connect server-key"), "{msg}");
        assert!(msg.contains("Public key"), "{msg}");
        assert!(!msg.contains("connect init"), "{msg}");
        assert!(!msg.contains("--org"), "{msg}");
        assert!(msg.contains("remove signing.key"), "{msg}");
        // promote-root changes who holds the organization's root role; it does
        // not write connect.server_key, so it is not a remedy for this error.
        assert!(!msg.contains("promote-root"), "{msg}");
    }

    #[test]
    fn build_args_are_the_merged_args_plus_key_mounts() {
        let merged = Some(vec!["--network=host".to_string()]);
        assert_eq!(super::build_container_args(&merged, None, None), merged);
        assert_eq!(super::build_container_args(&None, None, None), None);
        assert_eq!(
            super::build_container_args(&merged, Some("/k"), None).unwrap(),
            ["--network=host", "-v", "/k:/tmp/kab.keyset:ro"]
        );
    }

    /// Runs `render_kernel_image_section` in sh against a fake
    /// `$AVOCADO_PREFIX/kernel` and returns (exit status, exported image).
    fn run_kernel_image_section(pinned: Option<&str>, staged: &[&str]) -> (i32, String) {
        let dir = tempfile::tempdir().unwrap();
        for k in staged {
            let d = dir.path().join("kernel").join(k);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("Image"), b"").unwrap();
        }
        let script = format!(
            "AVOCADO_PREFIX='{}'\n{}\nprintf '%s' \"${{AVOCADO_KERNEL_IMAGE:-}}\"",
            dir.path().display(),
            super::render_kernel_image_section(pinned)
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        let image =
            String::from_utf8_lossy(&out.stdout).replace(&dir.path().display().to_string(), "$P");
        (out.status.code().unwrap_or(-1), image)
    }

    /// The pinned kernel wins even when another sorts first by name (the
    /// stock-before-RT and old-before-new cases), and a pin that is not staged
    /// fails rather than handing the hooks some other kernel.
    #[test]
    fn kernel_image_is_the_pinned_one_not_the_first_staged() {
        let old = "6.18.37-02315-gbfeb0e5567c0-dirty";
        let new = "6.18.52-03016-g143c1172c89b-dirty";
        assert_eq!(
            run_kernel_image_section(Some(new), &[old, new]),
            (0, format!("$P/kernel/{new}/Image"))
        );
        assert_eq!(run_kernel_image_section(Some(new), &[old]).0, 1);
        assert_eq!(run_kernel_image_section(Some(new), &[]), (0, String::new()));
        assert_eq!(
            run_kernel_image_section(None, &[old]),
            (0, format!("$P/kernel/{old}/Image"))
        );
        assert_eq!(run_kernel_image_section(None, &[old, new]).0, 1);
        assert_eq!(run_kernel_image_section(None, &[]), (0, String::new()));
    }

    use super::{Config, SdkContainer};

    /// Each staging call gets its own directory under the project root, so
    /// two builds sharing a `src_dir` never write or delete each other's
    /// files. The name is what the copy script appends to `/opt/src`.
    #[test]
    fn tuf_staging_dir_is_unique_per_call_and_removed_on_drop() {
        let root = tempfile::TempDir::new().unwrap();
        let (a, a_name) = super::tuf_staging_dir(root.path()).unwrap();
        let (b, b_name) = super::tuf_staging_dir(root.path()).unwrap();
        assert_ne!(a_name, b_name);
        assert!(a_name.starts_with(".tuf-staging-"));
        assert_eq!(a.path(), root.path().join(&a_name));
        assert!(a.path().is_dir() && b.path().is_dir());
        let a_path = a.path().to_path_buf();
        drop(a);
        assert!(
            !a_path.exists(),
            "dropping the handle removes the directory"
        );
        assert!(b.path().is_dir(), "the other call's directory is untouched");
    }

    /// A project whose config sits in `<root>/project/avocado/` with
    /// `src_dir: ..`. The container mounts `<root>/project` at `/opt/src`.
    fn src_dir_above_config_dir() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let root = tempfile::TempDir::new().unwrap();
        let project = root.path().canonicalize().unwrap().join("project");
        let config_dir = project.join("avocado");
        std::fs::create_dir_all(&config_dir).unwrap();
        let config_path = config_dir.join("avocado.yaml");
        (root, project, config_path)
    }

    fn staging_dirs(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".tuf-staging-"))
            })
            .collect()
    }

    #[tokio::test]
    async fn a_stated_but_empty_version_is_an_error_not_an_rpm_lookup() {
        let yaml = r#"
extensions:
  app:
    version: ''
"#;
        let config = crate::utils::config::Config::load_from_str(yaml).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "dev".to_string(),
            "avocado.yaml".to_string(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        );
        // Returns before any container is started for the RPM query.
        let err = cmd
            .resolve_extension_version(
                &parsed,
                &config,
                "avocado.yaml",
                "app",
                "no-image",
                "qemux86-64",
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("empty 'version'"), "{err}");
    }

    /// The copy script reads `/opt/src/<staging>/`, so the files must be on
    /// the host under the directory the container mounts there: `src_dir`
    /// when set, else the working directory. Never the config file's
    /// directory unless one of those is it.
    #[tokio::test]
    async fn stage_into_volume_writes_under_the_mounted_src_dir() {
        let (_root, project, config_path) = src_dir_above_config_dir();
        let config_str = config_path.to_str().unwrap();
        let config = Config::load_from_yaml_str("src_dir: ..\nextensions: {}\n").unwrap();
        let with_src_dir = SdkContainer::from_config(config_str, &config).unwrap();

        // No `src_dir`, run from the parent with `-C project/avocado/avocado.yaml`.
        let config = Config::load_from_yaml_str("extensions: {}\n").unwrap();
        let mut from_parent = SdkContainer::from_config(config_str, &config).unwrap();
        from_parent.cwd = project.clone();

        for container in [with_src_dir, from_parent] {
            super::stage_into_volume(
                &container,
                "dev",
                "uuid-1",
                "{\"targets\":1}",
                "{\"delegated\":1}",
                "delegation",
                |script| {
                    let staged = staging_dirs(&project);
                    assert_eq!(
                        staged.len(),
                        1,
                        "one staging dir under {}",
                        project.display()
                    );
                    let name = staged[0].file_name().unwrap().to_str().unwrap();
                    assert!(script.contains(&format!("/opt/src/{name}/targets.json")));
                    assert_eq!(
                        std::fs::read_to_string(staged[0].join("targets.json")).unwrap(),
                        "{\"targets\":1}"
                    );
                    assert!(staged[0].join("delegations/runtime-uuid-1.json").is_file());
                    assert!(staging_dirs(config_path.parent().unwrap()).is_empty());
                    async { Ok(true) }
                },
            )
            .await
            .unwrap();
            assert!(staging_dirs(&project).is_empty(), "staging is removed");
        }
    }

    /// A failed copy leaves the runtime without `tuf-staging/`, so it must
    /// be an error naming the runtime and not a success line.
    #[tokio::test]
    async fn stage_into_volume_fails_when_the_copy_fails() {
        let (_root, project, config_path) = src_dir_above_config_dir();
        let config_str = config_path.to_str().unwrap();
        let config = Config::load_from_yaml_str("src_dir: ..\nextensions: {}\n").unwrap();
        let container = SdkContainer::from_config(config_str, &config).unwrap();

        let err = super::stage_into_volume(
            &container,
            "dev",
            "uuid-1",
            "{}",
            "{}",
            "content delegation",
            |_| async { Ok(false) },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("content delegation staging files"), "{err}");
        assert!(err.contains("runtime 'dev'"), "{err}");
        assert!(staging_dirs(&project).is_empty(), "staging is removed");
    }

    #[test]
    fn runtime_var_files_with_nothing_configured() {
        assert_eq!(
            super::runtime_var_files_script(&[], "/opt/src"),
            "# No runtime var_files to apply"
        );
    }

    /// The project's copy is made root's before it is merged into var
    /// staging, so files already in the dest (an extension's service-owned
    /// cache) keep their owners. Runs the script with a `chown` stub that
    /// records its targets, so it needs no root: no chown may point into
    /// `$VAR_DIR`.
    #[cfg(unix)]
    #[test]
    fn runtime_var_files_never_chowns_what_is_already_in_var_staging() {
        use crate::utils::config::VarFileMapping;
        let tmp = tempfile::tempdir().unwrap();
        let (src, var, bin) = (
            tmp.path().join("src"),
            tmp.path().join("var"),
            tmp.path().join("bin"),
        );
        std::fs::create_dir_all(src.join("seed/app")).unwrap();
        std::fs::write(src.join("seed/app/settings"), "s").unwrap();
        std::fs::create_dir_all(var.join("lib/app/cache")).unwrap();
        std::fs::write(var.join("lib/app/cache/state"), "c").unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let log = tmp.path().join("chown.log");
        let stub = bin.join("chown");
        std::fs::write(
            &stub,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\n", log.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let script = super::runtime_var_files_script(
            &[VarFileMapping {
                source: "seed/app".to_string(),
                dest: "lib".to_string(),
            }],
            src.to_str().unwrap(),
        );
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("VAR_DIR", &var)
            .env("PATH", path)
            .env("TMPDIR", tmp.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        assert_eq!(
            std::fs::read_to_string(var.join("lib/app/settings")).unwrap(),
            "s"
        );
        assert_eq!(
            std::fs::read_to_string(var.join("lib/app/cache/state")).unwrap(),
            "c"
        );
        let chowned = std::fs::read_to_string(&log).unwrap();
        assert!(chowned.contains("root:root"), "{chowned}");
        assert!(
            !chowned.contains(var.to_str().unwrap()),
            "chown reached var staging: {chowned}"
        );

        // If mktemp fails the script stops: an empty temp dir would make the
        // cp target `/`.
        let cp_log = tmp.path().join("cp.log");
        for (tool, body) in [
            ("mktemp", "#!/bin/sh\nexit 1\n".to_string()),
            (
                "cp",
                format!("#!/bin/sh\necho \"$@\" >> '{}'\n", cp_log.display()),
            ),
        ] {
            let p = bin.join(tool);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("VAR_DIR", &var)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        assert!(!out.status.success(), "script went on after mktemp failed");
        assert!(!cp_log.exists(), "cp ran after mktemp failed");
    }

    #[test]
    fn var_files_copies_match_where_the_copies_put_files() {
        use crate::utils::config::VarFileMapping;
        let copies = super::var_files_copies(
            &[
                ("app".to_string(), "var/lib/app/**".to_string()),
                ("app".to_string(), "var/lib/app.conf".to_string()),
            ],
            &[
                VarFileMapping {
                    source: "seed/conf/".to_string(),
                    dest: "/lib/".to_string(),
                },
                VarFileMapping {
                    source: "top".to_string(),
                    dest: "".to_string(),
                },
                VarFileMapping {
                    source: "seed/conf/.".to_string(),
                    dest: "etc".to_string(),
                },
                VarFileMapping {
                    source: ".".to_string(),
                    dest: "lib".to_string(),
                },
                VarFileMapping {
                    source: ".".to_string(),
                    dest: "/".to_string(),
                },
                VarFileMapping {
                    source: "seed/..".to_string(),
                    dest: "lib".to_string(),
                },
            ],
            "/opt/src",
        );
        let pairs: Vec<(&str, &str)> = copies
            .iter()
            .map(|c| (c.source.as_str(), c.placed.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("$AVOCADO_EXT_SYSROOTS/app/var/lib/app", "lib/app"),
                ("$AVOCADO_EXT_SYSROOTS/app/var/lib/app.conf", "lib/app.conf"),
                ("/opt/src/seed/conf/", "lib/conf"),
                ("/opt/src/top", "top"),
                ("/opt/src/seed/conf/.", "etc"),
                ("/opt/src/.", "lib"),
                ("/opt/src/.", ""),
            ]
        );
    }

    /// Runs the var_files part of the runtime build (prune, extension and
    /// runtime copies, record) against `root`, the way the build script
    /// orders it. `root` holds `sysroots/<ext>`, `src`, `var` (var staging)
    /// and `prefix` (`$AVOCADO_PREFIX`).
    #[cfg(unix)]
    fn run_var_files_build(
        root: &std::path::Path,
        ext_var_files: &[(&str, &str)],
        runtime_var_files: &[(&str, &str)],
    ) -> String {
        use crate::utils::config::VarFileMapping;
        use std::os::unix::fs::PermissionsExt;
        let ext: Vec<(String, String)> = ext_var_files
            .iter()
            .map(|(e, p)| (e.to_string(), p.to_string()))
            .collect();
        let runtime: Vec<VarFileMapping> = runtime_var_files
            .iter()
            .map(|(source, dest)| VarFileMapping {
                source: source.to_string(),
                dest: dest.to_string(),
            })
            .collect();
        let src = root.join("src");
        let src = src.to_str().unwrap();
        let copies = super::var_files_copies(&ext, &runtime, src);
        let script = format!(
            "{}\n{}\n{}\n{}",
            super::var_files_prune_script(&copies),
            super::ext_var_files_script(&ext),
            super::runtime_var_files_script(&runtime, src),
            super::var_files_record_script(&copies),
        );
        // The runtime copy makes its files root's; the test is not root.
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("chown"), "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(bin.join("chown"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env("VAR_DIR", root.join("var"))
            .env("AVOCADO_EXT_SYSROOTS", root.join("sysroots"))
            .env("AVOCADO_PREFIX", root.join("prefix"))
            .env("RUNTIME_NAME", "dev")
            .env("TMPDIR", root)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    }

    /// A file dropped from an extension's or the runtime's `var_files`
    /// leaves var staging on the next build, and so stays out of the var
    /// image. What var_files did not place there stays.
    #[cfg(unix)]
    #[test]
    fn var_files_removed_between_builds_leave_var_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let write = |rel: &str, body: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        let var = root.join("var");
        write("sysroots/app/var/lib/app/a.txt", "a");
        write("sysroots/app/var/lib/app/keep.txt", "k");
        write("sysroots/app/var/lib/app/sub dir/b.txt", "b");
        write("src/seed/conf/c.txt", "c");
        // In var staging before the first build: from an older CLI that kept
        // no list, or from a package. Never listed, so never removed.
        write("var/lib/app/old.txt", "o");
        let ext = [("app", "var/lib/app/**")];
        let runtime = [("seed/conf", "lib")];

        run_var_files_build(root, &ext, &runtime);
        for rel in ["a.txt", "keep.txt", "sub dir/b.txt", "old.txt"] {
            assert!(var.join("lib/app").join(rel).exists(), "{rel}");
        }
        assert!(var.join("lib/conf/c.txt").exists());

        // Provisioning writes into a var_files directory between builds.
        write("var/lib/app/primed", "p");
        // A list entry that points outside var staging is ignored.
        write("victim", "v");
        let list = root.join("prefix/.stamps/runtime/dev/var-staging.files");
        let mut recorded = std::fs::read(&list).unwrap();
        recorded.extend_from_slice(b"../victim\0");
        recorded.extend_from_slice(root.join("victim").to_str().unwrap().as_bytes());
        recorded.push(0);
        std::fs::write(&list, recorded).unwrap();

        // Files leave the extension and the runtime entry is dropped.
        std::fs::remove_file(root.join("sysroots/app/var/lib/app/a.txt")).unwrap();
        std::fs::remove_dir_all(root.join("sysroots/app/var/lib/app/sub dir")).unwrap();
        let out = run_var_files_build(root, &ext, &[]);
        assert!(out.contains("Removed /var/lib/app/a.txt"), "{out}");
        assert!(!var.join("lib/app/a.txt").exists());
        assert!(!var.join("lib/app/sub dir").exists(), "empty dir removed");
        assert!(!var.join("lib/conf").exists(), "runtime entry removed");
        for rel in ["keep.txt", "old.txt", "primed"] {
            assert!(var.join("lib/app").join(rel).exists(), "{rel}");
        }
        assert!(root.join("victim").exists());

        // The extension entry is dropped: its last file goes, and the
        // directory stays because files var_files did not place are in it.
        run_var_files_build(root, &[], &[]);
        assert!(!var.join("lib/app/keep.txt").exists());
        assert!(var.join("lib/app/primed").exists());
        assert!(var.join("lib/app/old.txt").exists());
        assert_eq!(std::fs::read(&list).unwrap(), b"");
    }

    /// A runtime source that ends in `/.` copies its content straight into
    /// `dest`; the record and the removal follow that. An extension pattern
    /// with no source in the sysroot is reported.
    #[cfg(unix)]
    #[test]
    fn var_files_dot_source_is_recorded_where_the_copy_puts_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in ["src/seed/conf/c.txt", "src/seed/conf/d.txt"] {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, rel).unwrap();
        }
        let ext = [("app", "var/lib/missing/**")];
        let runtime = [("seed/conf/.", "etc")];

        let out = run_var_files_build(root, &ext, &runtime);
        assert!(
            out.contains("WARNING: extension 'app' var_files source not found: var/lib/missing"),
            "{out}"
        );
        assert!(root.join("var/etc/c.txt").exists());
        assert!(!root.join("var/etc/conf").exists());

        std::fs::remove_file(root.join("src/seed/conf/c.txt")).unwrap();
        run_var_files_build(root, &ext, &runtime);
        assert!(!root.join("var/etc/c.txt").exists());
        assert!(root.join("var/etc/d.txt").exists());
    }

    /// A pattern with a glob the copy does not support says so, and does not
    /// claim a missing source.
    #[cfg(unix)]
    #[test]
    fn var_files_unsupported_glob_says_globs_are_not_supported() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("sysroots/app/var/lib")).unwrap();
        std::fs::write(root.join("sysroots/app/var/lib/a.conf"), "a").unwrap();

        let out = run_var_files_build(root, &[("app", "var/lib/*.conf")], &[]);
        assert!(
            out.contains(
                "WARNING: extension 'app' var_files pattern is not a directory or file in the sysroot (globs other than a trailing /** or /* are not supported): var/lib/*.conf"
            ),
            "{out}"
        );
        assert!(!out.contains("source not found"), "{out}");
    }

    /// A runtime source that ends in `/.` with `dest: /` copies its content
    /// into var staging itself. Its files are recorded and removed like any
    /// others, and var staging itself is never listed.
    #[cfg(unix)]
    #[test]
    fn var_files_copied_to_the_staging_root_are_recorded_and_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in [
            "src/seed/conf/c.txt",
            "src/seed/conf/sub/d.txt",
            "var/pkg.txt",
        ] {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, rel).unwrap();
        }
        let runtime = [("seed/conf/.", "/")];

        run_var_files_build(root, &[], &runtime);
        assert!(root.join("var/c.txt").exists());
        assert!(root.join("var/sub/d.txt").exists());
        let list = root.join("prefix/.stamps/runtime/dev/var-staging.files");
        let recorded = std::fs::read(&list).unwrap();
        let mut entries: Vec<&[u8]> = recorded.split(|b| *b == 0).collect();
        entries.sort();
        assert_eq!(
            entries,
            [&b""[..], b"c.txt", b"sub", b"sub/d.txt"],
            "only what the copy placed, never var staging itself"
        );

        std::fs::remove_file(root.join("src/seed/conf/c.txt")).unwrap();
        run_var_files_build(root, &[], &runtime);
        assert!(!root.join("var/c.txt").exists());
        assert!(root.join("var/sub/d.txt").exists());

        run_var_files_build(root, &[], &[]);
        assert!(!root.join("var/sub").exists());
        assert!(root.join("var/pkg.txt").exists());
    }

    /// A runtime source that is a symlink to a directory is copied as a link,
    /// so only the link is recorded. Removing it never goes through the link,
    /// even when an older list holds paths below it.
    #[cfg(unix)]
    #[test]
    fn var_files_never_remove_through_a_symlinked_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("x.txt"), "x").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("src/link")).unwrap();
        let runtime = [("link", "lib")];

        run_var_files_build(root, &[], &runtime);
        let staged = root.join("var/lib/link");
        assert!(staged.symlink_metadata().unwrap().file_type().is_symlink());
        let list = root.join("prefix/.stamps/runtime/dev/var-staging.files");
        assert_eq!(std::fs::read(&list).unwrap(), b"lib/link\0");

        // A list from an older build that followed the link.
        std::fs::write(&list, b"lib/link\0lib/link/x.txt\0").unwrap();
        run_var_files_build(root, &[], &[]);
        assert!(staged.symlink_metadata().is_err(), "the link is removed");
        assert!(outside.join("x.txt").exists(), "its target is not touched");
    }

    /// A dangling source link is not copied, so it is not recorded, and a
    /// file already at its destination stays when the entry is dropped.
    #[cfg(unix)]
    #[test]
    fn var_files_do_not_record_a_dangling_source_link() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in [
            "var/lib/dangling",
            "var/lib/app/gone",
            "sysroots/app/var/lib/app/a",
        ] {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, rel).unwrap();
        }
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("src/dangling")).unwrap();
        std::os::unix::fs::symlink("missing", root.join("sysroots/app/var/lib/app/gone")).unwrap();
        let ext = [("app", "var/lib/app/gone")];
        let runtime = [("dangling", "lib")];

        run_var_files_build(root, &ext, &runtime);
        let list = root.join("prefix/.stamps/runtime/dev/var-staging.files");
        assert_eq!(std::fs::read(&list).unwrap(), b"");

        run_var_files_build(root, &[], &[]);
        assert!(root.join("var/lib/dangling").exists());
        assert!(root.join("var/lib/app/gone").exists());
    }

    /// A source that the last build copied and that is now a dangling link
    /// is not copied again, so its old copy leaves var staging. Otherwise it
    /// would drop off the list and stay there for good.
    #[cfg(unix)]
    #[test]
    fn var_files_remove_the_copy_of_a_source_that_became_a_dangling_link() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in ["src/app.conf", "sysroots/app/var/lib/app/x.conf"] {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, rel).unwrap();
        }
        let ext = [("app", "var/lib/app/x.conf")];
        let runtime = [("app.conf", "lib")];

        run_var_files_build(root, &ext, &runtime);
        assert!(root.join("var/lib/app.conf").exists());
        assert!(root.join("var/lib/app/x.conf").exists());

        for rel in ["src/app.conf", "sysroots/app/var/lib/app/x.conf"] {
            std::fs::remove_file(root.join(rel)).unwrap();
            std::os::unix::fs::symlink("missing", root.join(rel)).unwrap();
        }
        let out = run_var_files_build(root, &ext, &runtime);
        assert!(out.contains("Removed /var/lib/app.conf"), "{out}");
        assert!(root.join("var/lib/app.conf").symlink_metadata().is_err());
        assert!(root.join("var/lib/app/x.conf").symlink_metadata().is_err());
    }

    /// `cp -a` copies a FIFO inside a source directory as a FIFO. It is
    /// recorded like a file and removed like one when it leaves the source.
    #[cfg(unix)]
    #[test]
    fn var_files_remove_a_special_file_that_left_the_source() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join("sysroots/app/var/lib/app");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(dir.join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let ext = [("app", "var/lib/app/**")];

        run_var_files_build(root, &ext, &[]);
        let staged = root.join("var/lib/app/pipe");
        assert!(staged.symlink_metadata().is_ok());

        std::fs::remove_file(dir.join("pipe")).unwrap();
        let out = run_var_files_build(root, &ext, &[]);
        assert!(out.contains("Removed /var/lib/app/pipe"), "{out}");
        assert!(staged.symlink_metadata().is_err());
        assert!(root.join("var/lib/app/a.txt").exists());
    }

    #[test]
    fn build_script_prunes_var_staging_first_and_records_after_the_copies() {
        let tmp = TempDir::new().unwrap();
        let yaml = format!(
            "{DEV_RUNTIME_HEAD}    extensions: [app]\n    var_files:\n      - source: seed/conf\n        dest: lib\nextensions:\n  app:\n    version: '1.0.0'\n    var_files: ['var/lib/app/**']\n"
        );
        let script = dev_build_script(&tmp, &yaml);
        let at = |needle: &str| {
            script
                .find(needle)
                .unwrap_or_else(|| panic!("missing {needle}"))
        };
        let prune = at("var_files_provides \"$relpath\" && continue");
        assert!(at("VAR_DIR=$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging") < prune);
        assert!(prune < at("mkdir -p \"$VAR_DIR/lib/avocado/images\""));
        let record = at("mv \"$var_files_list.tmp\" \"$var_files_list\"");
        assert!(at("Applying var files from extension 'app'") < record);
        assert!(at("Copied runtime var_files: seed/conf -> lib") < record);
        assert!(record < at("$VAR_DIR/lib/avocado/active"));
    }

    #[test]
    fn fit_assembly_script_is_gated_and_handles_signing_both_ways() {
        let s = super::generate_fit_assembly_script();
        assert!(
            s.contains("if [ -f \"$FIT_ITS\" ]"),
            "must be a no-op without a FIT template"
        );
        assert!(
            s.contains("AVOCADO_INITRAMFS_IMAGE"),
            "project initramfs must replace the template's"
        );
        assert!(
            s.contains("avocado,roothash"),
            "rootfs root hash must be embedded in the FIT"
        );
        assert!(s.contains("-k $AVOCADO_FIT_KEY_DIR -r"), "signing path");
        assert!(
            s.contains("rekey-imx-boot.sh") && s.contains("AVOCADO_FIT_KEY_IN_BOOTLOADER"),
            "bootloader re-key runs only when asked, and fails closed without the feed tooling"
        );
        assert!(
            s.contains("signature-[0-9]+"),
            "unsigned path must strip signature nodes"
        );
    }

    /// Runs the FIT assembly script against a two-configuration template with
    /// a stub `mkimage` that copies the .its to the output, so the result can
    /// be read back. Returns (exit code, stderr, assembled .its or ""). On
    /// macOS, `sed` is GNU: see [`crate::utils::gnu_test_tools`].
    #[cfg(unix)]
    fn run_fit_script(env: &[(&str, &str)]) -> (i32, String, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let out = dir.path().join("out");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            out.join("fit-image.its"),
            "/dts-v1/;\n/ {\n\timages {\n\t\tramdisk-1 { data = /incbin/(\"/build/initramfs-image.cpio\"); };\n\t};\n\tconfigurations {\n\t\tdefault = \"conf-1\";\n\t\tconf-1 {\n\t\t\tkernel = \"kernel-1\";\n\t\t};\n\t\tconf-2 {\n\t\t\tkernel = \"kernel-1\";\n\t\t};\n\t};\n};\n",
        )
        .unwrap();
        std::fs::write(out.join("linux.bin"), "k").unwrap();
        let mkimage = bin.join("mkimage");
        std::fs::write(
            &mkimage,
            "#!/bin/sh\n[ \"$1\" = -f ] || exit 0\nits=$2; for a; do last=$a; done; cp \"$its\" \"$last\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mkimage, std::fs::Permissions::from_mode(0o755)).unwrap();
        crate::utils::gnu_test_tools::link_into(&bin);
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c")
            .arg(super::generate_fit_assembly_script())
            .env_clear()
            .env("PATH", path)
            .env("OUTPUT_DIR", &out)
            .env("AVOCADO_INITRAMFS_IMAGE", "/project/initramfs.cpio");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let o = cmd.output().unwrap();
        let fit = std::fs::read_to_string(out.join("fitImage")).unwrap_or_default();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).into_owned(),
            fit,
        )
    }

    #[cfg(unix)]
    #[test]
    fn fit_carries_kernel_cmdline_extra_in_every_configuration() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let (rc, err, fit) = run_fit_script(&[
            ("AVOCADO_FIT_UNSIGNED", "1"),
            (
                "AVOCADO_KERNEL_CMDLINE_EXTRA",
                "avocado.board_tests=1 quiet",
            ),
        ]);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            fit.matches("avocado,cmdline-extra = \"avocado.board_tests=1 quiet\";")
                .count(),
            2,
            "{fit}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fit_without_cmdline_extra_carries_no_property() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let (rc, err, fit) = run_fit_script(&[("AVOCADO_FIT_UNSIGNED", "1")]);
        assert_eq!(rc, 0, "{err}");
        assert!(!fit.contains("avocado,cmdline-extra"), "{fit}");
    }

    #[cfg(unix)]
    #[test]
    fn fit_refuses_cmdline_extra_it_cannot_carry() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        for bad in ["a\"b", "a'b", "a\\b", "a#b", "a&b", "a\nb"] {
            let (rc, err, _) = run_fit_script(&[
                ("AVOCADO_FIT_UNSIGNED", "1"),
                ("AVOCADO_KERNEL_CMDLINE_EXTRA", bad),
            ]);
            assert_ne!(rc, 0, "accepted {bad:?}");
            assert!(err.contains("cannot carry"), "{bad:?}: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn cmdline_extra_without_a_fit_key_fails_instead_of_dropping_it() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let (rc, err, fit) =
            run_fit_script(&[("AVOCADO_KERNEL_CMDLINE_EXTRA", "avocado.board_tests=1")]);
        assert_eq!(rc, 1, "{err}");
        assert!(err.contains("kernel.cmdline_extra is set"), "{err}");
        assert!(fit.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn cmdline_extra_without_an_initramfs_fails_instead_of_dropping_it() {
        if crate::utils::gnu_test_tools::missing() {
            return;
        }
        let (rc, err, fit) = run_fit_script(&[
            ("AVOCADO_FIT_UNSIGNED", "1"),
            ("AVOCADO_INITRAMFS_IMAGE", ""),
            ("AVOCADO_KERNEL_CMDLINE_EXTRA", "avocado.board_tests=1"),
        ]);
        assert_eq!(rc, 1, "{err}");
        assert!(err.contains("built no initramfs"), "{err}");
        assert!(fit.is_empty());
        // Without the extra arguments, no initramfs still leaves the feed FIT alone.
        let (rc, err, _) = run_fit_script(&[
            ("AVOCADO_FIT_UNSIGNED", "1"),
            ("AVOCADO_INITRAMFS_IMAGE", ""),
        ]);
        assert_eq!(rc, 0, "{err}");
    }

    /// A FIT machine with rootfs verity on and no project initramfs must fail:
    /// the FIT would not be rebuilt and the root hash would never reach the
    /// kernel. Without verity the feed's FIT is left alone, as before.
    #[cfg(unix)]
    #[test]
    fn verity_without_an_initramfs_fails_instead_of_booting_unverified() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("fit-image.its"), "/dts-v1/;\n").unwrap();
        std::fs::write(dir.path().join("linux.bin"), "k").unwrap();
        let run = |roothash: &str| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(super::generate_fit_assembly_script())
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("OUTPUT_DIR", dir.path())
                .env("AVOCADO_FIT_UNSIGNED", "1")
                .env("AVOCADO_ROOTFS_ROOTHASH", roothash)
                .output()
                .unwrap()
        };
        let o = run("abc123");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(err.contains("built no initramfs"), "{err}");
        assert!(!dir.path().join("fitImage").exists());
        let o = run("");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn create_test_config_file(temp_dir: &TempDir, content: &str) -> String {
        let config_path = temp_dir.path().join("avocado.yaml");
        fs::write(&config_path, content).unwrap();
        config_path.to_string_lossy().to_string()
    }

    const REPO_URL: &str = "https://example.invalid/feed";

    #[test]
    fn regression_named_rootfs_hook_invalidates_image_stamp() {
        use crate::utils::stamps::{own_stamp_is_current, StampRequirement};

        let tmp = TempDir::new().unwrap();
        let yaml = r#"
default_target: qemux86-64
rootfs:
  default:
    post_install: hook.sh
runtimes:
  prod: {}
"#;
        let path = create_test_config_file(&tmp, yaml);
        let target = "qemux86-64";
        let composed = Config::load_composed(&path, Some(target)).unwrap();
        let command = RuntimeBuildCommand::new("prod".into(), path, false, None, None, None);
        let script = tmp.path().join("hook.sh");
        fs::write(&script, "echo original\n").unwrap();
        let image_inputs = || {
            command
                .sysroot_image_inputs(&composed, "rootfs", target, "sha256:install")
                .unwrap()
                .unwrap()
        };
        let inputs = image_inputs();
        let req = StampRequirement::rootfs_image("prod");
        let stamp = Stamp::rootfs_image("prod", target, inputs.clone(), StampOutputs::default());
        let batch = format!(
            "{}:::{}\n",
            req.relative_path(),
            serde_json::to_string(&stamp).unwrap()
        );
        assert!(own_stamp_is_current(&batch, &req, &inputs));

        fs::write(&script, "echo edited\n").unwrap();
        assert!(
            !own_stamp_is_current(&batch, &req, &image_inputs()),
            "editing a named rootfs hook must invalidate the image with an unchanged install digest"
        );
    }

    #[test]
    fn regression_flat_rootfs_hook_hash_is_unchanged() {
        use crate::utils::overlay_preprocess::path_content_digest;
        use crate::utils::stamps::compute_config_hash;

        let tmp = TempDir::new().unwrap();
        let yaml = r#"
default_target: qemux86-64
rootfs:
  filesystem: erofs
  post_install: hook.sh
runtimes:
  prod: {}
"#;
        let path = create_test_config_file(&tmp, yaml);
        fs::write(tmp.path().join("hook.sh"), "echo original\n").unwrap();
        let target = "qemux86-64";
        let composed = Config::load_composed(&path, Some(target)).unwrap();
        let command = RuntimeBuildCommand::new("prod".into(), path, false, None, None, None);
        let section = composed
            .config
            .resolve_image_section(&composed.merged_value, "rootfs", target)
            .unwrap();
        let direct_hook = section["post_install"].as_str().unwrap();
        // The established layout: the direct hook and the whole section.
        let mut hook = serde_yaml::Mapping::new();
        hook.insert("path".into(), direct_hook.into());
        hook.insert(
            "content_sha256".into(),
            path_content_digest(tmp.path(), direct_hook)
                .unwrap()
                .unwrap()
                .into(),
        );
        let mut expected_data = serde_yaml::Mapping::new();
        expected_data.insert(
            "rootfs.install.content_hash".into(),
            "sha256:install".into(),
        );
        expected_data.insert("rootfs.image_section".into(), section);
        expected_data.insert("rootfs.post_install".into(), hook.into());
        expected_data.insert(
            "rootfs.format_revision".into(),
            crate::commands::rootfs::image::ROOTFS_IMAGE_FORMAT_REVISION.into(),
        );
        expected_data.insert("runtime".into(), "prod".into());
        assert_eq!(
            command
                .sysroot_image_inputs(&composed, "rootfs", target, "sha256:install")
                .unwrap()
                .unwrap()
                .config_hash,
            compute_config_hash(&expected_data.into()).unwrap(),
            "flat rootfs hooks must keep their existing hash bytes"
        );
    }

    #[test]
    fn regression_named_rootfs_permissions_invalidate_image_stamp() {
        use crate::utils::stamps::{own_stamp_is_current, StampRequirement};

        let tmp = TempDir::new().unwrap();
        let yaml = r#"
default_target: qemux86-64
rootfs:
  default: {}
  production:
    permissions:
      users:
        app: {uid: 1000}
runtimes:
  prod:
    rootfs: production
"#;
        let path = create_test_config_file(&tmp, yaml);
        let target = "qemux86-64";
        let composed = Config::load_composed(&path, Some(target)).unwrap();
        let command =
            RuntimeBuildCommand::new("prod".into(), path.clone(), false, None, None, None);
        let inputs = command
            .sysroot_image_inputs(&composed, "rootfs", target, "sha256:install")
            .unwrap()
            .unwrap();
        let req = StampRequirement::rootfs_image("prod");
        let stamp = Stamp::rootfs_image("prod", target, inputs.clone(), StampOutputs::default());
        let batch = format!(
            "{}:::{}\n",
            req.relative_path(),
            serde_json::to_string(&stamp).unwrap()
        );
        assert!(own_stamp_is_current(&batch, &req, &inputs));

        fs::write(&path, yaml.replace("uid: 1000", "uid: 1001")).unwrap();
        let edited = Config::load_composed(&path, Some(target)).unwrap();
        let edited_inputs = command
            .sysroot_image_inputs(&edited, "rootfs", target, "sha256:install")
            .unwrap()
            .unwrap();
        assert!(
            !own_stamp_is_current(&batch, &req, &edited_inputs),
            "editing runtime-referenced rootfs permissions must invalidate its image stamp"
        );

        for config in [&composed, &edited] {
            let selected = config
                .config
                .resolve_rootfs(&config.merged_value, target, Some("prod"))
                .unwrap()
                .unwrap()
                .node;
            assert!(selected.get("permissions").is_some(), "{selected:?}");
            let plain_inputs = crate::utils::stamps::compute_sysroot_image_input_hash(
                "rootfs",
                &selected,
                "sha256:install",
                &config.merged_value,
                Some("prod"),
                tmp.path(),
            )
            .unwrap();
            assert_eq!(
                command
                    .sysroot_image_inputs(config, "rootfs", target, "sha256:install")
                    .unwrap()
                    .unwrap()
                    .config_hash,
                plain_inputs.config_hash,
                "the image stamp hashes the runtime's selected entry"
            );
        }
    }

    /// `create_build_script` for runtime `dev` on qemux86-64, from `yaml`
    /// written into `tmp`.
    fn dev_build_script(tmp: &TempDir, yaml: &str) -> String {
        let path = create_test_config_file(tmp, yaml);
        let parsed: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "dev".to_string(),
            path,
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        cmd.create_build_script(
            &config,
            &parsed,
            "qemux86-64",
            &[],
            SysrootImageReuse::default(),
        )
        .unwrap()
    }

    const DEV_RUNTIME_HEAD: &str = "sdk:\n  image: test-image\nconnect:\n  org: test\nruntimes:\n  dev:\n    target: qemux86-64\n";

    /// A lone entry not named `default` stays selected beside a
    /// `target-<name>:` block, for permissions and filesystem too.
    #[test]
    fn regression_lone_rootfs_entry_beside_target_block_keeps_permissions_and_filesystem() {
        let tmp = TempDir::new().unwrap();
        let yaml = format!(
            "{DEV_RUNTIME_HEAD}rootfs:\n  custom:\n    filesystem: erofs-zst\n    permissions:\n      users:\n        appuser: {{uid: 1000}}\n  target-qemux86-64:\n    packages: {{extra: '*'}}\n"
        );
        let config = Config::load_from_str(&yaml).unwrap();
        assert_eq!(
            config.rootfs_default().unwrap().filesystem.as_deref(),
            Some("erofs-zst")
        );
        let script = dev_build_script(&tmp, &yaml);
        assert!(script.contains("avocado-image-rootfs-$TARGET_ARCH.erofs-zst"));
        assert!(script.contains("appuser"));
    }

    /// A runtime's `rootfs: <name>` picks the hook along with the
    /// permissions, and the image stamp hashes that same hook.
    #[test]
    fn regression_runtime_rootfs_ref_selects_the_hook() {
        use crate::utils::stamps::{own_stamp_is_current, StampRequirement};

        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("hook.sh"), "echo original\n").unwrap();
        let yaml = format!(
            "default_target: qemux86-64\n{DEV_RUNTIME_HEAD}    rootfs: minimal\nrootfs:\n  default:\n    post_install: hook.sh\n  minimal:\n    permissions:\n      users:\n        appuser: {{uid: 1000}}\n"
        );
        let script = dev_build_script(&tmp, &yaml);
        assert!(!script.contains("post_install script: hook.sh"));
        assert!(script.contains("touch \"$ROOTFS_WORK/etc/machine-id\""));
        assert!(script.contains("appuser"));

        let path = tmp.path().join("avocado.yaml");
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        let command = RuntimeBuildCommand::new(
            "dev".into(),
            path.to_string_lossy().to_string(),
            false,
            None,
            None,
            None,
        );
        let image_inputs = || {
            command
                .sysroot_image_inputs(&composed, "rootfs", "qemux86-64", "sha256:install")
                .unwrap()
                .unwrap()
        };
        let inputs = image_inputs();
        let req = StampRequirement::rootfs_image("dev");
        let stamp =
            Stamp::rootfs_image("dev", "qemux86-64", inputs.clone(), StampOutputs::default());
        let batch = format!(
            "{}:::{}\n",
            req.relative_path(),
            serde_json::to_string(&stamp).unwrap()
        );
        fs::write(tmp.path().join("hook.sh"), "echo edited\n").unwrap();
        assert!(
            own_stamp_is_current(&batch, &req, &image_inputs()),
            "a hook the runtime's entry does not run must not invalidate its image"
        );

        let uses_default = yaml.replace("    rootfs: minimal\n", "    rootfs: default\n");
        let script = dev_build_script(&tmp, &uses_default);
        assert!(script.contains("post_install script: hook.sh"));
        assert!(!script.contains("appuser"));
    }

    /// A named entry's `image:` and its own target block's are read.
    #[test]
    fn regression_named_rootfs_entry_image_settings_are_read() {
        let tmp = TempDir::new().unwrap();
        let yaml = format!(
            "{DEV_RUNTIME_HEAD}rootfs:\n  default:\n    image: {{type: kab, args: '-z entry'}}\n    target-qemux86-64:\n      image: {{args: '-z board'}}\n  other: {{}}\n"
        );
        let script = dev_build_script(&tmp, &yaml);
        assert!(script.contains("-z board"));
        assert!(!script.contains("-z entry"));
    }

    /// For a flat `rootfs:` block the image stamp keeps main's bytes: the
    /// section `resolve_image_section` returns, hook read from it.
    #[test]
    fn flat_rootfs_image_hash_is_unchanged() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("hook.sh"), "echo original\n").unwrap();
        fs::write(tmp.path().join("board.sh"), "echo board\n").unwrap();
        let yaml = r#"
default_target: qemux86-64
permissions:
  ops:
    users:
      ops: {uid: 1001}
rootfs:
  dependencies: {base: '*'}
  filesystem: erofs-zst
  overlay: {dir: overlay, mode: opaque}
  post_install: hook.sh
  permissions: ops
  image: {type: kab, args: '-z base', verity: true}
  kernel-6.6: {post_install: kernel.sh}
  target-qemux86-64:
    image: {args: '-z board'}
    post_install: board.sh
runtimes:
  prod:
    rootfs: default
"#;
        let path = create_test_config_file(&tmp, yaml);
        let command =
            RuntimeBuildCommand::new("prod".into(), path.clone(), false, None, None, None);
        for target in ["qemux86-64", "qemuarm64"] {
            let composed = Config::load_composed(&path, Some(target)).unwrap();
            let main_section = composed
                .config
                .resolve_image_section(&composed.merged_value, "rootfs", target)
                .unwrap();
            let main = crate::utils::stamps::compute_sysroot_image_input_hash(
                "rootfs",
                &main_section,
                "sha256:install",
                &composed.merged_value,
                Some("prod"),
                tmp.path(),
            )
            .unwrap();
            assert_eq!(
                command
                    .sysroot_image_inputs(&composed, "rootfs", target, "sha256:install")
                    .unwrap()
                    .unwrap(),
                main,
                "{target}"
            );
            let view = command
                .build_hash_view(&composed.config, &composed.merged_value, target)
                .unwrap();
            let main_view = crate::utils::device_tree_overlay::with_boot_settings_for_target(
                &composed.config,
                &composed.merged_value,
                target,
            );
            let runtime = serde_yaml::Value::Mapping(Default::default());
            let hash = |view| {
                compute_runtime_build_input_hash(
                    &runtime,
                    "prod",
                    view,
                    tmp.path(),
                    &Default::default(),
                )
                .unwrap()
            };
            if target == "qemuarm64" {
                // No override applies: the runtime build hash keeps main's bytes too.
                assert_eq!(hash(&view), hash(&main_view));
            }
        }
    }

    /// Initramfs image stamps are untouched: still `resolve_image_section`'s
    /// node with the hook read from it.
    #[test]
    fn initramfs_image_hash_is_unchanged() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("hook.sh"), "echo original\n").unwrap();
        let yaml = r#"
default_target: qemux86-64
initramfs:
  filesystem: cpio.zst
  post_install: hook.sh
  image: {type: kab, args: '-z base'}
  target-qemux86-64:
    image: {args: '-z board'}
rootfs:
  default: {post_install: other.sh}
runtimes:
  prod: {}
"#;
        let path = create_test_config_file(&tmp, yaml);
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        let command = RuntimeBuildCommand::new("prod".into(), path, false, None, None, None);
        let section = composed
            .config
            .resolve_image_section(&composed.merged_value, "initramfs", "qemux86-64")
            .unwrap();
        let main = crate::utils::stamps::compute_sysroot_image_input_hash(
            "initramfs",
            &section,
            "sha256:install",
            &composed.merged_value,
            Some("prod"),
            tmp.path(),
        )
        .unwrap();
        assert_eq!(
            command
                .sysroot_image_inputs(&composed, "initramfs", "qemux86-64", "sha256:install")
                .unwrap()
                .unwrap(),
            main
        );
    }

    /// The runtime build hash reads the rootfs `filesystem`/`image`/
    /// `permissions` of the runtime's selected entry, so toggling a named
    /// entry's verity rebuilds the runtime.
    #[test]
    fn named_rootfs_image_settings_reach_the_runtime_build_hash() {
        let tmp = TempDir::new().unwrap();
        let yaml = "default_target: qemux86-64\nrootfs:\n  default: {}\n  verity:\n    image: {verity: false}\nruntimes:\n  prod:\n    rootfs: verity\n";
        let path = create_test_config_file(&tmp, yaml);
        let command =
            RuntimeBuildCommand::new("prod".into(), path.clone(), false, None, None, None);
        let hash = || {
            let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
            let view = command
                .build_hash_view(&composed.config, &composed.merged_value, "qemux86-64")
                .unwrap();
            compute_runtime_build_input_hash(
                &serde_yaml::Value::Mapping(Default::default()),
                "prod",
                &view,
                tmp.path(),
                &Default::default(),
            )
            .unwrap()
        };
        let before = hash();
        fs::write(&path, yaml.replace("verity: false", "verity: true")).unwrap();
        assert_ne!(before, hash());
    }

    /// A pinnable feed (`distro` release + channel) and no `src_dir`.
    const PINNED_CONFIG: &str = r#"
default_target: qemux86-64
distro:
  release: '2026'
  channel: edge
sdk:
  image: avocado-sdk:latest
rootfs:
  overlay:
    dir: rootfs-overlay
    preprocess: true
initramfs:
  packages:
    avocado-pkg-initramfs: '*'
runtimes:
  dev:
    target: qemux86-64
"#;

    /// Preprocessed overlay, so the digest folds in interpolated values too.
    /// `src_dir` is set and the overlay lives under it, so these tests fail if
    /// the build resolves the project root as the config's own parent.
    const OVERLAY_CONFIG: &str = r#"
default_target: qemux86-64
default_target_board: boardv1
src_dir: nested-src
sdk:
  image: avocado-sdk:latest
rootfs:
  overlay:
    dir: rootfs-overlay
    preprocess: true
initramfs:
  packages:
    avocado-pkg-initramfs: '*'
runtimes:
  dev:
    target: qemux86-64
"#;

    /// An overlay edit has to move these inputs; `build` previously accepted
    /// the stale stamp and shipped the previous content.
    #[test]
    fn test_sysroot_install_inputs_track_overlay_content() {
        let temp = TempDir::new().unwrap();
        let overlay = temp.path().join("nested-src/rootfs-overlay/etc");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(overlay.join("probe.conf"), "baseline\n").unwrap();
        let config_path = create_test_config_file(&temp, OVERLAY_CONFIG);

        let inputs_now = || {
            let composed = Config::load_composed(&config_path, Some("qemux86-64")).unwrap();
            RuntimeBuildCommand::new(
                "dev".to_string(),
                config_path.clone(),
                false,
                Some("qemux86-64".to_string()),
                None,
                None,
            )
            .sysroot_install_inputs(
                &composed.config,
                &composed.merged_value,
                "qemux86-64",
                None,
                None,
            )
            .unwrap()
        };
        let hash_of = |v: &[(StampComponent, StampInputs)], want: StampComponent| {
            v.iter()
                .find(|(c, _)| *c == want)
                .unwrap_or_else(|| panic!("no {want} entry"))
                .1
                .config_hash
                .clone()
        };

        let before = inputs_now();
        assert_eq!(before.len(), 2, "both sysroot install stamps are compared");

        fs::write(overlay.join("probe.conf"), "edited\n").unwrap();
        let after = inputs_now();

        assert_ne!(
            hash_of(&before, StampComponent::Rootfs),
            hash_of(&after, StampComponent::Rootfs),
            "an overlay content edit must invalidate the rootfs install stamp"
        );
        // Over-invalidating is its own failure: a stale verdict aborts.
        assert_eq!(
            hash_of(&before, StampComponent::Initramfs),
            hash_of(&after, StampComponent::Initramfs),
            "a rootfs overlay edit must not invalidate the initramfs stamp"
        );
    }

    /// An unchanged project must keep comparing equal — a stale verdict
    /// aborts the build, so a reconstruction mismatch breaks every build.
    #[test]
    fn test_sysroot_install_inputs_are_stable_across_calls() {
        let temp = TempDir::new().unwrap();
        let overlay = temp.path().join("nested-src/rootfs-overlay/etc");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(
            overlay.join("probe.conf"),
            "board={{ avocado.target.board }}\n",
        )
        .unwrap();
        let config_path = create_test_config_file(&temp, OVERLAY_CONFIG);

        let composed = Config::load_composed(&config_path, Some("qemux86-64")).unwrap();
        let cmd = || {
            RuntimeBuildCommand::new(
                "dev".to_string(),
                config_path.clone(),
                false,
                Some("qemux86-64".to_string()),
                None,
                None,
            )
        };
        let inputs_for = |c: RuntimeBuildCommand| {
            c.sysroot_install_inputs(
                &composed.config,
                &composed.merged_value,
                "qemux86-64",
                None,
                None,
            )
            .unwrap()
        };

        let a = inputs_for(cmd());
        let b = inputs_for(cmd());
        assert_eq!(a.len(), 2);
        for ((ca, ia), (cb, ib)) in a.iter().zip(b.iter()) {
            assert_eq!(ca, cb);
            assert_eq!(ia.config_hash, ib.config_hash, "{ca} hash is not stable");
            assert_eq!(ia.package_list_hash, ib.package_list_hash);
        }

        // Proof the field is threaded rather than dropped.
        let boarded = inputs_for(cmd().with_target_board(Some("boardv2".to_string())));
        assert_ne!(
            a[0].1.config_hash, boarded[0].1.config_hash,
            "a --target-board override must reach the overlay digest"
        );
    }

    /// An install records the snapshot-qualified releasever; a build that
    /// hashed the live `<release>/<channel>` instead would report stale on
    /// every build of a pinned project, unclearable by reinstalling.
    #[test]
    fn test_sysroot_install_inputs_apply_the_recorded_snapshot_pin() {
        use crate::utils::lockfile::RepoSnapshot;

        let temp = TempDir::new().unwrap();
        let overlay = temp.path().join("rootfs-overlay/etc");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(overlay.join("probe.conf"), "baseline\n").unwrap();
        let config_path = create_test_config_file(&temp, PINNED_CONFIG);
        let composed = Config::load_composed(&config_path, Some("qemux86-64")).unwrap();

        // From the config's own feed, so an AVOCADO_DISTRO_* override cannot
        // turn this into a PinStatus::Mismatch and make the test vacuous.
        let release = composed.config.get_distro_release().unwrap();
        let channel = composed.config.get_distro_channel().unwrap();
        let mut lock = LockFile::new();
        lock.set_repo_snapshot(
            "qemux86-64",
            RepoSnapshot {
                release: release.clone(),
                channel: channel.clone(),
                snapshot: "20260531T120000Z-qemux86-64".to_string(),
                repo_url: None,
                created: None,
                org: None,
            },
        );
        lock.save(temp.path()).unwrap();

        // Passing the live value is what makes the pin's precedence testable;
        // with None both orderings agree.
        let live = composed
            .config
            .get_sdk_repo_release()
            .expect("derived from distro release/channel");
        let got = RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path.clone(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        )
        .sysroot_install_inputs(
            &composed.config,
            &composed.merged_value,
            "qemux86-64",
            None,
            Some(&live),
        )
        .unwrap();

        let pinned = crate::utils::snapshot::effective_releasever(
            &release,
            &channel,
            "20260531T120000Z-qemux86-64",
        );
        assert_ne!(live, pinned, "the test is vacuous unless these differ");
        let packages = sysroot_packages(
            &composed.config,
            &SysrootType::Rootfs,
            "qemux86-64",
            Some(&composed.merged_value),
        )
        .unwrap()
        .expect("rootfs packages");
        let want = compute_sysroot_install_inputs(
            &SysrootStampContext {
                sysroot_type: &SysrootType::Rootfs,
                config: &composed.config,
                parsed: &composed.merged_value,
                src_dir: temp.path(),
                target: "qemux86-64",
                target_board: None,
                repo_url: None,
                repo_release: Some(&pinned),
                dnf_args: None,
                lock_file: &lock,
            },
            &packages,
        )
        .unwrap()
        .unwrap();

        let rootfs = got
            .iter()
            .find(|(c, _)| *c == StampComponent::Rootfs)
            .expect("no Rootfs entry");
        assert_eq!(
            rootfs.1.config_hash, want.config_hash,
            "the build must hash the pinned releasever the install recorded"
        );

        // A pin for a feed the config no longer names: the resolver warns and
        // leaves AVOCADO_RELEASEVER alone, so the install hashes the live
        // value and the build has to as well. Returning the stale pin here
        // would be a false stale on every build.
        lock.set_repo_snapshot(
            "qemux86-64",
            RepoSnapshot {
                release: "1999".to_string(),
                channel: "ancient".to_string(),
                snapshot: "20260531T120000Z-qemux86-64".to_string(),
                repo_url: None,
                created: None,
                org: None,
            },
        );
        lock.save(temp.path()).unwrap();
        let mismatched = RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path.clone(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        )
        .sysroot_install_inputs(
            &composed.config,
            &composed.merged_value,
            "qemux86-64",
            None,
            Some(&live),
        )
        .unwrap()
        .into_iter()
        .find(|(c, _)| *c == StampComponent::Rootfs)
        .expect("no Rootfs entry")
        .1;
        let want_live = compute_sysroot_install_inputs(
            &SysrootStampContext {
                sysroot_type: &SysrootType::Rootfs,
                config: &composed.config,
                parsed: &composed.merged_value,
                src_dir: temp.path(),
                target: "qemux86-64",
                target_board: None,
                repo_url: None,
                repo_release: Some(&live),
                dnf_args: None,
                lock_file: &lock,
            },
            &packages,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            mismatched.config_hash, want_live.config_hash,
            "a pin for another feed must fall back to the live releasever"
        );
    }

    /// Absolute assertions, not symmetry ones. A corruption applied to the
    /// shared helper moves both sides together and survives every round-trip
    /// check, so what the build-side hash must depend on is pinned here.
    #[test]
    fn test_sysroot_install_inputs_depend_on_repo_url_and_lock_pins() {
        let temp = TempDir::new().unwrap();
        let overlay = temp.path().join("nested-src/rootfs-overlay/etc");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(overlay.join("probe.conf"), "baseline\n").unwrap();
        let config_path = create_test_config_file(&temp, OVERLAY_CONFIG);
        let composed = Config::load_composed(&config_path, Some("qemux86-64")).unwrap();
        let src_dir = composed.config.project_root(&config_path);

        let rootfs_inputs = |repo_url: Option<&String>, repo_release: Option<&String>| {
            RuntimeBuildCommand::new(
                "dev".to_string(),
                config_path.clone(),
                false,
                Some("qemux86-64".to_string()),
                None,
                None,
            )
            .sysroot_install_inputs(
                &composed.config,
                &composed.merged_value,
                "qemux86-64",
                repo_url,
                repo_release,
            )
            .unwrap()
            .into_iter()
            .find(|(c, _)| *c == StampComponent::Rootfs)
            .expect("no Rootfs entry")
            .1
        };

        let base = rootfs_inputs(None, None);
        let url = REPO_URL.to_string();
        assert_ne!(
            base.config_hash,
            rootfs_inputs(Some(&url), None).config_hash,
            "the feed URL must reach the build-side config hash"
        );
        let release = "2026/edge".to_string();
        assert_ne!(
            base.config_hash,
            rootfs_inputs(None, Some(&release)).config_hash,
            "the releasever must reach the build-side config hash"
        );

        let mut lock = LockFile::load(&src_dir).unwrap();
        lock.update_sysroot_versions(
            "qemux86-64",
            &SysrootType::Rootfs,
            HashMap::from([("avocado-pkg-rootfs".to_string(), "2026.9-r0.0".to_string())]),
        );
        lock.save(&src_dir).unwrap();
        assert_ne!(
            base.package_list_hash,
            rootfs_inputs(None, None).package_list_hash,
            "a rootfs lock pin must reach the build-side package list hash"
        );

        // A lock the build cannot read must abort rather than degrade to an
        // existence check, which would let the stale sysroot it exists to
        // catch validate anyway.
        fs::write(src_dir.join("avocado.lock"), "<<<<<<< HEAD\n").unwrap();
        assert!(RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path.clone(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        )
        .sysroot_install_inputs(
            &composed.config,
            &composed.merged_value,
            "qemux86-64",
            None,
            None,
        )
        .is_err());
    }

    /// The end-to-end contract: a stamp written from the install side
    /// validates against what the build reconstructs, then goes stale on an
    /// overlay edit. Catches asymmetric wiring; a corruption applied to the
    /// shared helper moves both sides and is caught by the pin assertions
    /// below instead.
    #[test]
    fn test_install_written_stamps_validate_then_go_stale() {
        use crate::utils::stamps::StampRequirement;

        let temp = TempDir::new().unwrap();
        let overlay = temp.path().join("nested-src/rootfs-overlay/etc");
        fs::create_dir_all(&overlay).unwrap();
        fs::write(overlay.join("probe.conf"), "baseline\n").unwrap();
        let config_path = create_test_config_file(&temp, OVERLAY_CONFIG);
        let composed = Config::load_composed(&config_path, Some("qemux86-64")).unwrap();

        // Written the way an install writes them.
        let src_dir = composed.config.project_root(&config_path);
        let mut lock = LockFile::load(&src_dir).unwrap();
        lock.update_sysroot_versions(
            "qemux86-64",
            &SysrootType::Rootfs,
            HashMap::from([("avocado-pkg-rootfs".to_string(), "2026.9-r0.0".to_string())]),
        );
        lock.save(&src_dir).unwrap();
        let stamp_json = |sysroot_type: SysrootType| {
            let packages = sysroot_packages(
                &composed.config,
                &sysroot_type,
                "qemux86-64",
                Some(&composed.merged_value),
            )
            .unwrap()
            .expect("sysroot packages");
            let inputs = compute_sysroot_install_inputs(
                &SysrootStampContext {
                    sysroot_type: &sysroot_type,
                    config: &composed.config,
                    parsed: &composed.merged_value,
                    src_dir: &src_dir,
                    target: "qemux86-64",
                    target_board: None,
                    repo_url: Some(REPO_URL),
                    repo_release: None,
                    dnf_args: None,
                    lock_file: &lock,
                },
                &packages,
            )
            .unwrap()
            .unwrap();
            let stamp = match sysroot_type {
                SysrootType::Initramfs => {
                    Stamp::initramfs_install("qemux86-64", inputs, StampOutputs::default())
                }
                _ => Stamp::rootfs_install("qemux86-64", inputs, StampOutputs::default()),
            };
            serde_json::to_string(&stamp).unwrap()
        };
        let batch = format!(
            "rootfs/install.stamp:::{}\ninitramfs/install.stamp:::{}",
            stamp_json(SysrootType::Rootfs),
            stamp_json(SysrootType::Initramfs)
        );

        let required = vec![
            StampRequirement::rootfs_install(),
            StampRequirement::initramfs_install(),
        ];
        let validate = || {
            let inputs = RuntimeBuildCommand::new(
                "dev".to_string(),
                config_path.clone(),
                false,
                Some("qemux86-64".to_string()),
                None,
                None,
            )
            .sysroot_install_inputs(
                &composed.config,
                &composed.merged_value,
                "qemux86-64",
                Some(&REPO_URL.to_string()),
                None,
            )
            .unwrap();
            let current: Vec<CurrentInput<'_>> = inputs
                .iter()
                .map(|(component, i)| (*component, StampCommand::Install, i))
                .collect();
            validate_stamps_batch(&required, &batch, &current)
        };

        let before = validate();
        assert!(
            before.is_satisfied(),
            "an unchanged project must validate; stale={:?}",
            before.stale
        );

        fs::write(overlay.join("probe.conf"), "edited\n").unwrap();
        let after = validate();
        assert!(
            after.missing.is_empty(),
            "both stamps still exist; only staleness changed"
        );
        assert!(
            after
                .stale
                .iter()
                .any(|(r, _)| *r == StampRequirement::rootfs_install()),
            "an overlay edit must make the rootfs install stamp stale"
        );
        assert!(
            !after
                .stale
                .iter()
                .any(|(r, _)| *r == StampRequirement::initramfs_install()),
            "the initramfs stamp must not be collateral damage"
        );
    }

    #[test]
    fn test_collect_runtime_compile_entries_picks_compile_install_pairs() {
        let merged: serde_yaml::Value = serde_yaml::from_str(
            r#"
packages:
  avocado-runtime: '*'
  uboot:
    compile: uboot
    install: uboot-install.sh
  some-pkg:
    version: '1.2.3'
"#,
        )
        .unwrap();

        let entries = collect_runtime_compile_entries(&merged);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "uboot");
        assert_eq!(entries[0].compile_section, "uboot");
        assert_eq!(entries[0].install_script, "uboot-install.sh");
    }

    #[test]
    fn test_collect_runtime_compile_entries_ignores_partial_specs() {
        // A mapping with only `compile` (no `install`) is not a sdk-compile
        // entry — it falls through to DNF as a `*`-versioned package.
        let merged: serde_yaml::Value = serde_yaml::from_str(
            r#"
packages:
  bare-compile:
    compile: foo
  bare-install:
    install: foo.sh
"#,
        )
        .unwrap();
        assert!(collect_runtime_compile_entries(&merged).is_empty());
    }

    #[test]
    fn test_collect_runtime_compile_entries_no_packages() {
        let merged: serde_yaml::Value = serde_yaml::from_str("extensions: []\n").unwrap();
        assert!(collect_runtime_compile_entries(&merged).is_empty());
    }

    #[test]
    fn test_new() {
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            "avocado.yaml".to_string(),
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        assert_eq!(cmd.runtime_name, "test-runtime");
        assert_eq!(cmd.config_path, "avocado.yaml");
        assert!(!cmd.verbose);
        assert_eq!(cmd.target, Some("x86_64".to_string()));
    }

    /// A project that switches to Level 0 must not keep shipping the anchor
    /// (or upload the delegation) an earlier signed build left in var-staging.
    #[test]
    fn level0_build_removes_a_stale_anchor_and_tuf_staging() {
        let dir = TempDir::new().unwrap();
        let meta = dir.path().join("lib/avocado/metadata");
        let tuf = dir.path().join("lib/avocado/tuf-staging/delegations");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::create_dir_all(&tuf).unwrap();
        for f in ["root.json", "1.root.json", "keep.json"] {
            std::fs::write(meta.join(f), "{}").unwrap();
        }
        std::fs::write(tuf.join("runtime-old.json"), "{}").unwrap();

        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(level0_clear_baked_anchor_script())
            .env("VAR_DIR", dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!meta.join("root.json").exists());
        assert!(!meta.join("1.root.json").exists());
        assert!(!dir.path().join("lib/avocado/tuf-staging").exists());
        assert!(meta.join("keep.json").exists(), "only the anchor goes");
    }

    #[test]
    fn test_create_build_script() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      test-dep:
        ext: test-ext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Pass empty resolved_extensions since no extensions are defined with versions
        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions: Vec<ResolvedExtension> = vec![];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("RUNTIME_NAME=\"test-runtime\""));
        assert!(script.contains("TARGET_ARCH=\"x86_64\""));
        assert!(script.contains("VAR_DIR=$AVOCADO_PREFIX/runtimes/$RUNTIME_NAME/var-staging"));
        // Connect with no signing key is Level 0: clear any earlier anchor.
        assert!(script.contains(level0_clear_baked_anchor_script()));
        // The split: what an OTA needs is here, what only provisioning
        // consumes is not. Asserted in both directions, because getting it
        // backwards does not fail a build — it produces a `deploy` that reports
        // success and leaves the device on its old OS. That is how the first cut
        // of this shipped, and it was caught on hardware, not here.
        for present in [
            "$AVOCADO_SDK_PREFIX/usr/bin/avocado-build-$TARGET_ARCH",
            "\nstone bundle ",
            "os_bundle",
        ] {
            assert!(
                script.contains(present),
                "a build must emit the OTA tail, missing: {present}"
            );
        }
        for absent in ["mkfs.btrfs -r", "VAR_IMAGE="] {
            assert!(
                !script.contains(absent),
                "the var image is provisioning-only, found: {absent}"
            );
        }
        // Ordering the hook actually depends on: it stages inputs that `stone
        // bundle` then resolves, and it must run after the manifest exists.
        let hook = script
            .find("\"$AVOCADO_BUILD_HOOK\" \"$RUNTIME_NAME\"")
            .expect("the platform build hook must be invoked");
        assert!(
            hook < script.find("\nstone bundle ").unwrap(),
            "hook before bundle"
        );
        assert!(
            script.find("Created runtime manifest").unwrap() < hook,
            "manifest before hook"
        );
        // The OTA tail calls `sign_amf` and deliberately does not define it —
        // it inherits the helper from this script. When the tail lived in
        // `provision` that call resolved to nothing and provisioning died with
        // `sign_amf: command not found` after the bundle was already built.
        let def = script
            .find("sign_amf() {")
            .expect("sign_amf must be defined in the build script");
        let resign = script.rfind("sign_amf \"$AVOCADO_MANIFEST_PATH\"").unwrap();
        assert!(
            def < resign,
            "sign_amf must be defined before the OTA tail calls it"
        );
        // And the re-sign covers the patched manifest, so it must follow the patch.
        assert!(
            script.find("Patched manifest with os_bundle").unwrap() < resign,
            "the re-sign must follow the os_bundle patch it exists for"
        );
        // No overlays declared: the section stages nothing, but it still
        // clears the staging directory. Leaving it out entirely is what let a
        // previous build's overlays reach an image that declares none.
        assert!(script.contains("rm -rf \"$DTBO_STAGING\""));
        assert!(!script.contains("avocado-dtc-overlay"));
        assert!(script.contains("STONE_OVERLAY_FLAG=\"\""));
        // No var.encrypt: the plaintext path writes no marker.
        assert!(!script.contains("/etc/avocado/var-encrypt"));
        // A previous build's re-keyed bootloader is removed before stone can
        // pick it up, unconditionally and ahead of the FIT assembly that may
        // regenerate it. By directory: $OUTPUT_DIR is the runtime's dnf install
        // root, and a glob across it deleted the BSP's own bootloader -- files
        // the stone manifest in the same RPM goes on to name.
        let rm = script
            .find("rm -rf \"$OUTPUT_DIR/rekeyed\"")
            .expect("re-key outputs are cleaned up");
        assert!(rm < script.find("rekey-imx-boot.sh").unwrap());
        assert!(rm < script.find("stone bundle").unwrap());
        let mkdir = script.find("mkdir -p \"$OUTPUT_DIR/rekeyed\"").unwrap();
        assert!(
            rm < mkdir,
            "the directory is recreated after the removal, not before"
        );
        // And it exists before stone is handed it as an include path: the CLI
        // puts it in AVOCADO_STONE_INCLUDE_PATHS unconditionally, so a target
        // that never re-keys still passes `-i` for it.
        assert!(
            mkdir < script.find("STONE_INCLUDE_FLAGS").unwrap(),
            "the re-key directory must exist before it is used as an include path"
        );

        // Nothing in the script may delete from the top level of $OUTPUT_DIR.
        // It is a dnf install root: the CLI does not own what is in it and
        // cannot put back what it removes -- a reinstall is a no-op, because
        // dnf still considers the package installed.
        // ROOTFS_OUTPUT is in $OUTPUT_DIR too: a removal spelled through it
        // (the rootfs hash tree's, once) is the same hazard.
        for line in script.lines().filter(|l| l.trim_start().starts_with("rm ")) {
            if !line.contains("$OUTPUT_DIR") && !line.contains("ROOTFS_OUTPUT") {
                continue;
            }
            assert!(
                line.contains("$OUTPUT_DIR/rekeyed")
                    || line.contains("$OUTPUT_DIR/rootfs-verity")
                    || line.contains("$OUTPUT_DIR/fitImage")
                    || line.contains("$RUNTIME_EXT_DIR"),
                "removes a path the build does not own from the runtime install root: {line}"
            );
        }
    }

    #[test]
    fn test_create_build_script_var_encrypt_writes_initramfs_marker() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    var:
      encrypt: true
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("echo \"luks2\" > \"$INITRAMFS_WORK/etc/avocado/var-encrypt\""));
        // The marker lives in the runtime's initramfs work copy, never the shared sysroot.
        assert!(!script.contains("$INITRAMFS_SYSROOT/etc/avocado/var-encrypt"));
    }

    /// The staging copy into `lib/avocado/images/` is a hardlink — one inode,
    /// no second write — and an existing file under the content-addressed
    /// name is replaced rather than trusted, so a short file left by an
    /// interrupted build cannot survive into the next one.
    #[cfg(unix)]
    #[test]
    fn link_or_copy_hardlinks_and_replaces_a_stale_destination() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src.raw");
        let dst = dir.path().join("dst.raw");
        std::fs::write(&src, b"image bytes").unwrap();
        std::fs::write(&dst, b"short").unwrap(); // the interrupted-build case

        let script = format!(
            "import os, shutil, sys\n{LINK_OR_COPY_PY}\nlink_or_copy(sys.argv[1], sys.argv[2])\n"
        );
        let status = std::process::Command::new("python3")
            .arg("-c")
            .arg(&script)
            .arg(&src)
            .arg(&dst)
            .status()
            .expect("python3 on PATH");
        assert!(status.success());

        let (a, b) = (
            std::fs::metadata(&src).unwrap(),
            std::fs::metadata(&dst).unwrap(),
        );
        assert_eq!(a.ino(), b.ino(), "same inode: a link, not a copy");
        assert_eq!(
            std::fs::read(&dst).unwrap(),
            b"image bytes",
            "stale dst replaced"
        );

        // A symlink source — the kernel's `Image -> bzImage-<kver>` — must
        // produce a link to the target file, never a copy of the symlink: a
        // relative link relocated into images/ dangles, and the manifest
        // hashed the target's bytes.
        let link = dir.path().join("Image");
        std::os::unix::fs::symlink("src.raw", &link).unwrap();
        let dst2 = dir.path().join("kernel.raw");
        let status = std::process::Command::new("python3")
            .arg("-c")
            .arg(&script)
            .arg(&link)
            .arg(&dst2)
            .status()
            .unwrap();
        assert!(status.success());
        let m = std::fs::symlink_metadata(&dst2).unwrap();
        assert!(
            !m.file_type().is_symlink(),
            "linked the target, not the symlink"
        );
        assert_eq!(m.ino(), a.ino(), "same inode as the real file");
    }

    /// The build script stages images by link and clones its work trees, so
    /// no full image byte is copied that the filesystem could share instead.
    #[test]
    fn build_script_links_images_and_reflinks_copies() {
        let temp_dir = TempDir::new().unwrap();
        let content = r#"
connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
"#;
        let config_path = create_test_config_file(&temp_dir, content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[ResolvedExtension::new("test-ext", "1.0.0")],
                SysrootImageReuse::default(),
            )
            .unwrap();

        // Four image stagings: three in the manifest block, one for the
        // os_bundle. The os_bundle one is rendered in from `var_image`'s OTA
        // half, which is part of this script — the helper is spliced into both
        // python blocks, hence two definitions.
        assert_eq!(
            script.matches("link_or_copy(").count(),
            4 + 2,
            "3 + 1 calls, 2 defs"
        );
        assert!(
            !script.contains("shutil.copy2(img_file"),
            "no plain copy remains"
        );
        assert!(script.contains("cp -a --reflink=auto \"$ROOTFS_SYSROOT\""));
        assert!(script.contains("cp -a --reflink=auto \"$INITRAMFS_SYSROOT\""));
        assert!(script.contains("cp -f --reflink=auto \"$AVOCADO_PREFIX/output/extensions/"));
        // The hash collection reads the manifest instead of re-hashing.
        let hashes = cmd.create_hash_collection_script();
        assert!(hashes.contains("TARGETS_PY"));
        assert!(!hashes.contains("sha256sum \"$IMG_FILE\""));
    }

    /// The reuse decision reaches the script as the two gate variables, the
    /// full sections are still emitted behind them, and the result parses as
    /// bash in every combination.
    #[cfg(unix)]
    #[test]
    fn sysroot_image_reuse_gates_both_sections() {
        let temp_dir = TempDir::new().unwrap();
        let content = r#"
connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
"#;
        let build = |reuse: SysrootImageReuse| {
            let config_path = create_test_config_file(&temp_dir, content);
            let parsed: serde_yaml::Value = serde_yaml::from_str(content).unwrap();
            let cmd = RuntimeBuildCommand::new(
                "test-runtime".to_string(),
                config_path,
                false,
                Some("x86_64".to_string()),
                None,
                None,
            );
            let config = Config::load(&cmd.config_path).unwrap();
            cmd.create_build_script(&config, &parsed, "x86_64", &[], reuse)
                .unwrap()
        };
        for (r, i) in [(false, false), (true, false), (false, true), (true, true)] {
            let s = build(SysrootImageReuse {
                rootfs: r,
                initramfs: i,
            });
            assert!(s.contains(&format!("ROOTFS_IMAGE_REUSE=\"{}\"", r as u8)));
            assert!(s.contains(&format!("INITRAMFS_IMAGE_REUSE=\"{}\"", i as u8)));
            assert!(
                s.contains("mkfs.erofs") || s.contains("Building rootfs image"),
                "full section kept"
            );
            assert!(s.contains("cpio"), "full initramfs section kept");
            let path = temp_dir.path().join(format!("s-{r}-{i}.sh"));
            std::fs::write(&path, &s).unwrap();
            assert!(
                std::process::Command::new("bash")
                    .arg("-n")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success(),
                "bash -n ({r},{i})"
            );
        }
    }

    /// A runtime build reads and writes only its own image stamps. A shared
    /// stamp let a second runtime reuse its stale image after the first
    /// runtime rebuilt.
    #[test]
    fn runtime_build_reads_and_writes_its_own_image_stamps() {
        use crate::utils::stamps::StampInputs;
        for rt in ["alpha", "beta"] {
            let [rootfs_req, initramfs_req] = image_stamp_requirements(rt);
            assert_eq!(
                rootfs_req.relative_path(),
                format!("rootfs/{rt}/image.stamp")
            );
            assert_eq!(
                initramfs_req.relative_path(),
                format!("initramfs/{rt}/image.stamp")
            );
            for (section, req) in [("rootfs", &rootfs_req), ("initramfs", &initramfs_req)] {
                let stamp = image_stamp(section, rt, "qemux86-64", StampInputs::new("h".into()));
                assert_eq!(stamp.relative_path(), req.relative_path(), "{section} {rt}");
            }
        }
    }

    /// With rootfs verity on, the rootfs reuse gate also requires the hash tree
    /// and root hash; with it off, it does not.
    #[test]
    fn rootfs_reuse_gate_requires_the_verity_tree_when_verity_is_on() {
        let temp_dir = TempDir::new().unwrap();
        let gate_for = |content: &str| {
            let config_path = create_test_config_file(&temp_dir, content);
            let parsed: serde_yaml::Value = serde_yaml::from_str(content).unwrap();
            let cmd = RuntimeBuildCommand::new(
                "test-runtime".to_string(),
                config_path,
                false,
                Some("x86_64".to_string()),
                None,
                None,
            );
            let config = Config::load(&cmd.config_path).unwrap();
            let s = cmd
                .create_build_script(
                    &config,
                    &parsed,
                    "x86_64",
                    &[],
                    SysrootImageReuse {
                        rootfs: true,
                        initramfs: true,
                    },
                )
                .unwrap();
            s.lines()
                .find(|l| l.contains("if [ \"$ROOTFS_IMAGE_REUSE\" = \"1\" ]"))
                .unwrap()
                .to_string()
        };
        let base = "connect:\n  org: test\n\nruntimes:\n  test-runtime:\n    target: \"x86_64\"\n";
        let on = gate_for(&format!("{base}\nrootfs:\n  image:\n    verity: true\n"));
        for sc in crate::commands::rootfs::image::rootfs_verity_sidecars(true) {
            assert!(on.contains(&format!("[ -s \"{sc}\" ]")), "{on}");
        }
        let off = gate_for(base);
        assert!(!off.contains("rootfs-verity"), "{off}");

        // The image's own os-release is required either way: the bundle and
        // the manifest take the build id from it, never from the sysroot.
        let fs = rootfs_filesystem(None);
        let sidecar = crate::commands::rootfs::image::rootfs_os_release_sidecar(&format!(
            "$OUTPUT_DIR/avocado-image-rootfs-$TARGET_ARCH.{fs}"
        ));
        for gate in [&on, &off] {
            assert!(gate.contains(&format!("[ -s \"{sidecar}\" ]")), "{gate}");
        }
    }

    /// `encrypt:` under a `target-<x>:` override is honored like every other
    /// `var:` key; the package union reads the same merged source, so the
    /// marker never ships without cryptsetup-var behind it.
    #[test]
    fn test_create_build_script_var_encrypt_override_writes_marker() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    target-x86_64:
      var:
        encrypt: true
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();
        assert!(script.contains("echo \"luks2\" > \"$INITRAMFS_WORK/etc/avocado/var-encrypt\""));
        assert!(config
            .get_initramfs_packages(Some(&parsed), "x86_64")
            .contains_key("cryptsetup-var"));
    }

    /// `runtimes.<r>.target` does not choose the build target. A runtime opted
    /// into var.encrypt for jetson, built for qemu (default_target, no
    /// --target), would get neither marker nor packages — a security opt-in
    /// silently shipping plaintext. The build must refuse.
    #[test]
    fn test_create_build_script_var_encrypt_refuses_a_foreign_build_target() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
default_target: "x86_64"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  prod:
    target: "jetson-orin-nx"
    var:
      encrypt: true
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "prod".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let err = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[],
                SysrootImageReuse::default(),
            )
            .expect_err("building an encrypt-opted runtime for a foreign target must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("var.encrypt"), "{msg}");
        assert!(msg.contains("jetson-orin-nx"), "{msg}");

        // For its own target the same runtime builds and gets the marker.
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "jetson-orin-nx",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();
        assert!(script.contains("/etc/avocado/var-encrypt"));
    }

    /// A runtime scoped to several targets with `targets:` builds for each of
    /// them and gets the encrypt marker. Regression: scope used to fall back to
    /// `default_target`, so a project with several supported targets could only
    /// encrypt on its default one and was refused for every sibling — with a
    /// message claiming the sibling sysroot had no cryptsetup-var when it did.
    #[test]
    fn var_encrypt_spans_every_target_it_is_scoped_to() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
default_target: "jetson-agx-thor"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  dev:
    targets: [jetson-agx-thor, jetson-agx-orin]
    var:
      encrypt: true
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path,
            false,
            Some("jetson-agx-orin".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();

        for t in ["jetson-agx-thor", "jetson-agx-orin"] {
            let script = cmd
                .create_build_script(&config, &parsed, t, &[], SysrootImageReuse::default())
                .unwrap_or_else(|e| panic!("{t} is in scope and must build: {e:#}"));
            assert!(
                script.contains("/etc/avocado/var-encrypt"),
                "the encrypt marker must be written for {t}"
            );
        }

        // Outside the declared scope it is still refused, since no marker would
        // be written and /var would come up plaintext despite the opt-in.
        let err = cmd
            .create_build_script(
                &config,
                &parsed,
                "qemux86-64",
                &[],
                SysrootImageReuse::default(),
            )
            .expect_err("a target outside `targets:` must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("var.encrypt"), "{msg}");
        assert!(msg.contains("qemux86-64"), "{msg}");
        // The refusal must not blame an override that does not exist: this
        // config opts in with a plain base `var.encrypt`, and
        // var_encrypt_for_target resolves the base flag too, so both bail
        // conditions are true here and only ordering decides which fires.
        assert!(
            !msg.contains("target-qemux86-64:"),
            "a base-flag opt-in must not be reported as an override: {msg}"
        );
    }

    /// The override-blaming refusal is for the case where an out-of-scope
    /// `target-<x>:` override is the *sole* reason the build would be
    /// plaintext - no in-scope target sets the base flag. The generic refusal
    /// covers everything else and is asserted above.
    #[test]
    fn an_out_of_scope_override_is_named_as_the_cause() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
default_target: "jetson-agx-thor"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  dev:
    targets: [jetson-agx-thor]
    target-qemux86-64:
      var:
        encrypt: true
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path,
            false,
            Some("jetson-agx-thor".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();

        let err = cmd
            .create_build_script(
                &config,
                &parsed,
                "qemux86-64",
                &[],
                SysrootImageReuse::default(),
            )
            .expect_err("an out-of-scope override opt-in must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("target-qemux86-64:"),
            "the override is the sole cause and must be named: {msg}"
        );

        // The in-scope target never opted in, so it still builds plaintext.
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "jetson-agx-thor",
                &[],
                SysrootImageReuse::default(),
            )
            .expect("the in-scope target has no opt-in and must build");
        assert!(!script.contains("/etc/avocado/var-encrypt"));
    }

    /// A board that cannot deliver a declared kind must fail the build before
    /// the rootfs, the initramfs and the FIT are built, not after them.
    #[test]
    fn the_boot_setting_capability_check_runs_before_any_image_is_built() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
    boot_config:
      - "dtparam=i2c_arm=on"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[ResolvedExtension::new("test-ext", "1.0.0")],
                SysrootImageReuse::default(),
            )
            .unwrap();

        let check = script
            .find("python3 -I - check")
            .expect("the capability check is in the script");
        let copy = script
            .find("Copying required extension images")
            .expect("the copy step is in the script");
        assert!(
            check < copy,
            "the capability check must come before the first image work"
        );
        assert_eq!(
            script.matches("python3 -I - check").count(),
            1,
            "the check is emitted once, not again in the OTA tail"
        );
    }

    #[test]
    fn test_create_build_script_with_extensions() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions = vec![ResolvedExtension::new("test-ext", "1.0.0")];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("test-ext-1.0.0.raw"));
        assert!(script.contains("$AVOCADO_PREFIX/output/extensions"));
        assert!(script.contains("$RUNTIME_EXT_DIR/test-ext-1.0.0.raw"));
        assert!(!script.contains("$VAR_DIR/lib/avocado/extensions/"));
    }

    #[test]
    fn test_create_build_script_with_extension_types() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
      - confext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions = vec![ResolvedExtension::new("test-ext", "1.0.0")];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("$AVOCADO_PREFIX/output/extensions"));
        assert!(script.contains("$RUNTIME_EXT_DIR/test-ext-1.0.0.raw"));
        assert!(!script.contains("$VAR_DIR/lib/avocado/extensions/"));
    }

    #[test]
    fn test_create_build_script_uses_extension_defaults() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - confext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions = vec![ResolvedExtension::new("test-ext", "1.0.0")];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("$AVOCADO_PREFIX/output/extensions"));
        assert!(script.contains("$RUNTIME_EXT_DIR/test-ext-1.0.0.raw"));
        assert!(!script.contains("$VAR_DIR/lib/avocado/extensions/"));
    }

    #[test]
    fn test_kernel_config_parsed_from_runtime() {
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  test-runtime:
    target: "x86_64"
    kernel:
      package: kernel-image
      version: "*"
    packages:
      avocado-img-rootfs: "*"
"#;
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let runtime_val = parsed
            .get("runtimes")
            .and_then(|r| r.get("test-runtime"))
            .unwrap();

        let kernel_config =
            crate::utils::config::Config::get_kernel_config_from_runtime(runtime_val, None)
                .unwrap();
        assert!(kernel_config.is_some());
        let kc = kernel_config.unwrap();
        assert_eq!(kc.package.as_deref(), Some("kernel-image"));
        assert_eq!(kc.version.as_deref(), Some("*"));
        assert!(kc.compile.is_none());
    }

    #[test]
    fn test_kernel_config_compile_mode_from_runtime() {
        let config_content = r#"
sdk:
  image: "test-image"
  compile:
    kernel-build:
      compile: kernel-compile.sh

runtimes:
  test-runtime:
    target: "x86_64"
    kernel:
      compile: kernel-build
      install: kernel-install.sh
    packages:
      avocado-img-rootfs: "*"
"#;
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let runtime_val = parsed
            .get("runtimes")
            .and_then(|r| r.get("test-runtime"))
            .unwrap();

        let kernel_config =
            crate::utils::config::Config::get_kernel_config_from_runtime(runtime_val, None)
                .unwrap();
        assert!(kernel_config.is_some());
        let kc = kernel_config.unwrap();
        assert!(kc.package.is_none());
        assert_eq!(kc.compile.as_deref(), Some("kernel-build"));
        assert_eq!(kc.install.as_deref(), Some("kernel-install.sh"));
    }

    #[test]
    fn test_kernel_config_absent_from_runtime() {
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      avocado-img-rootfs: "*"
"#;
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let runtime_val = parsed
            .get("runtimes")
            .and_then(|r| r.get("test-runtime"))
            .unwrap();

        let kernel_config =
            crate::utils::config::Config::get_kernel_config_from_runtime(runtime_val, None)
                .unwrap();
        assert!(kernel_config.is_none());
    }

    #[test]
    fn test_create_build_script_generates_manifest() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

distro:
  version: "0.1.0"

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - test-ext

extensions:
  test-ext:
    version: "1.0.0"
    types:
      - sysext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions = vec![ResolvedExtension::new("test-ext", "1.0.0")];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        // Manifest should be generated dynamically via Python
        assert!(script.contains("manifest.json"));
        assert!(script.contains("manifest_version=2"));
        assert!(script.contains("AVOCADO_RUNTIME_NAME=\"test-runtime\""));
        assert!(script.contains("AVOCADO_EXT_PAIRS=\"test-ext:1.0.0:raw:plain\""));
        assert!(script.contains("AVOCADO_NS_UUID="));

        // rootfs / initramfs / kernel blocks: same content-addressing as
        // extensions, sourced from $AVOCADO_ROOTFS_IMAGE,
        // $AVOCADO_INITRAMFS_IMAGE, and $AVOCADO_KERNEL_IMAGE (the
        // last one is set by a shell-side glob of
        // $AVOCADO_PREFIX/kernel/*/Image).
        assert!(script.contains("AVOCADO_ROOTFS_IMAGE"));
        assert!(script.contains("AVOCADO_INITRAMFS_IMAGE"));
        assert!(script.contains("AVOCADO_KERNEL_IMAGE"));
        assert!(script.contains("\"$AVOCADO_PREFIX\"/kernel/*/Image"));
        assert!(script.contains("manifest[\"rootfs\"] = rootfs_entry"));
        assert!(script.contains("manifest[\"initramfs\"] = initramfs_entry"));
        assert!(script.contains("manifest[\"kernel\"] = kernel_entry"));
        // VERSION_ID is sourced from rootfs os-release; shared by all three.
        assert!(script.contains("VERSION_ID="));
        // ...but only as the fallback. A kab-wrapped OS component takes the
        // version from its own signed header (the `-v` in image.args), so the
        // manifest entry and the artifact can never disagree.
        assert!(script.contains("def kab_header_version(filepath):"));
        assert!(script.contains("version = kab_header_version(img_path) or version"));
        // Both the image id and the version come from `kabtool -l`, which is a
        // subprocess per call, so the header is parsed once per file.
        assert!(script.contains("_kab_header_cache = {}"));
        assert!(script.contains("fields = {}"));
        // image_type defaults to "raw" when the config has no `image:` block.
        assert!(script.contains("AVOCADO_ROOTFS_IMAGE_TYPE=\"raw\""));
        assert!(script.contains("AVOCADO_INITRAMFS_IMAGE_TYPE=\"raw\""));
        assert!(script.contains("AVOCADO_KERNEL_IMAGE_TYPE=\"raw\""));
        // No KAB wrap section emitted when image.type is absent.
        assert!(!script.contains("KAB wrap: rootfs"));
        // VERSION_ID export is unconditional — users may reference
        // $AVOCADO_OS_VERSION_ID in kab args even when no wrap is
        // configured, and downstream code can rely on it being set.
        assert!(script.contains("AVOCADO_OS_VERSION_ID=$(grep '^VERSION_ID='"));
        assert!(script.contains("export AVOCADO_OS_VERSION_ID"));

        // sign_amf helper is always emitted; whether it actually signs
        // is decided at runtime by AVOCADO_AMF_KOS. This test runtime
        // is not type=kos, so the env var won't be set and sign_amf
        // will be a no-op.
        assert!(script.contains("sign_amf() {"));
        assert!(script.contains("sign_amf \"$AVOCADO_MANIFEST_PATH\""));

        // The kos-only manifest fields (size, mini_hash, ...) are
        // gated on the same flag, read inside the python block.
        assert!(script.contains("kos_amf = os.environ.get(\"AVOCADO_AMF_KOS\") == \"1\""));
        assert!(script.contains("entry[\"size\"] = size"));
        assert!(script.contains("entry[\"mini_hash\"] = mini_hash("));
        // Protocol-tagged minihash helper is defined once near the top
        // of the python block and reused for every component.
        assert!(script.contains("MINI_HASH_PROTO = \"1\""));
        assert!(script.contains("MINI_HASH_BLOCK = 4096"));

        // Active symlink should be created
        assert!(script.contains("ln -sfn \"runtimes/"));
        assert!(script.contains("$VAR_DIR/lib/avocado/active"));

        // Spot hash cache should be generated
        assert!(script.contains("AVOCADO_SPOT_HASHES_PATH"));
        assert!(script.contains("spot_hashes.json"));
        assert!(script.contains("compute_spot_hash"));
    }

    /// When a top-level `rootfs:` (or initramfs / kernel) declares
    /// `image: { type: kab, args: '...' }`, the build script must emit
    /// the kabtool wrap snippet, re-export $AVOCADO_<name>_IMAGE, and
    /// pass the type to the manifest Python block. Other artifacts
    /// without the `image:` block stay as raw.
    #[test]
    fn test_create_build_script_wraps_rootfs_as_kab() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

distro:
  version: "0.1.0"

rootfs:
  image:
    type: kab
    args: '-b -t kos.layer.basefs -v 2024.1.0 --tag raspberrypi4'
  packages:
    avocado-pkg-rootfs: '*'

runtimes:
  test-runtime:
    target: "raspberrypi4"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("raspberrypi4".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "raspberrypi4",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();

        // Wrap section emitted only for rootfs.
        assert!(script.contains("KAB wrap: rootfs"));
        assert!(!script.contains("KAB wrap: initramfs"));
        assert!(!script.contains("KAB wrap: kernel"));

        // User-provided kabtool args interpolated verbatim.
        assert!(script.contains("kabtool -b -t kos.layer.basefs -v 2024.1.0 --tag raspberrypi4"));

        // Image-type env var reflects the config.
        assert!(script.contains("AVOCADO_ROOTFS_IMAGE_TYPE=\"kab\""));
        assert!(script.contains("AVOCADO_INITRAMFS_IMAGE_TYPE=\"raw\""));
        assert!(script.contains("AVOCADO_KERNEL_IMAGE_TYPE=\"raw\""));

        // Re-export of $AVOCADO_ROOTFS_IMAGE so the manifest block sees
        // the wrapped artifact.
        assert!(script.contains("export AVOCADO_ROOTFS_IMAGE=\"$KAB_OUTPUT\""));

        // $AVOCADO_OS_VERSION_ID is exported regardless of wrap config so
        // operators can reference it in their kab args without
        // worrying about ordering or visibility across image blocks.
        assert!(script.contains("export AVOCADO_OS_VERSION_ID"));
    }

    /// A kab's image_id must be the identifier kabtool stamped into the
    /// KAB header, not a uuid5 of the wrapped bytes — otherwise the
    /// manifest `image_id`, the `<image_id>.kab` filename, and the
    /// header's `Identifier` all disagree. Non-kab images must keep the
    /// content-addressed uuid5(namespace, sha256) derivation, and must
    /// never shell out to kabtool (it isn't present for non-kos builds).
    #[test]
    fn test_manifest_kab_image_id_comes_from_kab_header() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

distro:
  version: "0.1.0"

runtimes:
  test-runtime:
    target: "raspberrypi4"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("raspberrypi4".to_string()),
            None,
            None,
        );
        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "raspberrypi4",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();

        // Identifier is read back from the kab via kabtool, not recomputed.
        assert!(script.contains("[\"kabtool\", \"-l\", filepath]"));
        assert!(script.contains("kab_header(filepath).get(\"Identifier\", \"\")"));

        // Both id sources live behind one helper, keyed on image_type,
        // so extensions and rootfs/initramfs/kernel cannot diverge.
        assert!(script.contains("def image_id_for(filepath, sha256, image_type):"));
        assert!(script.contains(
            "if image_type != \"kab\":\n        return str(uuid.uuid5(namespace, sha256))"
        ));

        // Both id-assigning sites route through it: extensions, and the
        // shared rootfs/initramfs/kernel entry builder.
        assert!(script.contains("image_id = image_id_for(img_file, sha256, image_type)"));
        assert!(script.contains("image_id = image_id_for(img_path, sha256, image_type)"));
        // ...and none of them derives an id inline any more.
        assert!(!script.contains("image_id = str(uuid.uuid5(namespace, sha256))"));

        // A kab whose identifier can't be read fails the build rather than
        // silently falling back to a content-derived id.
        assert!(script.contains("could not read the KAB identifier from"));
    }

    #[test]
    fn test_create_build_script_manifest_no_extensions() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

distro:
  version: "2.0.0"

runtimes:
  empty-runtime:
    target: "x86_64"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "empty-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions: Vec<ResolvedExtension> = vec![];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        assert!(script.contains("AVOCADO_RUNTIME_NAME=\"empty-runtime\""));
        assert!(script.contains("AVOCADO_RUNTIME_VERSION=\"$RUNTIME_VERSION\""));
        assert!(script.contains("AVOCADO_EXT_PAIRS=\"\""));
        assert!(script.contains("ln -sfn \"runtimes/"));
    }

    #[test]
    fn test_create_build_script_manifest_has_uuid() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

runtimes:
  dev:
    target: "x86_64"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "dev".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &[],
                SysrootImageReuse::default(),
            )
            .unwrap();

        // The manifest section should set BUILD_ID with a UUID
        assert!(script.contains("BUILD_ID=\""));
        // The manifest section should set BUILT_AT with a timestamp
        assert!(script.contains("BUILT_AT=\""));
    }

    /// A semver pre-release version (`0.0.0-SNAPSHOT`, `1.2.3-rc.1`) must
    /// survive the round-trip through `resolved_extensions`.
    ///
    /// `collect_runtime_extensions` encodes each entry as `"{name}-{version}"`,
    /// and `create_build_script` decodes it again. Splitting at the *last*
    /// dash mis-parses any pre-release: `kos-layer-osconf-0.0.0-SNAPSHOT`
    /// decodes as name `kos-layer-osconf-0.0.0` + version `SNAPSHOT`, which
    /// fails the "starts with a digit" check, so the entry falls back to
    /// version `0.0.0` and the manifest step then looks for an image named
    /// `<name>-0.0.0-SNAPSHOT-0.0.0.raw` that nothing ever produced.
    #[test]
    fn test_create_build_script_handles_prerelease_ext_version() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

connect:
  org: test

distro:
  version: "0.1.0"

runtimes:
  test-runtime:
    target: "x86_64"
    extensions:
      - kos-layer-osconf

extensions:
  kos-layer-osconf:
    version: "0.0.0-SNAPSHOT"
    image:
      type: kab
    types:
      - confext
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);
        let parsed: serde_yaml::Value = serde_yaml::from_str(config_content).unwrap();
        let cmd = RuntimeBuildCommand::new(
            "test-runtime".to_string(),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        let config = Config::load(&cmd.config_path).unwrap();
        let resolved_extensions =
            vec![ResolvedExtension::new("kos-layer-osconf", "0.0.0-SNAPSHOT")];
        let script = cmd
            .create_build_script(
                &config,
                &parsed,
                "x86_64",
                &resolved_extensions,
                SysrootImageReuse::default(),
            )
            .unwrap();

        // The pair the manifest step consumes must carry the real name and the
        // full pre-release version, and the real image type from the config.
        assert!(
            script.contains("AVOCADO_EXT_PAIRS=\"kos-layer-osconf:0.0.0-SNAPSHOT:kab:plain\""),
            "AVOCADO_EXT_PAIRS was mis-encoded; script contained: {}",
            script
                .lines()
                .find(|l| l.contains("AVOCADO_EXT_PAIRS="))
                .unwrap_or("<no AVOCADO_EXT_PAIRS line>")
        );

        // ...and the copy step must stage the artifact under the same
        // basename the manifest step will look for.
        assert!(script.contains("kos-layer-osconf-0.0.0-SNAPSHOT.kab"));
        assert!(!script.contains("kos-layer-osconf-0.0.0-SNAPSHOT-0.0.0"));
    }
}
