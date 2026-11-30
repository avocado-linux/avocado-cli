use crate::utils::feeds::FeedStage;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::commands::rootfs::install::is_explicit_version;
use crate::utils::config::{ComposedConfig, Config};
use crate::utils::container::{RunConfig, SdkContainer, TuiContext};
use crate::utils::kernel_resolver::{
    off_kernel_dnf_excludes, resolve_and_pin_kernel_version, ResolveParams,
};
use crate::utils::kernel_version::substitute_kernel_version;
use crate::utils::lockfile::{build_package_spec_with_lock, LockFile, SysrootType};
use crate::utils::output::{
    print_debug, print_error, print_info, print_success, print_warning_above, OutputLevel,
};
use crate::utils::runs_on::RunsOnContext;
use crate::utils::stamps::{
    compute_runtime_install_input_hash, generate_write_stamp_script, Stamp, StampOutputs,
};
use crate::utils::target::resolve_target_required;
use crate::utils::tui::{TaskId, TuiGuard};

pub struct RuntimeInstallCommand {
    runtime: Option<String>,
    config_path: String,
    verbose: bool,
    target: Option<String>,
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

impl RuntimeInstallCommand {
    pub fn new(
        runtime: Option<String>,
        config_path: String,
        verbose: bool,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            runtime,
            config_path,
            verbose,
            target,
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

    pub async fn execute(&mut self) -> Result<()> {
        let name = self.runtime.as_deref().unwrap_or("all");
        let tui_guard = if self.tui_context.is_none() {
            Some(TuiGuard::new(
                TaskId::RuntimeInstall(name.to_string()),
                &format!("runtime install {}", name),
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
                Config::load_composed(&self.config_path, self.target.as_deref()).with_context(
                    || format!("Failed to load composed config from {}", self.config_path),
                )?,
            ),
        };
        let config = &composed.config;
        let parsed = &composed.merged_value;

        // Merge container args from config and CLI (similar to SDK commands)
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Apply the reproducible snapshot pin before reading repo_release.
        let target = resolve_target_required(self.target.as_deref(), config)?;
        crate::utils::snapshot::resolve_and_apply_for(config, &self.config_path, &target).await?;

        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        // Probe the feeds before minting any Connect token. This command
        // disables the `-ext` repository, so it is not probed.
        config
            .preflight_feeds_once(
                &target,
                &self.config_path,
                &[FeedStage::Runtime],
                false,
                self.runs_on.is_some(),
            )
            .await?;
        let feeds = config
            .materialize_feeds(&target, FeedStage::Runtime, &self.config_path)
            .await?;

        // Check if runtime section exists
        let runtime_section = match parsed.get("runtimes") {
            Some(runtime) => runtime,
            None => {
                if let Some(runtime) = &self.runtime {
                    print_error(
                        &format!("Runtime '{runtime}' not found in configuration."),
                        OutputLevel::Normal,
                    );
                    if let Some(ref guard) = tui_guard {
                        guard.mark_success();
                    }
                    return Ok(());
                } else {
                    print_info("No runtimes found in configuration.", OutputLevel::Normal);
                    if let Some(ref guard) = tui_guard {
                        guard.mark_success();
                    }
                    return Ok(());
                }
            }
        };

        // Determine which runtimes to install dependencies for
        let runtimes_to_install = if let Some(runtime_name) = &self.runtime {
            // Single runtime specified
            if !runtime_section
                .as_mapping()
                .unwrap()
                .contains_key(runtime_name)
            {
                print_error(
                    &format!("Runtime '{runtime_name}' not found in configuration."),
                    OutputLevel::Normal,
                );
                if let Some(ref guard) = tui_guard {
                    guard.mark_success();
                }
                return Ok(());
            }
            vec![runtime_name.clone()]
        } else {
            // No runtime specified - install for all runtimes
            match runtime_section.as_mapping() {
                Some(table) => table
                    .keys()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect(),
                None => vec![],
            }
        };

        if runtimes_to_install.is_empty() {
            print_info(
                "No runtimes to install dependencies for.",
                OutputLevel::Normal,
            );
            if let Some(ref guard) = tui_guard {
                guard.mark_success();
            }
            return Ok(());
        }

        // Get SDK configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .context("No SDK container image specified in configuration")?;

        // Initialize container helper
        let container_helper = SdkContainer::new().verbose(self.verbose);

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

        // Execute installation and ensure cleanup
        let result = self
            .execute_install_internal(
                parsed,
                config,
                &runtimes_to_install,
                &container_helper,
                container_image,
                repo_url.as_ref(),
                repo_release.as_ref(),
                feeds.as_ref(),
                &merged_container_args,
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

    /// Internal implementation of the install logic
    #[allow(clippy::too_many_arguments)]
    async fn execute_install_internal(
        &self,
        parsed: &serde_yaml::Value,
        config: &Config,
        runtimes_to_install: &[String],
        container_helper: &SdkContainer,
        container_image: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
        runs_on_context: Option<&RunsOnContext>,
    ) -> Result<()> {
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

        // Install dependencies for each runtime
        for runtime_name in runtimes_to_install {
            print_info(
                &format!("Installing dependencies for runtime '{runtime_name}'"),
                OutputLevel::Normal,
            );

            let success = self
                .install_single_runtime(
                    parsed,
                    config,
                    runtime_name,
                    container_helper,
                    container_image,
                    repo_url,
                    repo_release,
                    feeds,
                    merged_container_args,
                    &mut lock_file,
                    &src_dir,
                    runs_on_context,
                )
                .await?;

            if !success {
                return Err(anyhow::anyhow!(
                    "Failed to install dependencies for runtime '{runtime_name}'"
                ));
            }

            // Write runtime install stamp (unless --no-stamps)
            if !self.no_stamps {
                // Get merged runtime config for stamp input hash
                let target_arch = resolve_target_required(self.target.as_deref(), config)?;
                if let Some(merged_runtime) = config.get_merged_runtime_config(
                    runtime_name,
                    &target_arch,
                    &self.config_path,
                )? {
                    let inputs = compute_runtime_install_input_hash(&merged_runtime, runtime_name)?;
                    let outputs = StampOutputs::default();
                    let stamp = Stamp::runtime_install(runtime_name, &target_arch, inputs, outputs);
                    let stamp_script = generate_write_stamp_script(&stamp)?;

                    let run_config = RunConfig {
                        container_image: container_image.to_string(),
                        target: target_arch.clone(),
                        command: stamp_script,
                        verbose: self.verbose,
                        source_environment: true,
                        interactive: false,
                        repo_url: repo_url.cloned(),
                        feeds: feeds.cloned(),
                        repo_release: repo_release.cloned(),
                        container_args: merged_container_args.clone(),
                        dnf_args: self.dnf_args.clone(),
                        // runs_on handled by shared context
                        sdk_arch: self.sdk_arch.clone(),
                        tui_context: self.tui_context.clone(),
                        ..Default::default()
                    };

                    run_container_command(container_helper, run_config, runs_on_context).await?;

                    if self.verbose {
                        print_info(
                            &format!("Wrote install stamp for runtime '{runtime_name}'."),
                            OutputLevel::Normal,
                        );
                    }
                }
            }
        }

        print_success(
            &format!(
                "Successfully installed dependencies for {} runtime(s)",
                runtimes_to_install.len()
            ),
            OutputLevel::Normal,
        );

        Ok(())
    }

    /// Compare the config's current package list with the lock file's previously installed
    /// packages to detect removals for a runtime sysroot.
    fn detect_runtime_package_removals(
        &self,
        config: &Config,
        runtime: &str,
        target_arch: &str,
        lock_file: &mut LockFile,
    ) -> Result<bool> {
        let sysroot = SysrootType::Runtime(runtime.to_string());
        let locked_names = lock_file.get_locked_package_names(target_arch, &sysroot);

        if locked_names.is_empty() {
            return Ok(false);
        }

        let merged_runtime = config
            .get_merged_runtime_config(runtime, target_arch, &self.config_path)
            .ok()
            .flatten();

        let mut config_names: HashSet<String> = merged_runtime
            .as_ref()
            .and_then(|merged| merged.get("packages"))
            .and_then(|deps| deps.as_mapping())
            .map(|deps_map| {
                deps_map
                    .iter()
                    .filter(|(_, v)| !is_sdk_compile_entry(v))
                    .filter_map(|(k, _)| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Also include kernel package if specified
        if let Some(ref merged_val) = merged_runtime {
            if let Some(kernel_config) =
                Config::runtime_kernel_selection(runtime, merged_val, config.kernel.as_ref())?
                    .config
            {
                if let Some(ref kernel_package) = kernel_config.package {
                    config_names.insert(kernel_package.clone());
                }
            }
        }

        let removed: Vec<String> = locked_names.difference(&config_names).cloned().collect();

        if removed.is_empty() {
            return Ok(false);
        }

        print_info(
            &format!(
                "Packages removed from runtime '{}': {}. Cleaning installroot for fresh install.",
                runtime,
                removed.join(", ")
            ),
            OutputLevel::Normal,
        );

        lock_file.remove_packages_from_sysroot(target_arch, &sysroot, &removed);

        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_single_runtime(
        &self,
        config_toml: &serde_yaml::Value,
        config: &crate::utils::config::Config,
        runtime: &str,
        container_helper: &SdkContainer,
        container_image: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
        lock_file: &mut LockFile,
        src_dir: &Path,
        runs_on_context: Option<&RunsOnContext>,
    ) -> Result<bool> {
        // Get runtime configuration
        let runtime_config = config_toml["runtime"][runtime].clone();

        // Get target from runtime config
        let _config_target = runtime_config
            .get("target")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Resolve target architecture
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;

        let sysroot = SysrootType::Runtime(runtime.to_string());

        // Validate the kernel block first: the later lookups are conditional
        // (the removal check, the `packages:` branch), so a runtime that reaches
        // neither would otherwise never have its block checked.
        if let Some(merged) =
            config.get_merged_runtime_config(runtime, &target_arch, &self.config_path)?
        {
            Config::runtime_kernel_selection(runtime, &merged, config.kernel.as_ref())?;
        }

        // Detect package removals: if packages were removed from the config since the last
        // install, clean the installroot so DNF reinstalls from a clean state.
        let needs_clean_reinstall =
            self.detect_runtime_package_removals(config, runtime, &target_arch, lock_file)?;

        let installroot_path = format!("$AVOCADO_PREFIX/runtimes/{runtime}");

        // A failed clean must abort the reinstall. If the rm step fails and we
        // continue, the installroot check below sees the stale tree, skips the
        // reseed, and dnf installs against a dirty installroot, which is the exact
        // state needs_clean_reinstall exists to prevent (ENG-2352).
        let may_reinstall = clean_installroot_before_reinstall(needs_clean_reinstall, runtime, {
            let clean_command = runtime_installroot_clean_command(&installroot_path);
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.clone(),
                command: clean_command,
                verbose: self.verbose,
                source_environment: false,
                interactive: false,
                repo_url: repo_url.cloned(),
                feeds: feeds.cloned(),
                repo_release: repo_release.cloned(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                sdk_arch: self.sdk_arch.clone(),
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };
            || run_container_command(container_helper, run_config, runs_on_context)
        })
        .await?;
        if !may_reinstall {
            return Ok(false);
        }

        // Seed the runtime's rpm database from the rootfs unless it is already
        // there. The test is the database itself, not the directory above it:
        // SDK init recreates <runtime>/extensions to repair a dangling
        // $AVOCADO_EXT_SYSROOTS symlink after `avocado runtime clean`, which
        // makes the parent exist again while the database is gone. dnf would
        // then resolve against an empty database and pull the whole dependency
        // closure into the runtime tree.
        let check_command = rpmdb_seeded_check(&installroot_path);
        let setup_command = format!(
            "mkdir -p {installroot_path}/var/lib && cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm {installroot_path}/var/lib"
        );

        let run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.clone(),
            command: check_command,
            verbose: self.verbose,
            source_environment: false,
            interactive: false,
            repo_url: repo_url.cloned(),
            feeds: feeds.cloned(),
            repo_release: repo_release.cloned(),
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            tui_context: self.tui_context.clone(),
            ..Default::default()
        };
        let installroot_exists =
            run_container_command(container_helper, run_config, runs_on_context).await?;

        if !installroot_exists {
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.clone(),
                command: setup_command,
                verbose: self.verbose,
                source_environment: false,
                interactive: false,
                repo_url: repo_url.cloned(),
                feeds: feeds.cloned(),
                repo_release: repo_release.cloned(),
                container_args: merged_container_args.clone(),
                dnf_args: self.dnf_args.clone(),
                sdk_arch: self.sdk_arch.clone(),
                tui_context: self.tui_context.clone(),
                ..Default::default()
            };
            let success =
                run_container_command(container_helper, run_config, runs_on_context).await?;

            if success {
                print_success(
                    &format!("Created installroot for runtime '{runtime}'."),
                    OutputLevel::Normal,
                );
            } else {
                print_error(
                    &format!("Failed to create installroot for runtime '{runtime}'."),
                    OutputLevel::Normal,
                );
                return Ok(false);
            }
        }

        // Install dependencies if they exist (using merged config to include target-specific dependencies)
        let merged_runtime =
            config.get_merged_runtime_config(runtime, &target_arch, &self.config_path)?;
        if let Some(package) = merged_runtime
            .as_ref()
            .and_then(|merged| config.ignored_top_level_kernel_package(merged))
        {
            // `print_warning_above`: the plain `print_warning` prints nothing
            // under the install renderer or `--json`, which is where this runs.
            print_warning_above(&format!(
                "runtime '{runtime}' has no kernel: entry, so the top-level kernel.package \
                 '{package}' is not installed into it; the top-level version still pins \
                 kernel-versioned packages. Add 'kernel: <name>' to the runtime to install it."
            ));
        }
        let dependencies = merged_runtime
            .as_ref()
            .and_then(|merged| merged.get("packages"));

        if let Some(serde_yaml::Value::Mapping(deps_map)) = dependencies {
            // Resolve (or reuse a pinned) KERNEL_VERSION for this runtime
            // before building package specs. Runtimes with kernel.compile set
            // return None here and kernel-family names pass through unchanged.
            // Also compute dnf --exclude flags for off-kernel packages while
            // the resolver's params are in scope, so the install transaction
            // can't pick a wrong-kernel candidate via an unqualified Provides.
            let (resolved_kver, off_kernel_excludes) = {
                let mut resolve_params = ResolveParams {
                    container_helper,
                    container_image,
                    target: &target_arch,
                    sysroot: sysroot.clone(),
                    runtime_name: Some(runtime),
                    config,
                    lock_file,
                    repo_url: repo_url.map(|s| s.as_str()),
                    repo_release: repo_release.map(|s| s.as_str()),
                    feeds,
                    merged_container_args: merged_container_args.clone(),
                    dnf_args: self.dnf_args.clone(),
                    runs_on_context,
                    sdk_arch: self.sdk_arch.as_ref(),
                    verbose: self.verbose,
                    tui_context: self.tui_context.clone(),
                };
                let kver = resolve_and_pin_kernel_version(&mut resolve_params).await?;
                let excludes = match kver.as_deref() {
                    Some(k) => off_kernel_dnf_excludes(&resolve_params, k).await?,
                    None => Vec::new(),
                };
                (kver, excludes)
            };

            // Build list of packages to install
            // Note: Extensions are now listed in the separate `extensions` array,
            // so dependencies should only contain package references.
            let mut packages = Vec::new();
            let mut package_names = Vec::new();
            // (resolved package name, version the config asked for) for every
            // package on the install line.
            let mut pinned_candidates: Vec<(String, String)> = Vec::new();
            // The one way to put a package on the install line. The kernel is
            // appended separately from the dependency loop, and recording its
            // pin was simply forgotten there; going through here means a caller
            // cannot add a package without its version reaching the sync's
            // exclude set.
            let mut add_package =
                |spec: String, config_name: &str, resolved_name: &str, version: &str| {
                    packages.push(spec);
                    package_names.push(config_name.to_string());
                    pinned_candidates.push((resolved_name.to_string(), version.to_string()));
                };
            for (package_name_val, version_spec) in deps_map {
                // Convert package name from Value to String
                let package_name = match package_name_val.as_str() {
                    Some(name) => name,
                    None => continue, // Skip if package name is not a string
                };

                // Sdk-compile entries are not DNF packages — they're handled
                // by `runtime build` (mirroring the kernel.compile/install
                // hook). Skip them here so DNF doesn't try to resolve a feed
                // package by the same name.
                if is_sdk_compile_entry(version_spec) {
                    continue;
                }

                let config_version = if let Some(version) = version_spec.as_str() {
                    version.to_string()
                } else if let serde_yaml::Value::Mapping(spec_map) = version_spec {
                    spec_map
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("*")
                        .to_string()
                } else {
                    "*".to_string()
                };

                let resolved_name = match resolved_kver.as_deref() {
                    Some(kver) => substitute_kernel_version(package_name, kver),
                    None => package_name.to_string(),
                };
                let package_spec = build_package_spec_with_lock(
                    lock_file,
                    &target_arch,
                    &sysroot,
                    &resolved_name,
                    &config_version,
                );
                add_package(package_spec, package_name, &resolved_name, &config_version);
            }

            // Add kernel package if specified in the runtime kernel config
            if let Some(ref merged_val) = merged_runtime {
                let selection =
                    Config::runtime_kernel_selection(runtime, merged_val, config.kernel.as_ref())?;
                if let Some(warning) = &selection.warning {
                    print_warning_above(warning);
                }
                if let Some(kernel_config) = selection.config {
                    if let Some(ref kernel_package) = kernel_config.package {
                        let kernel_version = kernel_config.version.as_deref().unwrap_or("*");
                        let resolved_name = match resolved_kver.as_deref() {
                            Some(kver) => substitute_kernel_version(kernel_package, kver),
                            None => kernel_package.clone(),
                        };
                        let package_spec = build_package_spec_with_lock(
                            lock_file,
                            &target_arch,
                            &sysroot,
                            &resolved_name,
                            kernel_version,
                        );
                        print_info(
                            &format!(
                                "Adding kernel package '{kernel_package}' (version: {kernel_version}) for runtime '{runtime}'"
                            ),
                            OutputLevel::Normal,
                        );
                        add_package(package_spec, kernel_package, &resolved_name, kernel_version);
                    }
                }
            }

            if !packages.is_empty() {
                print_info(
                    &format!(
                        "Installing {} package(s) for runtime '{runtime}'",
                        packages.len()
                    ),
                    OutputLevel::Normal,
                );

                // dnf never prompts here: this applies the package set avocado.yaml and
                // avocado.lock already declare, so there is no decision left to make.
                // `sdk dnf` / `ext dnf` / `runtime dnf` are the interactive path.
                let yes = "-y";
                let dnf_args_str = if let Some(args) = &self.dnf_args {
                    format!(" {} ", args.join(" "))
                } else {
                    String::new()
                };
                let exclude_str = if off_kernel_excludes.is_empty() {
                    String::new()
                } else {
                    off_kernel_excludes.join(" ")
                };

                // Same reasoning as the SDK and rootfs sysroots: `avocado update`
                // clears this runtime's pins, and `dnf install` is additive, so an
                // already-installed *transitive* dependency stays where it is.
                // avocado-img-bootfiles arrives that way under avocado-runtime and
                // carries tegraflash-tools/, so a rebuilt flash helper never reached
                // the runtime and provisioning kept running the old one.
                let runtime_fresh_resolve = lock_file
                    .get_locked_package_names(&target_arch, &sysroot)
                    .is_empty();
                // The sync follows the feed for everything installed, which would
                // walk a package the config pins to an explicit version straight
                // to the repo's latest - one line after the install placed the
                // requested one, and the lock would then record the wrong version.
                let mut sync_excludes: Vec<String> = off_kernel_excludes.clone();
                sync_excludes.extend(pinned_sync_excludes(&pinned_candidates));
                let sync_exclude_str = sync_excludes.join(" ");
                let sync_snippet = runtime_dnf_sync_step(
                    runtime_fresh_resolve,
                    &installroot_path,
                    &dnf_args_str,
                    yes,
                    &sync_exclude_str,
                );

                let dnf_command = format!(
                    r#"\
RPM_ETCCONFIGDIR="$DNF_SDK_TARGET_PREFIX" \
$DNF_SDK_HOST \
    $DNF_NO_SCRIPTS \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot={installroot_path} \
    --disablerepo=${{AVOCADO_TARGET}}-target-ext \
    {} \
    {} \
    install \
    {} \
    {}
{sync_snippet}"#,
                    dnf_args_str,
                    exclude_str,
                    yes,
                    packages.join(" ")
                );

                if self.verbose {
                    print_debug(
                        &format!("Installing packages: {}", packages.join(", ")),
                        OutputLevel::Normal,
                    );
                }

                let run_config = RunConfig {
                    container_image: container_image.to_string(),
                    target: target_arch.clone(),
                    command: dnf_command,
                    verbose: self.verbose,
                    source_environment: false, // Don't source environment - matches rootfs install behavior
                    // dnf runs with -y, so nothing here can prompt: no PTY, ever.
                    interactive: false,
                    repo_url: repo_url.cloned(),
                    feeds: feeds.cloned(),
                    repo_release: repo_release.cloned(),
                    container_args: merged_container_args.clone(),
                    dnf_args: self.dnf_args.clone(),
                    disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
                    // runs_on handled by shared context
                    sdk_arch: self.sdk_arch.clone(),
                    tui_context: self.tui_context.clone(),
                    ..Default::default()
                };
                let success =
                    run_container_command(container_helper, run_config, runs_on_context).await?;

                if !success {
                    print_error(
                        &format!("Failed to install packages for runtime '{runtime}'"),
                        OutputLevel::Normal,
                    );
                    return Ok(false);
                }

                print_success(
                    &format!("Successfully installed packages for runtime '{runtime}'"),
                    OutputLevel::Normal,
                );

                // Query installed versions and update lock file
                if !package_names.is_empty() {
                    let mut runtime_env_vars = std::collections::HashMap::new();
                    runtime_env_vars.insert("AVOCADO_RUNTIME".to_string(), runtime.to_string());
                    let installed_versions = container_helper
                        .query_installed_packages(
                            &sysroot,
                            &package_names,
                            container_image,
                            &target_arch,
                            repo_url.cloned(),
                            repo_release.cloned(),
                            merged_container_args.clone(),
                            runs_on_context,
                            self.sdk_arch.as_ref(),
                            Some(runtime_env_vars.clone()),
                        )
                        .await?;
                    let unresolved = crate::utils::lockfile::unresolved_declared_names(
                        &package_names,
                        &installed_versions,
                    );

                    if !installed_versions.is_empty() {
                        lock_file.update_sysroot_versions(
                            &target_arch,
                            &sysroot,
                            installed_versions,
                        );
                        // Then which feed each package came from. Best effort:
                        // `rpm` gives the version and cannot give the origin, dnf
                        // gives the origin from the installroot's own history, and
                        // a lock records a bare version when it cannot be known.
                        let origins = container_helper
                            .query_installed_origins(
                                &sysroot,
                                container_image,
                                &target_arch,
                                repo_url.cloned(),
                                repo_release.cloned(),
                                merged_container_args.clone(),
                                runs_on_context,
                                self.sdk_arch.as_ref(),
                                Some(runtime_env_vars.clone()),
                            )
                            .await;
                        lock_file.set_sysroot_origins(&target_arch, &sysroot, &origins);
                        if self.verbose {
                            print_info(
                                &format!(
                                    "Updated lock file with runtime '{runtime}' package versions."
                                ),
                                OutputLevel::Normal,
                            );
                        }
                        // Save lock file immediately after runtime install
                        lock_file.save(src_dir)?;
                    }

                    // A name a provider satisfied has no `rpm -q` version, so it
                    // sits outside the gate above. The entry is replaced on
                    // every install, and kept when the query could not run.
                    let providers = container_helper
                        .query_installed_providers(
                            &sysroot,
                            &unresolved,
                            container_image,
                            &target_arch,
                            repo_url.cloned(),
                            repo_release.cloned(),
                            merged_container_args.clone(),
                            runs_on_context,
                            self.sdk_arch.as_ref(),
                            Some(runtime_env_vars),
                        )
                        .await;
                    lock_file.apply_providers_query(&target_arch, &sysroot, &unresolved, providers);
                    lock_file.save(src_dir)?;
                }
            } else {
                print_info(
                    &format!("No packages to install for runtime '{runtime}'"),
                    OutputLevel::Normal,
                );
            }
        } else {
            print_info(
                &format!("No dependencies configured for runtime '{runtime}'"),
                OutputLevel::Normal,
            );
        }

        Ok(true)
    }
}

/// True when a `runtime.packages.<name>` value is an sdk-compile entry —
/// a mapping with both `compile` and `install` (matches the extension
/// `packages.<dep>.{compile,install}` form). These are not DNF packages
/// and are handled by `runtime build`, not `runtime install`.
pub(crate) fn is_sdk_compile_entry(value: &serde_yaml::Value) -> bool {
    let serde_yaml::Value::Mapping(m) = value else {
        return false;
    };
    let has_compile = m
        .get(serde_yaml::Value::String("compile".to_string()))
        .and_then(|v| v.as_str())
        .is_some();
    let has_install = m
        .get(serde_yaml::Value::String("install".to_string()))
        .and_then(|v| v.as_str())
        .is_some();
    has_compile && has_install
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

/// Run the pre-reinstall installroot clean when needed, and report whether the
/// caller may proceed to the dnf reinstall.
///
/// When `needs_clean_reinstall` is false, `run_clean` is never called and the
/// caller proceeds. When a required clean fails (`run_clean` resolves to
/// `Ok(false)`), this prints an error and reports `Ok(false)` so the caller
/// aborts before dnf, which is the exact state `needs_clean_reinstall` exists to
/// prevent (ENG-2352). The clean runner is a parameter so this decision can be
/// tested without a container.
async fn clean_installroot_before_reinstall<F, Fut>(
    needs_clean_reinstall: bool,
    runtime: &str,
    run_clean: F,
) -> Result<bool>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    if !needs_clean_reinstall {
        return Ok(true);
    }
    let cleaned = run_clean().await?;
    if !cleaned {
        print_error(
            &format!("Failed to clean installroot for runtime '{runtime}' before reinstall."),
            OutputLevel::Normal,
        );
        return Ok(false);
    }
    Ok(true)
}

/// The shell that empties a runtime installroot before a clean reinstall.
///
/// It removes every entry of the installroot except `extensions/`. That
/// directory holds the extension sysroots (`runtimes/<rt>/extensions/<ext>`),
/// not runtime packages: dnf never installs into it, and each extension seeds
/// its rpm database from the rootfs or a dependency's sysroot, so a runtime
/// package change does not make it stale. `avocado install` runs the ext
/// installs before this, so removing the whole installroot deleted the trees
/// they had just written, and the next `build -r <rt>` failed the
/// package-database probe (ENG-2897 / B-22). A missing installroot is not an
/// error.
fn runtime_installroot_clean_command(installroot_path: &str) -> String {
    format!(
        r#"[ ! -d "{installroot_path}" ] || find "{installroot_path}" -mindepth 1 -maxdepth 1 ! -name extensions -exec rm -rf {{}} +"#
    )
}

/// The shell test for "is this runtime's rpm database already seeded".
///
/// Named rather than inlined so the test below asserts the string production
/// actually uses. The test must be the database itself, not the directory
/// above it: SDK init recreates `<runtime>/extensions` to repair a dangling
/// `$AVOCADO_EXT_SYSROOTS` symlink after `avocado runtime clean`, which makes
/// the parent exist again while the database is gone. dnf would then resolve
/// against an empty database and pull the whole dependency closure into the
/// runtime tree.
fn rpmdb_seeded_check(installroot_path: &str) -> String {
    format!("[ -d {installroot_path}/var/lib/rpm ]")
}

/// The `--exclude` flags that hold config-pinned packages out of the sync.
///
/// The sync follows the feed for everything installed, which would walk a
/// package the config pins to an explicit version straight to the repo's
/// latest - one line after the install placed the requested one, and the
/// query would then record the moved version in the lock. A wildcard is a
/// request to follow the feed and stays in.
///
/// Both the dependency loop and the separately-appended kernel package go
/// through here: applying the predicate only where the packages are gathered
/// in a loop is what let an explicit `kernel.version` slip through. Sorted and
/// deduped so the command is stable across runs.
fn pinned_sync_excludes(packages: &[(String, String)]) -> Vec<String> {
    let mut out: Vec<String> = packages
        .iter()
        .filter(|(_, version)| is_explicit_version(Some(version.as_str())))
        .map(|(resolved_name, _)| format!("--exclude={resolved_name}"))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The dnf pass that makes an existing runtime sysroot follow the feed after
/// `avocado update` (or on a first install, where it is a no-op). Empty when the
/// lock carries pins - then the lock, not the feed, says which versions belong.
///
/// Mirrors dnf_sync_step() in commands/rootfs/install.rs and sdk_dnf_sync_step()
/// in commands/sdk/install.rs, down to the excludes and repo config, so the sync
/// resolves against exactly what the install line saw.
fn runtime_dnf_sync_step(
    fresh_resolve: bool,
    installroot_path: &str,
    dnf_args_str: &str,
    yes: &str,
    exclude_str: &str,
) -> String {
    if !fresh_resolve {
        return String::new();
    }
    format!(
        r#"
# No version pins for this runtime (first install, or `avocado update` cleared
# them): bring already-installed packages in line with the feed too.
RPM_ETCCONFIGDIR="$DNF_SDK_TARGET_PREFIX" \
$DNF_SDK_HOST \
    $DNF_NO_SCRIPTS \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot={installroot_path} \
    --disablerepo=${{AVOCADO_TARGET}}-target-ext \
    --refresh {dnf_args_str} {exclude_str} {yes} \
    distro-sync
"#
    )
}

#[cfg(test)]
mod tests {
    /// A runtime with no `packages:` reaches none of the later kernel lookups,
    /// so the check at the top of the install is the only one its block gets.
    /// The tool below fails every run, so a missing check cannot reach a real
    /// container daemon either.
    #[tokio::test]
    #[serial_test::serial]
    #[cfg(unix)]
    async fn invalid_kernel_block_fails_a_runtime_that_has_no_packages() {
        use std::os::unix::fs::PermissionsExt;
        let yaml = "default_target: qemux86-64\nsdk:\n  image: test-image\nruntimes:\n  dev:\n    kernel:\n      package: kernel-image\n      compile: k\n      install: i.sh\n";
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("avocado.yaml");
        std::fs::write(&config_path, yaml).unwrap();
        let tool = dir.path().join("fake-container-tool");
        std::fs::write(&tool, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let container = crate::utils::container::SdkContainer {
            container_tool: tool.display().to_string(),
            cwd: dir.path().to_path_buf(),
            ..crate::utils::container::SdkContainer::new()
        };
        let config = crate::utils::config::Config::load_from_yaml_str(yaml).unwrap();
        let config_toml: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let mut lock = crate::utils::lockfile::LockFile::new();
        let cmd = super::RuntimeInstallCommand::new(
            Some("dev".to_string()),
            config_path.display().to_string(),
            false,
            Some("qemux86-64".to_string()),
            None,
            None,
        );
        let err = cmd
            .install_single_runtime(
                &config_toml,
                &config,
                "dev",
                &container,
                "test-image",
                None,
                None,
                None,
                &None,
                &mut lock,
                dir.path(),
                None,
            )
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("runtime 'dev'") && msg.contains("mutually exclusive"),
            "unexpected error: {msg}"
        );
    }

    /// A failed pre-reinstall clean must abort before dnf. Before ENG-2352 the
    /// clean result was ignored, so a failed `rm -rf` fell through to dnf against
    /// a dirty installroot. This drives the clean step with a fake runner so the
    /// decision is exercised without a container; it fails if the abort is
    /// reverted.
    #[tokio::test]
    async fn failed_pre_reinstall_clean_aborts_before_dnf() {
        // Clean needed and it fails: must not proceed to dnf.
        let proceed =
            super::clean_installroot_before_reinstall(true, "dev", || async { Ok(false) })
                .await
                .expect("decision is infallible here");
        assert!(!proceed, "a failed clean must abort before dnf");

        // Clean needed and it succeeds: proceed.
        let proceed = super::clean_installroot_before_reinstall(true, "dev", || async { Ok(true) })
            .await
            .unwrap();
        assert!(proceed, "a successful clean must proceed to dnf");

        // No clean needed: the clean runner must not run at all.
        let proceed = super::clean_installroot_before_reinstall(false, "dev", || async {
            panic!("clean must not run when no reinstall clean is needed");
            #[allow(unreachable_code)]
            Ok(true)
        })
        .await
        .unwrap();
        assert!(proceed, "with no clean needed the reinstall proceeds");
    }

    /// The clean before a reinstall must keep the extension sysroots under the
    /// runtime installroot. `avocado install` runs every ext install before
    /// the runtime install, so removing `runtimes/<rt>/extensions/` deleted the
    /// trees they had just written, and `build -r <rt>` then failed the
    /// package-database probe (ENG-2897 / B-22). Runs the production script
    /// under `sh` against a temp tree.
    #[cfg(unix)]
    #[test]
    fn the_runtime_clean_keeps_extension_sysroots() {
        let prefix = tempfile::tempdir().unwrap();
        let root = prefix.path().join("runtimes/dev");
        std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
        std::fs::write(root.join("var/lib/rpm/rpmdb.sqlite"), b"x").unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("usr/bin/less"), b"x").unwrap();
        std::fs::write(root.join(".hidden"), b"x").unwrap();
        std::fs::create_dir_all(root.join("extensions/app/var/lib/rpm")).unwrap();
        std::fs::write(root.join("extensions/app/var/lib/rpm/rpmdb.sqlite"), b"x").unwrap();

        let run = |script: String| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(script)
                .env("AVOCADO_PREFIX", prefix.path())
                .output()
                .unwrap()
        };

        let out = run(super::runtime_installroot_clean_command(
            "$AVOCADO_PREFIX/runtimes/dev",
        ));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !root.join("var").exists(),
            "the runtime rpm database must go"
        );
        assert!(!root.join("usr").exists(), "runtime package files must go");
        assert!(!root.join(".hidden").exists(), "dotfiles must go");
        assert!(
            root.join("extensions/app/var/lib/rpm/rpmdb.sqlite")
                .exists(),
            "extension sysroots must survive the runtime clean"
        );

        // A runtime that was never installed has nothing to clean.
        let out = run(super::runtime_installroot_clean_command(
            "$AVOCADO_PREFIX/runtimes/never-installed",
        ));
        assert!(
            out.status.success(),
            "a missing installroot is not an error"
        );
    }

    #[test]
    fn the_rpmdb_seed_test_is_the_database_not_its_parent() {
        // Asserts the production string, not a copy of it: SDK init recreates
        // <runtime>/extensions to repair a dangling $AVOCADO_EXT_SYSROOTS
        // symlink after `avocado runtime clean`, so testing the parent
        // directory reports "already seeded" for a runtime whose rpm database
        // is gone and dnf resolves against an empty one.
        assert_eq!(
            super::rpmdb_seeded_check("/opt/_avocado/x/runtimes/dev"),
            "[ -d /opt/_avocado/x/runtimes/dev/var/lib/rpm ]"
        );
    }

    /// The kernel package is appended to the install line outside the
    /// dependency loop, so a pin predicate applied only to that loop leaves an
    /// explicit `kernel.version` to be installed at the requested version and
    /// then walked to the feed's latest by the sync - with the lock recording
    /// the moved version.
    #[test]
    fn an_explicit_kernel_version_is_held_out_of_the_sync() {
        assert_eq!(
            super::pinned_sync_excludes(&[
                ("avocado-runtime".to_string(), "*".to_string()),
                ("kernel-image-6.6.0".to_string(), "6.6.0-r0".to_string()),
                ("some-app".to_string(), "1.2".to_string()),
            ]),
            vec!["--exclude=kernel-image-6.6.0", "--exclude=some-app"],
            "an explicit kernel.version must be excluded, a wildcard must not"
        );
        assert!(
            super::pinned_sync_excludes(&[("avocado-runtime".to_string(), "*".to_string())])
                .is_empty(),
            "a wildcard is a request to follow the feed"
        );
    }

    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn create_test_config_file(temp_dir: &TempDir, content: &str) -> String {
        let config_path = temp_dir.path().join("avocado.yaml");
        fs::write(&config_path, content).unwrap();
        config_path.to_string_lossy().to_string()
    }

    /// avocado-img-bootfiles arrives transitively under avocado-runtime and
    /// carries tegraflash-tools/. Without the sync a rebuilt flash helper never
    /// reaches the runtime and provisioning silently runs the old one.
    #[test]
    fn fresh_resolve_adds_a_distro_sync_and_pins_do_not() {
        let fresh = runtime_dnf_sync_step(
            true,
            "$AVOCADO_PREFIX/runtimes/dev",
            "",
            "-y",
            "--exclude=kernel-module-foo",
        );
        assert!(fresh.contains("distro-sync"), "{fresh}");
        assert!(fresh.contains("--refresh"), "{fresh}");
        assert!(
            fresh.contains("--installroot=$AVOCADO_PREFIX/runtimes/dev"),
            "the sync must target the same installroot as the install: {fresh}"
        );
        assert!(
            fresh.contains("--exclude=kernel-module-foo"),
            "off-kernel excludes must carry over or the sync pulls in a second \
             kernel's modules: {fresh}"
        );
        assert_eq!(
            runtime_dnf_sync_step(false, "$AVOCADO_PREFIX/runtimes/dev", "", "-y", ""),
            "",
            "with pins present the lock is authoritative and nothing is synced"
        );
    }

    #[test]
    fn test_is_sdk_compile_entry() {
        let yes: serde_yaml::Value =
            serde_yaml::from_str("compile: uboot\ninstall: install.sh\n").unwrap();
        assert!(is_sdk_compile_entry(&yes));

        let only_compile: serde_yaml::Value = serde_yaml::from_str("compile: uboot\n").unwrap();
        assert!(!is_sdk_compile_entry(&only_compile));

        let only_install: serde_yaml::Value =
            serde_yaml::from_str("install: install.sh\n").unwrap();
        assert!(!is_sdk_compile_entry(&only_install));

        let versioned: serde_yaml::Value = serde_yaml::from_str("version: '1.2.3'\n").unwrap();
        assert!(!is_sdk_compile_entry(&versioned));

        let plain: serde_yaml::Value = serde_yaml::Value::String("*".to_string());
        assert!(!is_sdk_compile_entry(&plain));
    }

    #[test]
    fn test_new() {
        let cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            "avocado.yaml".to_string(),
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        assert_eq!(cmd.runtime, Some("test-runtime".to_string()));
        assert_eq!(cmd.config_path, "avocado.yaml");
        assert!(!cmd.verbose);
        assert_eq!(cmd.target, Some("x86_64".to_string()));
    }

    #[test]
    fn test_new_all_runtimes() {
        let cmd = RuntimeInstallCommand::new(
            None,
            "avocado.yaml".to_string(),
            true,
            None,
            Some(vec!["--arg1".to_string()]),
            Some(vec!["--dnf-arg".to_string()]),
        );

        assert_eq!(cmd.runtime, None);
        assert_eq!(cmd.config_path, "avocado.yaml");
        assert!(cmd.verbose);
        assert_eq!(cmd.target, None);
        assert_eq!(cmd.container_args, Some(vec!["--arg1".to_string()]));
        assert_eq!(cmd.dnf_args, Some(vec!["--dnf-arg".to_string()]));
    }

    #[tokio::test]
    async fn test_execute_no_runtime_section() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let mut cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Should handle missing runtime section gracefully
        let result = cmd.execute().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_execute_runtime_not_found() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  image: "test-image"

runtimes:
  other-runtime:
    target: "x86_64"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let mut cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Should handle missing specific runtime gracefully
        let result = cmd.execute().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_execute_no_sdk_config() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      gcc: "11.0"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let mut cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Should fail without SDK configuration
        let result = cmd.execute().await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("No SDK container image specified in configuration"));
    }

    #[tokio::test]
    async fn test_execute_no_container_image() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
sdk:
  # Missing image field

runtimes:
  test-runtime:
    target: "x86_64"
    packages:
      gcc: "11.0"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let mut cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Should fail without container image
        let result = cmd.execute().await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("No SDK container image specified"));
    }

    #[test]
    fn test_runtime_install_with_package_dependencies() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
[sdk]
image = "test-image"

[runtime.test-runtime]
target = "x86_64"

[runtime.test-runtime.dependencies]
gcc = "11.0"
python3 = "*"
curl = { version = "7.0" }
app-ext = { ext = "my-extension" }

[ext.my-extension]
version = "2.0.0"
types = ["sysext"]
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // This would test the actual installation logic, but since we can't run containers in tests,
        // we'll just verify the command was created correctly
        assert_eq!(cmd.runtime, Some("test-runtime".to_string()));
        assert_eq!(cmd.target, Some("x86_64".to_string()));
    }

    #[test]
    fn test_runtime_install_all_runtimes() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
[sdk]
image = "test-image"

[runtime.runtime1]
target = "x86_64"

[runtime.runtime1.dependencies]
gcc = "11.0"

[runtime.runtime2]
target = "aarch64"

[runtime.runtime2.dependencies]
python3 = "*"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let cmd = RuntimeInstallCommand::new(
            None, // Install for all runtimes
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // This would install dependencies for both runtime1 and runtime2
        assert_eq!(cmd.runtime, None);
    }

    #[test]
    fn test_runtime_install_no_dependencies() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
[sdk]
image = "test-image"

[runtime.test-runtime]
target = "x86_64"
# No dependencies section
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            false,
            Some("x86_64".to_string()),
            None,
            None,
        );

        // Should handle runtime with no dependencies gracefully
        assert_eq!(cmd.runtime, Some("test-runtime".to_string()));
    }

    #[test]
    fn test_runtime_install_with_container_and_dnf_args() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
[sdk]
image = "test-image"

[runtime.test-runtime]
target = "x86_64"

[runtime.test-runtime.dependencies]
gcc = "*"
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let cmd = RuntimeInstallCommand::new(
            Some("test-runtime".to_string()),
            config_path,
            true,
            Some("x86_64".to_string()),
            Some(vec!["--cap-add=SYS_ADMIN".to_string()]),
            Some(vec!["--nogpgcheck".to_string()]),
        );

        assert_eq!(
            cmd.container_args,
            Some(vec!["--cap-add=SYS_ADMIN".to_string()])
        );
        assert_eq!(cmd.dnf_args, Some(vec!["--nogpgcheck".to_string()]));
        assert!(cmd.verbose);
    }

    #[test]
    fn test_runtime_install_with_target_specific_dependencies() {
        let temp_dir = TempDir::new().unwrap();
        let config_content = r#"
[sdk]
image = "test-image"

[runtime.dev]
# Base dependencies
[runtime.dev.dependencies]
avocado-img-bootfiles = "*"
avocado-img-rootfs = "*"
avocado-img-initramfs = "*"

# Target-specific dependencies (now empty - tegraflash handled separately)
[runtime.dev.jetson-orin-nano-devkit.dependencies]
"#;
        let config_path = create_test_config_file(&temp_dir, config_content);

        let cmd = RuntimeInstallCommand::new(
            Some("dev".to_string()),
            config_path,
            false,
            Some("jetson-orin-nano-devkit".to_string()),
            None,
            None,
        );

        // Test that the command is created correctly
        assert_eq!(cmd.runtime, Some("dev".to_string()));
        assert_eq!(cmd.target, Some("jetson-orin-nano-devkit".to_string()));

        // Note: The actual dependency resolution is tested by the merged config functionality
        // which is already covered in the config module tests
    }
}
