use crate::commands::provision_bundle::collect;
#[cfg(unix)]
use crate::utils::signing_service::{generate_helper_script, SigningService, SigningServiceConfig};
use crate::utils::{
    config::{ComposedConfig, Config},
    container::{is_docker_desktop, RunConfig, SdkContainer},
    lockfile::{LockFile, SysrootType},
    output::{print_info, print_success, print_warning, OutputLevel},
    remote::{RemoteHost, SshClient},
    stamps::{
        generate_batch_read_stamps_script, generate_write_stamp_script,
        resolve_required_stamps_for_arch, validate_stamps_batch, Stamp, StampCommand,
        StampComponent, StampInputs, StampOutputs,
    },
    target::resolve_target_required,
    volume::VolumeManager,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

/// Where a provision profile's state file sits in the SDK volume while the
/// hook runs (`$AVOCADO_PROVISION_STATE`).
pub fn container_state_path(target_arch: &str, runtime: &str) -> String {
    format!("/opt/_avocado/{target_arch}/output/runtimes/{runtime}/provision-state.state")
}

pub struct RuntimeProvisionConfig {
    pub runtime_name: String,
    pub config_path: String,
    pub verbose: bool,
    pub force: bool,
    /// Run the provision script without writing the target
    pub dry_run: bool,
    pub target: Option<String>,
    /// Target board override for `{{ avocado.target.board }}`
    pub target_board: Option<String>,
    pub provision_profile: Option<String>,
    pub env_vars: Option<HashMap<String, String>>,
    pub out: Option<String>,
    pub container_args: Option<Vec<String>>,
    pub dnf_args: Option<Vec<String>>,
    /// Path to state file relative to src_dir for persisting state between provision runs.
    /// Resolved from provision profile config or defaults to `.avocado/provision-{profile}.state`.
    pub state_file: Option<String>,
    /// Disable stamp validation and writing
    pub no_stamps: bool,
    /// Remote host to run on (format: user@host)
    pub runs_on: Option<String>,
    /// NFS port for remote execution
    pub nfs_port: Option<u16>,
    /// SDK container architecture for cross-arch emulation
    pub sdk_arch: Option<String>,
}

pub struct RuntimeProvisionCommand {
    config: RuntimeProvisionConfig,
    /// `--pack`: write a provisionable bundle here instead of running the hook.
    pack: Option<PathBuf>,
    /// `--carry-sdk`: the bundle carries the SDK's packages and names no feed.
    carry_sdk: bool,
    #[cfg(unix)]
    signing_service: Option<SigningService>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
}

impl RuntimeProvisionCommand {
    pub fn new(config: RuntimeProvisionConfig) -> Self {
        Self {
            config,
            pack: None,
            carry_sdk: false,
            #[cfg(unix)]
            signing_service: None,
            composed_config: None,
        }
    }

    /// Pack a provisionable bundle (see `provision_bundle`) instead of
    /// running the provisioning hook.
    pub fn with_pack(mut self, out: Option<PathBuf>) -> Self {
        self.pack = out;
        self
    }

    /// Carry the SDK's packages in the packed bundle, for a replay that cannot
    /// reach the package feed. Without `with_pack` it does nothing.
    pub fn with_carry_sdk(mut self, carry: bool) -> Self {
        self.carry_sdk = carry;
        self
    }

    /// Set pre-composed configuration to avoid reloading
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub async fn execute(&mut self) -> Result<()> {
        // Use provided config or load fresh
        let composed = match &self.composed_config {
            Some(cc) => Arc::clone(cc),
            None => Arc::new(Config::load_composed_with_board(
                &self.config.config_path,
                self.config.target.as_deref(),
                self.config.target_board.as_deref(),
            )?),
        };
        let config = &composed.config;
        let parsed = &composed.merged_value;
        if self.pack.is_some() {
            crate::commands::provision_bundle::check_unsigned(config, &self.config.runtime_name)?;
        }
        let carry_sdk = self.carry_sdk && self.pack.is_some();
        if carry_sdk {
            crate::commands::feed::index::require_tool()?;
        }

        // Get SDK configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .context("No SDK container image specified in configuration")?;

        // Get runtime configuration
        let runtime_config = parsed
            .get("runtimes")
            .context("No runtime configuration found")?;

        // Check if runtime exists
        let runtime_spec = runtime_config
            .get(&self.config.runtime_name)
            .with_context(|| {
                format!(
                    "Runtime '{}' not found in configuration",
                    self.config.runtime_name
                )
            })?;

        // Get target from runtime config
        let _config_target = runtime_spec
            .get("target")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Resolve target architecture
        let target_arch = resolve_target_required(self.config.target.as_deref(), config)?;

        // Refuse --dry-run for a profile whose manifest entry does not declare
        // `config.dry_run: true`, before the ssh probe, stamp check or script
        // container. Both `avocado provision` and `avocado runtime provision`
        // reach here, so this is the single gate. It reads the runtime's
        // staged stone manifest, the file `stone provision` loads, in a
        // one-shot read-only container.
        if self.config.dry_run {
            let config_include_paths = config.get_stone_include_paths_for_runtime(
                &self.config.runtime_name,
                &target_arch,
                &self.config.config_path,
            )?;
            crate::commands::profiles::dry_run_container_args_preflight(
                config
                    .merge_provision_container_args(
                        self.config.provision_profile.as_deref(),
                        self.config.container_args.as_ref(),
                    )
                    .as_deref(),
            )?;
            let profile = crate::commands::profiles::dry_run_preflight(
                self.config.env_vars.as_ref(),
                self.config.provision_profile.as_deref(),
                config_include_paths.as_deref(),
            )?;
            crate::commands::profiles::ensure_dry_run_supported(
                config,
                &target_arch,
                &self.config.runtime_name,
                profile.as_deref(),
            )
            .await?;
        }

        // Detect remote host architecture if using --runs-on
        // This is needed to check if the SDK is installed for the remote's architecture
        let remote_arch = if let Some(ref runs_on) = self.config.runs_on {
            let remote_host = RemoteHost::parse(runs_on)?;
            let ssh = SshClient::new(remote_host).with_verbose(self.config.verbose);
            let arch = ssh.get_architecture().await.with_context(|| {
                format!("Failed to detect architecture of remote host '{runs_on}'")
            })?;
            if self.config.verbose {
                print_info(
                    &format!("Remote host architecture: {arch}"),
                    OutputLevel::Normal,
                );
            }
            Some(arch)
        } else {
            None
        };

        // Validate stamps before proceeding (unless --no-stamps)
        if !self.config.no_stamps {
            let container_helper = SdkContainer::from_config(&self.config.config_path, config)?
                .verbose(self.config.verbose)
                .with_cli_target_board(self.config.target_board.clone());

            // Provision requires runtime build stamp
            // When using --runs-on, check for SDK stamp matching remote's architecture
            let required = resolve_required_stamps_for_arch(
                StampCommand::Provision,
                StampComponent::Runtime,
                Some(&self.config.runtime_name),
                &[],
                remote_arch.as_deref(),
            );

            // Batch all stamp reads into a single container invocation for performance
            let batch_script = generate_batch_read_stamps_script(&required);
            let mut early_env = HashMap::new();
            early_env.insert(
                "AVOCADO_RUNTIME".to_string(),
                self.config.runtime_name.clone(),
            );
            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.clone(),
                command: batch_script,
                verbose: false,
                source_environment: true,
                interactive: false,
                runs_on: self.config.runs_on.clone(),
                nfs_port: self.config.nfs_port,
                sdk_arch: self.config.sdk_arch.clone(),
                env_vars: Some(early_env),
                ..Default::default()
            };

            let output = container_helper
                .run_in_container_with_output(run_config)
                .await?;

            // If output is None, the container command failed - show a helpful error
            let output_str = match output {
                Some(ref s) => s.as_str(),
                None => {
                    return Err(anyhow::anyhow!(
                        "Failed to check stamps: container command failed.\n\
                        This may be caused by mount permission issues.\n\
                        Try running with --verbose or use --no-stamps to skip validation."
                    ));
                }
            };

            // Validate all stamps from batch output
            let validation = validate_stamps_batch(&required, output_str, &[]);

            if !validation.is_satisfied() {
                // Include the --runs-on target in error message for SDK install hints
                validation
                    .into_error_with_runs_on(
                        &format!("Cannot provision runtime '{}'", self.config.runtime_name),
                        self.config.runs_on.as_deref(),
                    )
                    .with_search_root(crate::utils::stamps::StampSearchRoot::for_container(
                        &container_helper,
                        &target_arch,
                    ))
                    .print_and_exit();
            }
        }

        print_info(
            &format!("Provisioning runtime '{}'", self.config.runtime_name),
            OutputLevel::Normal,
        );

        // Determine extensions required for this runtime/target combination
        // This includes local extensions, external extensions, and versioned extensions from ext repos
        // For package repository extensions, we query the RPM database to get actual installed versions
        let resolved_extensions = self
            .collect_runtime_extensions(
                parsed,
                config,
                &self.config.runtime_name,
                target_arch.as_str(),
                &self.config.config_path,
                container_image,
            )
            .await?;

        // Merge CLI env vars with AVOCADO_EXT_LIST if any extensions exist
        let mut env_vars = self.config.env_vars.clone().unwrap_or_default();
        if !resolved_extensions.is_empty() {
            env_vars.insert(
                "AVOCADO_EXT_LIST".to_string(),
                resolved_extensions.join(" "),
            );
        }

        // Set AVOCADO_VERBOSE=1 when verbose mode is enabled
        if self.config.verbose {
            env_vars.insert("AVOCADO_VERBOSE".to_string(), "1".to_string());
        }

        // Set standard avocado environment variables for provision scripts
        // AVOCADO_TARGET - Used for all bundle.manifest.[].target values
        env_vars.insert("AVOCADO_TARGET".to_string(), target_arch.clone());

        // AVOCADO_RUNTIME_NAME - Runtime name (e.g., "dev")
        env_vars.insert(
            "AVOCADO_RUNTIME_NAME".to_string(),
            self.config.runtime_name.clone(),
        );

        // AVOCADO_RUNTIME - Read by the container entrypoint to scope
        // `$AVOCADO_EXT_SYSROOTS` to `runtimes/<r>/extensions`. Mirrors
        // AVOCADO_RUNTIME_NAME for ergonomic consistency with other
        // runtime-aware commands.
        env_vars.insert(
            "AVOCADO_RUNTIME".to_string(),
            self.config.runtime_name.clone(),
        );

        // AVOCADO_RUNTIME_VERSION - Runtime version from distro.version (e.g., "0.1.0")
        if let Some(distro_version) = config.get_distro_version() {
            env_vars.insert(
                "AVOCADO_RUNTIME_VERSION".to_string(),
                distro_version.clone(),
            );
        }

        // Signal USB passthrough availability to provisioning scripts.
        // Docker Desktop (macOS/Windows) runs containers in a VM without host device access.
        // An explicit `--env AVOCADO_USB_PASSTHROUGH=...` wins: under the
        // avocado-vm a device imported over USB/IP does reach the container,
        // and only the caller knows whether one is attached.
        let usb_passthrough = if is_docker_desktop() { "0" } else { "1" };
        env_vars
            .entry("AVOCADO_USB_PASSTHROUGH".to_string())
            .or_insert_with(|| usb_passthrough.to_string());

        // When the container is running inside the avocado-vm (driven by
        // Avocado.app on macOS), expose the in-VM agent's Unix socket so
        // provisioning scripts that need a real disconnect/reconnect
        // cycle (Jetson stage transitions, e.g.) can request it instead
        // of the Linux `authorized=0` trick — which is a no-op through
        // vhci_hcd.
        //
        // The socket itself is created by avocado-vm-agent in the VM at
        // /run/avocado-agent.sock; we bind-mount it into the container
        // in `build_container_command` below. The env var presence is
        // what the script keys off; absence means "fall back to the
        // generic sysfs path."
        // Same two-path detection as the bind-mount in container.rs:
        // either VM routing is active (we're on the Mac driving the VM's
        // dockerd via the forwarded socket — agent sock lives in the VM)
        // or the socket is locally present (we're already inside the
        // avocado-vm).
        if crate::utils::container::is_vm_routing_active()
            || std::path::Path::new("/run/avocado-agent.sock").exists()
        {
            env_vars.insert(
                "AVOCADO_AGENT_SOCK".to_string(),
                "/run/avocado-agent.sock".to_string(),
            );
        }

        // Set AVOCADO_PROVISION_OUT if --out is specified
        // On Docker Desktop, auto-set a default output path so provisioning scripts
        // can produce disk images for host-side burning when device access is unavailable.
        let provision_out_path = if let Some(out_path) = &self.config.out {
            Some(out_path.clone())
        } else if is_docker_desktop() {
            Some(".avocado/provision-out".to_string())
        } else {
            None
        };
        if let Some(out_path) = &provision_out_path {
            // Construct the absolute path from the container's perspective
            // The src_dir is mounted at /opt/src in the container
            let container_out_path = format!("/opt/src/{out_path}");
            env_vars.insert("AVOCADO_PROVISION_OUT".to_string(), container_out_path);
        }

        // Set AVOCADO_STONE_INCLUDE_PATHS if configured
        if let Some(stone_paths) = config.get_stone_include_paths_for_runtime(
            &self.config.runtime_name,
            &target_arch,
            &self.config.config_path,
        )? {
            env_vars.insert("AVOCADO_STONE_INCLUDE_PATHS".to_string(), stone_paths);
        }

        // Set AVOCADO_STONE_MANIFEST if configured
        if let Some(stone_manifest) = config.get_stone_manifest_for_runtime(
            &self.config.runtime_name,
            &target_arch,
            &self.config.config_path,
        )? {
            env_vars.insert("AVOCADO_STONE_MANIFEST".to_string(), stone_manifest);
        }

        // Set AVOCADO_RUNTIME_BUILD_DIR
        env_vars.insert(
            "AVOCADO_RUNTIME_BUILD_DIR".to_string(),
            format!(
                "/opt/_avocado/{}/runtimes/{}",
                target_arch, self.config.runtime_name
            ),
        );

        // Set AVOCADO_DISTRO_VERSION if configured
        if let Some(distro_version) = config.get_distro_version() {
            env_vars.insert("AVOCADO_DISTRO_VERSION".to_string(), distro_version.clone());
        }

        // AVOCADO_PROVISION_KERNEL_IMAGE / _VERSION: when `avocado install` pinned
        // a kernel for the rootfs sysroot, the kernel-image RPM auto-append
        // (install.rs) put /boot/Image-${KERNEL_VERSION} into the rootfs sysroot.
        // Surface the container-side path so provision scripts (e.g.
        // stone-provision-tegraflash.sh) can repack boot.img with the resolver-
        // pinned kernel instead of relying on the build-baked one.
        // Resolve against the configured `src_dir` (where install wrote the
        // lock + docker volume), falling back to the CWD. A per-board runtime
        // (`runtimes/<board>/avocado.yaml` + `src_dir: ../..`) is provisioned
        // from the board dir, so the CWD is not the src_dir.
        let lock_src_dir = config
            .get_resolved_src_dir(&self.config.config_path)
            .or_else(|| std::env::current_dir().ok());
        if let Some(src_dir) = lock_src_dir {
            if let Ok(lock_file) = LockFile::load(&src_dir) {
                // Validate kernel consistency before provision. Any drift between
                // rootfs/initramfs kvers, or a pinned kver without a populated
                // kernel sysroot, surfaces here as a warning. Phase 5 promotes
                // these to fatal once the v1 rootfs auto-append is removed.
                if let Err(e) = lock_file.validate_kernel_consistency(&target_arch) {
                    print_warning(
                        &format!(
                            "Kernel consistency warning before provision: {e} \
                             (provision will continue; this becomes a hard error in a future release)"
                        ),
                        OutputLevel::Normal,
                    );
                }

                if let Some(kver) = lock_file
                    .get_kernel_version(&target_arch, &SysrootType::Rootfs)
                    .cloned()
                {
                    // Prefer the content-addressed kernel sysroot when populated
                    // (Phase 2c stages it from the rootfs install). The
                    // `Image` symlink inside that directory points at the
                    // arch-appropriate image (`Image-<kver>` on ARM64,
                    // `bzImage-<kver>` on x86-64). Fall back to the rootfs
                    // `/boot/Image-<kver>` path for v4 lockfiles or if staging
                    // silently failed.
                    let kernel_sysroot = SysrootType::Kernel(kver.clone());
                    let kernel_sysroot_populated = lock_file
                        .get_sysroot_versions(&target_arch, &kernel_sysroot)
                        .is_some();
                    let image_path = if kernel_sysroot_populated {
                        format!("/opt/_avocado/{target_arch}/kernel/{kver}/Image")
                    } else {
                        format!("/opt/_avocado/{target_arch}/rootfs/boot/Image-{kver}")
                    };
                    env_vars.insert("AVOCADO_PROVISION_KERNEL_VERSION".to_string(), kver);
                    env_vars.insert("AVOCADO_PROVISION_KERNEL_IMAGE".to_string(), image_path);
                }
            }
        }

        // Kernel command line, for the provision hook. Also exported at build
        // time (see runtime/build.rs) -- a target that assembles its boot image
        // at provision time needs the same value a build would have baked in.
        // Resolved for this target, so a `target-<name>:` kernel override
        // reaches the hook. The typed accessor alone reads the stripped
        // document. Bound once here and reused by the bundle step below --
        // `get_merged_section` re-reads and re-interpolates avocado.yaml on
        // every call, and two bindings of the same name 70 lines apart drift
        // apart without a compile error to catch it.
        let merged_runtime = config.get_merged_runtime_config(
            &self.config.runtime_name,
            &target_arch,
            &self.config.config_path,
        )?;
        crate::utils::container::inject_kernel_cmdline(
            &mut env_vars,
            config,
            &self.config.runtime_name,
            &target_arch,
            Some(parsed),
            merged_runtime.as_ref(),
        )?;

        // Determine state file path and container location if a provision profile is set
        let state_file_info = if let Some(profile) = &self.config.provision_profile {
            let state_file_path = self
                .config
                .state_file
                .clone()
                .unwrap_or_else(|| config.get_provision_state_file(profile));
            let container_state_path =
                container_state_path(&target_arch, &self.config.runtime_name);
            env_vars.insert(
                "AVOCADO_PROVISION_STATE".to_string(),
                container_state_path.clone(),
            );
            Some((state_file_path, container_state_path))
        } else {
            None
        };

        insert_provision_force_env(&mut env_vars, self.config.force);
        insert_provision_dry_run_env(&mut env_vars, self.config.dry_run);

        // Held until the run ends: dropping it deletes the private copy.
        let host_mounts = if host_mounts_export_applies(
            is_docker_desktop(),
            self.config.runs_on.is_some(),
            crate::utils::container::is_vm_routing_active(),
        ) {
            crate::utils::host_mounts::HostMountsCopy::take()
        } else {
            None
        };
        insert_provision_host_mounts_env(&mut env_vars, host_mounts.is_some());

        let mut env_snapshot = bundle_env_snapshot(&env_vars, self.config.env_vars.as_ref());
        if !carry_sdk {
            crate::commands::provision_bundle::carry_feed(&mut env_snapshot, config.get_repo_url());
        }
        let env_vars = if env_vars.is_empty() {
            None
        } else {
            Some(env_vars)
        };

        // Copy state file to container volume if it exists. Use the same
        // resolved `src_dir` as the docker volume / lockfile (not the CWD), so
        // a per-board runtime provisioned from `runtimes/<board>/` reads the
        // state file from — and attaches the volume keyed at — the repo root.
        let src_dir = match config.get_resolved_src_dir(&self.config.config_path) {
            Some(dir) => dir,
            None => std::env::current_dir()?,
        };
        let state_file_existed =
            if let Some((ref state_file_path, ref container_state_path)) = state_file_info {
                self.copy_state_to_container(
                    &src_dir,
                    state_file_path,
                    container_state_path,
                    &target_arch,
                    container_image,
                )
                .await?
            } else {
                false
            };

        // Check if runtime has signing configured
        let signing_config = self.setup_signing_service(config).await?;

        // Initialize SDK container helper
        let container_helper = SdkContainer::new();

        // Build the var image and the OS bundle, then run the stone hook.
        // `avocado build` produces the deployable set only; this is the
        // provisioning tail, and it is provisioning's to run.
        // Bound above, before the kernel cmdline export.
        let merged_runtime = merged_runtime.clone().unwrap_or_default();
        // Configuration names, not the versioned `resolved_extensions`. The
        // privilege check below reads the same list, so it can't disagree
        // with what gets primed.
        let ext_names = crate::commands::runtime::var_image::runtime_extension_names(
            &composed,
            &merged_runtime,
            &target_arch,
        )?;
        let var_ctx = crate::commands::runtime::var_image::VarImageContext {
            runtime_name: &self.config.runtime_name,
            target_arch: &target_arch,
            config,
            parsed,
            merged_runtime: &merged_runtime,
            ext_list: &ext_names,
        };
        let var_section = crate::commands::runtime::var_image::render_var_image(&var_ctx)?;
        // --pack: what a bundle replays after restoring its files. Built by
        // the same function as the script below, minus Docker priming
        // (var-staging is captured after priming).
        let replay_script = match self.pack {
            Some(_) => Some(self.create_provision_script(
                &target_arch,
                &crate::commands::runtime::var_image::render_var_image_from_staging(&var_ctx)?,
            )?),
            None => None,
        };

        // Create provision script
        let mut provision_script = self.create_provision_script(&target_arch, &var_section)?;
        if self.pack.is_some() {
            let hook = crate::commands::provision_bundle::hook_call(
                &self.config.runtime_name,
                &target_arch,
            );
            anyhow::ensure!(
                provision_script.contains(&hook),
                "provision script has no hook call to replace"
            );
            provision_script = provision_script.replace(
                &hook,
                &crate::commands::provision_bundle::pack_tail(
                    &self.config.runtime_name,
                    &target_arch,
                ),
            );
        }

        if self.config.verbose {
            print_info("Executing provision script.", OutputLevel::Normal);
        }

        let mut run_config = RunConfig {
            container_image: container_image.to_string(),
            target: target_arch.clone(),
            command: provision_script,
            verbose: self.config.verbose,
            source_environment: true,
            interactive: !self.config.force,
            env_vars,
            container_args: {
                let mut args = checked_provision_container_args(
                    config,
                    self.config.provision_profile.as_deref(),
                    self.config.container_args.as_ref(),
                    !crate::commands::runtime::var_image::docker_images(
                        config,
                        parsed,
                        &ext_names,
                        &target_arch,
                    )
                    .is_empty(),
                    std::env::var("AVOCADO_USB_VIEW").ok().as_deref(),
                )?;
                if let Some(copy) = &host_mounts {
                    args.get_or_insert_with(Vec::new)
                        .extend(["-v".to_string(), copy.bind_arg()]);
                }
                args
            },
            dnf_args: self.config.dnf_args.clone(),
            runs_on: self.config.runs_on.clone(),
            nfs_port: self.config.nfs_port,
            sdk_arch: self.config.sdk_arch.clone(),
            ..Default::default()
        };

        // Add signing configuration to run_config if available
        if let Some((socket_path, helper_script_path, key_name, checksum_algo)) = &signing_config {
            run_config.signing_socket_path = Some(socket_path.clone());
            run_config.signing_helper_script_path = Some(helper_script_path.clone());
            run_config.signing_key_name = Some(key_name.clone());
            run_config.signing_checksum_algorithm = Some(checksum_algo.clone());
        }

        // Before the pack: this takes seconds and can fail, the pack minutes.
        let carried = if carry_sdk {
            let config_path = std::path::Path::new(&self.config.config_path);
            let required =
                crate::commands::provision_bundle::required_extensions(&composed, &target_arch)?;
            let carried = collect::collect(collect::CollectRun {
                composed: &composed,
                config_path: &self.config.config_path,
                target: &target_arch,
                runtime: &self.config.runtime_name,
                src_dir: &src_dir,
                trees: collect::fetched_trees(&composed, config_path, &target_arch, &required)?,
                container_args: self.config.container_args.as_ref(),
                dnf_args: self.config.dnf_args.as_ref(),
                sdk_arch: self.config.sdk_arch.as_ref(),
                verbose: self.config.verbose,
            })
            .await?;
            collect::index(&carried.stage)?;
            Some(carried)
        } else {
            None
        };

        let provision_result = container_helper
            .run_in_container(run_config)
            .await
            .context("Failed to provision runtime")?;

        // Shutdown signing service if it was started
        if signing_config.is_some() {
            self.cleanup_signing_service().await?;
        }

        if !provision_result {
            return Err(anyhow::anyhow!("Failed to provision runtime"));
        }

        if let (Some(out), Some(provision_script)) = (&self.pack, replay_script) {
            crate::commands::provision_bundle::assemble(
                out,
                crate::commands::provision_bundle::PackInputs {
                    src_dir: &src_dir,
                    config_path: std::path::Path::new(&self.config.config_path),
                    target: &target_arch,
                    runtime: &self.config.runtime_name,
                    env: &env_snapshot,
                    provision_script,
                    composed: &composed,
                    carried: carried.as_ref(),
                },
            )?;
            return Ok(());
        }

        // Note: File ownership is automatically handled by bindfs permission translation,
        // so no explicit chown is needed for the output directory.

        // Copy state file back from container if it exists
        if let (true, Some((ref state_file_path, ref container_state_path))) =
            (state_copy_applies(self.config.dry_run), &state_file_info)
        {
            self.copy_state_from_container(
                &src_dir,
                state_file_path,
                container_state_path,
                &target_arch,
                state_file_existed,
                container_image,
            )
            .await?;
        }

        // On Docker Desktop, check if the provisioning script produced a result file
        // requesting host-side action (e.g., burning to removable storage).
        if host_burn_applies(is_docker_desktop(), self.config.dry_run) {
            if let Some(ref out_path) = provision_out_path {
                let host_out_dir = src_dir.join(out_path);
                self.handle_provision_result(&host_out_dir)?;
            }
        } else if is_docker_desktop() {
            print_info(
                "Dry run: skipping the host-side SD card burn.",
                OutputLevel::Normal,
            );
        }

        print_success(
            &provision_completion_message(&self.config.runtime_name, self.config.dry_run),
            OutputLevel::Normal,
        );

        // Write provision stamp (unless --no-stamps or --dry-run)
        if provision_stamp_applies(self.config.dry_run, self.config.no_stamps) {
            let container_helper = SdkContainer::from_config(&self.config.config_path, config)?
                .verbose(self.config.verbose)
                .with_cli_target_board(self.config.target_board.clone());

            let inputs = StampInputs::new("provision".to_string());
            let outputs = StampOutputs::default();
            let stamp =
                Stamp::runtime_provision(&self.config.runtime_name, &target_arch, inputs, outputs);
            let stamp_script = generate_write_stamp_script(&stamp)?;

            let run_config = RunConfig {
                container_image: container_image.to_string(),
                target: target_arch.clone(),
                command: stamp_script,
                verbose: self.config.verbose,
                source_environment: true,
                interactive: false,
                runs_on: self.config.runs_on.clone(),
                nfs_port: self.config.nfs_port,
                sdk_arch: self.config.sdk_arch.clone(),
                ..Default::default()
            };

            container_helper.run_in_container(run_config).await?;

            if self.config.verbose {
                print_info(
                    &format!(
                        "Wrote provision stamp for runtime '{}'.",
                        self.config.runtime_name
                    ),
                    OutputLevel::Normal,
                );
            }
        }

        Ok(())
    }

    /// Setup signing service if signing is configured for the runtime
    ///
    /// Returns Some((socket_path, helper_script_path, key_name, checksum_algorithm)) if signing is enabled
    #[cfg(unix)]
    async fn setup_signing_service(
        &mut self,
        config: &crate::utils::config::Config,
    ) -> Result<Option<(PathBuf, PathBuf, String, String)>> {
        let Some((signing_key_name, keyid)) =
            config.resolve_runtime_signing_key(&self.config.runtime_name)?
        else {
            if self.config.verbose {
                print_info(
                    "No signing key configured for runtime. Signing service will not be started.",
                    OutputLevel::Verbose,
                );
            }
            return Ok(None);
        };

        // Get checksum algorithm (defaults to sha256)
        let checksum_str = config
            .runtimes
            .as_ref()
            .and_then(|r| r.get(&self.config.runtime_name))
            .and_then(|rc| rc.signing.as_ref())
            .map(|s| s.checksum_algorithm.as_str())
            .unwrap_or("sha256");

        // Create temporary directory for socket and helper script
        let temp_dir = tempfile::tempdir().context("Failed to create temp directory")?;
        let socket_path = temp_dir.path().join("sign.sock");
        let helper_script_path = temp_dir.path().join("avocado-sign-request");

        // Write helper script
        let helper_script = generate_helper_script();
        std::fs::write(&helper_script_path, helper_script)
            .context("Failed to write helper script")?;

        // Make helper script executable
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&helper_script_path, perms)
                .context("Failed to set helper script permissions")?;
        }

        if self.config.verbose {
            print_info(
                &format!(
                    "Starting signing service with key '{signing_key_name}' using {checksum_str} checksums"
                ),
                OutputLevel::Verbose,
            );
        }

        // Start signing service
        // Note: Hash computation happens in the container, so we don't need volume access
        let service_config = SigningServiceConfig {
            socket_path: socket_path.clone(),
            runtime_name: self.config.runtime_name.clone(),
            key_name: signing_key_name.clone(),
            keyid,
            verbose: self.config.verbose,
        };

        let service = SigningService::start(service_config, temp_dir).await?;

        // Store the service handle for cleanup
        self.signing_service = Some(service);

        Ok(Some((
            socket_path,
            helper_script_path,
            signing_key_name,
            checksum_str.to_string(),
        )))
    }

    /// The signing service needs Unix domain sockets, so it cannot run here.
    /// A runtime that asks for signing must fail rather than provision an
    /// unsigned image.
    #[cfg(not(unix))]
    async fn setup_signing_service(
        &mut self,
        config: &crate::utils::config::Config,
    ) -> Result<Option<(PathBuf, PathBuf, String, String)>> {
        if let Some((declared, _)) =
            config.resolve_runtime_signing_key(&self.config.runtime_name)?
        {
            anyhow::bail!(
                "Runtime '{}' declares signing key '{declared}', but the signing service \
                 requires Unix domain sockets and is unavailable on this platform",
                self.config.runtime_name
            );
        }
        Ok(None)
    }

    /// Cleanup signing service resources
    #[cfg(unix)]
    async fn cleanup_signing_service(&mut self) -> Result<()> {
        if let Some(service) = self.signing_service.take() {
            service.shutdown().await?;
        }
        Ok(())
    }

    /// Cleanup signing service stub for non-Unix platforms
    #[cfg(not(unix))]
    async fn cleanup_signing_service(&mut self) -> Result<()> {
        Ok(())
    }

    /// The provisioning script: build the var image and OS bundle, then hand
    /// stone the same inputs it has always been handed.
    ///
    /// `var_section` runs first and is the work that used to be the tail of
    /// `runtime build`. Stone is unchanged — it is still invoked through the
    /// SDK lifecycle hook, after the artifacts it flashes exist.
    fn create_provision_script(&self, target_arch: &str, var_section: &str) -> Result<String> {
        let script = format!(
            r#"
{var_section}

# Refresh the copy stone actually provisions from.
#
# Two files with this name exist under $AVOCADO_PREFIX and stone resolves
# first-match-wins across its -i dirs, so which one reaches the device is not
# visible from the code that flashes it:
#
#   $AVOCADO_PREFIX/runtimes/<rt>/...btrfs          the real image, built above
#   $AVOCADO_PREFIX/output/runtimes/<rt>/stone/...  what stone reads
#
# The stone build dir was filled by `stone create` during `build`, when the only
# var image was the sparse placeholder the OTA tail declares. Without this
# refresh the board gets a var partition of the right size holding zeros:
#
#   erofs: (device mmcblk0p7): cannot find valid erofs superblock
#   [FAILED] Failed to mount /var.  You are in emergency mode.
#
# Hard link because both trees are under $AVOCADO_PREFIX; copy if that crosses
# a mount. Deliberately NOT in the var section: that half must stay portable
# for `provision --bundle`, and a bundle carries no build tree.
#
# Fails closed. This shell runs without `set -e`, and every way of skipping it
# quietly -- missing source, unwritable target -- ships a device that drops to
# an emergency shell on first boot.
PROVISION_VAR_SRC="$AVOCADO_PREFIX/runtimes/{name}/avocado-image-var-{target_arch}.btrfs"
PROVISION_VAR_DST="$AVOCADO_PREFIX/output/runtimes/{name}/stone/avocado-image-var-{target_arch}.btrfs"
if [ ! -f "$PROVISION_VAR_SRC" ]; then
    echo -e "\033[91m[ERROR]\033[0m var image not found at $PROVISION_VAR_SRC" >&2
    echo "        The var section above should have created it." >&2
    exit 1
fi
if [ -d "$(dirname "$PROVISION_VAR_DST")" ]; then
    rm -f "$PROVISION_VAR_DST"
    ln "$PROVISION_VAR_SRC" "$PROVISION_VAR_DST" 2>/dev/null \
        || cp "$PROVISION_VAR_SRC" "$PROVISION_VAR_DST" \
        || {{ echo -e "\033[91m[ERROR]\033[0m could not refresh $PROVISION_VAR_DST" >&2; exit 1; }}
fi

{hook}"#,
            var_section = var_section,
            name = self.config.runtime_name,
            hook = crate::commands::provision_bundle::hook_call(
                &self.config.runtime_name,
                target_arch
            ),
        );

        Ok(script)
    }

    /// Check for a provision result file and perform host-side actions.
    /// Called on Docker Desktop after the container provisioning succeeds.
    pub fn handle_provision_result(&self, out_dir: &std::path::Path) -> Result<()> {
        use crate::utils::provision_result::ProvisionResult;

        let result = match ProvisionResult::read_from_dir(out_dir)? {
            Some(r) => r,
            None => return Ok(()),
        };

        if result.host_action != "burn_removable" {
            if self.config.verbose {
                print_info(
                    &format!("Unknown host_action '{}', skipping.", result.host_action),
                    OutputLevel::Normal,
                );
            }
            return Ok(());
        }

        let image_path = out_dir.join(&result.image);
        if !image_path.exists() {
            return Err(anyhow::anyhow!(
                "Provision result references image '{}' but file not found at {}",
                result.image,
                image_path.display()
            ));
        }

        print_info(
            &format!(
                "Disk image '{}' produced. Starting host-side SD card burning.",
                result.image
            ),
            OutputLevel::Normal,
        );

        #[cfg(target_os = "macos")]
        {
            use crate::utils::disk_writer::DiskWriter;
            let writer = DiskWriter::new(self.config.verbose);
            writer.burn_to_removable(&image_path, self.config.force)?;
        }

        #[cfg(not(target_os = "macos"))]
        {
            print_info(
                &format!(
                    "Host-side SD card burning is not yet supported on this platform.\n\
                     The disk image is available at: {}",
                    image_path.display()
                ),
                OutputLevel::Normal,
            );
        }

        Ok(())
    }

    /// Copy state file from src_dir to container volume before provisioning.
    /// Returns true if the state file existed and was copied, false otherwise.
    async fn copy_state_to_container(
        &self,
        src_dir: &std::path::Path,
        state_file_path: &str,
        container_state_path: &str,
        _target_arch: &str,
        container_image: &str,
    ) -> Result<bool> {
        let host_state_file = src_dir.join(state_file_path);

        // Check if the state file exists on the host
        if !host_state_file.exists() {
            if self.config.verbose {
                print_info(
                    &format!(
                        "No existing state file at {}, starting fresh",
                        host_state_file.display()
                    ),
                    OutputLevel::Verbose,
                );
            }
            return Ok(false);
        }

        if self.config.verbose {
            print_info(
                &format!(
                    "Copying state file from {} to container at {}",
                    host_state_file.display(),
                    container_state_path
                ),
                OutputLevel::Verbose,
            );
        }

        let container_tool = "docker";
        let volume_manager = VolumeManager::new(container_tool.to_string(), self.config.verbose);
        let volume_state = volume_manager.get_or_create_volume(src_dir).await?;

        // Ensure parent directory exists and copy file to container
        let copy_script = format!(
            "mkdir -p \"$(dirname '{container_state_path}')\" && cp '/opt/src/{state_file_path}' '{container_state_path}'"
        );

        let mut copy_cmd = vec![
            container_tool.to_string(),
            "run".to_string(),
            "--rm".to_string(),
        ];

        // Mount the source directory
        copy_cmd.push("-v".to_string());
        copy_cmd.push(format!("{}:/opt/src:ro", src_dir.display()));

        // Mount the volume
        copy_cmd.push("-v".to_string());
        copy_cmd.push(format!("{}:/opt/_avocado:rw", volume_state.volume_name));

        // Add the container image
        copy_cmd.push(container_image.to_string());

        // Add the command
        copy_cmd.push("bash".to_string());
        copy_cmd.push("-c".to_string());
        copy_cmd.push(copy_script);

        if self.config.verbose {
            print_info(
                &format!("Running: {}", copy_cmd.join(" ")),
                OutputLevel::Verbose,
            );
        }

        let mut cmd = crate::utils::engine::command(&copy_cmd[0]);
        cmd.args(&copy_cmd[1..]);
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let status = cmd
            .status()
            .await
            .context("Failed to copy state file to container")?;

        if !status.success() {
            print_info(
                "Warning: Failed to copy state file to container",
                OutputLevel::Normal,
            );
            return Ok(false);
        }

        if self.config.verbose {
            print_info(
                "Successfully copied state file to container",
                OutputLevel::Verbose,
            );
        }

        Ok(true)
    }

    /// Copy state file from container volume back to src_dir after provisioning.
    /// Only copies if the file exists in the container. If the file is empty and
    /// the original didn't exist, no file is copied.
    async fn copy_state_from_container(
        &self,
        src_dir: &std::path::Path,
        state_file_path: &str,
        container_state_path: &str,
        _target_arch: &str,
        _original_existed: bool,
        container_image: &str,
    ) -> Result<()> {
        if self.config.verbose {
            print_info(
                &format!("Checking for state file at {container_state_path} in container"),
                OutputLevel::Verbose,
            );
        }

        let container_tool = "docker";
        let volume_manager = VolumeManager::new(container_tool.to_string(), self.config.verbose);
        let volume_state = volume_manager.get_or_create_volume(src_dir).await?;

        // Check if the state file exists in the container
        let check_script = format!("test -f '{container_state_path}'");

        let mut check_cmd = vec![
            container_tool.to_string(),
            "run".to_string(),
            "--rm".to_string(),
        ];

        check_cmd.push("-v".to_string());
        check_cmd.push(format!("{}:/opt/_avocado:ro", volume_state.volume_name));

        check_cmd.push(container_image.to_string());
        check_cmd.push("bash".to_string());
        check_cmd.push("-c".to_string());
        check_cmd.push(check_script);

        let mut cmd = crate::utils::engine::command(&check_cmd[0]);
        cmd.args(&check_cmd[1..]);
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let status = cmd
            .status()
            .await
            .context("Failed to check state file existence")?;

        if !status.success() {
            // State file doesn't exist in container
            if self.config.verbose {
                print_info(
                    "No state file found in container, nothing to copy back",
                    OutputLevel::Verbose,
                );
            }
            return Ok(());
        }

        // State file exists - copy it back to host
        let host_state_file = src_dir.join(state_file_path);

        if self.config.verbose {
            print_info(
                &format!(
                    "Copying state file from container to {}",
                    host_state_file.display()
                ),
                OutputLevel::Verbose,
            );
        }

        // Ensure parent directory exists on host
        if let Some(parent) = host_state_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Copy from container to host src_dir
        // Note: File ownership is automatically handled by bindfs permission translation
        let copy_script = format!("cp '{container_state_path}' '/opt/src/{state_file_path}'");

        // Use shared SdkContainer for running the command
        let container_helper = SdkContainer::new()
            .with_src_dir(Some(src_dir.to_path_buf()))
            .verbose(self.config.verbose);

        let success = container_helper
            .run_simple_command(container_image, &copy_script, true)
            .await?;

        if !success {
            print_info(
                "Warning: Failed to copy state file from container",
                OutputLevel::Normal,
            );
        } else if self.config.verbose {
            print_info(
                &format!(
                    "Successfully copied state file to {}",
                    host_state_file.display()
                ),
                OutputLevel::Verbose,
            );
        }

        Ok(())
    }

    async fn collect_runtime_extensions(
        &self,
        parsed: &serde_yaml::Value,
        config: &crate::utils::config::Config,
        runtime_name: &str,
        target_arch: &str,
        config_path: &str,
        container_image: &str,
    ) -> Result<Vec<String>> {
        let merged_runtime =
            config.get_merged_runtime_config(runtime_name, target_arch, config_path)?;

        let runtime_dep_table = merged_runtime
            .as_ref()
            .and_then(|value| value.get("packages").and_then(|d| d.as_mapping()))
            .or_else(|| {
                parsed
                    .get("runtimes")
                    .and_then(|r| r.get(runtime_name))
                    .and_then(|runtime_value| runtime_value.get("packages"))
                    .and_then(|d| d.as_mapping())
            });

        let mut extensions = Vec::new();

        if let Some(deps) = runtime_dep_table {
            for dep_spec in deps.values() {
                if let Some(ext_name) = dep_spec.get("extensions").and_then(|v| v.as_str()) {
                    let version = self
                        .resolve_extension_version(
                            parsed,
                            config,
                            config_path,
                            ext_name,
                            dep_spec,
                            container_image,
                            target_arch,
                        )
                        .await?;
                    extensions.push(format!("{ext_name}-{version}"));
                }
            }
        }

        // Deduplicate while preserving declaration order from the config.
        // The order in the extensions array determines merge priority in avocadoctl.
        let mut seen = std::collections::HashSet::new();
        extensions.retain(|ext| seen.insert(ext.clone()));

        Ok(extensions)
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_extension_version(
        &self,
        parsed: &serde_yaml::Value,
        config: &crate::utils::config::Config,
        config_path: &str,
        ext_name: &str,
        dep_spec: &serde_yaml::Value,
        container_image: &str,
        target_arch: &str,
    ) -> Result<String> {
        // If version is explicitly specified with vsn field, use it (unless it's a wildcard)
        if let Some(version) = dep_spec.get("vsn").and_then(|v| v.as_str()) {
            if version != "*" {
                return Ok(version.to_string());
            }
            // If vsn is "*", fall through to query RPM for the actual installed version
        }

        // If external config is specified, try to get version from it
        if let Some(external_config_path) = dep_spec.get("config").and_then(|v| v.as_str()) {
            let external_extensions =
                config.load_external_extensions(config_path, external_config_path)?;
            if let Some(ext_config) = external_extensions.get(ext_name) {
                if let Some(version) = ext_config.get("version").and_then(|v| v.as_str()) {
                    if version != "*" {
                        return Ok(version.to_string());
                    }
                    // If version is "*", fall through to query RPM
                }
            }
            // External config but no version found or version is "*" - query RPM database
            return self
                .query_rpm_version(ext_name, container_image, target_arch)
                .await;
        }

        // Try to get version from local [ext] section
        if let Some(version) = parsed
            .get("extensions")
            .and_then(|ext_section| ext_section.as_mapping())
            .and_then(|ext_table| ext_table.get(ext_name))
            .and_then(|ext_config| ext_config.get("version"))
            .and_then(|v| v.as_str())
        {
            if version != "*" {
                return Ok(version.to_string());
            }
            // If version is "*", fall through to query RPM
        }

        // No version found in config - this is likely a package repository extension
        // Query RPM database for the installed version
        self.query_rpm_version(ext_name, container_image, target_arch)
            .await
    }

    /// Query RPM database for the actual installed version of an extension
    ///
    /// This queries the RPM database in the extension's sysroot at $AVOCADO_EXT_SYSROOTS/{ext_name}
    /// to get the actual installed version. This ensures AVOCADO_EXT_LIST contains
    /// precise version information.
    async fn query_rpm_version(
        &self,
        ext_name: &str,
        container_image: &str,
        target: &str,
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

        let mut query_env = HashMap::new();
        query_env.insert(
            "AVOCADO_RUNTIME".to_string(),
            self.config.runtime_name.clone(),
        );
        let version_query_config = crate::utils::container::RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: version_query_script,
            verbose: self.config.verbose,
            source_environment: true,
            interactive: false,
            runs_on: self.config.runs_on.clone(),
            nfs_port: self.config.nfs_port,
            sdk_arch: self.config.sdk_arch.clone(),
            env_vars: Some(query_env),
            ..Default::default()
        };

        match container_helper
            .run_in_container_with_output(version_query_config)
            .await
        {
            Ok(Some(actual_version)) => {
                let trimmed_version = actual_version.trim();
                if self.config.verbose {
                    print_info(
                        &format!(
                            "Resolved extension '{ext_name}' to version '{trimmed_version}' from RPM database"
                        ),
                        OutputLevel::Normal,
                    );
                }
                Ok(trimmed_version.to_string())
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
}

/// Tell the provision script whether the operator passed `--force`.
///
/// With `--force` the container runs without a TTY, so a script cannot tell
/// "the operator already confirmed" from "nobody confirmed" by probing for a
/// terminal. Always set (`1` or `0`) and inserted last so a value passed with
/// `--env` cannot claim a confirmation that did not happen.
fn insert_provision_force_env(env_vars: &mut HashMap<String, String>, force: bool) {
    env_vars.insert(
        "AVOCADO_PROVISION_FORCE".to_string(),
        if force { "1" } else { "0" }.to_string(),
    );
}

/// Tell the provision script this is a dry run.
///
/// Inserted after the user's `--env` values so `--env
/// AVOCADO_PROVISION_DRY_RUN=0` cannot turn a dry run into a real write.
/// Without the flag nothing is exported here and a user's own value is left
/// as it was.
fn insert_provision_dry_run_env(env_vars: &mut HashMap<String, String>, dry_run: bool) {
    if dry_run {
        env_vars.insert("AVOCADO_PROVISION_DRY_RUN".to_string(), "1".to_string());
    }
}

/// Whether the host-side burn of a produced disk image runs.
///
/// Only Docker Desktop defers the write to the host, and a dry run must not
/// write the removable disk.
fn host_burn_applies(docker_desktop: bool, dry_run: bool) -> bool {
    docker_desktop && !dry_run
}

/// Drop container-arg settings of the env vars the CLI sets for the provision
/// script. Container args come after the generated `-e` flags in every run
/// path, so a later `-e` would win: a profile other than the one the dry-run
/// gate checked, a dry run switched off, or a host mount table the CLI did not
/// bind.
pub(crate) fn strip_cli_owned_provision_env(args: Option<Vec<String>>) -> Option<Vec<String>> {
    const KEYS: [&str; 3] = [
        "AVOCADO_PROVISION_PROFILE",
        "AVOCADO_PROVISION_DRY_RUN",
        "AVOCADO_PROVISION_HOST_MOUNTS",
    ];
    args.map(|a| crate::utils::container::strip_env_args(&a, &KEYS))
}

/// The provision container's args. Priming Docker images runs dockerd in the
/// container, which needs `--privileged`; an explicit `--privileged=<bool>`
/// (e.g. a profile's `container.privileged: false`) is left as set.
pub(crate) fn provision_container_args(
    config: &crate::utils::config::Config,
    profile: Option<&str>,
    cli_args: Option<&Vec<String>>,
    primes_docker: bool,
) -> Option<Vec<String>> {
    let mut args =
        strip_cli_owned_provision_env(config.merge_provision_container_args(profile, cli_args));
    let privilege_set = || {
        args.iter()
            .flatten()
            .flat_map(|a| SdkContainer::parse_container_arg(a))
            .any(|t| t == "--privileged" || t.starts_with("--privileged="))
    };
    if primes_docker && !privilege_set() {
        args.get_or_insert_with(Vec::new)
            .push("--privileged".to_string());
    }
    args
}

/// A profile that sets `live_devices` cannot run under hub USB scoping: the
/// hub's view hides the block device a board re-enumerates as, so the flash
/// would start and fail partway, possibly leaving the board half-flashed.
/// Refused before the container starts.
/// `provision_container_args` behind the hub-scoping refusal, so neither the
/// live path nor bundle replay can build a provision container's args without
/// it. `usb_view` is `AVOCADO_USB_VIEW`.
pub(crate) fn checked_provision_container_args(
    config: &crate::utils::config::Config,
    profile: Option<&str>,
    cli_args: Option<&Vec<String>>,
    primes_docker: bool,
    usb_view: Option<&str>,
) -> Result<Option<Vec<String>>> {
    refuse_live_devices_under_hub_scoping_for(config, profile, usb_view)?;
    Ok(provision_container_args(
        config,
        profile,
        cli_args,
        primes_docker,
    ))
}

fn refuse_live_devices_under_hub_scoping_for(
    config: &crate::utils::config::Config,
    profile: Option<&str>,
    usb_view: Option<&str>,
) -> Result<()> {
    let (Some(view), Some(name)) = (usb_view, profile) else {
        return Ok(());
    };
    let live = config
        .get_provision_profile(name)
        .and_then(|p| p.container.as_ref())
        .is_some_and(|c| c.live_devices == Some(true));
    if live {
        anyhow::bail!(
            "provision profile '{name}' sets container.live_devices, which needs the host's \
             whole /dev, but AVOCADO_USB_VIEW={view} scopes this run to the job's USB view. The \
             flash would fail after the board re-enumerates, so it is not started. Run the \
             profile without hub scoping"
        );
    }
    Ok(())
}

/// Whether the container's provision state file is copied over the host's.
/// A dry run writes nothing, so the host state stays as it was.
fn state_copy_applies(dry_run: bool) -> bool {
    !dry_run
}

/// Whether the runtime is stamped as provisioned. A dry run provisions
/// nothing, so it must not leave a stamp claiming otherwise.
fn provision_stamp_applies(dry_run: bool, no_stamps: bool) -> bool {
    !dry_run && !no_stamps
}

fn provision_completion_message(runtime_name: &str, dry_run: bool) -> String {
    if dry_run {
        "Dry run complete: nothing was written and the runtime was not marked provisioned"
            .to_string()
    } else {
        format!("Successfully provisioned runtime '{runtime_name}'")
    }
}

/// Whether the host's mount table can be bound into the provision container.
///
/// Only a local run against a native Docker daemon shares a kernel with the
/// disk being written. Docker Desktop (macOS) and the avocado-vm run the
/// container in a VM, and `--runs-on` runs it on another machine, so the local
/// table would describe the wrong host.
pub(crate) fn host_mounts_export_applies(
    docker_desktop: bool,
    runs_on: bool,
    vm_routing: bool,
) -> bool {
    !docker_desktop && !runs_on && !vm_routing
}

/// Point the provision library at the bound host mount table.
///
/// Removes any `--env` value first so a caller cannot redirect the check at a
/// file of their choosing, or keep it set when no table was bound. Inserted
/// after the user's env, like the force export.
pub(crate) fn insert_provision_host_mounts_env(
    env_vars: &mut HashMap<String, String>,
    bound: bool,
) {
    env_vars.remove(crate::utils::host_mounts::ENV_VAR);
    if bound {
        env_vars.insert(
            crate::utils::host_mounts::ENV_VAR.to_string(),
            crate::utils::host_mounts::CONTAINER_PATH.to_string(),
        );
    }
}

/// What the hook needs on another machine: the derived env, not the caller's
/// own --env values (per-device or secret ones must not ride along into a
/// bundle that Connect stores and replays), nor the host-mounts file, which a
/// replay never binds.
fn bundle_env_snapshot(
    env_vars: &HashMap<String, String>,
    caller: Option<&HashMap<String, String>>,
) -> HashMap<String, String> {
    let mut snapshot = env_vars.clone();
    for k in caller.into_iter().flat_map(|m| m.keys()) {
        snapshot.remove(k);
    }
    snapshot.remove(crate::utils::host_mounts::ENV_VAR);
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bundle replays on a hub, which never binds this host's mounts file:
    /// the snapshot drops its variable along with the caller's `--env` keys.
    #[test]
    fn a_bundle_snapshot_drops_the_host_mounts_and_caller_env() {
        let env = HashMap::from([
            (
                crate::utils::host_mounts::ENV_VAR.to_string(),
                "/x".to_string(),
            ),
            ("SECRET".to_string(), "s".to_string()),
            ("AVOCADO_PROVISION_FORCE".to_string(), "1".to_string()),
        ]);
        let caller = HashMap::from([("SECRET".to_string(), "s".to_string())]);
        let snap = bundle_env_snapshot(&env, Some(&caller));
        assert_eq!(snap.keys().collect::<Vec<_>>(), ["AVOCADO_PROVISION_FORCE"]);
    }

    fn privileged_count(sdk_args: &str, primes_docker: bool) -> usize {
        let config = crate::utils::config::Config::load_from_str(&format!(
            "sdk:\n  container_args: {sdk_args}\n"
        ))
        .unwrap();
        provision_container_args(&config, None, None, primes_docker)
            .unwrap_or_default()
            .iter()
            .filter(|a| a.as_str() == "--privileged")
            .count()
    }

    /// Priming runs dockerd in the provision container, which needs
    /// `--privileged` whether or not `sdk.container_args` has it.
    #[test]
    fn docker_priming_makes_the_provision_container_privileged_once() {
        assert_eq!(privileged_count(r#"["--network=host"]"#, true), 1);
        assert_eq!(privileged_count("[]", true), 1);
        assert_eq!(privileged_count(r#"["--privileged"]"#, true), 1);
        assert_eq!(
            privileged_count(r#"["--network=host --privileged"]"#, true),
            0,
            "already in a combined entry, not added beside it"
        );
        assert_eq!(privileged_count(r#"["--network=host"]"#, false), 0);
    }

    #[test]
    fn without_docker_images_the_provision_args_are_unchanged() {
        let config = crate::utils::config::Config::load_from_str(
            "sdk:\n  container_args: [\"--network=host\"]\n",
        )
        .unwrap();
        assert_eq!(
            provision_container_args(&config, None, None, false),
            config.merge_provision_container_args(None, None)
        );
    }

    #[test]
    fn docker_priming_keeps_a_profile_that_turns_privileged_off() {
        let config = crate::utils::config::Config::load_from_str(
            r#"
sdk:
  container_args: ["--privileged"]
provision_profiles:
  safe:
    container:
      privileged: false
"#,
        )
        .unwrap();
        assert_eq!(
            provision_container_args(&config, Some("safe"), None, true).unwrap(),
            ["--privileged=false"]
        );
    }

    const LIVE_DEVICES_CONFIG: &str = r#"
sdk:
  container_args: ["--network=host"]
provision_profiles:
  usb-flash:
    container:
      live_devices: true
  plain:
    container_args: ["--rm"]
"#;

    /// A bundle carries the config text `pack_ext_sources` re-serializes;
    /// replay loads it with `Config::load_composed`. `live_devices` must
    /// survive that round trip.
    #[test]
    fn live_devices_survives_a_bundle_pack_and_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("avocado.yaml");
        std::fs::write(&src, LIVE_DEVICES_CONFIG).unwrap();
        let (_, packed) = crate::commands::provision_bundle::pack_ext_sources(
            &src,
            "t",
            &std::collections::HashSet::new(),
            &tmp.path().join("blobs"),
        )
        .unwrap();
        let hub = tmp.path().join("hub");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(hub.join("avocado.yaml"), packed).unwrap();
        let reloaded = Config::load_composed(hub.join("avocado.yaml"), Some("t")).unwrap();
        let profile = reloaded.config.get_provision_profile("usb-flash").unwrap();
        assert_eq!(profile.container.as_ref().unwrap().live_devices, Some(true));
    }

    #[test]
    fn a_hub_scoped_run_refuses_a_profile_that_needs_live_devices() {
        let config = Config::load_from_str(LIVE_DEVICES_CONFIG).unwrap();
        let err = refuse_live_devices_under_hub_scoping_for(
            &config,
            Some("usb-flash"),
            Some("/run/hub-view"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("usb-flash"), "{err}");
        assert!(err.contains("live_devices"), "{err}");
        assert!(err.contains("AVOCADO_USB_VIEW"), "{err}");
    }

    #[test]
    fn live_provision_container_args_refuse_live_devices_under_hub_scoping() {
        let config = Config::load_from_str(LIVE_DEVICES_CONFIG).unwrap();
        let err = checked_provision_container_args(
            &config,
            Some("usb-flash"),
            None,
            false,
            Some("/run/hub-view"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("usb-flash"), "{err}");
        assert!(err.contains("AVOCADO_USB_VIEW"), "{err}");
        let args = checked_provision_container_args(&config, Some("usb-flash"), None, false, None)
            .unwrap()
            .unwrap();
        assert!(args.contains(&"--privileged".to_string()), "{args:?}");
    }

    #[test]
    fn live_devices_outside_hub_scoping_and_other_profiles_are_not_refused() {
        let config = Config::load_from_str(LIVE_DEVICES_CONFIG).unwrap();
        for (profile, view) in [
            (Some("usb-flash"), None),
            (Some("plain"), Some("/run/hub-view")),
            (None, Some("/run/hub-view")),
        ] {
            refuse_live_devices_under_hub_scoping_for(&config, profile, view).unwrap();
        }
    }

    #[test]
    fn dry_run_does_not_copy_state_back() {
        assert!(!state_copy_applies(true));
        assert!(state_copy_applies(false));
    }

    #[test]
    fn dry_run_does_not_write_the_provision_stamp() {
        assert!(!provision_stamp_applies(true, false));
        assert!(!provision_stamp_applies(true, true));
        assert!(provision_stamp_applies(false, false));
        assert!(!provision_stamp_applies(false, true));
    }

    #[test]
    fn dry_run_completion_message_says_nothing_was_written() {
        let msg = provision_completion_message("rt", true);
        assert_eq!(
            msg,
            "Dry run complete: nothing was written and the runtime was not marked provisioned"
        );
        assert_eq!(
            provision_completion_message("rt", false),
            "Successfully provisioned runtime 'rt'"
        );
    }

    #[test]
    fn test_new() {
        let config = RuntimeProvisionConfig {
            runtime_name: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = RuntimeProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime_name, "test-runtime");
        assert_eq!(cmd.config.config_path, "avocado.yaml");
        assert!(!cmd.config.verbose);
        assert!(!cmd.config.force);
        assert_eq!(cmd.config.target, Some("x86_64".to_string()));
        assert_eq!(cmd.config.env_vars, None);
        assert_eq!(cmd.config.out, None);
    }

    #[test]
    fn test_create_provision_script() {
        let config = RuntimeProvisionConfig {
            runtime_name: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = RuntimeProvisionCommand::new(config);

        let script = cmd
            .create_provision_script("x86_64", "# var section")
            .unwrap();

        assert!(script.contains("avocado-provision-x86_64 test-runtime"));
        assert!(script.contains("Running SDK lifecycle hook 'avocado-provision'"));
    }

    #[test]
    fn the_provision_script_refreshes_the_var_image_stone_reads() {
        let config = RuntimeProvisionConfig {
            runtime_name: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = RuntimeProvisionCommand::new(config);
        let script = cmd
            .create_provision_script("x86_64", "# VAR SECTION MARKER")
            .unwrap();

        // Both paths, exactly. The bug this guards against is the two trees
        // drifting apart: stone resolves first-match-wins and silently flashes
        // whichever it finds first.
        assert!(script.contains(
            r#"PROVISION_VAR_SRC="$AVOCADO_PREFIX/runtimes/test-runtime/avocado-image-var-x86_64.btrfs""#
        ));
        assert!(script.contains(
            r#"PROVISION_VAR_DST="$AVOCADO_PREFIX/output/runtimes/test-runtime/stone/avocado-image-var-x86_64.btrfs""#
        ));

        // Ordering is the whole point of the change: the real image must
        // replace the placeholder AFTER the var section builds it and BEFORE
        // the hook hands the tree to stone.
        let var_section = script.find("# VAR SECTION MARKER").unwrap();
        let refresh = script.find("PROVISION_VAR_SRC=").unwrap();
        let hook = script.find("avocado-provision-x86_64").unwrap();
        assert!(
            var_section < refresh && refresh < hook,
            "refresh must sit between the var section and the provision hook"
        );

        // Fails closed: this shell has no `set -e`, and skipping the refresh
        // quietly ships a zero-filled /var.
        assert!(script.contains("exit 1"));
    }

    // NOTE: test_collect_runtime_extensions was removed as it tested the deprecated
    // ext:/vsn: format inside runtime packages. The new format uses an extensions array.

    #[test]
    fn test_new_with_container_args() {
        let container_args = Some(vec![
            "--privileged".to_string(),
            "--network=host".to_string(),
        ]);
        let dnf_args = Some(vec!["--nogpgcheck".to_string()]);

        let config = RuntimeProvisionConfig {
            runtime_name: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: container_args.clone(),
            dnf_args: dnf_args.clone(),
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = RuntimeProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime_name, "test-runtime");
        assert_eq!(cmd.config.config_path, "avocado.yaml");
        assert!(!cmd.config.verbose);
        assert!(!cmd.config.force);
        assert_eq!(cmd.config.target, Some("x86_64".to_string()));
        assert_eq!(cmd.config.env_vars, None);
        assert_eq!(cmd.config.out, None);
        assert_eq!(cmd.config.container_args, container_args);
        assert_eq!(cmd.config.dnf_args, dnf_args);
    }

    #[test]
    fn provision_dry_run_env_is_1_when_dry_run_is_set() {
        let mut env_vars = HashMap::new();
        insert_provision_dry_run_env(&mut env_vars, true);
        assert_eq!(
            env_vars
                .get("AVOCADO_PROVISION_DRY_RUN")
                .map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn provision_dry_run_flag_overrides_a_user_env_value() {
        for user in ["0", "", "false", "anything"] {
            let mut env_vars = HashMap::new();
            env_vars.insert("AVOCADO_PROVISION_DRY_RUN".to_string(), user.to_string());
            insert_provision_dry_run_env(&mut env_vars, true);
            assert_eq!(
                env_vars
                    .get("AVOCADO_PROVISION_DRY_RUN")
                    .map(String::as_str),
                Some("1"),
                "--env AVOCADO_PROVISION_DRY_RUN={user:?} must not defeat --dry-run"
            );
        }
    }

    #[test]
    fn provision_dry_run_env_is_not_exported_without_the_flag() {
        let mut env_vars = HashMap::new();
        insert_provision_dry_run_env(&mut env_vars, false);
        assert!(!env_vars.contains_key("AVOCADO_PROVISION_DRY_RUN"));
        assert!(env_vars.is_empty());
    }

    #[test]
    fn provision_dry_run_env_without_the_flag_leaves_a_user_value_alone() {
        let mut env_vars = HashMap::new();
        env_vars.insert("AVOCADO_PROVISION_DRY_RUN".to_string(), "0".to_string());
        insert_provision_dry_run_env(&mut env_vars, false);
        assert_eq!(
            env_vars
                .get("AVOCADO_PROVISION_DRY_RUN")
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn host_burn_runs_on_docker_desktop_only_outside_a_dry_run() {
        assert!(host_burn_applies(true, false));
        assert!(!host_burn_applies(true, true));
        assert!(!host_burn_applies(false, false));
        assert!(!host_burn_applies(false, true));
    }

    #[test]
    fn provision_force_env_is_1_when_force_is_set() {
        let mut env_vars = HashMap::new();
        insert_provision_force_env(&mut env_vars, true);
        assert_eq!(
            env_vars.get("AVOCADO_PROVISION_FORCE").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn provision_force_env_is_0_when_force_is_not_set() {
        let mut env_vars = HashMap::new();
        insert_provision_force_env(&mut env_vars, false);
        assert_eq!(
            env_vars.get("AVOCADO_PROVISION_FORCE").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn provision_force_env_overrides_a_value_passed_with_env() {
        // `--env AVOCADO_PROVISION_FORCE=1` must not let a run without
        // --force claim the operator already confirmed.
        let mut env_vars = HashMap::new();
        env_vars.insert("AVOCADO_PROVISION_FORCE".to_string(), "1".to_string());
        insert_provision_force_env(&mut env_vars, false);
        assert_eq!(
            env_vars.get("AVOCADO_PROVISION_FORCE").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn host_mounts_env_points_at_the_fixed_container_path_when_bound() {
        let mut env_vars = HashMap::new();
        insert_provision_host_mounts_env(&mut env_vars, true);
        assert_eq!(
            env_vars
                .get("AVOCADO_PROVISION_HOST_MOUNTS")
                .map(String::as_str),
            Some("/run/avocado-provision/host-mounts")
        );
    }

    #[test]
    fn host_mounts_env_replaces_a_value_passed_with_env() {
        let mut env_vars = HashMap::new();
        env_vars.insert(
            "AVOCADO_PROVISION_HOST_MOUNTS".to_string(),
            "/tmp/forged".to_string(),
        );
        insert_provision_host_mounts_env(&mut env_vars, true);
        assert_eq!(
            env_vars
                .get("AVOCADO_PROVISION_HOST_MOUNTS")
                .map(String::as_str),
            Some("/run/avocado-provision/host-mounts")
        );
    }

    #[test]
    fn host_mounts_env_is_stripped_when_not_bound_even_if_env_names_it() {
        let mut env_vars = HashMap::new();
        env_vars.insert(
            "AVOCADO_PROVISION_HOST_MOUNTS".to_string(),
            "/tmp/forged".to_string(),
        );
        insert_provision_host_mounts_env(&mut env_vars, false);
        assert!(!env_vars.contains_key("AVOCADO_PROVISION_HOST_MOUNTS"));
    }

    #[test]
    fn host_mounts_env_is_left_unset_when_not_bound() {
        let mut env_vars = HashMap::new();
        insert_provision_host_mounts_env(&mut env_vars, false);
        assert!(!env_vars.contains_key("AVOCADO_PROVISION_HOST_MOUNTS"));
    }

    #[test]
    fn host_mounts_are_exported_only_for_a_local_native_docker_run() {
        assert!(host_mounts_export_applies(false, false, false));
        assert!(
            !host_mounts_export_applies(true, false, false),
            "docker desktop / macOS"
        );
        assert!(!host_mounts_export_applies(false, true, false), "--runs-on");
        assert!(
            !host_mounts_export_applies(false, false, true),
            "VM routing"
        );
    }

    #[test]
    fn host_mounts_export_leaves_the_force_export_intact() {
        let mut env_vars = HashMap::new();
        insert_provision_host_mounts_env(&mut env_vars, true);
        insert_provision_force_env(&mut env_vars, true);
        assert_eq!(
            env_vars.get("AVOCADO_PROVISION_FORCE").map(String::as_str),
            Some("1")
        );
        assert!(env_vars.contains_key("AVOCADO_PROVISION_HOST_MOUNTS"));
    }

    #[test]
    fn test_new_with_env_vars() {
        let mut env_vars = HashMap::new();
        env_vars.insert("AVOCADO_DEVICE_ID".to_string(), "device123".to_string());
        env_vars.insert(
            "AVOCADO_PROVISION_PROFILE".to_string(),
            "production".to_string(),
        );

        let config = RuntimeProvisionConfig {
            runtime_name: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: Some(env_vars.clone()),
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = RuntimeProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime_name, "test-runtime");
        assert_eq!(cmd.config.config_path, "avocado.yaml");
        assert_eq!(cmd.config.env_vars, Some(env_vars));
    }

    // Both `avocado provision` and `avocado runtime provision` must reach the
    // dry-run gate. With no `.avocado-state` the gate refuses before any
    // container starts, so this runs without docker.
    #[tokio::test]
    async fn runtime_provision_dry_run_is_gated_before_any_container() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("avocado.yaml");
        std::fs::write(
            &cfg,
            r#"
default_target: qemux86-64
sdk:
  image: example/sdk:latest
runtimes:
  rt:
    target: qemux86-64
"#,
        )
        .unwrap();
        let mut cmd = RuntimeProvisionCommand::new(RuntimeProvisionConfig {
            runtime_name: "rt".to_string(),
            config_path: cfg.to_str().unwrap().to_string(),
            verbose: false,
            force: false,
            dry_run: true,
            target: Some("qemux86-64".to_string()),
            target_board: None,
            provision_profile: Some("p".to_string()),
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        });
        let err = cmd.execute().await.unwrap_err();
        assert!(format!("{err:#}").contains("stone manifest could not be read"));
    }

    // Container args land after the generated `-e` flags, so a later `-e`
    // would replace a value the CLI set, and AVOCADO_PROVISION_PROFILE there
    // would run a profile the dry-run gate never checked.
    #[test]
    fn container_args_cannot_override_cli_owned_provision_env() {
        let args = vec![
            "-e AVOCADO_PROVISION_PROFILE=emmc".to_string(),
            "--env=AVOCADO_PROVISION_DRY_RUN=0".to_string(),
            "-e".to_string(),
            "AVOCADO_PROVISION_HOST_MOUNTS=/tmp/m".to_string(),
            "-e AVOCADO_DEVICE_ID=d1".to_string(),
            "--privileged".to_string(),
        ];
        assert_eq!(
            strip_cli_owned_provision_env(Some(args)),
            Some(vec![
                "-e".to_string(),
                "AVOCADO_DEVICE_ID=d1".to_string(),
                "--privileged".to_string()
            ])
        );
        assert_eq!(strip_cli_owned_provision_env(None), None);
    }

    // Docker accepts `-ie K=V` as `-i -e K=V`. Appended after the generated
    // `-e AVOCADO_PROVISION_DRY_RUN=1`, an unstripped cluster would win and turn
    // the dry run into a real write. The assertion is on the environment the
    // container ends up with, and the other flag in the cluster must survive.
    #[test]
    fn clustered_short_env_flags_cannot_override_cli_owned_provision_env() {
        let generated = ["-e", "AVOCADO_PROVISION_DRY_RUN=1"].map(String::from);
        for cluster in [
            vec!["-de AVOCADO_PROVISION_DRY_RUN=0".to_string()],
            vec!["-de".to_string(), "AVOCADO_PROVISION_DRY_RUN=0".to_string()],
            vec!["-deAVOCADO_PROVISION_DRY_RUN=0".to_string()],
        ] {
            let kept = strip_cli_owned_provision_env(Some(cluster.clone())).unwrap();
            let mut argv: Vec<String> = generated.to_vec();
            argv.extend(kept.clone());
            let (set, _) = crate::utils::container::scan_env_args(&argv);
            let last = set
                .iter()
                .rev()
                .find(|(k, _)| k == "AVOCADO_PROVISION_DRY_RUN")
                .and_then(|(_, v)| v.clone());
            assert_eq!(last.as_deref(), Some("1"), "{cluster:?} -> {kept:?}");
            assert!(kept.contains(&"-d".to_string()), "{cluster:?} -> {kept:?}");
        }
    }

    // A runtime's `stone_include_paths` puts a project dir ahead of the staged
    // manifest in `stone provision -i`, so the gate must refuse from config
    // alone, before it reads anything.
    #[tokio::test]
    async fn runtime_provision_dry_run_refuses_config_stone_include_paths() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("avocado.yaml");
        std::fs::write(
            &cfg,
            r#"
default_target: qemux86-64
sdk:
  image: example/sdk:latest
runtimes:
  rt:
    target: qemux86-64
    stone_include_paths:
      - stone
"#,
        )
        .unwrap();
        let mut cmd = RuntimeProvisionCommand::new(RuntimeProvisionConfig {
            runtime_name: "rt".to_string(),
            config_path: cfg.to_str().unwrap().to_string(),
            verbose: false,
            force: false,
            dry_run: true,
            target: Some("qemux86-64".to_string()),
            target_board: None,
            provision_profile: Some("p".to_string()),
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        });
        let err = cmd.execute().await.unwrap_err();
        assert!(
            format!("{err:#}").contains("stone include paths"),
            "{err:#}"
        );
    }
}
