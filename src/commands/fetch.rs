use anyhow::{Context, Result};
use std::sync::Arc;

use crate::utils::{
    config::{ComposedConfig, Config},
    container::{RunConfig, SdkContainer},
    output::{print_error, print_info, print_success, OutputLevel},
    target::resolve_target_required,
};

/// Container configuration for fetch operations
struct ContainerConfig<'a> {
    helper: &'a SdkContainer,
    image: &'a str,
    target_arch: &'a str,
    repo_url: Option<&'a String>,
    repo_release: Option<&'a String>,
    feeds: Option<&'a crate::utils::feeds::FeedMaterialization>,
    container_args: &'a Option<Vec<String>>,
}

/// Command to fetch and refresh repository metadata for sysroots
pub struct FetchCommand {
    config_path: String,
    verbose: bool,
    extension: Option<String>,
    runtime: Option<String>,
    target: Option<String>,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
    sdk_arch: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
}

impl FetchCommand {
    pub fn new(
        config_path: String,
        verbose: bool,
        extension: Option<String>,
        runtime: Option<String>,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            config_path,
            verbose,
            extension,
            runtime,
            target,
            container_args,
            dnf_args,
            sdk_arch: None,
            composed_config: None,
        }
    }

    /// Set SDK container architecture for cross-arch emulation
    pub fn with_sdk_arch(mut self, sdk_arch: Option<String>) -> Self {
        self.sdk_arch = sdk_arch;
        self
    }

    /// Set pre-composed configuration to avoid reloading
    #[allow(dead_code)]
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    pub async fn execute(&self) -> Result<()> {
        // Use provided config or load fresh
        let composed = match &self.composed_config {
            Some(cc) => Arc::clone(cc),
            None => Arc::new(
                Config::load_composed(&self.config_path, self.target.as_deref())
                    .with_context(|| format!("Failed to load config from {}", self.config_path))?,
            ),
        };
        let config = &composed.config;
        let config_toml = &composed.merged_value;

        // Resolve target architecture
        let target_arch = resolve_target_required(self.target.as_deref(), config)?;

        // Resolve & apply the reproducible snapshot pin before refreshing
        // metadata, so `fetch` caches the pinned snapshot's repodata (and
        // auto-pins on first run) rather than the advancing live head.
        crate::utils::snapshot::resolve_and_apply_for(config, &self.config_path, &target_arch)
            .await?;

        // Probe the feeds before the first dnf or download work. `fetch`
        // refreshes metadata only and has no `--runs-on`.
        config
            .preflight_feeds_once(
                &target_arch,
                &self.config_path,
                &[crate::utils::feeds::FeedStage::Ext],
                false,
                false,
            )
            .await?;

        // Get container configuration from interpolated config
        let container_image = config
            .get_sdk_image()
            .ok_or_else(|| anyhow::anyhow!("No SDK container image specified in configuration."))?;

        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Initialize container helper
        let container_helper = SdkContainer::new();

        // Pull the latest SDK container image
        self.pull_sdk_image(container_image).await?;
        // Same resolution every other command uses (env > distro.repo, named or
        // inline > legacy sdk.*); reading raw `sdk.repo_url` here missed all of those.
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let feeds = config
            .materialize_feeds(
                &target_arch,
                crate::utils::feeds::FeedStage::Ext,
                &self.config_path,
            )
            .await?;

        // Determine what to fetch based on arguments
        match (&self.extension, &self.runtime) {
            (Some(extension), None) => {
                // Fetch for specific extension
                let container_config = ContainerConfig {
                    helper: &container_helper,
                    image: container_image,
                    target_arch: &target_arch,
                    repo_url: repo_url.as_ref(),
                    feeds: feeds.as_ref(),
                    repo_release: repo_release.as_ref(),
                    container_args: &merged_container_args,
                };
                self.fetch_extension_metadata(config_toml, extension, &container_config)
                    .await?;
            }
            (None, Some(runtime)) => {
                // Fetch for specific runtime
                let container_config = ContainerConfig {
                    helper: &container_helper,
                    image: container_image,
                    target_arch: &target_arch,
                    repo_url: repo_url.as_ref(),
                    feeds: feeds.as_ref(),
                    repo_release: repo_release.as_ref(),
                    container_args: &merged_container_args,
                };
                self.fetch_runtime_metadata(config_toml, runtime, &container_config)
                    .await?;
            }
            (None, None) => {
                // Fetch for all sysroots
                let container_config = ContainerConfig {
                    helper: &container_helper,
                    image: container_image,
                    target_arch: &target_arch,
                    repo_url: repo_url.as_ref(),
                    feeds: feeds.as_ref(),
                    repo_release: repo_release.as_ref(),
                    container_args: &merged_container_args,
                };
                self.fetch_all_metadata(config_toml, &container_config)
                    .await?;
            }
            (Some(_), Some(_)) => {
                return Err(anyhow::anyhow!(
                    "Cannot specify both --extension and --runtime. Choose one or neither for all sysroots."
                ));
            }
        }

        print_success("Repository metadata fetch completed.", OutputLevel::Normal);
        Ok(())
    }

    async fn fetch_extension_metadata(
        &self,
        config_toml: &serde_yaml::Value,
        extension: &str,
        container_config: &ContainerConfig<'_>,
    ) -> Result<()> {
        print_info(
            &format!("Fetching repository metadata for extension '{extension}'"),
            OutputLevel::Normal,
        );

        // Check if extension exists in configuration
        if config_toml
            .get("extensions")
            .and_then(|ext| ext.get(extension))
            .is_none()
        {
            return Err(anyhow::anyhow!(
                "Extension '{extension}' not found in configuration"
            ));
        }

        // Check if extension sysroot exists
        let check_command = format!("[ -d $AVOCADO_EXT_SYSROOTS/{extension} ]");
        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: check_command,
            verbose: self.verbose,
            source_environment: false,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let sysroot_exists = container_config.helper.run_in_container(run_config).await?;

        if !sysroot_exists {
            print_error(
                &format!("Extension sysroot '{extension}' does not exist. Run 'avocado ext install {extension}' first."),
                OutputLevel::Normal,
            );
            return Err(anyhow::anyhow!("Extension sysroot not found"));
        }

        // Run DNF makecache for the extension sysroot
        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        let makecache_command = format!(
            r#"
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/ext-rpm-config \
RPM_ETCCONFIGDIR=$DNF_SDK_TARGET_PREFIX \
$DNF_SDK_HOST \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot=$AVOCADO_EXT_SYSROOTS/{extension} \
    {dnf_args_str} \
    makecache
"#
        );

        if self.verbose {
            print_info(
                &format!("Running command: {makecache_command}"),
                OutputLevel::Normal,
            );
        }

        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: makecache_command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let success = container_config.helper.run_in_container(run_config).await?;

        if !success {
            return Err(anyhow::anyhow!(
                "Failed to fetch metadata for extension '{extension}'"
            ));
        }

        print_success(
            &format!("Successfully fetched metadata for extension '{extension}'"),
            OutputLevel::Normal,
        );
        Ok(())
    }

    async fn fetch_runtime_metadata(
        &self,
        config_toml: &serde_yaml::Value,
        runtime: &str,
        container_config: &ContainerConfig<'_>,
    ) -> Result<()> {
        print_info(
            &format!("Fetching repository metadata for runtime '{runtime}'"),
            OutputLevel::Normal,
        );

        // Check if runtime exists in configuration
        if config_toml
            .get("runtimes")
            .and_then(|rt| rt.get(runtime))
            .is_none()
        {
            return Err(anyhow::anyhow!(
                "Runtime '{runtime}' not found in configuration"
            ));
        }

        // Check if runtime sysroot exists
        let installroot_path = format!("$AVOCADO_PREFIX/runtimes/{runtime}");
        let check_command = format!("[ -d {installroot_path} ]");
        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: check_command,
            verbose: self.verbose,
            source_environment: false,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let sysroot_exists = container_config.helper.run_in_container(run_config).await?;

        if !sysroot_exists {
            print_error(
                &format!("Runtime sysroot '{runtime}' does not exist. Run 'avocado runtime install {runtime}' first."),
                OutputLevel::Normal,
            );
            return Err(anyhow::anyhow!("Runtime sysroot not found"));
        }

        // Run DNF makecache for the runtime sysroot
        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        let makecache_command = format!(
            r#"
RPM_ETCCONFIGDIR="$DNF_SDK_TARGET_PREFIX" \
$DNF_SDK_HOST \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot={installroot_path} \
    {dnf_args_str} \
    makecache
"#
        );

        if self.verbose {
            print_info(
                &format!("Running command: {makecache_command}"),
                OutputLevel::Normal,
            );
        }

        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: makecache_command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let success = container_config.helper.run_in_container(run_config).await?;

        if !success {
            return Err(anyhow::anyhow!(
                "Failed to fetch metadata for runtime '{runtime}'"
            ));
        }

        print_success(
            &format!("Successfully fetched metadata for runtime '{runtime}'"),
            OutputLevel::Normal,
        );
        Ok(())
    }

    async fn fetch_all_metadata(
        &self,
        config_toml: &serde_yaml::Value,
        container_config: &ContainerConfig<'_>,
    ) -> Result<()> {
        print_info(
            "Fetching repository metadata for all sysroots",
            OutputLevel::Normal,
        );

        // 1. Fetch SDK host metadata
        self.fetch_sdk_host_metadata(container_config).await?;

        // 2. Fetch rootfs metadata (non-fatal if sysroot doesn't exist yet)
        if let Err(e) = self.fetch_rootfs_metadata(container_config).await {
            print_error(
                &format!("Failed to fetch rootfs metadata: {e}"),
                OutputLevel::Normal,
            );
        }

        // 3. Fetch SDK target sysroot metadata (non-fatal if sysroot doesn't exist yet)
        if let Err(e) = self.fetch_sdk_target_metadata(container_config).await {
            print_error(
                &format!("Failed to fetch SDK target sysroot metadata: {e}"),
                OutputLevel::Normal,
            );
        }

        // 4. Fetch all extension metadata (including nested external extensions)
        if let Some(extensions) = config_toml
            .get("extensions")
            .and_then(|ext| ext.as_mapping())
        {
            for extension_name_val in extensions.keys() {
                if let Some(extension_name) = extension_name_val.as_str() {
                    if let Err(e) = self
                        .fetch_extension_metadata(config_toml, extension_name, container_config)
                        .await
                    {
                        print_error(
                            &format!(
                                "Failed to fetch metadata for extension '{extension_name}': {e}"
                            ),
                            OutputLevel::Normal,
                        );
                        // Continue with other extensions instead of failing completely
                    }
                }
            }
        }

        // 5. Fetch all runtime metadata
        if let Some(runtimes) = config_toml.get("runtimes").and_then(|rt| rt.as_mapping()) {
            for runtime_name_val in runtimes.keys() {
                if let Some(runtime_name) = runtime_name_val.as_str() {
                    if let Err(e) = self
                        .fetch_runtime_metadata(config_toml, runtime_name, container_config)
                        .await
                    {
                        print_error(
                            &format!("Failed to fetch metadata for runtime '{runtime_name}': {e}"),
                            OutputLevel::Normal,
                        );
                        // Continue with other runtimes instead of failing completely
                    }
                }
            }
        }

        Ok(())
    }

    async fn fetch_sdk_host_metadata(&self, container_config: &ContainerConfig<'_>) -> Result<()> {
        print_info("Fetching SDK host metadata", OutputLevel::Normal);

        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        let makecache_command = format!(
            r#"
# Auto-initialize minimal SDK environment if not yet set up for this target
if [ ! -d "$AVOCADO_SDK_PREFIX/usr/lib/rpm" ]; then
    echo "[INFO] SDK not initialized for target, initializing minimal SDK environment..."
    mkdir -p $AVOCADO_SDK_PREFIX/etc
    mkdir -p $AVOCADO_SDK_PREFIX/var/cache
    mkdir -p $AVOCADO_SDK_PREFIX/var/log
    mkdir -p $AVOCADO_SDK_PREFIX/var/lib/dnf
    mkdir -p $AVOCADO_SDK_PREFIX/usr/lib/rpm
    cp /etc/rpmrc $AVOCADO_SDK_PREFIX/etc/
    cp -r /etc/rpm $AVOCADO_SDK_PREFIX/etc/
    cp -r /etc/dnf $AVOCADO_SDK_PREFIX/etc/
    cp -r /etc/yum.repos.d $AVOCADO_SDK_PREFIX/etc/
    cp -r /usr/lib/rpm/* $AVOCADO_SDK_PREFIX/usr/lib/rpm/
    sed -i "s|^%_usr[[:space:]]*/usr$|%_usr                   $AVOCADO_SDK_PREFIX/usr|" $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros
    sed -i "s|^%_var[[:space:]]*/var$|%_var                   $AVOCADO_SDK_PREFIX/var|" $AVOCADO_SDK_PREFIX/usr/lib/rpm/macros
    # Restore custom repo URL after copying container defaults
    if [ -n "$AVOCADO_SDK_REPO_URL" ]; then
        mkdir -p $AVOCADO_SDK_PREFIX/etc/dnf/vars
        echo "$AVOCADO_SDK_REPO_URL" > $AVOCADO_SDK_PREFIX/etc/dnf/vars/repo_url
    fi
fi

RPM_CONFIGDIR="$AVOCADO_SDK_PREFIX/usr/lib/rpm" \
RPM_ETCCONFIGDIR="$AVOCADO_SDK_PREFIX" \
$DNF_SDK_HOST $DNF_SDK_HOST_OPTS $DNF_SDK_HOST_REPO_CONF \
    {dnf_args_str} \
    makecache
"#
        );

        if self.verbose {
            print_info(
                &format!("Running command: {makecache_command}"),
                OutputLevel::Normal,
            );
        }

        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: makecache_command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let success = container_config.helper.run_in_container(run_config).await?;

        if !success {
            return Err(anyhow::anyhow!("Failed to fetch SDK host metadata"));
        }

        print_success(
            "Successfully fetched SDK host metadata",
            OutputLevel::Normal,
        );
        Ok(())
    }

    async fn fetch_rootfs_metadata(&self, container_config: &ContainerConfig<'_>) -> Result<()> {
        print_info("Fetching rootfs metadata", OutputLevel::Normal);

        // Check if rootfs exists
        let check_command = "[ -d $AVOCADO_PREFIX/rootfs ]";
        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: check_command.to_string(),
            verbose: self.verbose,
            source_environment: false,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let rootfs_exists = container_config.helper.run_in_container(run_config).await?;

        if !rootfs_exists {
            print_info(
                "Rootfs sysroot does not exist yet. Skipping metadata fetch. Run 'avocado sdk install' to create it.",
                OutputLevel::Normal,
            );
            return Ok(());
        }

        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        let makecache_command = format!(
            r#"
RPM_ETCCONFIGDIR="$DNF_SDK_TARGET_PREFIX" \
$DNF_SDK_HOST \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot=$AVOCADO_PREFIX/rootfs \
    {dnf_args_str} \
    makecache
"#
        );

        if self.verbose {
            print_info(
                &format!("Running command: {makecache_command}"),
                OutputLevel::Normal,
            );
        }

        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: makecache_command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let success = container_config.helper.run_in_container(run_config).await?;

        if !success {
            return Err(anyhow::anyhow!("Failed to fetch rootfs metadata"));
        }

        print_success("Successfully fetched rootfs metadata", OutputLevel::Normal);
        Ok(())
    }

    async fn fetch_sdk_target_metadata(
        &self,
        container_config: &ContainerConfig<'_>,
    ) -> Result<()> {
        print_info("Fetching SDK target sysroot metadata", OutputLevel::Normal);

        // Check if SDK target sysroot exists
        let check_command = "[ -d $AVOCADO_PREFIX/sdk/target-sysroot ]";
        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: check_command.to_string(),
            verbose: self.verbose,
            source_environment: false,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let target_sysroot_exists = container_config.helper.run_in_container(run_config).await?;

        if !target_sysroot_exists {
            print_info(
                "SDK target sysroot does not exist yet. Skipping metadata fetch. Run 'avocado sdk install' to create it.",
                OutputLevel::Normal,
            );
            return Ok(());
        }

        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        let makecache_command = format!(
            r#"
RPM_ETCCONFIGDIR=$DNF_SDK_TARGET_PREFIX \
$DNF_SDK_HOST \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot=$AVOCADO_PREFIX/sdk/target-sysroot \
    {dnf_args_str} \
    makecache
"#
        );

        if self.verbose {
            print_info(
                &format!("Running command: {makecache_command}"),
                OutputLevel::Normal,
            );
        }

        let run_config = RunConfig {
            container_image: container_config.image.to_string(),
            target: container_config.target_arch.to_string(),
            command: makecache_command,
            verbose: self.verbose,
            source_environment: true,
            interactive: false,
            repo_url: container_config.repo_url.cloned(),
            feeds: container_config.feeds.cloned(),
            repo_release: container_config.repo_release.cloned(),
            container_args: container_config.container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        let success = container_config.helper.run_in_container(run_config).await?;

        if !success {
            return Err(anyhow::anyhow!(
                "Failed to fetch SDK target sysroot metadata"
            ));
        }

        print_success(
            "Successfully fetched SDK target sysroot metadata",
            OutputLevel::Normal,
        );
        Ok(())
    }

    async fn pull_sdk_image(&self, container_image: &str) -> Result<()> {
        print_info(
            &format!("Pulling latest SDK container image: {container_image}"),
            OutputLevel::Normal,
        );

        // Determine the container tool to use (docker or podman)
        let container_tool =
            std::env::var("AVOCADO_CONTAINER_TOOL").unwrap_or_else(|_| "docker".to_string());

        if self.verbose {
            print_info(
                &format!("Running command: {container_tool} pull {container_image}"),
                OutputLevel::Normal,
            );
        }

        let mut cmd = crate::utils::engine::command(&container_tool);
        cmd.arg("pull").arg(container_image);

        let output = cmd.output().await?;

        if output.status.success() {
            print_success(
                &format!("Successfully pulled SDK container image: {container_image}"),
                OutputLevel::Normal,
            );
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            print_error(
                &format!("Failed to pull SDK container image: {stderr}"),
                OutputLevel::Normal,
            );
            Err(anyhow::anyhow!(
                "Failed to pull SDK container image: {stderr}"
            ))
        }
    }
}
