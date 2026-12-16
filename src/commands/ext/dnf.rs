use crate::utils::feeds::FeedStage;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;

use crate::utils::config::{ComposedConfig, Config, ExtensionLocation};
use crate::utils::container::{RunConfig, SdkContainer};
use crate::utils::output::{print_error, print_info, print_success, OutputLevel};
use crate::utils::target::resolve_target_required;

pub struct ExtDnfCommand {
    config_path: String,
    extension: String,
    command: Vec<String>,
    verbose: bool,
    target: Option<String>,
    container_args: Option<Vec<String>>,
    dnf_args: Option<Vec<String>>,
    sdk_arch: Option<String>,
    runtime: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
}

impl ExtDnfCommand {
    pub fn new(
        config_path: String,
        extension: String,
        command: Vec<String>,
        verbose: bool,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            config_path,
            extension,
            command,
            verbose,
            target,
            container_args,
            dnf_args,
            sdk_arch: None,
            runtime: None,
            composed_config: None,
        }
    }

    /// Set SDK container architecture for cross-arch emulation
    pub fn with_sdk_arch(mut self, sdk_arch: Option<String>) -> Self {
        self.sdk_arch = sdk_arch;
        self
    }

    /// Set the runtime context. See [`super::build::ExtBuildCommand::with_runtime`].
    pub fn with_runtime(mut self, runtime: Option<String>) -> Self {
        self.runtime = runtime;
        self
    }

    fn runtime_env_vars(&self) -> Option<HashMap<String, String>> {
        self.runtime.as_ref().map(|rt| {
            let mut m = HashMap::new();
            m.insert("AVOCADO_RUNTIME".to_string(), rt.clone());
            m
        })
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
                    .context("Failed to load composed config")?,
            ),
        };
        let config = &composed.config;
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());
        let parsed = &composed.merged_value;

        let target = self.resolve_target_architecture(config)?;
        let extension_location = self.find_extension_in_dependency_tree(config, &target)?;
        let container_image = self.get_container_image(config)?;

        // Get repo_url and repo_release from config
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();
        let feeds = config
            .materialize_feeds(&target, FeedStage::Ext, &self.config_path)
            .await?;

        self.execute_dnf_command(
            parsed,
            &container_image,
            &target,
            repo_url.as_ref(),
            repo_release.as_ref(),
            feeds.as_ref(),
            &merged_container_args,
            &extension_location,
        )
        .await
    }

    fn find_extension_in_dependency_tree(
        &self,
        config: &Config,
        target: &str,
    ) -> Result<ExtensionLocation> {
        match config.find_extension_in_dependency_tree(
            &self.config_path,
            &self.extension,
            target,
        )? {
            Some(location) => {
                if self.verbose {
                    match &location {
                        ExtensionLocation::Local { name, config_path } => {
                            print_info(
                                &format!(
                                    "Found local extension '{name}' in config '{config_path}'"
                                ),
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
                Ok(location)
            }
            None => {
                print_error(
                    &format!("Extension '{}' not found in configuration.", self.extension),
                    OutputLevel::Normal,
                );
                Err(anyhow::anyhow!("Extension not found"))
            }
        }
    }

    fn get_container_image(&self, config: &Config) -> Result<String> {
        config
            .get_sdk_image()
            .map(|s| s.to_string())
            .ok_or_else(|| {
                anyhow::anyhow!("No container image specified in config under 'sdk.image'.")
            })
    }

    fn resolve_target_architecture(&self, config: &crate::utils::config::Config) -> Result<String> {
        resolve_target_required(self.target.as_deref(), config)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_dnf_command(
        &self,
        parsed: &serde_yaml::Value,
        container_image: &str,
        target: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
        extension_location: &ExtensionLocation,
    ) -> Result<()> {
        let container_helper = SdkContainer::new();

        // Perform extension setup first
        self.setup_extension_environment(
            parsed,
            &container_helper,
            container_image,
            target,
            repo_url,
            repo_release,
            feeds,
            merged_container_args,
            extension_location,
        )
        .await?;

        // Build and execute DNF command
        let dnf_command = self.build_dnf_command(extension_location);
        self.run_dnf_command(
            &container_helper,
            container_image,
            target,
            &dnf_command,
            repo_url,
            repo_release,
            feeds,
            merged_container_args,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn setup_extension_environment(
        &self,
        _config: &serde_yaml::Value,
        container_helper: &SdkContainer,
        container_image: &str,
        target: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
        extension_location: &ExtensionLocation,
    ) -> Result<()> {
        let extension_name = match extension_location {
            ExtensionLocation::Local { name, .. } => name,
            ExtensionLocation::Remote { name, .. } => name,
        };
        let check_cmd = format!("test -d $AVOCADO_EXT_SYSROOTS/{extension_name}");

        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: check_cmd,
            verbose: self.verbose,
            source_environment: false, // don't source environment
            interactive: false,
            repo_url: repo_url.cloned(),
            feeds: feeds.cloned(),
            repo_release: repo_release.cloned(),
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let dir_exists = container_helper.run_in_container(config).await?;

        if !dir_exists {
            // TODO: does this actually need the repo release + url ??
            self.create_extension_directory(
                container_helper,
                container_image,
                target,
                repo_url,
                repo_release,
                feeds,
                merged_container_args,
                extension_location,
            )
            .await?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_extension_directory(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
        extension_location: &ExtensionLocation,
    ) -> Result<()> {
        let extension_name = match extension_location {
            ExtensionLocation::Local { name, .. } => name,
            ExtensionLocation::Remote { name, .. } => name,
        };
        let setup_cmd = format!(
            "mkdir -p $AVOCADO_EXT_SYSROOTS/{extension_name}/var/lib && cp -rf $AVOCADO_PREFIX/rootfs/var/lib/rpm $AVOCADO_EXT_SYSROOTS/{extension_name}/var/lib"
        );

        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: setup_cmd,
            verbose: self.verbose,
            source_environment: false, // don't source environment
            interactive: false,
            repo_url: repo_url.cloned(),
            feeds: feeds.cloned(),
            repo_release: repo_release.cloned(),
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let setup_success = container_helper.run_in_container(config).await?;

        if !setup_success {
            print_error(
                &format!("Failed to set up extension directory for '{extension_name}'."),
                OutputLevel::Normal,
            );
            return Err(anyhow::anyhow!("Failed to create extension directory"));
        }

        if self.verbose {
            print_info(
                &format!("Created extension directory for '{extension_name}'."),
                OutputLevel::Normal,
            );
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_dnf_command(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target: &str,
        dnf_command: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        merged_container_args: &Option<Vec<String>>,
    ) -> Result<()> {
        if self.verbose {
            print_info(
                &format!("Running DNF command: {dnf_command}"),
                OutputLevel::Normal,
            );
        }

        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: dnf_command.to_string(),
            verbose: self.verbose,
            source_environment: false, // don't source environment
            interactive: true,
            repo_url: repo_url.cloned(),
            feeds: feeds.cloned(),
            repo_release: repo_release.cloned(),
            container_args: merged_container_args.clone(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            env_vars: self.runtime_env_vars(),
            ..Default::default()
        };
        let success = container_helper.run_in_container(config).await?;

        if success {
            print_success("DNF command completed successfully.", OutputLevel::Normal);
            Ok(())
        } else {
            print_error("DNF command failed.", OutputLevel::Normal);
            Err(anyhow::anyhow!("DNF command failed"))
        }
    }

    fn build_dnf_command(&self, extension_location: &ExtensionLocation) -> String {
        let extension_name = match extension_location {
            ExtensionLocation::Local { name, .. } => name,
            ExtensionLocation::Remote { name, .. } => name,
        };
        let installroot = format!("$AVOCADO_EXT_SYSROOTS/{extension_name}");
        let contract_check = crate::commands::sdk::install::scriptlet_contract_check();
        let offline_env = crate::commands::sdk::install::offline_scriptlet_env(&installroot);
        let command_args_str = crate::utils::shell::join_argv(&self.command);
        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };

        format!(
            r#"
{contract_check}RPM_NO_CHROOT_FOR_SCRIPTS=1 \
AVOCADO_EXT_INSTALLROOT={installroot} \
{offline_env}PATH=$AVOCADO_SDK_PREFIX/ext-rpm-config-scripts/bin:$PATH \
RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/ext-rpm-config-scripts \
RPM_ETCCONFIGDIR=$DNF_SDK_TARGET_PREFIX \
$DNF_SDK_HOST \
    $DNF_SDK_TARGET_REPO_CONF \
    --setopt=sslcacert=${{SSL_CERT_FILE}} \
    --installroot={installroot} \
    --disablerepo=${{AVOCADO_TARGET}}-target-ext \
    {dnf_args_str} \
    {command_args_str}
"#
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnf_command_keeps_argv_boundaries() {
        let cmd = ExtDnfCommand::new(
            "avocado.yaml".to_string(),
            "app".to_string(),
            vec!["install".to_string(), "a b; $X*".to_string()],
            false,
            None,
            None,
            None,
        );
        let location = ExtensionLocation::Local {
            name: "app".to_string(),
            config_path: "avocado.yaml".to_string(),
        };
        let script = cmd.build_dnf_command(&location);
        assert!(script.contains("    'install' 'a b; $X*'\n"), "{script}");
    }
}
