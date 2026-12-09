//! SDK DNF command implementation.

use crate::utils::feeds::FeedStage;
use anyhow::{Context, Result};
use std::sync::Arc;

use crate::utils::{
    config::{ComposedConfig, Config},
    container::{RunConfig, SdkContainer},
    output::{print_error, print_success, OutputLevel},
    target::resolve_target_required,
};

/// Implementation of the 'sdk dnf' command.
pub struct SdkDnfCommand {
    /// Path to configuration file
    pub config_path: String,
    /// Enable verbose output
    pub verbose: bool,
    /// DNF command and arguments to execute
    pub command: Vec<String>,
    /// Global target architecture
    pub target: Option<String>,
    /// Additional arguments to pass to the container runtime
    pub container_args: Option<Vec<String>>,
    /// Additional arguments to pass to DNF commands
    pub dnf_args: Option<Vec<String>>,
    /// SDK container architecture for cross-arch emulation
    pub sdk_arch: Option<String>,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
}

impl SdkDnfCommand {
    /// Create a new SdkDnfCommand instance
    pub fn new(
        config_path: String,
        verbose: bool,
        command: Vec<String>,
        target: Option<String>,
        container_args: Option<Vec<String>>,
        dnf_args: Option<Vec<String>>,
    ) -> Self {
        Self {
            config_path,
            verbose,
            command,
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

    /// Execute the sdk dnf command
    pub async fn execute(&self) -> Result<()> {
        if self.command.is_empty() {
            return Err(anyhow::anyhow!(
                "No DNF command specified. Use --command (-c) to provide DNF arguments."
            ));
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

        // Get the SDK image from configuration
        let container_image = config.get_sdk_image().ok_or_else(|| {
            anyhow::anyhow!("No container image specified in config under 'sdk.image'")
        })?;

        // Get repo_url and repo_release from config, if they exist
        let repo_url = config.get_sdk_repo_url();
        let repo_release = config.get_sdk_repo_release();

        // Merge container args from config with CLI args
        let merged_container_args = config.merge_sdk_container_args(self.container_args.as_ref());

        // Resolve target with proper precedence
        let target = resolve_target_required(self.target.as_deref(), config)?;
        let feeds = config
            .materialize_feeds(&target, FeedStage::Sdk, &self.config_path)
            .await?;

        let container_helper = SdkContainer::new();

        // Build DNF command
        // Use $DNF_SDK_COMBINED_REPO_CONF to include both SDK repos and target-specific repos
        // (including the extension repo: ${AVOCADO_TARGET}-target-ext)
        let dnf_args_str = if let Some(args) = &self.dnf_args {
            format!(" {} ", crate::utils::shell::join_argv(args))
        } else {
            String::new()
        };
        let command = sdk_dnf_command(&dnf_args_str, &self.command);

        // Run the DNF command using the container helper
        let success = self
            .run_dnf_command(
                &container_helper,
                container_image,
                &target,
                &command,
                repo_url.as_ref(),
                repo_release.as_ref(),
                feeds.as_ref(),
                merged_container_args.as_ref(),
            )
            .await?;

        // Log the result
        if success {
            print_success("DNF command completed successfully.", OutputLevel::Normal);
        } else {
            print_error("DNF command failed.", OutputLevel::Normal);
            return Err(anyhow::anyhow!("DNF command failed"));
        }

        Ok(())
    }

    /// Run DNF command using container with entrypoint
    #[allow(clippy::too_many_arguments)]
    async fn run_dnf_command(
        &self,
        container_helper: &SdkContainer,
        container_image: &str,
        target: &str,
        command: &str,
        repo_url: Option<&String>,
        repo_release: Option<&String>,
        feeds: Option<&crate::utils::feeds::FeedMaterialization>,
        container_args: Option<&Vec<String>>,
    ) -> Result<bool> {
        // Use the container helper's method with repo URL and release support
        let config = RunConfig {
            container_image: container_image.to_string(),
            target: target.to_string(),
            command: command.to_string(),
            verbose: self.verbose,
            source_environment: true, // need environment for DNF
            interactive: true,        // allow user input for DNF prompts
            repo_url: repo_url.cloned(),
            feeds: feeds.cloned(),
            repo_release: repo_release.cloned(),
            container_args: container_args.cloned(),
            dnf_args: self.dnf_args.clone(),
            sdk_arch: self.sdk_arch.clone(),
            ..Default::default()
        };
        container_helper.run_in_container(config).await
    }
}

/// The dnf command line for `sdk dnf`. It can install or remove nativesdk
/// packages, so it runs their scriptlets with the SDK host scriptlet env.
fn sdk_dnf_command(dnf_args_str: &str, command: &[String]) -> String {
    format!(
        "{}RPM_CONFIGDIR=$AVOCADO_SDK_PREFIX/usr/lib/rpm $DNF_SDK_HOST $DNF_SDK_HOST_OPTS $DNF_SDK_COMBINED_REPO_CONF {} {}",
        crate::commands::sdk::install::sdk_host_scriptlet_env(),
        dnf_args_str,
        crate::utils::shell::join_argv(command)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let cmd = SdkDnfCommand::new(
            "config.toml".to_string(),
            false,
            vec!["install".to_string(), "gcc".to_string()],
            Some("test-target".to_string()),
            None,
            None,
        );

        assert_eq!(cmd.config_path, "config.toml");
        assert!(!cmd.verbose);
        assert_eq!(cmd.command, vec!["install", "gcc"]);
        assert_eq!(cmd.target, Some("test-target".to_string()));
    }

    /// `sdk dnf install` runs nativesdk scriptlets, so it needs the same SDK
    /// host scriptlet env as the SDK packages install.
    #[test]
    fn test_sdk_dnf_command_keeps_argv_boundaries() {
        let command = sdk_dnf_command("", &["install".to_string(), "a b; $X*".to_string()]);
        assert!(command.ends_with(" 'install' 'a b; $X*'"), "{command}");
    }

    #[test]
    fn test_sdk_dnf_command_uses_sdk_host_scriptlet_env() {
        let command = sdk_dnf_command("", &["install".to_string(), "nativesdk-bc".to_string()]);
        assert!(command.starts_with(crate::commands::sdk::install::sdk_host_scriptlet_env()));
        assert!(command.ends_with(" 'install' 'nativesdk-bc'"));
    }

    #[tokio::test]
    async fn test_empty_command() {
        let cmd = SdkDnfCommand::new("config.toml".to_string(), false, vec![], None, None, None);

        let result = cmd.execute().await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("No DNF command specified"));
    }
}
