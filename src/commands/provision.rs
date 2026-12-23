//! Provision command implementation that acts as a shortcut to runtime provision.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;

use crate::commands::runtime::RuntimeProvisionCommand;
use crate::utils::config::{ComposedConfig, Config};

/// Configuration for provision command
pub struct ProvisionConfig {
    /// Runtime name to provision
    pub runtime: String,
    /// Path to configuration file
    pub config_path: String,
    /// Enable verbose output
    pub verbose: bool,
    /// Skip prompts, except the confirmation before a raw SD card write
    pub force: bool,
    /// Run the provision script without writing the target
    pub dry_run: bool,
    /// Global target architecture
    pub target: Option<String>,
    /// Target board override for `{{ avocado.target.board }}`
    pub target_board: Option<String>,
    /// Provision profile to use
    pub provision_profile: Option<String>,
    /// Environment variables to pass to the provision process
    pub env_vars: Option<HashMap<String, String>>,
    /// Output path relative to src_dir for provisioning artifacts
    pub out: Option<String>,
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
}

/// Implementation of the 'provision' command that calls through to runtime provision.
pub struct ProvisionCommand {
    config: ProvisionConfig,
    pack: Option<std::path::PathBuf>,
    carry_sdk: bool,
    /// Pre-composed configuration to avoid reloading
    composed_config: Option<Arc<ComposedConfig>>,
}

impl ProvisionCommand {
    /// The caller's `--env` values, for a remote provision to send with the
    /// job (a pack leaves them out of the bundle).
    pub fn env_vars(&self) -> Option<&HashMap<String, String>> {
        self.config.env_vars.as_ref()
    }

    /// Create a new ProvisionCommand instance
    pub fn new(config: ProvisionConfig) -> Self {
        Self {
            config,
            pack: None,
            carry_sdk: false,
            composed_config: None,
        }
    }

    pub fn with_pack(mut self, out: Option<std::path::PathBuf>) -> Self {
        self.pack = out;
        self
    }

    /// Put the SDK's packages into the bundle that a pack writes.
    pub fn with_carry_sdk(mut self, carry: bool) -> Self {
        self.carry_sdk = carry;
        self
    }

    /// Set pre-composed configuration to avoid reloading
    #[allow(dead_code)]
    pub fn with_composed_config(mut self, config: Arc<ComposedConfig>) -> Self {
        self.composed_config = Some(config);
        self
    }

    /// Execute the provision command by calling runtime provision
    pub async fn execute(&self) -> Result<()> {
        // Use provided config or load fresh
        let composed = match &self.composed_config {
            Some(cc) => Arc::clone(cc),
            None => Arc::new(
                Config::load_composed_with_board(
                    &self.config.config_path,
                    self.config.target.as_deref(),
                    self.config.target_board.as_deref(),
                )
                .with_context(|| {
                    format!("Failed to load config from {}", self.config.config_path)
                })?,
            ),
        };
        let config = &composed.config;

        // Get state file path from provision profile if available
        let state_file = self
            .config
            .provision_profile
            .as_ref()
            .map(|profile| config.get_provision_state_file(profile));

        // Pass raw CLI container_args - RuntimeProvisionCommand will handle merging
        // with SDK and provision profile args to avoid double-merging
        let mut runtime_provision_cmd = RuntimeProvisionCommand::new(
            crate::commands::runtime::provision::RuntimeProvisionConfig {
                runtime_name: self.config.runtime.clone(),
                config_path: self.config.config_path.clone(),
                verbose: self.config.verbose,
                force: self.config.force,
                dry_run: self.config.dry_run,
                target: self.config.target.clone(),
                target_board: self.config.target_board.clone(),
                provision_profile: self.config.provision_profile.clone(),
                env_vars: self.config.env_vars.clone(),
                out: self.config.out.clone(),
                container_args: self.config.container_args.clone(),
                dnf_args: self.config.dnf_args.clone(),
                state_file,
                no_stamps: self.config.no_stamps,
                runs_on: self.config.runs_on.clone(),
                nfs_port: self.config.nfs_port,
                sdk_arch: self.config.sdk_arch.clone(),
            },
        )
        .with_composed_config(composed)
        .with_pack(self.pack.clone())
        .with_carry_sdk(self.carry_sdk);

        runtime_provision_cmd.execute().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let mut env_vars = HashMap::new();
        env_vars.insert("TEST_VAR".to_string(), "test_value".to_string());

        let config = ProvisionConfig {
            runtime: "my-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: true,
            force: false,
            dry_run: false,
            target: Some("x86_64".to_string()),
            target_board: None,
            provision_profile: None,
            env_vars: Some(env_vars.clone()),
            out: None,
            container_args: Some(vec!["--privileged".to_string()]),
            dnf_args: Some(vec!["--nogpgcheck".to_string()]),
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = ProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime, "my-runtime");
        assert_eq!(cmd.config.config_path, "avocado.yaml");
        assert!(cmd.config.verbose);
        assert!(!cmd.config.dry_run);
        assert!(!cmd.config.force);
        assert_eq!(cmd.config.target, Some("x86_64".to_string()));
        assert_eq!(cmd.config.env_vars, Some(env_vars));
        assert_eq!(cmd.config.out, None);
        assert_eq!(
            cmd.config.container_args,
            Some(vec!["--privileged".to_string()])
        );
        assert_eq!(cmd.config.dnf_args, Some(vec!["--nogpgcheck".to_string()]));
    }

    #[test]
    fn test_new_minimal() {
        let config = ProvisionConfig {
            runtime: "test-runtime".to_string(),
            config_path: "config.toml".to_string(),
            verbose: false,
            force: true,
            dry_run: false,
            target: None,
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = ProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime, "test-runtime");
        assert_eq!(cmd.config.config_path, "config.toml");
        assert!(!cmd.config.verbose);
        assert!(cmd.config.force);
        assert_eq!(cmd.config.target, None);
        assert_eq!(cmd.config.env_vars, None);
        assert_eq!(cmd.config.out, None);
        assert_eq!(cmd.config.container_args, None);
        assert_eq!(cmd.config.dnf_args, None);
    }

    #[test]
    fn test_new_with_provision_profile() {
        let mut expected_env = HashMap::new();
        expected_env.insert(
            "AVOCADO_PROVISION_PROFILE".to_string(),
            "production".to_string(),
        );

        let config = ProvisionConfig {
            runtime: "my-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: None,
            target_board: None,
            provision_profile: Some("production".to_string()),
            env_vars: Some(expected_env.clone()),
            out: None,
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = ProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime, "my-runtime");
        assert_eq!(cmd.config.env_vars, Some(expected_env));
    }

    #[test]
    fn test_new_with_out_path() {
        let config = ProvisionConfig {
            runtime: "test-runtime".to_string(),
            config_path: "avocado.yaml".to_string(),
            verbose: false,
            force: false,
            dry_run: false,
            target: None,
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: Some("output".to_string()),
            container_args: None,
            dnf_args: None,
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        };
        let cmd = ProvisionCommand::new(config);

        assert_eq!(cmd.config.runtime, "test-runtime");
        assert_eq!(cmd.config.out, Some("output".to_string()));
    }

    #[tokio::test]
    async fn provision_dry_run_reaches_the_runtime_provision_gate() {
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
        let cmd = ProvisionCommand::new(ProvisionConfig {
            runtime: "rt".to_string(),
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
            no_stamps: false,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        });
        let err = cmd.execute().await.unwrap_err();
        assert!(format!("{err:#}").contains("stone manifest could not be read"));
    }
}
