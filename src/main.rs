use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::collections::HashMap;
use uuid::Uuid;

use avocado_cli::{commands, completion, utils};

use utils::config::Config;

use commands::build::BuildCommand;
use commands::clean::CleanCommand;
use commands::config_show::ConfigShowCommand;
use commands::config_validate::ConfigValidateCommand;
use commands::connect::auth::{
    ConnectAuthLoginCommand, ConnectAuthLogoutCommand, ConnectAuthStatusCommand, OutputFormat,
};
use commands::connect::claim_tokens::{
    ConnectClaimTokensCreateCommand, ConnectClaimTokensDeleteCommand, ConnectClaimTokensListCommand,
};
use commands::connect::clean::ConnectCleanCommand;
use commands::connect::cohorts::{
    ConnectCohortsCreateCommand, ConnectCohortsDeleteCommand, ConnectCohortsListCommand,
};
use commands::connect::deploy::ConnectDeployCommand;
use commands::connect::device_reclaim::{
    ConnectDeviceReclaimApproveCommand, ConnectDeviceReclaimDeleteCommand,
    ConnectDeviceReclaimDenyCommand, ConnectDeviceReclaimListCommand,
};
use commands::connect::devices::{
    ConnectDevicesCreateCommand, ConnectDevicesDeleteCommand, ConnectDevicesListCommand,
};
use commands::connect::init::ConnectInitCommand;
use commands::connect::keys::{
    ConnectKeysApproveCommand, ConnectKeysListCommand, ConnectKeysRegisterCommand,
    ConnectKeysRetireCommand,
};
use commands::connect::orgs::ConnectOrgsListCommand;
use commands::connect::projects::{
    ConnectProjectsCreateCommand, ConnectProjectsDeleteCommand, ConnectProjectsListCommand,
};
use commands::connect::runtimes::ConnectRuntimesListCommand;
use commands::connect::server_key::ConnectServerKeyCommand;
use commands::connect::trust::{
    ConnectTrustPromoteRootCommand, ConnectTrustRotateServerKeyCommand, ConnectTrustStatusCommand,
};
use commands::connect::upload::ConnectUploadCommand;
use commands::container::dev::{
    DevDownCommand, DevPruneCommand, DevStatusCommand, DevSyncCommand, DevUpCommand,
};
use commands::ext::{
    ExtBuildCommand, ExtCheckoutCommand, ExtCleanCommand, ExtDepsCommand, ExtDnfCommand,
    ExtFetchCommand, ExtImageCommand, ExtInstallCommand, ExtListCommand, ExtPackageCommand,
};
use commands::fetch::FetchCommand;
use commands::hitl::HitlServerCommand;
use commands::init::InitCommand;
use commands::initramfs::{InitramfsCleanCommand, InitramfsImageCommand, InitramfsInstallCommand};
use commands::install::InstallCommand;
use commands::kernel::KernelImageCommand;
use commands::load::LoadCommand;
use commands::provision::ProvisionCommand;
use commands::prune::PruneCommand;
use commands::rootfs::{RootfsCleanCommand, RootfsImageCommand, RootfsInstallCommand};
use commands::runtime::{
    RuntimeBuildCommand, RuntimeCleanCommand, RuntimeDeployCommand, RuntimeDepsCommand,
    RuntimeDnfCommand, RuntimeInstallCommand, RuntimeListCommand, RuntimeProvisionCommand,
    RuntimeSignCommand,
};
use commands::save::SaveCommand;
use commands::sbom::generate::SbomCommand;
use commands::sdk::{
    SdkCleanCommand, SdkCompileCommand, SdkDepsCommand, SdkDnfCommand, SdkInstallCommand,
    SdkPackageCommand, SdkRunCommand,
};
use commands::sign::SignCommand;
use commands::signing_keys::{
    SigningKeysCreateCommand, SigningKeysImportCommand, SigningKeysListCommand,
    SigningKeysRemoveCommand,
};
use commands::unlock::UnlockCommand;
use commands::update::UpdateCommand;
use commands::upgrade::UpgradeCommand;
use commands::var_key::{VarKeyDeriveCommand, VarKeyEnrollCommand};

#[derive(Parser)]
#[command(name = "avocado")]
#[command(about = "Avocado CLI - A command line interface for Avocado")]
#[command(version = env!("AVOCADO_CLI_VERSION"))]
#[command(disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Global target architecture
    #[arg(long)]
    target: Option<String>,

    /// Disable stamp validation and writing
    #[arg(long)]
    no_stamps: bool,

    /// Run command on remote host using local volume via NFS (format: user@host)
    #[arg(long, value_name = "USER@HOST", global = true)]
    runs_on: Option<String>,

    /// NFS port for remote execution (auto-selects from 12050-12099 if not specified)
    #[arg(long, global = true)]
    nfs_port: Option<u16>,

    /// SDK container architecture for cross-arch emulation via Docker buildx/QEMU (aarch64 or x86-64)
    #[arg(long, value_name = "ARCH", global = true)]
    sdk_arch: Option<String>,

    /// Disable TUI output (use legacy sequential output with inherited stdio)
    #[arg(long, global = true)]
    no_tui: bool,

    /// On macOS/Windows, do not route docker through the avocado-vm; talk to the local docker daemon directly.
    /// Without this flag the CLI uses a running avocado-vm, and starts a stopped one only when
    /// `AVOCADO_VM_DIR` is set; otherwise it warns and uses local docker.
    /// (Equivalent to `AVOCADO_VM_AUTO_START=0`.)
    #[arg(long, global = true)]
    no_vm_auto_start: bool,

    /// Make no snapshot or feed preflight request; use the locked pin (equivalent to `AVOCADO_OFFLINE=1`)
    #[arg(long, global = true)]
    offline: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// SDK related commands
    Sdk {
        #[command(subcommand)]
        command: SdkCommands,
    },
    /// Extension related commands
    Ext {
        #[command(subcommand)]
        command: ExtCommands,
    },
    /// Rootfs sysroot and image commands
    Rootfs {
        #[command(subcommand)]
        command: RootfsCommands,
    },
    /// Initramfs sysroot and image commands
    Initramfs {
        #[command(subcommand)]
        command: InitramfsCommands,
    },
    /// Kernel image commands
    Kernel {
        #[command(subcommand)]
        command: KernelCommands,
    },
    /// Emit an SPDX 3.0 SBOM of the packages installed in this project
    Sbom {
        /// Write the document here instead of to stdout
        #[arg(short = 'o', long, value_name = "PATH")]
        output_path: Option<String>,
        /// Path to avocado.yaml (defaults to ./avocado.yaml)
        #[arg(short = 'C', long, default_value = "./avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short = 't', long)]
        target: Option<String>,
        /// Also describe the SDK and target sysroot. They run on the build host
        /// and ship nothing to a device, so they are excluded by default: an
        /// SBOM answering "what is on this device" must not list the cross
        /// toolchain alongside what the device actually holds.
        #[arg(long)]
        include_sdk: bool,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Output format. The document itself is JSON-LD either way; this only
        /// controls whether the summary lines accompany it.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Initialize a new avocado project
    Init {
        /// Directory to initialize (defaults to current directory). When
        /// `--name` is also given, the project is created at
        /// `<directory>/<name>/` instead of being written directly into
        /// `<directory>`.
        directory: Option<String>,
        /// Target architecture (e.g., "qemux86-64")
        #[arg(long)]
        target: Option<String>,
        /// Reference example to initialize from (downloads from avocado-linux/references)
        #[arg(long)]
        reference: Option<String>,
        /// Branch to fetch reference from (defaults to "main")
        #[arg(long)]
        reference_branch: Option<String>,
        /// Specific commit SHA to fetch reference from
        #[arg(long)]
        reference_commit: Option<String>,
        /// Repository to fetch reference from (format: "owner/repo", defaults to "avocado-linux/references")
        #[arg(long)]
        reference_repo: Option<String>,
        /// Name for the new project. When provided, the project is
        /// created in `<directory>/<name>/`. Defaults to the reference
        /// name when initializing from a reference, or to the
        /// destination directory name otherwise.
        #[arg(long)]
        name: Option<String>,
        /// Omit the default remote extensions (avocado-ext-dev,
        /// avocado-ext-sshd-dev, the board BSP) from the generated config
        #[arg(long, conflicts_with = "reference")]
        minimal: bool,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Runtime management commands
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommands,
    },
    /// Hardware-in-the-loop testing commands
    Hitl {
        #[command(subcommand)]
        command: HitlCommands,
    },
    /// Manage the local avocado-vm helper VM (macOS / Windows dev hosts).
    Vm {
        #[command(subcommand)]
        command: VmCommands,
    },
    /// Rubicon boards: list them (this machine's VM and the org's VMs),
    /// run a run profile, watch or use a DUT's serial console.
    Rubicon(Box<RubiconArgs>),
    /// Container Dev Mode: iterate on containers running on a device.
    Container {
        #[command(subcommand)]
        command: ContainerCommands,
    },
    /// Project configuration introspection (read-only).
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Local RPM feed tooling.
    Feed {
        #[command(subcommand)]
        command: FeedCommands,
    },
    /// Clean the avocado project by removing docker volumes and state files
    Clean {
        /// Directory to clean (defaults to current directory)
        directory: Option<String>,
        /// Skip cleaning docker volumes (volumes are cleaned by default)
        #[arg(long)]
        skip_volumes: bool,
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker")]
        container_tool: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Also remove stamp files (requires -C/--config and --target)
        #[arg(long)]
        stamps: bool,
        /// Path to avocado.yaml configuration file (required when --stamps or --unlock is used)
        #[arg(short = 'C', long)]
        config: Option<String>,
        /// Target architecture (required when --stamps or --unlock is used)
        #[arg(long)]
        target: Option<String>,
        /// Force removal by killing and removing containers using the volume
        #[arg(short, long)]
        force: bool,
        /// Also unlock (clear lock file entries) for all sysroots (requires -C/--config)
        #[arg(long)]
        unlock: bool,
    },
    /// Install all components, or add specific packages to an extension/runtime/SDK
    ///
    /// Without packages: syncs all sysroots with avocado.yaml (installs missing, removes extraneous).
    /// With packages: adds them to the specified scope and writes to avocado.yaml.
    Install {
        /// Packages to install (when provided, adds to config and installs into the specified scope)
        packages: Vec<String>,
        /// Extension to install packages into (required when adding packages)
        #[arg(short = 'e', long = "extension")]
        extension: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Reinstall extensions from scratch: clear every extension's sysroot
        /// and re-seed it.
        ///
        /// Not needed to skip dnf's prompts: installs never prompt. Forcing
        /// discards every extension's built content, so the next build has to
        /// redo all of it.
        #[arg(short, long)]
        force: bool,
        /// Runtime name to install packages into (or sync when no packages given)
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Install packages into the SDK
        #[arg(long)]
        sdk: bool,
        /// Skip writing packages to avocado.yaml
        #[arg(long)]
        no_save: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Output format. JSON skips TUI rendering and emits NDJSON events.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Remove packages from an extension, runtime, or SDK and update avocado.yaml
    Uninstall {
        /// Packages to remove
        #[arg(required = true)]
        packages: Vec<String>,
        /// Extension to remove packages from
        #[arg(short = 'e', long = "extension")]
        extension: Option<String>,
        /// Runtime to remove packages from
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Remove packages from the SDK
        #[arg(long)]
        sdk: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Force the operation to proceed, bypassing warnings or confirmation prompts
        #[arg(short, long)]
        force: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Upgrade the CLI to the latest (or specified) version
    Upgrade {
        /// Controls what version to upgrade to. If not specified, the latest version will be used.
        #[arg(long)]
        version: Option<String>,
    },
    /// Generate a shell completion registration script.
    ///
    /// The output is a small wrapper that, when sourced, makes the shell
    /// call `avocado` itself for each TAB press. That round-trip lets
    /// completions stay live for values that depend on the local
    /// `avocado.yaml` (extension/runtime/target names) and the user's
    /// signing-key registry.
    ///
    /// Install:
    ///   bash: `avocado completion bash > /etc/bash_completion.d/avocado`
    ///         (or add `source <(avocado completion bash)` to ~/.bashrc)
    ///   zsh:  add `source <(avocado completion zsh)` to ~/.zshrc
    Completion {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Build all components (SDK compile, extensions, and runtime images)
    Build {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name to build (if not provided, builds all runtimes)
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Extension name to build (if not provided, builds all required extensions)
        #[arg(short = 'e', long = "extension")]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Output format. JSON skips TUI rendering and emits NDJSON events.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Fetch and refresh repository metadata for sysroots
    Fetch {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name to fetch metadata for (if not provided, fetches for all sysroots)
        #[arg(short = 'e', long = "extension")]
        extension: Option<String>,
        /// Runtime name to fetch metadata for (if not provided, fetches for all sysroots)
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Provision a runtime (shortcut for 'runtime provision')
    Provision {
        /// Runtime name (must be defined in config)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Skip warnings and confirmation prompts. A raw SD card write from the
        /// host still asks for confirmation. Not with `--bundle`, which
        /// carries the packing run's choice.
        #[arg(short, long, conflicts_with = "bundle")]
        force: bool,
        /// Run the provision script without writing the target. The script
        /// receives AVOCADO_PROVISION_DRY_RUN=1, and the host-side SD card
        /// burn is skipped. Local only: a bundle or a hub job would write.
        #[arg(long = "dry-run", conflicts_with_all = ["pack", "bundle", "rubicon"])]
        dry_run: bool,
        /// Runtime name to provision (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture. Not with `--bundle`, which carries its own.
        #[arg(short, long, conflicts_with = "bundle")]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Provision profile to use
        #[arg(long = "profile")]
        provision_profile: Option<String>,
        /// Environment variables to pass to the provision process; they also fill
        /// `{{ env.KEY }}` in avocado.yaml, ahead of the caller's environment
        #[arg(long = "env", num_args = 1, action = clap::ArgAction::Append)]
        env: Option<Vec<String>>,
        /// Output path relative to src_dir for provisioning artifacts. Not with
        /// `--bundle`.
        #[arg(long = "out", conflicts_with = "bundle")]
        out: Option<String>,
        /// Additional arguments to pass to the container runtime. Not with
        /// `--bundle`: a replay runs with the bundled config's container args.
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append, conflicts_with = "bundle")]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands. Not with `--bundle`,
        /// whose SDK install follows the bundled lock.
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append, conflicts_with = "bundle")]
        dnf_args: Option<Vec<String>>,
        /// List the provisioning profiles available for the resolved
        /// target instead of provisioning. Reads the stone manifest
        /// from the installed SDK volume; requires `avocado install`
        /// to have run.
        #[arg(long = "list", conflicts_with_all = ["name", "force", "dry_run", "env", "out", "provision_profile"])]
        list: bool,
        /// Write a provisionable bundle directory (bundle.json + content-
        /// addressed blobs) instead of provisioning: everything the
        /// provisioning hook needs, deduplicated. Given an existing
        /// directory, writes `<runtime>-<target>.bundle` inside it.
        #[arg(long = "pack", conflicts_with_all = ["list", "bundle"])]
        pack: Option<std::path::PathBuf>,
        /// Provision from a bundle with only the SDK installed (no build
        /// tree): a bundle directory made by `--pack`, or a job's spec.json
        /// (bundle.json + blob URLs). Blobs are cached by sha256 under
        /// `.avocado-bundle/` in the current directory, which gets the
        /// bundle's avocado.yaml/lock: run it in an empty directory (or one
        /// an earlier replay used), never a project.
        #[arg(long = "bundle", conflicts_with_all = ["list", "name"])]
        bundle: Option<String>,
        /// With `--bundle`: run this command in the bundle's SDK container
        /// (USB passed through, as for the provision) instead of
        /// provisioning, e.g. `-- boardctl --target thor-jetson-devkit recovery`.
        /// A hub's `with_usb` run-profile step uses it.
        #[arg(last = true, requires = "bundle")]
        exec: Vec<String>,
        /// Remote provisioning through an avocado-vm hub (--rubicon ...).
        #[command(flatten)]
        remote: Box<ProvisionRemoteArgs>,
        /// Output format. JSON skips TUI rendering and emits NDJSON events.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Deploy a runtime to a device (shortcut for 'runtime deploy')
    Deploy {
        /// Runtime name (must be defined in config)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name to deploy (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Device to deploy to as `[user@]host[:port]` (e.g. root@192.168.1.100:2222)
        #[arg(short = 'd', long = "device", required = true)]
        device: String,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Sign TUF metadata via the Connect platform instead of locally.
        /// Use this when deploying to a device that is claimed by Connect or has
        /// received a Connect OTA update: its trust anchor names the Connect server
        /// key, so a deploy signed with your local key is rejected.
        /// Requires a local signing key configured for the runtime (signing.key, plus
        /// connect.server_key in a Connect project); without one no root.json is baked
        /// and the deploy fails during Phase 1 hash collection.
        #[arg(long)]
        connect_sign: bool,
        /// Output format. JSON skips TUI rendering and emits NDJSON events.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Manage signing keys for extension and image signing
    #[command(name = "signing-keys")]
    SigningKeys {
        #[command(subcommand)]
        command: SigningKeysCommands,
    },
    /// Operator-held recovery key for an encrypted /var (`runtimes.<r>.var.recovery`)
    #[command(name = "var-key")]
    VarKey {
        #[command(subcommand)]
        command: VarKeyCommands,
    },
    /// Sign runtime images (shortcut for 'runtime sign')
    Sign {
        /// Runtime name to sign (if not provided, signs all runtimes with signing config)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name to sign (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Remove abandoned Docker volumes no longer associated with active configs
    Prune {
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker")]
        container_tool: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Perform a dry run without actually removing volumes
        #[arg(long)]
        dry_run: bool,
    },
    /// Save the current build state to a compressed archive
    Save {
        /// Output file path (e.g. state.tar.gz)
        #[arg(short, long)]
        output: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker")]
        container_tool: String,
        /// Include the src_dir contents in the archive
        #[arg(long)]
        include_src: bool,
    },
    /// Load build state from a compressed archive
    Load {
        /// Input archive file path
        #[arg(short, long)]
        input: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker")]
        container_tool: String,
        /// Overwrite existing volume and config if present
        #[arg(short, long)]
        force: bool,
    },
    /// Unlock (remove lock entries for) sysroots to allow package updates
    Unlock {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Unlock a specific extension
        #[arg(short = 'e', long = "extension")]
        extension: Option<String>,
        /// Unlock a specific runtime
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Unlock SDK (rootfs, initramfs, target-sysroot, and all SDK arches)
        #[arg(long)]
        sdk: bool,
        /// Unlock rootfs
        #[arg(long)]
        rootfs: bool,
        /// Unlock initramfs
        #[arg(long)]
        initramfs: bool,
    },
    /// Move a target forward: advance to the latest feed snapshot and re-resolve
    /// packages to their latest versions on the next install (rewrites the lock).
    Update {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
    },
    /// Log in to Connect (shortcut for `connect auth login`)
    ///
    /// Your builds then identify themselves to the package feeds, which raises
    /// your rate limit and gives access to private feeds.
    Login(LoginArgs),
    /// Avocado Connect platform commands (auth, upload)
    Connect {
        #[command(subcommand)]
        command: ConnectCommands,
    },
    /// Stacks: where the space goes, and reclaiming it
    Stack {
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker", global = true)]
        container_tool: String,
        #[command(subcommand)]
        command: StackCommands,
    },
}

#[derive(Subcommand)]
enum StackCommands {
    /// Space used: totals, what is reclaimable, per project and per layer
    Status {
        /// Print the full report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Evict layers no project uses (leaves first, then least recently used); with no
    /// limit, all of them
    Gc {
        /// Evict until stacks are at or under this size (e.g. 100G)
        #[arg(long)]
        max_size: Option<String>,
        /// Evict until the stacks filesystem has at least this much free (e.g. 20G)
        #[arg(long)]
        min_free: Option<String>,
        /// Show what would be evicted and freed, change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Drop views whose project or volume is gone
    Prune {
        /// Show what would be dropped, change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Drop a project's views (its private files and its hold on layers)
    Drop {
        /// Project directory (default: the current directory)
        #[arg(default_value = ".")]
        path: std::path::PathBuf,
        /// Only this target's view
        #[arg(short, long)]
        target: Option<String>,
        /// Show what would be dropped, change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Show the effective settings, where they come from, and whether stacks work here
    Config,
    /// Delete all stacks (every view and layer)
    Destroy {
        /// Confirm: every project reinstalls its SDK afterwards
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ConnectCommands {
    /// Authenticate with the Connect platform
    Auth {
        #[command(subcommand)]
        command: ConnectAuthCommands,
    },
    /// Provisionable runtime bundles (from `avocado provision --pack`)
    Bundle {
        #[command(subcommand)]
        command: ConnectBundleCommands,
    },
    /// Provision a bundle onto the DUT behind a site VM's Rubicon, through
    /// Connect. Records the job's origin; with --wait, streams the log and
    /// exits non-zero unless the job passed (for CI).
    Provision(Box<ConnectProvisionArgs>),
    /// Initialize connect settings in avocado.yaml (org, project, server key, extensions, claim token, device config)
    Init {
        /// Organization ID (skip interactive prompt)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (skip interactive prompt)
        #[arg(long)]
        project: Option<String>,
        /// Cohort ID (skip interactive prompt)
        #[arg(long)]
        cohort: Option<String>,
        /// Runtime to add connect extensions to (default: dev)
        #[arg(short, long, default_value = "dev")]
        runtime: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or NDJSON event stream)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Remove connect configuration (connect section, connect-config extension, and device config overlay)
    Clean {
        /// Runtime to remove connect-config extension from (default: dev)
        #[arg(short, long, default_value = "dev")]
        runtime: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Manage organizations
    Orgs {
        #[command(subcommand)]
        command: ConnectOrgsCommands,
    },
    /// Publish extensions to the feed (super-admin)
    Ext {
        #[command(subcommand)]
        command: ConnectExtCommands,
    },
    /// Manage projects
    Projects {
        #[command(subcommand)]
        command: ConnectProjectsCommands,
    },
    /// Manage devices
    Devices {
        #[command(subcommand)]
        command: ConnectDevicesCommands,
    },
    /// Manage cohorts
    Cohorts {
        #[command(subcommand)]
        command: ConnectCohortsCommands,
    },
    /// List uploaded runtimes on the Connect platform
    Runtimes {
        #[command(subcommand)]
        command: ConnectRuntimesCommands,
    },
    /// Manage claim tokens
    ClaimTokens {
        #[command(subcommand)]
        command: ConnectClaimTokensCommands,
    },
    /// Upload current runtime build to the Connect platform
    Upload {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Runtime name to upload
        runtime: String,
        /// Human-readable version for this upload (e.g. v0.0.2-dev)
        #[arg(long)]
        version: String,
        /// Description for the upload
        #[arg(long)]
        description: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Path to pre-built tarball or artifact directory (skips export from Docker volume)
        #[arg(long)]
        file: Option<String>,
        /// Skip SBOM generation; no SBOM is stored for the runtime
        #[arg(long)]
        no_sbom: bool,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Publish the runtime immediately after upload (draft → published)
        #[arg(long)]
        publish: bool,
        /// Also make the runtime provisionable: pack the provisioning
        /// assets (boot chain, flash tools, var-staging, ...) and attach
        /// them to the uploaded runtime. Content Connect already has, such
        /// as the runtime's own images, is not sent again.
        #[arg(long, conflicts_with = "file")]
        provisionable: bool,
        /// Deploy after upload: cohort ID to target
        #[arg(long)]
        deploy_cohort: Option<String>,
        /// Deploy after upload: deployment name (auto-generated if omitted)
        #[arg(long)]
        deploy_name: Option<String>,
        /// Deploy after upload: filter by tags (repeatable)
        #[arg(long)]
        deploy_tag: Vec<String>,
        /// Deploy after upload: activate immediately (skip draft)
        #[arg(long)]
        deploy_activate: bool,
        /// Output format (human prose or NDJSON event stream)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Deploy a runtime to a cohort
    Deploy {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Runtime ID (skip interactive prompt)
        #[arg(long)]
        runtime: Option<String>,
        /// Cohort ID (skip interactive prompt)
        #[arg(long)]
        cohort: Option<String>,
        /// Deployment name (auto-generated if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Description for the deployment
        #[arg(long)]
        description: Option<String>,
        /// Filter by tags: only deploy to devices with these tags (repeatable)
        #[arg(long, short = 't')]
        tag: Vec<String>,
        /// Activate immediately (skip draft status)
        #[arg(long)]
        activate: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or NDJSON event stream)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Retrieve the Connect server's TUF signing public key
    ServerKey {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Manage signing keys registered with the Connect server
    Keys {
        #[command(subcommand)]
        command: ConnectKeysCommands,
    },
    /// Fleet trust posture commands
    Trust {
        #[command(subcommand)]
        command: ConnectTrustCommands,
    },
}

#[derive(Subcommand)]
enum ConnectTrustCommands {
    /// Show fleet trust status for an organization
    Status {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Promote root trust to user control (Level 1 → 2)
    PromoteRoot {
        /// Name of the local root signing key to use
        #[arg(long)]
        key: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Rotate the server signing key
    RotateServerKey {
        /// Name of the local root signing key (required at security level 2)
        #[arg(long)]
        key: Option<String>,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectKeysCommands {
    /// Register a local signing key with the Connect server
    Register {
        /// Key type: content or root
        #[arg(long = "type")]
        key_type: String,
        /// Name of the local signing key (from 'avocado signing-keys list')
        #[arg(long, add = clap_complete::engine::ArgValueCompleter::new(completion::signing_keys))]
        key: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name
        #[arg(long)]
        profile: Option<String>,
    },
    /// Approve a staged delegate key (admin only)
    Approve {
        /// Key ID of the staged key to approve
        keyid: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name
        #[arg(long)]
        profile: Option<String>,
    },
    /// List delegate keys registered with the server
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Filter by key type: content or root
        #[arg(long = "type")]
        key_type: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name
        #[arg(long)]
        profile: Option<String>,
    },
    /// Discard a staged delegate key
    Retire {
        /// Key ID of the staged key to discard
        keyid: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectOrgsCommands {
    /// List organizations you belong to
    List {
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
}

#[derive(Subcommand)]
enum ConnectExtCommands {
    /// Build-once publish a packaged extension RPM to the feed (super-admin)
    Publish {
        /// Path to the extension RPM (from `avocado ext package`)
        rpm: String,
        /// Organization ID (or set connect.org in avocado.yaml). With
        /// --private-channel it is the organization whose channel is published
        /// into, and must be its hyphenated UUID
        #[arg(long)]
        org: Option<String>,
        /// Publish into the organization's private channel `orgs/<org>/<BRANCH>`
        /// instead of the distro channel. The organization comes from --org or
        /// connect.org; the release still comes from distro.release. Command
        /// line only: no environment variable or avocado.yaml key sets it.
        /// Needed, unless the channel already names `orgs/<org>/...`, when a
        /// published machine resolves a distro.org. Checks requested machines
        /// and the RPM's avocado-target provides. For all targets, checks the
        /// default target, inherited distro.org and every target block that can
        /// change it. An org under repos describes a read-only source and does
        /// not affect this check.
        #[arg(long, value_name = "BRANCH")]
        private_channel: Option<String>,
        /// Extension name (default: parsed from the RPM filename)
        #[arg(long)]
        name: Option<String>,
        /// Extension version (default: parsed from the RPM filename)
        #[arg(long)]
        version: Option<String>,
        /// Extension release (default: parsed, else r0)
        #[arg(long)]
        release: Option<String>,
        /// Extension arch (default: parsed, else noarch)
        #[arg(long)]
        arch: Option<String>,
        /// Override the requested machines (comma-separated, default: supported_targets).
        /// Ingest routes by the RPM's avocado-target provides, so this only records the
        /// request: a list narrower than the provides warns and the package still goes to
        /// every provided machine, a machine the RPM does not provide is refused, and an
        /// RPM that provides avocado-target(*) is accepted for any list.
        #[arg(long)]
        targets: Option<String>,
        /// Path to avocado.yaml configuration file. A path given here must exist;
        /// only the default avocado.yaml may be absent
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// After confirm, poll the version status until it reaches --wait-for
        #[arg(long)]
        wait: bool,
        /// Status to wait for (ingested also accepts published)
        #[arg(long, value_enum, default_value_t = commands::connect::ext::WaitTarget::Published, requires = "wait")]
        wait_for: commands::connect::ext::WaitTarget,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 5400, requires = "wait", value_parser = clap::value_parser!(u64).range(1..))]
        wait_timeout: u64,
    },
    /// Show the status of a published extension version
    Status {
        /// Version id
        id: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// List published extension versions
    List {
        /// Filter by package name
        #[arg(long)]
        name: Option<String>,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectProjectsCommands {
    /// List projects in an organization
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Create a new project
    Create {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project name
        #[arg(long)]
        name: String,
        /// Project description
        #[arg(long)]
        description: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Delete a project
    Delete {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID to delete
        #[arg(long)]
        id: String,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectDevicesCommands {
    /// List devices in an organization
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Create a new device
    Create {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Device name
        #[arg(long)]
        name: String,
        /// Device identifier (must be unique per org)
        #[arg(long)]
        identifier: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Delete a device
    Delete {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Device ID to delete
        #[arg(long)]
        id: String,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Manage admin-approved device reclaim requests
    Reclaim {
        #[command(subcommand)]
        command: ConnectDeviceReclaimCommands,
    },
}

/// Status filter accepted by the reclaim list / count endpoints.
///
/// Variants are validated at clap parse time (clearer help text, fail-fast
/// on bad input) rather than via a runtime check inside the command. The
/// `as_str` mapping is the over-the-wire form sent to the server.
#[derive(Clone, Copy, Debug, ValueEnum)]
#[clap(rename_all = "lowercase")]
enum ReclaimStatusFilter {
    Pending,
    Approved,
    Completed,
    Denied,
    Expired,
    All,
}

impl ReclaimStatusFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Completed => "completed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::All => "all",
        }
    }
}

/// Validate `--device-id` as a UUID at clap parse time.
///
/// Without this, malformed input would silently flow into URL string
/// construction (potential query-param injection) and only fail later
/// at the server's 422. Failing at the CLI boundary gives clearer UX
/// and removes the URL-injection vector by construction. Returns the
/// canonical hyphenated form so the URL builder downstream can rely on
/// a UUID-shaped string.
fn parse_uuid(s: &str) -> Result<String, String> {
    Uuid::parse_str(s)
        .map(|u| u.hyphenated().to_string())
        .map_err(|e| format!("'{s}' is not a valid UUID: {e}"))
}

#[derive(Subcommand)]
enum ConnectDeviceReclaimCommands {
    /// List reclaim requests (defaults to pending)
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Filter by status
        #[arg(long, value_enum, default_value_t = ReclaimStatusFilter::Pending)]
        status: ReclaimStatusFilter,
        /// Filter to a single device by id. Returns at most one row when combined
        /// with --status pending (the partial unique index allows one pending
        /// reclaim per device).
        #[arg(long = "device-id", value_parser = parse_uuid)]
        device_id: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Approve a pending reclaim request
    Approve {
        /// Reclaim request ID
        id: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Deny a pending reclaim request
    Deny {
        /// Reclaim request ID
        id: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Reason for denial (max 1024 chars). If omitted, prompts interactively. Pass --reason "" to skip.
        #[arg(long)]
        reason: Option<String>,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Delete a denied reclaim request (recovery for typo'd denies)
    Delete {
        /// Reclaim request ID
        id: String,
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectCohortsCommands {
    /// List cohorts in a project
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Create a new cohort
    Create {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Cohort name
        #[arg(long)]
        name: String,
        /// Cohort description
        #[arg(long)]
        description: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Delete a cohort
    Delete {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Cohort ID to delete
        #[arg(long)]
        id: String,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConnectRuntimesCommands {
    /// List runtimes uploaded to the Connect platform
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (or set connect.project in avocado.yaml)
        #[arg(long)]
        project: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format (human prose or single JSON object)
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
}

#[derive(Subcommand)]
enum ConnectClaimTokensCommands {
    /// List claim tokens in an organization
    List {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Create a new claim token
    Create {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Project ID (skip interactive prompt)
        #[arg(long)]
        project: Option<String>,
        /// Cohort ID (skip interactive prompt)
        #[arg(long)]
        cohort: Option<String>,
        /// Token name
        #[arg(long)]
        name: String,
        /// Tags to associate with devices claimed using this token (repeatable)
        #[arg(long, short = 't')]
        tag: Vec<String>,
        /// Maximum number of times this token can be used
        #[arg(long)]
        max_uses: Option<i64>,
        /// Token never expires (sent as 2099-12-31T23:59:59Z). If neither
        /// --no-expiration nor --expires-at is set, Connect sets the expiry
        /// to 1 year after creation.
        #[arg(long)]
        no_expiration: bool,
        /// Expiry date, in UTC. YYYY-MM-DD means 23:59:59 UTC on that day.
        /// An RFC 3339 timestamp (for example 2027-01-31T12:00:00-05:00) is
        /// converted to UTC. Must be in the future. If neither --expires-at
        /// nor --no-expiration is set, Connect sets the expiry to 1 year
        /// after creation.
        #[arg(long = "expires-at", value_name = "DATE", value_parser = commands::connect::claim_tokens::parse_expires_at, conflicts_with = "no_expiration")]
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Delete a claim token
    Delete {
        /// Organization ID (or set connect.org in avocado.yaml)
        #[arg(long)]
        org: Option<String>,
        /// Claim token ID to delete
        #[arg(long)]
        id: String,
        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Subcommand)]
enum FeedCommands {
    /// Write repodata/ for a directory of RPMs by running the host createrepo_c.
    Index {
        /// Directory of RPMs to index
        dir: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum ConfigCommands {
    /// Show the parsed avocado.yaml in a stable JSON or YAML-ish summary.
    Show {
        /// Path to avocado.yaml (defaults to ./avocado.yaml)
        #[arg(short = 'c', long, default_value = "./avocado.yaml")]
        config: String,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
        /// Include nested detail (extensions, packages, SDK summary,
        /// runtime↔extension cross-references) under a `detail` key.
        /// Default output is unchanged when this flag is absent so
        /// existing consumers keep working byte-for-byte.
        #[arg(long)]
        detail: bool,
    },
    /// Print the JSON Schema for avocado.yaml that this CLI uses.
    Schema,
    /// Check an avocado.yaml against the schema and the CLI's own rules,
    /// without building. Exits 1 when there are errors.
    Validate {
        /// Path to avocado.yaml, or `-` to read it from stdin
        #[arg(short = 'c', long, default_value = "./avocado.yaml")]
        config: String,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
}

/// Arguments shared by `avocado login` and `avocado connect auth login`.
#[derive(clap::Args)]
struct LoginArgs {
    /// API URL (defaults to <https://connect.peridio.com> or AVOCADO_CONNECT_URL env var)
    #[arg(long)]
    url: Option<String>,
    /// Profile name (defaults to "default")
    #[arg(long)]
    profile: Option<String>,
    /// Use an existing API token instead of browser login
    #[arg(long)]
    token: Option<String>,
    /// Organization id (UUID) to scope the new token to. Required for
    /// non-interactive multi-org logins; ignored when --token is set.
    #[arg(long)]
    org: Option<String>,
    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    output: OutputFormat,
}

impl LoginArgs {
    async fn run(self) -> Result<()> {
        ConnectAuthLoginCommand::new(self.url, self.profile, self.token, self.org, self.output)
            .execute()
            .await
    }
}

#[derive(Subcommand)]
enum ConnectAuthCommands {
    /// Login to the Connect platform
    Login(LoginArgs),
    /// Logout from the Connect platform
    Logout {
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Show current auth status
    Status {
        /// Profile name (defaults to the active default profile)
        #[arg(long)]
        profile: Option<String>,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
}

#[derive(Subcommand)]
enum VarKeyCommands {
    /// Enrol this device's recovery keyslot: derive HMAC(master, SoC UID) and hand it to avocadoctl over SSH
    Enroll {
        /// Runtime whose var.recovery names the master secret
        runtime: String,
        /// Device to enrol, as user@host
        #[arg(short, long)]
        device: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Show the device's output
        #[arg(short, long)]
        verbose: bool,
    },
    /// Print the recovery passphrase for a device UID (bench recovery of a unit's /var)
    Derive {
        /// Runtime whose var.recovery names the master secret
        runtime: String,
        /// The device's SoC UID as it reports it (device tree serial-number, or soc0 serial_number)
        #[arg(long)]
        uid: String,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Emit the raw 32 bytes instead of hex, for `cryptsetup --key-file -`
        #[arg(long)]
        raw: bool,
    },
}

#[derive(Subcommand)]
enum SigningKeysCommands {
    /// Create a new signing key or register an external PKCS#11 key
    Create {
        /// Name for the key (defaults to key ID if not provided)
        name: Option<String>,
        /// PKCS#11 URI for hardware-backed keys (e.g., 'pkcs11:token=YubiKey;object=signing-key')
        #[arg(long)]
        uri: Option<String>,
        /// Hardware device type (tpm, yubikey, or auto-detect)
        #[arg(long, value_name = "DEVICE")]
        pkcs11_device: Option<String>,
        /// PKCS#11 token label (e.g., 'avocado', 'YubiKey PIV'). If not provided, uses the first available token.
        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,
        /// Label of existing key to reference in the device
        #[arg(long, value_name = "LABEL")]
        key_label: Option<String>,
        /// Generate a new key in the device
        #[arg(long)]
        generate: bool,
        /// Authentication method for PKCS#11 device (none, prompt, env)
        #[arg(long, default_value = "prompt", value_name = "METHOD")]
        auth: String,
        /// Key algorithm: ed25519 (default), rsa2048 / rsa4096 for boot-FIT
        /// signing (a PEM key + self-signed certificate, generated with
        /// openssl), or hmac-sha256 for the secret master a runtime's
        /// var.recovery names
        #[arg(long, default_value = "ed25519", value_name = "ALGORITHM")]
        algorithm: String,
    },
    /// Import an existing RSA PEM key and certificate (for boot-FIT signing)
    Import {
        /// Name for the key, referenced from `runtimes.<name>.signing.fit_key`
        name: String,
        /// PEM private key file
        #[arg(long, value_name = "FILE")]
        key: std::path::PathBuf,
        /// PEM X.509 certificate for that key
        #[arg(long, value_name = "FILE")]
        cert: std::path::PathBuf,
        /// Expected key size (rsa2048 or rsa4096); read from the key when omitted
        #[arg(long, value_name = "ALGORITHM")]
        algorithm: Option<String>,
    },
    /// List all registered signing keys
    List,
    /// Remove a signing key
    Remove {
        /// Name or key ID of the key to remove
        #[arg(add = clap_complete::engine::ArgValueCompleter::new(completion::signing_keys))]
        name: String,
        /// Delete hardware key from device (requires confirmation)
        #[arg(long)]
        delete: bool,
    },
}

#[derive(Subcommand)]
enum SdkCommands {
    /// Create and run an SDK container
    Run {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Assign a name to the container
        #[arg(long)]
        name: Option<String>,
        /// Run container in background and print container ID
        #[arg(short, long)]
        detach: bool,
        /// Automatically remove the container when it exits (default: true)
        #[arg(long, default_value = "true", action = clap::ArgAction::Set)]
        rm: bool,
        /// Drop into interactive shell in container
        #[arg(short, long)]
        interactive: bool,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Source the avocado SDK environment before running command
        #[arg(short = 'E', long)]
        env: bool,
        /// Mount extension sysroot and change working directory to it
        #[arg(short = 'e', long)]
        extension: Option<String>,
        /// Mount runtime sysroot and change working directory to it
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Command and arguments to run in container
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Skip SDK bootstrap initialization and go directly to container prompt
        #[arg(long)]
        no_bootstrap: bool,
    },
    /// List SDK dependencies
    Deps {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Run compile scripts
    Compile {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Specific compile sections to run
        sections: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Run DNF commands in the SDK context
    Dnf {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// DNF command and arguments to execute
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Install dependencies into the SDK
    Install {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// No effect. Kept so existing `-f` invocations keep parsing: the
        /// sysroots always install in parallel, and installs never prompt.
        #[arg(short, long, hide = true)]
        force: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Remove the SDK directory
    /// Clean the SDK or run clean scripts for specific compile sections
    Clean {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Specific compile sections to clean (runs their clean scripts)
        sections: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Package a compiled SDK section into an RPM
    Package {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Compile section to package (must have a 'package' block in config)
        section: String,
        /// Output directory on host for the built RPM(s)
        #[arg(long = "out")]
        out_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum RuntimeCommands {
    /// Install dependencies into runtime installroots
    Install {
        /// Runtime name (if not provided, installs for all runtimes)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// No effect. Kept so existing `-f` invocations keep parsing:
        /// installs never prompt.
        #[arg(short, long, hide = true)]
        force: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Build a runtime
    Build {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Force the operation to proceed, bypassing warnings or confirmation prompts
        #[arg(short, long)]
        force: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Provision a runtime
    Provision {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Skip warnings and confirmation prompts. A raw SD card write from the
        /// host still asks for confirmation.
        #[arg(short, long)]
        force: bool,
        /// Run the provision script without writing the target. The script
        /// receives AVOCADO_PROVISION_DRY_RUN=1, and the host-side SD card
        /// burn is skipped.
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Provision profile to use
        #[arg(long = "profile")]
        provision_profile: Option<String>,
        /// Environment variables to pass to the provision process; they also fill
        /// `{{ env.KEY }}` in avocado.yaml, ahead of the caller's environment
        #[arg(long = "env", num_args = 1, action = clap::ArgAction::Append)]
        env: Option<Vec<String>>,
        /// Output path relative to src_dir for provisioning artifacts
        #[arg(long = "out")]
        out: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// List runtime names
    List {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
    },
    /// List dependencies for a runtime
    Deps {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
    },
    /// Run DNF commands in a runtime's context
    Dnf {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Name of the runtime to operate on
        #[arg(short = 'r', long = "runtime", required = true)]
        runtime: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// DNF command and arguments to execute
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Clean runtime installroot directory
    Clean {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Deploy a runtime to a device
    Deploy {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Device to deploy to as `[user@]host[:port]` (e.g. root@192.168.1.100:2222)
        #[arg(short = 'd', long = "device", required = true)]
        device: String,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Sign TUF metadata via the Connect platform instead of locally.
        /// Use this when deploying to a device that is claimed by Connect or has
        /// received a Connect OTA update: its trust anchor names the Connect server
        /// key, so a deploy signed with your local key is rejected.
        /// Requires a local signing key configured for the runtime (signing.key, plus
        /// connect.server_key in a Connect project); without one no root.json is baked
        /// and the deploy fails during Phase 1 hash collection.
        #[arg(long)]
        connect_sign: bool,
        /// Output format. JSON skips TUI rendering and emits NDJSON events.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Sign runtime images
    Sign {
        /// Runtime name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Runtime name (deprecated, use positional argument)
        #[arg(short = 'r', long = "runtime", hide = true)]
        runtime: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
}

/// Validate that a runtime exists in the configuration if provided.
/// This provides early validation with a helpful error message before command execution.
fn validate_runtime_if_provided(config_path: &str, runtime: Option<&String>) -> Result<()> {
    if let Some(runtime_name) = runtime {
        Config::validate_runtime_exists(config_path, runtime_name)
            .with_context(|| format!("Invalid runtime specified: '{runtime_name}'"))?;
    }
    Ok(())
}

/// Validate that a runtime exists in the configuration (for required runtime arguments).
/// This provides early validation with a helpful error message before command execution.
fn validate_runtime_required(config_path: &str, runtime: &str) -> Result<()> {
    Config::validate_runtime_exists(config_path, runtime)
        .with_context(|| format!("Invalid runtime specified: '{runtime}'"))
}

/// Resolve a required runtime name from CLI arg, env var, config default, or
/// sole-runtime auto-resolution.
///
/// Loads `Config` from the given path so the resolver can inspect
/// `default_runtime` and `runtimes:`. When the resolved name comes from the
/// CLI/env/config (not auto-resolution), validates that it matches a defined
/// runtime. Same check `validate_runtime_required` performed previously.
fn resolve_runtime_at_path(config_path: &str, cli_runtime: Option<&str>) -> Result<String> {
    let config = Config::load(config_path)
        .with_context(|| format!("Failed to load config: {config_path}"))?;
    avocado_cli::utils::runtime::validate_and_log_runtime(cli_runtime, &config)
}
/// Resolve the runtime an `ext` subcommand works against, or `None` for the
/// legacy per-target layout.
///
/// A runtime the caller named, with `--runtime` or `AVOCADO_RUNTIME`, that
/// cannot be resolved is an error: dropping it would run the command against
/// the legacy layout and exit 0 for a mistyped name. With no runtime named, an
/// unresolvable runtime (no `runtimes:` block, or several with no default)
/// keeps the legacy `None`.
fn resolve_ext_runtime(config_path: &str, cli_runtime: Option<&str>) -> Result<Option<String>> {
    match resolve_runtime_at_path(config_path, cli_runtime) {
        Ok(runtime) => Ok(Some(runtime)),
        Err(e)
            if cli_runtime.is_some()
                || avocado_cli::utils::runtime::get_runtime_from_env().is_some() =>
        {
            Err(e)
        }
        Err(_) => Ok(None),
    }
}

/// Park the CLI `--target-board` value in the process-scoped interpolation
/// override, then return it unchanged so the caller can keep threading it.
///
/// Parking is the load-bearing step: the override reaches the interpolation
/// sites that compose config with a `None` board parameter (extension
/// discovery, composed-config first pass), which the threaded parameter alone
/// does not cover. The returned value only feeds the (now redundant) explicit
/// threading; see [`avocado_cli::utils::interpolation::avocado`]'s override doc for
/// the channel boundary. The dual role - mutate the global, pass the value
/// through - is intentional so every dispatch arm routes its `--target-board`
/// through one call.
///
/// INVARIANT: every command arm that accepts `--target-board` MUST route its
/// value through this function. An arm that assigns `target_board` directly
/// would leave the global unset and silently drop the flag on the
/// `None`-threaded interpolation sites - the exact bug this design fixes.
/// Passing `None` clears any prior value, keeping resolution on the env/config
/// chain.
fn park_target_board(target_board: Option<String>) -> Option<String> {
    avocado_cli::utils::interpolation::set_cli_target_board_override(target_board.clone());
    target_board
}

/// Parse environment variable arguments in the format "KEY=VALUE" into a HashMap
fn parse_env_vars(env_args: Option<&Vec<String>>) -> Option<HashMap<String, String>> {
    env_args.map(|args| {
        args.iter()
            .filter_map(|arg| {
                let parts: Vec<&str> = arg.splitn(2, '=').collect();
                if parts.len() == 2 {
                    Some((parts[0].to_string(), parts[1].to_string()))
                } else {
                    eprintln!("[WARNING] Invalid environment variable format: '{arg}'. Expected 'KEY=VALUE'.");
                    None
                }
            })
            .collect()
    })
}

/// Enable JSON output mode for the lifetime of the returned guard and
/// emit a `start` event so the desktop app can attach to the run.
///
/// Returns `None` in human mode (no guard, no event). The caller binds
/// the result to a `let _x = ...` so it lives to the end of the
/// dispatch arm; on drop, the guard clears the global flag.
///
/// Note: this does NOT emit a terminal `complete` / `error` event:
/// the desktop app derives success/failure from the subprocess exit
/// status. Emitting a final event would require wrapping each command
/// in a try-finally pattern across the existing flat dispatch; using
/// exit status is sufficient for the UI today and we can layer in a
/// completion event later if needed.
fn run_with_json_lifecycle(
    output: OutputFormat,
    action: &'static str,
    target: Option<&str>,
    runtime: Option<&str>,
) -> Option<avocado_cli::utils::output_format::JsonOutputGuard> {
    if !output.is_json() {
        return None;
    }
    let guard = avocado_cli::utils::output_format::JsonOutputGuard::enable();
    avocado_cli::utils::output_format::emit_json_event(&serde_json::json!({
        "event": "start",
        "action": action,
        "target": target,
        "runtime": runtime,
    }));
    Some(guard)
}

/// Park the `--env` values for `{{ env.* }}` interpolation, then return them
/// unchanged. Call before anything loads the config: the runtime is resolved
/// from it first.
fn park_env_flags(env_args: Option<Vec<String>>) -> Option<Vec<String>> {
    avocado_cli::utils::interpolation::env::set_flag_overrides(
        parse_env_vars(env_args.as_ref()).unwrap_or_default(),
    );
    env_args
}

/// `provision --bundle` (whose `sdk install` runs as a plain-text child) and
/// `--rubicon` (the hub's log relayed as text) emit human output only:
/// refuse JSON rather than mix prose into a stream a caller parses.
fn check_provision_output(output: OutputFormat, bundle: bool, rubicon: bool) -> Result<()> {
    if output.is_json() && (bundle || rubicon) {
        anyhow::bail!("--output json is not supported with --bundle or --rubicon");
    }
    Ok(())
}

/// Combine provision profile and env vars into a single HashMap
fn build_env_vars(
    provision_profile: Option<&String>,
    env_args: Option<&Vec<String>>,
) -> Option<HashMap<String, String>> {
    let mut env_vars = parse_env_vars(env_args).unwrap_or_default();

    if let Some(profile) = provision_profile {
        env_vars.insert("AVOCADO_PROVISION_PROFILE".to_string(), profile.clone());
    }

    if env_vars.is_empty() {
        None
    } else {
        Some(env_vars)
    }
}

/// Whether the subcommand spawns docker (and therefore wants VM routing on
/// non-Linux hosts). Conservative allowlist: only commands that we know
/// shell out to docker are included. `Init` doesn't. `Vm` operates on the
/// VM itself. `Upgrade`/`Save`/`Load` etc. don't touch docker.
/// Walk the clap command tree and attach dynamic completers to args by id.
///
/// We match on the field name (which is the arg id for clap-derive), so
/// every `extension: Option<String>` field in every subcommand automatically
/// gets the same completer with no per-site `#[arg(add = ...)]` attribute.
/// Args whose id is something else (`name`, `key`, etc.) need explicit wiring
/// at the call site, done where it's worth doing.
fn attach_completers(mut cmd: clap::Command) -> clap::Command {
    use clap_complete::engine::ArgValueCompleter;
    cmd = cmd.mut_args(|a| match a.get_id().as_str() {
        "extension" => a.add(ArgValueCompleter::new(completion::extensions)),
        "runtime" => a.add(ArgValueCompleter::new(completion::runtimes)),
        "target" => a.add(ArgValueCompleter::new(completion::targets)),
        _ => a,
    });
    let subcommand_names: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for name in subcommand_names {
        cmd = cmd.mut_subcommand(name, attach_completers);
    }
    cmd
}

fn cli_command_with_completers() -> clap::Command {
    attach_completers(Cli::command())
}

/// Whether `-C`/`--config` was typed on the `connect ext publish` command line, as
/// opposed to the default `avocado.yaml` clap fills in. Only the parser knows: comparing
/// the string to the default would read a hand-typed `-C avocado.yaml` as the default.
fn publish_config_is_explicit(matches: &clap::ArgMatches) -> bool {
    matches
        .subcommand_matches("connect")
        .and_then(|m| m.subcommand_matches("ext"))
        .and_then(|m| m.subcommand_matches("publish"))
        .and_then(|m| m.value_source("config"))
        == Some(clap::parser::ValueSource::CommandLine)
}

fn needs_vm_routing(cmd: &Commands) -> bool {
    matches!(
        cmd,
        Commands::Build { .. }
            | Commands::Provision { .. }
            | Commands::Install { .. }
            // `update` and `fetch` both start an SDK container: `update` drops
            // the install stamps (`UpdateCommand::refresh_sdk_metadata`),
            // `fetch` re-fetches repo metadata (`FetchCommand`). Without an arm
            // here `ensure_routed_for_process` never runs, DOCKER_HOST stays
            // unset, and on macOS the container start hits the local socket and
            // fails. For `update` the pin advance still succeeds and the failure
            // only prints at INFO, so the user sees success while the stamps
            // still read current and the next install skips dnf; `fetch` fails
            // outright.
            | Commands::Update { .. }
            | Commands::Fetch { .. }
            // `save` and `load` read and write the state volume, which lives in
            // whichever daemon the build commands use. Unrouted on macOS they
            // talk to the local daemon instead, where `docker run -v avo-…`
            // creates an empty volume of the same name: `save` archived nothing
            // and reported success, and `load` filled a volume the next routed
            // build never saw.
            | Commands::Save { .. }
            | Commands::Load { .. }
            | Commands::Uninstall { .. }
            | Commands::Sdk { .. }
            | Commands::Ext { .. }
            | Commands::Rootfs { .. }
            | Commands::Initramfs { .. }
            | Commands::Kernel { .. }
            | Commands::Runtime { .. }
            // Reads every sysroot's RPM database, which only exists inside the
            // SDK container's state volume.
            | Commands::Sbom { .. }
            | Commands::Hitl { .. }
            | Commands::Prune { .. }
            | Commands::Clean { .. }
            // The stacks helper runs on the docker daemon that holds the views.
            | Commands::Stack { .. }
            | Commands::Sign { .. }
            | Commands::Deploy { .. }
            // `connect upload` runs a prerequisite stamp check + in-container
            // artifact discovery, both of which need Docker. The other connect
            // subcommands are pure Connect-API calls, so they stay off the VM
            // (routing can auto-start it). Gate on the subcommand, not the group.
            | Commands::Connect {
                command: ConnectCommands::Upload { .. }
            }
            // `container dev` drives the engine directly: `up` watches
            // `docker events` and pushes to the embedded registry, `sync`
            // re-pushes, `down` and `prune` inspect and remove. Without an arm
            // here `ensure_routed_for_process` never ran for them, so DOCKER_HOST
            // was never set and `HostTopology::sync_mode` could not select the VM
            // push path no matter how many times the user started the VM: the
            // ingest error told them to start it and routing never followed.
            //
            // `status` is deliberately excluded: it only reads the session record
            // written by `up`, and routing may AUTO-START the VM, so gating it
            // here would make a read-only status query boot a virtual machine.
            | Commands::Container {
                command: ContainerCommands::Dev {
                    command: ContainerDevCommands::Up
                        | ContainerDevCommands::Sync
                        | ContainerDevCommands::Down
                        | ContainerDevCommands::Prune
                }
            }
    ) || matches!(
        cmd,
        // These compose the project, reading installed BSPs' run profiles,
        // wiring and console out of the SDK volume. The rest only talk to
        // hubs, and routing may auto-start the VM. `show --output json` has
        // no wiring, so never composes the project: it reads at most
        // `rubicon.default`, which needs no SDK volume.
        Commands::Rubicon(args) if matches!(
            args.command,
            RubiconCommands::Run { .. }
                | RubiconCommands::Show {
                    output: OutputFormat::Human,
                    ..
                }
                | RubiconCommands::Console { .. }
                | RubiconCommands::Logs { .. }
        )
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    // `avocado __docker …` is this binary standing in for the docker CLI; see
    // `utils::engine`. It is not a subcommand, so it never reaches clap.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some(utils::engine::SHIM_ARG) {
        std::process::exit(utils::engine::main(args.collect()).await);
    }

    // Intercept tab-completion requests before any other work. The
    // `COMPLETE` env var is set by the wrapper script that
    // `avocado completion <shell>` installs; when present, this call
    // writes candidates to stdout and exits. When absent, it returns
    // immediately and we fall through to normal CLI dispatch.
    clap_complete::CompleteEnv::with_factory(cli_command_with_completers).complete();

    // `Parser::parse` without discarding the matches: the value source of an option is only
    // readable from them. `from_arg_matches` borrows them, where the `_mut` variant would
    // take the values out and hide where each came from.
    let matches = Cli::command().get_matches();
    let cli =
        Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.format(&mut Cli::command()).exit());

    // Set AVOCADO_NO_TUI env var so all should_use_tui() calls respect --no-tui
    if cli.no_tui {
        std::env::set_var("AVOCADO_NO_TUI", "1");
    }

    apply_offline(&cli);

    let update_handle = if should_check_for_updates(
        utils::offline::is_offline(),
        matches!(
            cli.command,
            Commands::Upgrade { .. } | Commands::Completion { .. }
        ),
    ) {
        Some(tokio::spawn(utils::update_check::check_for_update()))
    } else {
        None
    };

    // On macOS/Windows hosts, transparently route docker through the local
    // avocado-vm helper if running (or auto-startable). Skipped for commands
    // that don't talk to docker (Init, Upgrade, Vm itself) or when the user
    // opted out via --no-vm-auto-start / AVOCADO_VM_AUTO_START=0 / --runs-on.
    // The mode return value used to gate the in-process USB matchmaker;
    // since USB passthrough now flows through Avocado.app's IOUSBHost +
    // vhci_hcd bridge instead, we only care about the side-effect of
    // setting DOCKER_HOST for downstream `docker` invocations.
    if needs_vm_routing(&cli.command) {
        if let Err(e) =
            utils::vm::route::ensure_routed_for_process(cli.no_vm_auto_start, cli.runs_on.is_some())
                .await
        {
            utils::output::print_warning_stderr(&format!(
                "VM routing unavailable: {e:#}; falling back to local docker."
            ));
        }
    }

    let result = match cli.command {
        Commands::Init {
            directory,
            target,
            reference,
            reference_branch,
            reference_commit,
            reference_repo,
            name,
            minimal,
            output,
        } => {
            let init_cmd = InitCommand::new(
                target.or(cli.target),
                directory,
                reference,
                reference_branch,
                reference_commit,
                reference_repo,
                name,
                output,
            )
            .with_minimal(minimal);
            init_cmd.execute().await?;
            Ok(())
        }
        Commands::Clean {
            directory,
            skip_volumes,
            container_tool,
            verbose,
            stamps,
            config,
            target,
            force,
            unlock,
        } => {
            let clean_cmd =
                CleanCommand::new(directory, !skip_volumes, Some(container_tool), verbose)
                    .with_stamps(stamps)
                    .with_config_path(config)
                    .with_target(target.or(cli.target.clone()))
                    .with_force(force)
                    .with_unlock(unlock);
            clean_cmd.execute().await?;
            Ok(())
        }
        Commands::Install {
            packages,
            extension,
            config,
            verbose,
            force,
            runtime,
            sdk,
            no_save,
            target,
            target_board,
            container_args,
            dnf_args,
            output,
        } => {
            let _json_guard =
                run_with_json_lifecycle(output, "install", target.as_deref(), runtime.as_deref());
            // No JSON-implies-force coercion. Both reasons for it are gone:
            // installs always pass `-y`, and `utils::interactivity` decides the
            // container's stdio flags from what the environment can actually
            // support, so `docker run -it` no longer fails without a tty. With
            // `--force` meaning reinstall-from-scratch, keeping the coercion
            // turned `--output json` into a full rebuild.
            if packages.is_empty() {
                // No packages specified: sync all from config (original behavior)
                validate_runtime_if_provided(&config, runtime.as_ref())?;

                let install_cmd = InstallCommand::new(
                    config,
                    verbose,
                    force,
                    runtime,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board));
                install_cmd.execute().await?;
            } else {
                // Packages specified: add to config and install into specified scope
                use commands::install::PackageAddCommand;
                let scope_count = extension.is_some() as u8 + runtime.is_some() as u8 + sdk as u8;
                if scope_count == 0 {
                    anyhow::bail!(
                        "When installing packages, specify a scope: \
                         -e/--extension <name>, -r/--runtime <name>, or --sdk"
                    );
                }
                if scope_count > 1 {
                    anyhow::bail!(
                        "Specify only one scope: \
                         -e/--extension, -r/--runtime, or --sdk"
                    );
                }

                let add_cmd = PackageAddCommand {
                    packages,
                    extension,
                    runtime,
                    sdk,
                    config_path: config,
                    verbose,
                    force,
                    no_save,
                    target: target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                    no_stamps: cli.no_stamps,
                    runs_on: cli.runs_on.clone(),
                    nfs_port: cli.nfs_port,
                    sdk_arch: cli.sdk_arch.clone(),
                };
                add_cmd.execute().await?;
            }
            Ok(())
        }
        Commands::Uninstall {
            packages,
            extension,
            runtime,
            sdk,
            config,
            verbose,
            force,
            target,
            container_args,
            dnf_args,
        } => {
            use commands::install::PackageRemoveCommand;
            let scope_count = extension.is_some() as u8 + runtime.is_some() as u8 + sdk as u8;
            if scope_count == 0 {
                anyhow::bail!(
                    "When uninstalling packages, specify a scope: \
                     -e/--extension <name>, -r/--runtime <name>, or --sdk"
                );
            }
            if scope_count > 1 {
                anyhow::bail!(
                    "Specify only one scope: \
                     -e/--extension, -r/--runtime, or --sdk"
                );
            }

            let remove_cmd = PackageRemoveCommand {
                packages,
                extension,
                runtime,
                sdk,
                config_path: config,
                verbose,
                force,
                target: target.or(cli.target.clone()),
                container_args,
                dnf_args,
                no_stamps: cli.no_stamps,
                runs_on: cli.runs_on.clone(),
                nfs_port: cli.nfs_port,
                sdk_arch: cli.sdk_arch.clone(),
            };
            remove_cmd.execute().await?;
            Ok(())
        }
        Commands::Build {
            config,
            verbose,
            runtime,
            extension,
            target,
            target_board,
            container_args,
            dnf_args,
            output,
        } => {
            let _json_guard =
                run_with_json_lifecycle(output, "build", target.as_deref(), runtime.as_deref());
            // Validate runtime exists if provided
            validate_runtime_if_provided(&config, runtime.as_ref())?;

            let build_cmd = BuildCommand::new(
                config,
                verbose,
                runtime,
                extension,
                target.or(cli.target.clone()),
                container_args,
                dnf_args,
            )
            .with_no_stamps(cli.no_stamps)
            .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
            .with_sdk_arch(cli.sdk_arch.clone())
            .with_target_board(park_target_board(target_board));
            build_cmd.execute().await?;
            Ok(())
        }
        Commands::Fetch {
            config,
            verbose,
            extension,
            runtime,
            target,
            container_args,
            dnf_args,
        } => {
            // Validate runtime exists if provided
            validate_runtime_if_provided(&config, runtime.as_ref())?;

            let fetch_cmd = FetchCommand::new(
                config,
                verbose,
                extension,
                runtime,
                target.or(cli.target),
                container_args,
                dnf_args,
            )
            .with_sdk_arch(cli.sdk_arch.clone());
            fetch_cmd.execute().await?;
            Ok(())
        }
        Commands::Upgrade { version } => {
            let cmd = UpgradeCommand { version };
            cmd.run().await?;
            Ok(())
        }
        Commands::Completion { shell } => {
            // Emit the thin registration wrapper for the requested shell.
            // The wrapper re-invokes `avocado` with `COMPLETE=<shell>` on every
            // TAB press; the call at the top of main() intercepts and serves
            // candidates. This keeps the installed shell script tiny and lets
            // dynamic completers stay live without a regeneration step.
            use clap_complete::env::Shells;
            let shell_name = shell.to_string();
            let shells = Shells::builtins();
            let Some(completer) = shells.completer(&shell_name) else {
                anyhow::bail!("unsupported shell: {shell_name}");
            };
            completer
                .write_registration(
                    "COMPLETE",
                    "avocado",
                    "avocado",
                    "avocado",
                    &mut std::io::stdout(),
                )
                .context("failed to write completion registration")?;
            Ok(())
        }
        Commands::Provision {
            name,
            config,
            verbose,
            force,
            dry_run,
            runtime,
            target,
            target_board,
            provision_profile,
            env,
            out,
            container_args,
            dnf_args,
            list,
            pack,
            bundle,
            exec,
            remote,
            output,
        } => {
            let ProvisionRemoteArgs {
                rubicon,
                via,
                vm,
                connect_profile,
                interactive,
            } = *remote;
            if rubicon.is_some() && (list || pack.is_some() || bundle.is_some() || out.is_some()) {
                anyhow::bail!(
                    "--rubicon cannot be combined with --list, --pack, --bundle or --out"
                );
            }
            check_provision_output(output, bundle.is_some(), rubicon.is_some())?;
            // Before `--bundle` returns: a hub replays every job as `provision --bundle
            // ... --env K=V`, and the bundled avocado.yaml may read `{{ env.K }}`.
            let env = park_env_flags(env);
            if let Some(source) = bundle {
                return avocado_cli::commands::provision_bundle::BundleProvision {
                    source,
                    profile: provision_profile.clone(),
                    env_vars: build_env_vars(provision_profile.as_ref(), env.as_ref()),
                    verbose,
                    exec,
                }
                .execute()
                .await;
            }
            // `--list` short-circuits the run: instead of provisioning,
            // we read the stone manifest out of the installed SDK
            // volume and return the profiles available for the
            // resolved target. Same `--config` / `--target` /
            // `--output` flags so callers stay uniform.
            if list {
                let cmd = avocado_cli::commands::profiles::ProfilesListCommand {
                    config_path: config,
                    target: target.or(cli.target.clone()),
                    output,
                };
                cmd.execute().await?;
                return Ok(());
            }
            let _json_guard = run_with_json_lifecycle(
                output,
                "provision",
                target.as_deref(),
                name.as_deref().or(runtime.as_deref()),
            );
            // No JSON-implies-force coercion here either (see the `Install`
            // arm above for why both of its reasons are gone).
            let src_dir = std::path::Path::new(&config)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."))
                .canonicalize()?;
            let runtime = resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

            let config_path = config.clone();
            let target = target.or(cli.target);
            let provision_cmd =
                ProvisionCommand::new(avocado_cli::commands::provision::ProvisionConfig {
                    runtime,
                    config_path: config,
                    verbose,
                    force,
                    dry_run,
                    target: target.clone(),
                    target_board: park_target_board(target_board),
                    provision_profile: provision_profile.clone(),
                    env_vars: build_env_vars(provision_profile.as_ref(), env.as_ref()),
                    out,
                    container_args,
                    dnf_args,
                    no_stamps: cli.no_stamps,
                    runs_on: cli.runs_on.clone(),
                    nfs_port: cli.nfs_port,
                    sdk_arch: cli.sdk_arch.clone(),
                })
                .with_pack(pack);
            if let Some(rubicon) = rubicon {
                return avocado_cli::commands::provision_remote::RemoteProvision {
                    rubicon,
                    via,
                    vm,
                    connect_profile,
                    provision_profile,
                    src_dir,
                    config_path,
                    target,
                    interactive,
                }
                .execute(provision_cmd)
                .await;
            }
            provision_cmd.execute().await?;
            Ok(())
        }
        Commands::Deploy {
            name,
            config,
            verbose,
            runtime,
            target,
            device,
            container_args,
            dnf_args,
            connect_sign,
            output,
        } => {
            let runtime = resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;
            let _json_guard =
                run_with_json_lifecycle(output, "deploy", target.as_deref(), Some(&runtime));

            let deploy_cmd = RuntimeDeployCommand::new(
                runtime,
                config,
                verbose,
                target.or(cli.target.clone()),
                device,
                container_args,
                dnf_args,
            )
            .with_no_stamps(cli.no_stamps)
            .with_connect_sign(connect_sign)
            .with_sdk_arch(cli.sdk_arch.clone());
            deploy_cmd.execute().await?;
            Ok(())
        }
        Commands::VarKey { command } => match command {
            VarKeyCommands::Enroll {
                runtime,
                device,
                config,
                verbose,
            } => {
                VarKeyEnrollCommand {
                    config_path: config,
                    runtime,
                    device,
                    verbose,
                }
                .execute()
                .await
            }
            VarKeyCommands::Derive {
                runtime,
                uid,
                config,
                raw,
            } => VarKeyDeriveCommand {
                config_path: config,
                runtime,
                uid,
                raw,
            }
            .execute(),
        },
        Commands::SigningKeys { command } => match command {
            SigningKeysCommands::Create {
                name,
                uri,
                pkcs11_device,
                token,
                key_label,
                generate,
                auth,
                algorithm,
            } => {
                let cmd = SigningKeysCreateCommand::new(
                    name,
                    uri,
                    pkcs11_device,
                    token,
                    key_label,
                    generate,
                    auth,
                    algorithm,
                );
                cmd.execute()?;
                Ok(())
            }
            SigningKeysCommands::Import {
                name,
                key,
                cert,
                algorithm,
            } => {
                SigningKeysImportCommand::new(name, key, cert, algorithm).execute()?;
                Ok(())
            }
            SigningKeysCommands::List => {
                let cmd = SigningKeysListCommand::new();
                cmd.execute()?;
                Ok(())
            }
            SigningKeysCommands::Remove { name, delete } => {
                let cmd = SigningKeysRemoveCommand::new(name, delete);
                cmd.execute()?;
                Ok(())
            }
        },
        Commands::Sign {
            name,
            config,
            verbose,
            runtime,
            target,
            container_args,
            dnf_args,
        } => {
            let runtime = name.or(runtime);

            // Validate runtime exists if provided
            validate_runtime_if_provided(&config, runtime.as_ref())?;

            let sign_cmd = SignCommand::new(
                config,
                verbose,
                runtime,
                target.or(cli.target),
                container_args,
                dnf_args,
            )
            .with_no_stamps(cli.no_stamps)
            .with_sdk_arch(cli.sdk_arch.clone());
            sign_cmd.execute().await?;
            Ok(())
        }
        Commands::Prune {
            container_tool,
            verbose,
            dry_run,
        } => {
            let prune_cmd = PruneCommand::new(Some(container_tool), verbose, dry_run);
            prune_cmd.execute().await?;
            Ok(())
        }
        Commands::Save {
            output,
            config,
            verbose,
            target,
            container_tool,
            include_src,
        } => {
            let save_cmd = SaveCommand::new(
                output,
                config,
                target.or(cli.target),
                verbose,
                container_tool,
                include_src,
            );
            save_cmd.execute().await?;
            Ok(())
        }
        Commands::Load {
            input,
            config,
            verbose,
            container_tool,
            force,
        } => {
            let load_cmd = LoadCommand::new(input, config, verbose, container_tool, force);
            load_cmd.execute().await?;
            Ok(())
        }
        Commands::Unlock {
            config,
            verbose,
            target,
            extension,
            runtime,
            sdk,
            rootfs,
            initramfs,
        } => {
            // Validate runtime exists if provided
            validate_runtime_if_provided(&config, runtime.as_ref())?;

            let unlock_cmd = UnlockCommand::new(
                config,
                verbose,
                target.or(cli.target),
                extension,
                runtime,
                sdk,
                rootfs,
                initramfs,
            );
            unlock_cmd.execute()?;
            Ok(())
        }
        Commands::Update {
            config,
            verbose,
            target,
        } => {
            let update_cmd = UpdateCommand::new(config, target.or(cli.target), verbose);
            update_cmd.execute().await?;
            Ok(())
        }
        Commands::Runtime { command } => match command {
            RuntimeCommands::Install {
                name,
                runtime,
                config,
                verbose,
                force: _,
                target,
                container_args,
                dnf_args,
            } => {
                let runtime = name.or(runtime);
                // Validate runtime exists if provided
                validate_runtime_if_provided(&config, runtime.as_ref())?;

                let mut install_cmd = RuntimeInstallCommand::new(
                    runtime,
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone());
                install_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::Build {
                name,
                runtime,
                config,
                verbose,
                force: _,
                target,
                target_board,
                container_args,
                dnf_args,
            } => {
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

                let mut build_cmd = RuntimeBuildCommand::new(
                    runtime,
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board));
                build_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::Provision {
                name,
                runtime,
                config,
                verbose,
                force,
                dry_run,
                target,
                target_board,
                provision_profile,
                env,
                out,
                container_args,
                dnf_args,
            } => {
                let env = park_env_flags(env);
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

                let mut provision_cmd = RuntimeProvisionCommand::new(
                    avocado_cli::commands::runtime::provision::RuntimeProvisionConfig {
                        runtime_name: runtime,
                        config_path: config,
                        verbose,
                        force,
                        dry_run,
                        target: target.or(cli.target),
                        target_board: park_target_board(target_board),
                        provision_profile: provision_profile.clone(),
                        env_vars: build_env_vars(provision_profile.as_ref(), env.as_ref()),
                        out,
                        container_args,
                        dnf_args,
                        state_file: None, // Resolved from config during execution
                        no_stamps: cli.no_stamps,
                        runs_on: cli.runs_on.clone(),
                        nfs_port: cli.nfs_port,
                        sdk_arch: cli.sdk_arch.clone(),
                    },
                );
                provision_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::List { config, target: _ } => {
                let list_cmd = RuntimeListCommand::new(config);
                list_cmd.execute()?;
                Ok(())
            }
            RuntimeCommands::Deps {
                name,
                config,
                runtime,
                target: _,
            } => {
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

                let deps_cmd = RuntimeDepsCommand::new(config, runtime);
                deps_cmd.execute()?;
                Ok(())
            }
            RuntimeCommands::Dnf {
                config,
                verbose,
                runtime,
                target,
                command,
                container_args,
                dnf_args,
            } => {
                // Validate runtime exists (required argument)
                validate_runtime_required(&config, &runtime)?;

                let dnf_cmd = RuntimeDnfCommand::new(
                    config,
                    runtime,
                    command,
                    verbose,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                dnf_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::Clean {
                name,
                config,
                verbose,
                runtime,
                target,
                container_args,
                dnf_args,
            } => {
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

                let clean_cmd = RuntimeCleanCommand::new(
                    runtime,
                    config,
                    verbose,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                clean_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::Deploy {
                name,
                config,
                verbose,
                runtime,
                target,
                device,
                container_args,
                dnf_args,
                connect_sign,
                output,
            } => {
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;
                let _json_guard =
                    run_with_json_lifecycle(output, "deploy", target.as_deref(), Some(&runtime));

                let deploy_cmd = RuntimeDeployCommand::new(
                    runtime,
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    device,
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_connect_sign(connect_sign)
                .with_sdk_arch(cli.sdk_arch.clone());
                deploy_cmd.execute().await?;
                Ok(())
            }
            RuntimeCommands::Sign {
                name,
                config,
                verbose,
                runtime,
                target,
                container_args,
                dnf_args,
            } => {
                let runtime =
                    resolve_runtime_at_path(&config, name.as_deref().or(runtime.as_deref()))?;

                let sign_cmd = RuntimeSignCommand::new(
                    runtime,
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone());
                sign_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Ext { command } => match command {
            ExtCommands::Install {
                name,
                config,
                verbose,
                force,
                extension,
                target,
                runtime,
                container_args,
                dnf_args,
            } => {
                // Resolve the runtime the way `ext build` does: `ext build`
                // looks for the extension's package database in the runtime's
                // sysroot, so an install that ignored the runtime left it empty
                // for any project with a sole runtime, including the implicit
                // one. None for projects without runtimes keeps the per-target
                // install.
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let install_cmd = ExtInstallCommand::new(
                    name.or(extension),
                    config,
                    verbose,
                    force,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_runtime(resolved_runtime);
                install_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Fetch {
                name,
                config,
                verbose,
                force,
                locked,
                extension,
                target,
                container_args,
            } => {
                let fetch_cmd = ExtFetchCommand::new(
                    config,
                    name.or(extension),
                    verbose,
                    force,
                    target.or(cli.target.clone()),
                    container_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_locked(locked);
                fetch_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Build {
                name,
                extension,
                config,
                verbose,
                target,
                target_board,
                runtime,
                container_args,
                dnf_args,
            } => {
                let extension = name.or(extension).context(
                    "extension name is required (provide as positional or -e/--extension)",
                )?;
                // Resolve runtime when caller asked for it (or env / default
                // runtime would resolve). Fall through to None for projects
                // without runtimes so legacy per-target builds keep working.
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let build_cmd = ExtBuildCommand::new(
                    extension,
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board))
                .with_runtime(resolved_runtime);
                build_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Checkout {
                name,
                config,
                verbose,
                extension,
                target,
                runtime,
                ext_path,
                src_path,
                container_tool,
            } => {
                let extension = name.or(extension).context(
                    "extension name is required (provide as positional or -e/--extension)",
                )?;
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let checkout_cmd = ExtCheckoutCommand::new(
                    extension,
                    ext_path,
                    src_path,
                    config,
                    verbose,
                    container_tool,
                    target.or(cli.target),
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_runtime(resolved_runtime);
                checkout_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::List { config, target: _ } => {
                let list_cmd = ExtListCommand::new(config);
                list_cmd.execute()?;
                Ok(())
            }
            ExtCommands::Deps {
                name,
                config,
                extension,
                target,
            } => {
                let deps_cmd =
                    ExtDepsCommand::new(config, name.or(extension), target.or(cli.target));
                deps_cmd.execute()?;
                Ok(())
            }
            ExtCommands::Dnf {
                config,
                verbose,
                extension,
                target,
                runtime,
                command,
                container_args,
                dnf_args,
            } => {
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let dnf_cmd = ExtDnfCommand::new(
                    config,
                    extension,
                    command,
                    verbose,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_runtime(resolved_runtime);
                dnf_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Clean {
                name,
                extension,
                config,
                verbose,
                target,
                runtime,
                skip_compile,
                container_args,
                dnf_args,
            } => {
                let extension = name.or(extension).context(
                    "extension name is required (provide as positional or -e/--extension)",
                )?;
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let clean_cmd = ExtCleanCommand::new(
                    extension,
                    config,
                    verbose,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_runtime(resolved_runtime)
                .with_skip_compile(skip_compile);
                clean_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Image {
                name,
                extension,
                config,
                verbose,
                target,
                runtime,
                out_dir,
                container_args,
                dnf_args,
            } => {
                let extension = name.or(extension).context(
                    "extension name is required (provide as positional or -e/--extension)",
                )?;
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let image_cmd = ExtImageCommand::new(
                    extension,
                    config,
                    verbose,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_output_dir(out_dir)
                .with_runtime(resolved_runtime);
                image_cmd.execute().await?;
                Ok(())
            }
            ExtCommands::Package {
                name,
                extension,
                target,
                runtime,
                config,
                verbose,
                output_dir,
                container_args,
                dnf_args,
            } => {
                let extension = name.or(extension).context(
                    "extension name is required (provide as positional or -e/--extension)",
                )?;
                let resolved_runtime = resolve_ext_runtime(&config, runtime.as_deref())?;
                let package_cmd = ExtPackageCommand::new(
                    config,
                    extension,
                    target,
                    output_dir,
                    verbose,
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_runtime(resolved_runtime);
                package_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Rootfs { command } => match command {
            RootfsCommands::Install {
                config,
                verbose,
                force,
                target,
                target_board,
                container_args,
                dnf_args,
            } => {
                let install_cmd = RootfsInstallCommand::new(
                    config,
                    verbose,
                    force,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board));
                install_cmd.execute().await?;
                Ok(())
            }
            RootfsCommands::Image {
                config,
                verbose,
                target,
                out_dir,
                container_args,
                dnf_args,
            } => {
                let image_cmd = RootfsImageCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_output_dir(out_dir);
                image_cmd.execute().await?;
                Ok(())
            }
            RootfsCommands::Clean {
                config,
                verbose,
                target,
                container_args,
                dnf_args,
            } => {
                let clean_cmd = RootfsCleanCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                clean_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Initramfs { command } => match command {
            InitramfsCommands::Install {
                config,
                verbose,
                force,
                target,
                target_board,
                container_args,
                dnf_args,
            } => {
                let install_cmd = InitramfsInstallCommand::new(
                    config,
                    verbose,
                    force,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board));
                install_cmd.execute().await?;
                Ok(())
            }
            InitramfsCommands::Image {
                config,
                verbose,
                target,
                out_dir,
                container_args,
                dnf_args,
            } => {
                let image_cmd = InitramfsImageCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_output_dir(out_dir);
                image_cmd.execute().await?;
                Ok(())
            }
            InitramfsCommands::Clean {
                config,
                verbose,
                target,
                container_args,
                dnf_args,
            } => {
                let clean_cmd = InitramfsCleanCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                clean_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Kernel { command } => match command {
            KernelCommands::Image {
                config,
                verbose,
                target,
                out_dir,
                container_args,
            } => {
                let image_cmd = KernelImageCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                )
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_output_dir(out_dir);
                image_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Sbom {
            output_path,
            config,
            target,
            include_sdk,
            verbose,
            container_args,
            output,
        } => {
            let cmd = SbomCommand::new(
                config,
                target.or(cli.target.clone()),
                output_path,
                include_sdk,
                verbose,
                container_args,
                output,
            )
            .with_runs_on(cli.runs_on.clone())
            .with_sdk_arch(cli.sdk_arch.clone());
            cmd.execute().await?;
            Ok(())
        }
        Commands::Config { command } => match command {
            ConfigCommands::Show {
                config,
                output,
                detail,
            } => {
                let cmd = ConfigShowCommand {
                    config_path: config,
                    output,
                    detail,
                };
                cmd.execute().await?;
                Ok(())
            }
            ConfigCommands::Schema => {
                print!("{}", utils::config_lint::SCHEMA_SOURCE);
                Ok(())
            }
            ConfigCommands::Validate { config, output } => {
                ConfigValidateCommand {
                    config_path: config,
                    output,
                }
                .execute()
                .await
            }
        },
        Commands::Feed { command } => match command {
            FeedCommands::Index { dir } => commands::feed::index::run(&dir),
        },
        Commands::Container { command } => match command {
            ContainerCommands::Dev { command } => match command {
                ContainerDevCommands::Up => DevUpCommand.execute().await,
                ContainerDevCommands::Sync => DevSyncCommand.execute().await,
                ContainerDevCommands::Status => DevStatusCommand.execute().await,
                ContainerDevCommands::Down => DevDownCommand.execute().await,
                ContainerDevCommands::Prune => DevPruneCommand.execute().await,
            },
        },
        Commands::Rubicon(args) => {
            use commands::rubicon::{RubiconAction as A, RubiconCommand};
            let RubiconArgs {
                command,
                config,
                via,
                vm,
                connect_profile,
            } = *args;
            let action = match command {
                RubiconCommands::List { output } => A::List { output },
                RubiconCommands::Show { board, output } => A::Show { board, output },
                RubiconCommands::Add { address, label } => A::Add { address, label },
                RubiconCommands::Remove { board } => A::Remove { board },
                RubiconCommands::Label { board, label } => A::Label { board, label },
                RubiconCommands::Run { profile, board } => A::Run { board, profile },
                RubiconCommands::Console {
                    board,
                    read_only,
                    for_secs,
                } => A::Console {
                    board,
                    read_only,
                    for_secs,
                },
                RubiconCommands::Logs { board, follow } => A::Logs { board, follow },
                RubiconCommands::Cancel { job, board } => A::Cancel { board, job },
                RubiconCommands::Claim { board } => A::Claim { board },
                RubiconCommands::Update {
                    board,
                    file,
                    version,
                    all,
                } => A::Update {
                    board,
                    file,
                    version,
                    all,
                },
            };
            RubiconCommand {
                action,
                config_path: config,
                target: cli.target,
                via,
                vm,
                connect_profile,
            }
            .execute()
            .await
        }
        Commands::Vm { command } => match command {
            VmCommands::Start {
                vm_source,
                memory_mib,
                cpus,
                ssh_port,
                cmdline_extra,
                workspace,
                var_size,
                dns,
                watch,
                foreground,
            } => {
                let cmd = commands::vm::start::StartCommand {
                    vm_source,
                    memory_mib,
                    cpus,
                    ssh_port,
                    cmdline_extra,
                    workspace,
                    var_size,
                    dns,
                    watch,
                    foreground,
                };
                cmd.execute().await
            }
            VmCommands::Stop { force } => commands::vm::stop::StopCommand { force }.execute().await,
            VmCommands::Supervise {
                user_port,
                internal_port,
                infra_port,
                qmp_socket,
                idle_after_secs,
                pid_file,
                docker_socket,
                docker_socket_internal,
                docker_socket_stream,
                ssh_key,
                known_hosts,
            } => {
                commands::vm::supervise::SuperviseCommand {
                    user_port,
                    internal_port,
                    infra_port,
                    qmp_socket,
                    idle_after_secs,
                    pid_file,
                    docker_socket,
                    docker_socket_internal,
                    docker_socket_stream,
                    ssh_key,
                    known_hosts,
                }
                .execute()
                .await
            }
            VmCommands::Status => commands::vm::status::StatusCommand.execute().await,
            VmCommands::Shell { command } => {
                commands::vm::shell::ShellCommand { command }
                    .execute()
                    .await
            }
            VmCommands::Logs { follow } => {
                commands::vm::logs::LogsCommand { follow }.execute().await
            }
            VmCommands::Rebuild {
                vm_source,
                reset_data,
            } => {
                commands::vm::rebuild::RebuildCommand {
                    vm_source,
                    reset_data,
                }
                .execute()
                .await
            }
            VmCommands::Update {
                channel,
                check,
                yes,
                output,
            } => {
                commands::vm::update::UpdateCommand {
                    channel,
                    check_only: check,
                    assume_yes: yes,
                    output,
                }
                .execute()
                .await
            }
            VmCommands::Connect {
                org,
                name,
                force,
                status,
                disconnect,
                profile,
            } => {
                use commands::vm::connect::{ConnectAction, VmConnectCommand};
                let action = if status {
                    ConnectAction::Status
                } else if disconnect {
                    ConnectAction::Disconnect
                } else {
                    ConnectAction::Connect { org, name, force }
                };
                VmConnectCommand { action, profile }.execute().await
            }
            VmCommands::Rubicon { command } => {
                use commands::vm::rubicon::{RubiconAction, RubiconCommand};
                let action = match command {
                    VmRubiconCommands::Add { address, label } => {
                        RubiconAction::Add { address, label }
                    }
                    VmRubiconCommands::List => RubiconAction::List,
                    VmRubiconCommands::Remove { address } => RubiconAction::Remove { address },
                };
                RubiconCommand { action }.execute().await
            }
            #[cfg(target_os = "linux")]
            VmCommands::Service { command } => {
                use commands::vm::service::{ServiceAction, ServiceCommand};
                let action = match command {
                    VmServiceCommands::Install => ServiceAction::Install,
                    VmServiceCommands::Uninstall => ServiceAction::Uninstall,
                    VmServiceCommands::Status => ServiceAction::Status,
                };
                ServiceCommand { action }.execute().await
            }
            VmCommands::Reset { yes } => {
                commands::vm::reset::ResetCommand { assume_yes: yes }
                    .execute()
                    .await
            }
            VmCommands::Config { command } => match command {
                VmConfigCommands::Get { key, output } => {
                    commands::vm::config::ConfigGetCommand { key, output }
                        .execute()
                        .await
                }
                VmConfigCommands::Set { key, values } => {
                    commands::vm::config::ConfigSetCommand { key, values }
                        .execute()
                        .await
                }
                VmConfigCommands::Unset { key } => {
                    commands::vm::config::ConfigUnsetCommand { key }
                        .execute()
                        .await
                }
                VmConfigCommands::List { output } => {
                    commands::vm::config::ConfigListCommand { output }
                        .execute()
                        .await
                }
            },
        },
        Commands::Hitl { command } => match command {
            HitlCommands::Start {
                config_path,
                extensions,
                container_args,
                dnf_args,
                target,
                verbose,
                port,
                no_stamps,
                foreground,
            } => {
                let hitl_cmd = HitlServerCommand {
                    config_path,
                    extensions,
                    container_args,
                    dnf_args,
                    target: target.or(cli.target),
                    verbose,
                    port,
                    no_stamps: no_stamps || cli.no_stamps,
                    foreground,
                    sdk_arch: cli.sdk_arch.clone(),
                    composed_config: None,
                };
                hitl_cmd.execute().await?;
                Ok(())
            }
            HitlCommands::Server {
                config_path,
                extensions,
                container_args,
                dnf_args,
                target,
                verbose,
                port,
                no_stamps,
            } => {
                let hitl_cmd = HitlServerCommand {
                    config_path,
                    extensions,
                    container_args,
                    dnf_args,
                    target: target.or(cli.target),
                    verbose,
                    port,
                    no_stamps: no_stamps || cli.no_stamps,
                    foreground: true,
                    sdk_arch: cli.sdk_arch.clone(),
                    composed_config: None,
                };
                hitl_cmd.execute().await?;
                Ok(())
            }
            HitlCommands::Status => {
                let tool = avocado_cli::utils::container::SdkContainer::new().container_tool;
                commands::hitl::status(&tool)
            }
            HitlCommands::Stop {
                config_path,
                target,
                all,
            } => {
                let tool = avocado_cli::utils::container::SdkContainer::new().container_tool;
                let identity = if all {
                    None
                } else {
                    let config = Config::load(&config_path)?;
                    let target = avocado_cli::utils::target::validate_and_log_target(
                        target.or(cli.target).as_deref(),
                        &config,
                    )?;
                    Some(commands::hitl::HitlIdentity::new(&target, &config_path))
                };
                commands::hitl::stop(&tool, identity.as_ref(), all)
            }
            HitlCommands::Logs {
                config_path,
                target,
                follow,
            } => {
                let tool = avocado_cli::utils::container::SdkContainer::new().container_tool;
                let config = Config::load(&config_path)?;
                let target = avocado_cli::utils::target::validate_and_log_target(
                    target.or(cli.target).as_deref(),
                    &config,
                )?;
                let identity = commands::hitl::HitlIdentity::new(&target, &config_path);
                commands::hitl::show_logs(&tool, &identity, follow)
            }
            HitlCommands::Sync { device } => commands::hitl::sync(&device),
        },
        Commands::Sdk { command } => match command {
            SdkCommands::Install {
                config,
                verbose,
                force: _,
                target,
                target_board,
                container_args,
                dnf_args,
            } => {
                let mut install_cmd = SdkInstallCommand::new(
                    config,
                    verbose,
                    target.or(cli.target.clone()),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone())
                .with_target_board(park_target_board(target_board));
                install_cmd.execute().await?;
                Ok(())
            }
            SdkCommands::Run {
                config,
                target,
                name,
                detach,
                rm,
                interactive,
                verbose,
                env,
                extension,
                runtime,
                command,
                container_args,
                dnf_args,
                no_bootstrap,
            } => {
                // Runtime validation runs inside SdkRunCommand::execute against the
                // composed config, which covers the `runtime:` alias, composed and
                // remote runtimes, and a synthesized default. The on-disk
                // validate_runtime_if_provided check used elsewhere reads only the
                // literal `runtimes:` key, so it rejected those valid names here. It
                // is intentionally not used for `sdk run` (ENG-2352).

                let cmd = if command.is_empty() {
                    None
                } else {
                    Some(command)
                };
                let run_cmd = SdkRunCommand::new(
                    config,
                    name,
                    detach,
                    rm,
                    interactive,
                    verbose,
                    env,
                    extension,
                    runtime,
                    cmd,
                    target,
                    container_args,
                    dnf_args,
                    no_bootstrap,
                )
                .with_runs_on(cli.runs_on.clone(), cli.nfs_port)
                .with_sdk_arch(cli.sdk_arch.clone());
                run_cmd.execute().await?;
                Ok(())
            }
            SdkCommands::Deps {
                config,
                target: _,
                container_args: _,
                dnf_args: _,
            } => {
                let deps_cmd = SdkDepsCommand::new(config);
                deps_cmd.execute()?;
                Ok(())
            }
            SdkCommands::Compile {
                config,
                verbose,
                target,
                sections,
                container_args,
                dnf_args,
            } => {
                let compile_cmd = SdkCompileCommand::new(
                    config,
                    verbose,
                    sections,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone());
                compile_cmd.execute().await?;
                Ok(())
            }
            SdkCommands::Dnf {
                config,
                verbose,
                target,
                command,
                container_args,
                dnf_args,
            } => {
                let dnf_cmd = SdkDnfCommand::new(
                    config,
                    verbose,
                    command,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                dnf_cmd.execute().await?;
                Ok(())
            }
            SdkCommands::Clean {
                config,
                verbose,
                target,
                sections,
                container_args,
                dnf_args,
            } => {
                let clean_cmd = SdkCleanCommand::new(
                    config,
                    verbose,
                    sections,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_sdk_arch(cli.sdk_arch.clone());
                clean_cmd.execute().await?;
                Ok(())
            }
            SdkCommands::Package {
                config,
                verbose,
                target,
                section,
                out_dir,
                container_args,
                dnf_args,
            } => {
                let package_cmd = SdkPackageCommand::new(
                    config,
                    verbose,
                    section,
                    out_dir,
                    target.or(cli.target),
                    container_args,
                    dnf_args,
                )
                .with_no_stamps(cli.no_stamps)
                .with_sdk_arch(cli.sdk_arch.clone());
                package_cmd.execute().await?;
                Ok(())
            }
        },
        Commands::Login(args) => args.run().await,
        Commands::Stack {
            container_tool,
            command,
        } => {
            let stack = commands::stack::StackCommand::new(container_tool);
            match command {
                StackCommands::Status { json } => stack.status(json).await,
                StackCommands::Gc {
                    max_size,
                    min_free,
                    dry_run,
                } => stack.gc(max_size, min_free, dry_run).await,
                StackCommands::Prune { dry_run } => stack.prune(dry_run).await,
                StackCommands::Drop {
                    path,
                    target,
                    dry_run,
                } => stack.drop_project(&path, target.as_deref(), dry_run).await,
                StackCommands::Config => stack.config().await,
                StackCommands::Destroy { yes } => stack.destroy(yes).await,
            }
        }
        Commands::Connect { command } => match command {
            ConnectCommands::Bundle {
                command:
                    ConnectBundleCommands::Upload {
                        file,
                        name,
                        org,
                        profile,
                    },
            } => {
                avocado_cli::commands::connect::hub::BundleUploadCommand {
                    file,
                    name,
                    org,
                    profile,
                }
                .execute()
                .await
            }
            ConnectCommands::Provision(a) => {
                let a = *a;
                avocado_cli::commands::connect::hub::ProvisionJobCommand {
                    vm: a.vm,
                    rubicon: a.rubicon,
                    bundle: a.bundle,
                    runtime: a.runtime,
                    profile: a.profile,
                    repository: a.repository,
                    pr_url: a.pr_url,
                    commit: a.commit,
                    run_url: a.run_url,
                    wait: a.wait,
                    org: a.org,
                    profile_name: a.profile_name,
                    interactive: false,
                }
                .execute()
                .await
            }
            ConnectCommands::Auth { command } => match command {
                ConnectAuthCommands::Login(args) => args.run().await,
                ConnectAuthCommands::Logout { profile, output } => {
                    let cmd = ConnectAuthLogoutCommand { profile, output };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectAuthCommands::Status { profile, output } => {
                    let cmd = ConnectAuthStatusCommand { profile, output };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Init {
                org,
                project,
                cohort,
                runtime,
                config,
                profile,
                output,
            } => {
                let cmd = ConnectInitCommand {
                    org,
                    project,
                    cohort,
                    runtime,
                    config_path: config,
                    profile,
                    output,
                };
                cmd.execute().await?;
                Ok(())
            }
            ConnectCommands::Clean {
                runtime,
                config,
                output,
            } => {
                let cmd = ConnectCleanCommand {
                    runtime,
                    config_path: config,
                    output,
                };
                cmd.execute()?;
                Ok(())
            }
            ConnectCommands::Orgs { command } => match command {
                ConnectOrgsCommands::List { profile, output } => {
                    let cmd = ConnectOrgsListCommand { profile, output };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Ext { command } => match command {
                ConnectExtCommands::Publish {
                    rpm,
                    org,
                    private_channel,
                    name,
                    version,
                    release,
                    arch,
                    targets,
                    config,
                    profile,
                    wait,
                    wait_for,
                    wait_timeout,
                } => {
                    let cmd = commands::connect::ext::ExtPublishCommand {
                        config,
                        config_explicit: publish_config_is_explicit(&matches),
                        org,
                        private_channel,
                        profile,
                        rpm,
                        name,
                        version,
                        release,
                        arch,
                        targets,
                        wait,
                        wait_for,
                        wait_timeout,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectExtCommands::Status {
                    id,
                    org,
                    config,
                    profile,
                } => {
                    let cmd = commands::connect::ext::ExtStatusCommand {
                        config,
                        org,
                        profile,
                        id,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectExtCommands::List {
                    name,
                    org,
                    config,
                    profile,
                } => {
                    let cmd = commands::connect::ext::ExtListCommand {
                        config,
                        org,
                        profile,
                        name,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Projects { command } => match command {
                ConnectProjectsCommands::List {
                    org,
                    config,
                    profile,
                    output,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectProjectsListCommand {
                        org: resolved_org,
                        profile,
                        output,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectProjectsCommands::Create {
                    org,
                    name,
                    description,
                    config,
                    profile,
                    output,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectProjectsCreateCommand {
                        org: resolved_org,
                        name,
                        description,
                        profile,
                        output,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectProjectsCommands::Delete {
                    org,
                    id,
                    yes,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectProjectsDeleteCommand {
                        org: resolved_org,
                        id,
                        yes,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Devices { command } => match command {
                ConnectDevicesCommands::List {
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectDevicesListCommand {
                        org: resolved_org,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectDevicesCommands::Create {
                    org,
                    name,
                    identifier,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectDevicesCreateCommand {
                        org: resolved_org,
                        name,
                        identifier,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectDevicesCommands::Delete {
                    org,
                    id,
                    yes,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectDevicesDeleteCommand {
                        org: resolved_org,
                        id,
                        yes,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectDevicesCommands::Reclaim { command } => match command {
                    ConnectDeviceReclaimCommands::List {
                        org,
                        status,
                        device_id,
                        config,
                        profile,
                    } => {
                        let profile_org =
                            commands::connect::profile_organization_id(profile.as_deref())?;
                        let resolved_org =
                            commands::connect::resolve_org(org, &config, profile_org)?;
                        let cmd = ConnectDeviceReclaimListCommand {
                            org: resolved_org,
                            status: status.as_str().to_string(),
                            device_id,
                            profile,
                        };
                        cmd.execute().await?;
                        Ok(())
                    }
                    ConnectDeviceReclaimCommands::Approve {
                        id,
                        org,
                        yes,
                        config,
                        profile,
                    } => {
                        let profile_org =
                            commands::connect::profile_organization_id(profile.as_deref())?;
                        let resolved_org =
                            commands::connect::resolve_org(org, &config, profile_org)?;
                        let cmd = ConnectDeviceReclaimApproveCommand {
                            org: resolved_org,
                            id,
                            yes,
                            profile,
                        };
                        cmd.execute().await?;
                        Ok(())
                    }
                    ConnectDeviceReclaimCommands::Deny {
                        id,
                        org,
                        reason,
                        yes,
                        config,
                        profile,
                    } => {
                        let profile_org =
                            commands::connect::profile_organization_id(profile.as_deref())?;
                        let resolved_org =
                            commands::connect::resolve_org(org, &config, profile_org)?;
                        let cmd = ConnectDeviceReclaimDenyCommand {
                            org: resolved_org,
                            id,
                            reason,
                            yes,
                            profile,
                        };
                        cmd.execute().await?;
                        Ok(())
                    }
                    ConnectDeviceReclaimCommands::Delete {
                        id,
                        org,
                        yes,
                        config,
                        profile,
                    } => {
                        let profile_org =
                            commands::connect::profile_organization_id(profile.as_deref())?;
                        let resolved_org =
                            commands::connect::resolve_org(org, &config, profile_org)?;
                        let cmd = ConnectDeviceReclaimDeleteCommand {
                            org: resolved_org,
                            id,
                            yes,
                            profile,
                        };
                        cmd.execute().await?;
                        Ok(())
                    }
                },
            },
            ConnectCommands::Cohorts { command } => match command {
                ConnectCohortsCommands::List {
                    org,
                    project,
                    config,
                    profile,
                    output,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let (resolved_org, resolved_project) =
                        commands::connect::resolve_org_and_project(
                            org,
                            project,
                            &config,
                            profile_org,
                        )?;
                    let cmd = ConnectCohortsListCommand {
                        org: resolved_org,
                        project: resolved_project,
                        profile,
                        output,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectCohortsCommands::Create {
                    org,
                    project,
                    name,
                    description,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let (resolved_org, resolved_project) =
                        commands::connect::resolve_org_and_project(
                            org,
                            project,
                            &config,
                            profile_org,
                        )?;
                    let cmd = ConnectCohortsCreateCommand {
                        org: resolved_org,
                        project: resolved_project,
                        name,
                        description,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectCohortsCommands::Delete {
                    org,
                    project,
                    id,
                    yes,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let (resolved_org, resolved_project) =
                        commands::connect::resolve_org_and_project(
                            org,
                            project,
                            &config,
                            profile_org,
                        )?;
                    let cmd = ConnectCohortsDeleteCommand {
                        org: resolved_org,
                        project: resolved_project,
                        id,
                        yes,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Runtimes { command } => match command {
                ConnectRuntimesCommands::List {
                    org,
                    project,
                    config,
                    profile,
                    output,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let (resolved_org, resolved_project) =
                        commands::connect::resolve_org_and_project(
                            org,
                            project,
                            &config,
                            profile_org,
                        )?;
                    let cmd = ConnectRuntimesListCommand {
                        org: resolved_org,
                        project: resolved_project,
                        profile,
                        output,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::ClaimTokens { command } => match command {
                ConnectClaimTokensCommands::List {
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectClaimTokensListCommand {
                        org: resolved_org,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectClaimTokensCommands::Create {
                    org,
                    project,
                    cohort,
                    name,
                    tag,
                    max_uses,
                    no_expiration,
                    expires_at,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectClaimTokensCreateCommand {
                        org: resolved_org,
                        project,
                        cohort,
                        name,
                        tags: tag,
                        max_uses,
                        no_expiration,
                        expires_at,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectClaimTokensCommands::Delete {
                    org,
                    id,
                    yes,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;
                    let cmd = ConnectClaimTokensDeleteCommand {
                        org: resolved_org,
                        id,
                        yes,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Upload {
                org,
                project,
                runtime,
                version,
                description,
                config,
                target,
                file,
                no_sbom,
                profile,
                publish,
                provisionable,
                deploy_cohort,
                deploy_name,
                deploy_tag,
                deploy_activate,
                output,
            } => {
                let profile_org = commands::connect::profile_organization_id(profile.as_deref())?;
                let (resolved_org, resolved_project) = commands::connect::resolve_org_and_project(
                    org.clone(),
                    project.clone(),
                    &config,
                    profile_org,
                )?;

                let cmd = ConnectUploadCommand {
                    org: resolved_org.clone(),
                    project: resolved_project.clone(),
                    runtime,
                    version,
                    description,
                    config_path: config,
                    target: target.or(cli.target),
                    file,
                    no_sbom,
                    profile: profile.clone(),
                    publish,
                    provisionable,
                    deploy_cohort,
                    deploy_name,
                    deploy_tags: deploy_tag,
                    deploy_activate,
                    output,
                };
                cmd.execute().await?;
                Ok(())
            }
            ConnectCommands::Deploy {
                org,
                project,
                runtime,
                cohort,
                name,
                description,
                tag,
                activate,
                config,
                profile,
                output,
            } => {
                let profile_org = commands::connect::profile_organization_id(profile.as_deref())?;
                let (resolved_org, resolved_project) =
                    commands::connect::resolve_org_and_project(org, project, &config, profile_org)?;
                let cmd = ConnectDeployCommand {
                    org: resolved_org,
                    project: resolved_project,
                    runtime,
                    cohort,
                    name,
                    description,
                    tags: tag,
                    activate,
                    profile,
                    output,
                };
                cmd.execute().await?;
                Ok(())
            }
            ConnectCommands::ServerKey {
                org,
                config,
                profile,
            } => {
                let profile_org = commands::connect::profile_organization_id(profile.as_deref())?;
                let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                let cmd = ConnectServerKeyCommand {
                    org: resolved_org,
                    profile,
                };
                cmd.execute().await?;
                Ok(())
            }
            ConnectCommands::Keys { command } => match command {
                ConnectKeysCommands::Register {
                    key_type,
                    key,
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectKeysRegisterCommand {
                        org: resolved_org,
                        key_name: key,
                        key_type,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectKeysCommands::Approve {
                    keyid,
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectKeysApproveCommand {
                        org: resolved_org,
                        keyid,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectKeysCommands::List {
                    org,
                    key_type,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectKeysListCommand {
                        org: resolved_org,
                        key_type,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectKeysCommands::Retire {
                    keyid,
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectKeysRetireCommand {
                        org: resolved_org,
                        keyid,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
            ConnectCommands::Trust { command } => match command {
                ConnectTrustCommands::Status {
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectTrustStatusCommand {
                        org: resolved_org,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectTrustCommands::PromoteRoot {
                    key,
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectTrustPromoteRootCommand {
                        key,
                        org: resolved_org,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
                ConnectTrustCommands::RotateServerKey {
                    key,
                    org,
                    config,
                    profile,
                } => {
                    let profile_org =
                        commands::connect::profile_organization_id(profile.as_deref())?;
                    let resolved_org = commands::connect::resolve_org(org, &config, profile_org)?;

                    let cmd = ConnectTrustRotateServerKeyCommand {
                        key,
                        org: resolved_org,
                        profile,
                    };
                    cmd.execute().await?;
                    Ok(())
                }
            },
        },
    };

    if let Some(handle) = update_handle {
        if let Ok(Ok(Some(version))) =
            tokio::time::timeout(std::time::Duration::from_secs(5), handle).await
        {
            // Suppress the banner when the user asked for JSON / NDJSON
            // output. The banner goes to stderr, but callers that
            // capture both streams (e.g. the avocado-desktop CLI runner
            // merges stdout + stderr in causal order) ended up feeding
            // the banner into a JSON parser, which then refused the
            // entire payload. Silent-when-machine-readable is the
            // safer contract.
            if !utils::output_format::json_requested_on_command_line() {
                let upgrade_hint = match utils::install_method::current_install_method() {
                    utils::install_method::InstallMethod::Homebrew => {
                        "Run 'avocado upgrade' or 'brew upgrade avocado-cli' to update."
                    }
                    _ => "Run 'avocado upgrade' to update.",
                };
                eprintln!(
                    "\n\x1b[93m[UPDATE]\x1b[0m avocado {} is available (you have {}).\n         {}",
                    version,
                    env!("CARGO_PKG_VERSION"),
                    upgrade_hint
                );
            }
        }
    }

    // Remove any session container this invocation started. `--rm` covers the
    // daemon-side reap; this covers the normal exit. A crash or a kill leaves
    // one behind, which the next invocation sweeps by pid (see
    // `SessionContainers::sweep_abandoned`).
    utils::container::SessionContainers::shutdown(&utils::container::default_container_tool());

    result
}

#[derive(Subcommand)]
enum ExtCommands {
    /// Install dependencies into extension sysroots
    Install {
        /// Extension name (if not provided, installs all extensions)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Reinstall from scratch: clear this extension's sysroot and re-seed
        /// it.
        ///
        /// Not needed to skip dnf's prompts: installs never prompt. Forcing
        /// discards the extension's built content, so the next build has to
        /// redo it.
        #[arg(short, long)]
        force: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime whose extension sysroot to install into. Defaults to the
        /// runtime `ext build` resolves (the sole or default runtime), so an
        /// `ext install` followed by `ext build` fill the same sysroot.
        #[arg(short = 'r', long = "runtime")]
        runtime: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Fetch remote extensions from repo, git, or path sources
    Fetch {
        /// Extension name (if not provided, fetches all remote extensions)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Force re-fetch even if already installed
        #[arg(short, long)]
        force: bool,
        /// Fail instead of updating avocado.lock: a declared extension with
        /// no lock entry, a pinned version that moved, or a pin that cannot
        /// satisfy the current requirements, or an `org:` feed with no pin in
        /// the lock. Never writes the lock. Use this in CI.
        #[arg(long)]
        locked: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
    },
    /// Build sysext and/or confext extensions from configuration
    Build {
        /// Extension name (must be defined in config)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Runtime to build the extension against (kernel/rootfs context).
        /// Required when the project has multiple runtimes. Resolves from
        /// AVOCADO_RUNTIME / default_runtime / sole-runtime when omitted.
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// List extension names
    List {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
    },
    /// List dependencies for extensions
    Deps {
        /// Extension name (if not provided, shows all extensions)
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
    },
    /// Run DNF commands in an extension's context
    Dnf {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Name of the extension to operate on
        #[arg(short = 'e', long = "extension", required = true)]
        extension: String,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime context for the dnf operation (scopes which extension
        /// sysroot tree dnf operates on).
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// DNF command and arguments to execute
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Clean an extension's sysroot
    Clean {
        /// Extension name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime context for the clean (resolves which extension sysroot
        /// tree to operate on). Falls through to legacy per-target behavior
        /// when no runtime resolves.
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Skip cleaning the compile sections the extension uses (they are cleaned by default)
        #[arg(long)]
        skip_compile: bool,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Check out files from extension sysroot to source directory
    Checkout {
        /// Extension name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime context for the checkout (selects which sysroot tree the
        /// files come from).
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Path within the extension sysroot to checkout (e.g., /etc/config.json or /etc for directory)
        #[arg(long = "ext-path", required = true)]
        ext_path: String,
        /// Destination path in source directory (relative to src root)
        #[arg(long = "src-path", required = true)]
        src_path: String,
        /// Container tool to use (docker/podman)
        #[arg(long, default_value = "docker")]
        container_tool: String,
    },
    /// Create squashfs image from system extension
    Image {
        /// Extension name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime to image the extension under (kernel/rootfs context).
        /// Same resolution rules as `ext build -r`.
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Output directory on host to copy the resulting image to
        #[arg(long = "out")]
        out_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Package extension sysroot into an RPM
    Package {
        /// Extension name
        name: Option<String>,
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Extension name (deprecated, use positional argument)
        #[arg(short = 'e', long = "extension", hide = true)]
        extension: Option<String>,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Runtime context for the package operation.
        #[arg(short = 'r', long)]
        runtime: Option<String>,
        /// Output directory on host for the RPM package (relative or absolute path). If not specified, RPM stays in container at $AVOCADO_PREFIX/output/extensions
        #[arg(long = "out-dir")]
        output_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum RootfsCommands {
    /// Install rootfs sysroot packages via DNF
    Install {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Accepted for compatibility with older scripts; has no effect.
        ///
        /// Clears nothing. Not needed to skip dnf's prompts: installs never
        /// prompt.
        #[arg(short, long)]
        force: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Build rootfs image from sysroot
    Image {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Output directory on host for the resulting image
        #[arg(long = "out")]
        out_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Remove rootfs sysroot
    Clean {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum InitramfsCommands {
    /// Install initramfs sysroot packages via DNF
    Install {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Accepted for compatibility with older scripts; has no effect.
        ///
        /// Clears nothing. Not needed to skip dnf's prompts: installs never
        /// prompt.
        #[arg(short, long)]
        force: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Target board override for `{{ avocado.target.board }}`
        #[arg(long)]
        target_board: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Build initramfs image from sysroot
    Image {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Output directory on host for the resulting image
        #[arg(long = "out")]
        out_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
    /// Remove initramfs sysroot
    Clean {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum KernelCommands {
    /// Wrap the rootfs sysroot's kernel binary into a signed kos.layer.kernel KAB.
    /// Requires `avocado rootfs install` to have run first (the kernel-image-*
    /// package lands the binary in the rootfs sysroot's /boot dir).
    Image {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config: String,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Target architecture
        #[arg(short, long)]
        target: Option<String>,
        /// Output directory on host for the resulting image
        #[arg(long = "out")]
        out_dir: Option<String>,
        /// Additional arguments to pass to the container runtime
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
    },
}

#[derive(Subcommand)]
enum VmCommands {
    /// Boot the avocado-vm (fails if it is already running).
    Start {
        /// Directory containing `direct` profile output (manifest.json + artifacts).
        /// Resolution order when unset: $AVOCADO_VM_DIR → the source the last
        /// `vm start`/`vm rebuild`/`vm update` used → ~/.avocado/vm/install/
        /// (populated by `avocado vm update`) → error.
        #[arg(long)]
        vm_source: Option<std::path::PathBuf>,
        /// Memory in MiB. Resolution order: this flag → `runtime.memory_mib`
        /// in `~/.avocado/vm/config.yaml` (also written by Avocado.app's
        /// settings UI) → 4096. When passed, the value is persisted back to
        /// the config so the next flag-less `vm start` reuses it.
        #[arg(long)]
        memory_mib: Option<u32>,
        /// vCPU count. Same resolution + persistence as `--memory-mib`,
        /// falling back to `runtime.cpus` or 4.
        #[arg(long)]
        cpus: Option<u32>,
        /// Bind SSH on this host port (default: pick a free high port).
        #[arg(long)]
        ssh_port: Option<u16>,
        /// Extra kernel cmdline appended to the manifest's default.
        #[arg(long)]
        cmdline_extra: Option<String>,
        /// Host directory exposed to the VM as a 9p workspace (mounted at
        /// /mnt/workspace in the guest). Defaults to $AVOCADO_VM_WORKSPACE or $HOME.
        /// Every project the CLI operates on must live under this path.
        #[arg(long)]
        workspace: Option<std::path::PathBuf>,
        /// Persistent /var disk size (e.g. "50G", "100G"). Growable on each
        /// start; shrink requires `vm rebuild --reset-data`. The file is
        /// sparse, so the on-disk footprint only grows as data is written.
        /// Default 50G, comfortable for SDK image + several container images.
        #[arg(long)]
        var_size: Option<String>,
        /// One-shot DNS override applied to this start only. Repeatable:
        /// `--dns 1.1.1.1 --dns 8.8.8.8` sets both. Wins over any value
        /// persisted via `vm config set network.dns`; the persisted value
        /// is unchanged. Useful when a VPN's slirp DNS proxy is broken.
        #[arg(long = "dns")]
        dns: Vec<String>,
        /// Tail the serial log live while waiting for boot-sync. On failure,
        /// the tail of the log is printed automatically even without this flag.
        #[arg(short = 'w', long)]
        watch: bool,
        /// Stay in the foreground (does not yet implement live serial; placeholder).
        #[arg(long)]
        foreground: bool,
    },
    /// Stop the avocado-vm (graceful; falls back to SIGKILL with --force).
    Stop {
        #[arg(long)]
        force: bool,
    },
    /// Show running state + manifest metadata.
    Status,
    /// Open an SSH session into the running avocado-vm.
    Shell {
        /// Optional command + args to run instead of an interactive shell.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Print (or tail with -f) the QEMU serial console log.
    Logs {
        #[arg(short, long)]
        follow: bool,
    },
    /// Re-record the manifest from a fresh --vm-source. Preserves data disk
    /// unless --reset-data is given. VM must be stopped first.
    Rebuild {
        /// Falls back to $AVOCADO_VM_DIR if unset.
        #[arg(long)]
        vm_source: Option<std::path::PathBuf>,
        #[arg(long)]
        reset_data: bool,
    },
    /// Wipe the persistent `var.btrfs` and re-seed from the installed
    /// var artifact. Use this when you want a clean /var (Docker
    /// volumes, container caches, project work in /data, etc.).
    /// Doesn't change the VM image version. See `vm update` for that.
    Reset {
        /// Skip the interactive confirmation prompt.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Read/write persistent VM configuration at `~/.avocado/vm/config.yaml`.
    /// Same file the Avocado.app settings UI edits: every knob shipped in
    /// the desktop is reachable here.
    Config {
        #[command(subcommand)]
        command: VmConfigCommands,
    },
    /// Associate this VM with a Connect org (claims it as a VM hub).
    Connect {
        /// Organization ID (default: the profile's org).
        #[arg(long)]
        org: Option<String>,
        /// Name for the claim token / VM (default: `vm-<hostname>`).
        #[arg(long)]
        name: Option<String>,
        /// Claim again even if the VM is already connected.
        #[arg(long)]
        force: bool,
        /// Show the connection state instead of connecting.
        #[arg(long, conflicts_with_all = ["disconnect", "org", "name", "force"])]
        status: bool,
        /// Stop avocado-conn and remove its local credentials.
        #[arg(long, conflicts_with_all = ["org", "name", "force"])]
        disconnect: bool,
        /// Connect profile to use.
        #[arg(long)]
        profile: Option<String>,
    },
    /// Manage the Rubicon USB/IP boards this VM hub drives.
    Rubicon {
        #[command(subcommand)]
        command: VmRubiconCommands,
    },
    /// Run the VM headless under a systemd user unit (hibernation off),
    /// so it stays up across logout and reboot.
    #[cfg(target_os = "linux")]
    Service {
        #[command(subcommand)]
        command: VmServiceCommands,
    },
    /// Long-lived hibernation supervisor. Internal: spawned by `vm start`,
    /// not for direct use. Owns the user-facing SSH port AND docker
    /// socket, proxies to QEMU's internal hostfwd / SSH tunnel, and
    /// sends QMP stop/cont on the idle timeout. On Windows the docker
    /// endpoints are loopback TCP ports instead of Unix sockets.
    #[command(hide = true)]
    Supervise {
        #[arg(long)]
        user_port: u16,
        #[arg(long)]
        internal_port: u16,
        #[arg(long)]
        infra_port: u16,
        #[arg(long)]
        qmp_socket: std::path::PathBuf,
        #[arg(long)]
        idle_after_secs: u64,
        #[arg(long)]
        pid_file: std::path::PathBuf,
        #[arg(long)]
        docker_socket: std::path::PathBuf,
        #[arg(long)]
        docker_socket_internal: std::path::PathBuf,
        #[arg(long)]
        docker_socket_stream: std::path::PathBuf,
        #[arg(long)]
        ssh_key: std::path::PathBuf,
        #[arg(long)]
        known_hosts: std::path::PathBuf,
    },
    /// Check for and apply VM image updates from the release channel.
    /// Stops + restarts the VM if it was running. A release that ships
    /// a new `var` image schedules a state sync applied on the next
    /// start; the VM's Docker volumes, SDKs and /data are preserved.
    Update {
        /// Channel name (default: `~/.avocado/config.yaml [vm].channel`,
        /// or `stable` if unset).
        #[arg(long)]
        channel: Option<String>,
        /// Print availability + exit without downloading.
        #[arg(long)]
        check: bool,
        /// Skip the interactive confirmation prompt.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output format (human prose or single JSON object).
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
}

#[derive(Subcommand)]
enum ContainerCommands {
    /// Layer-aware hot-reload loop for a container running on a device.
    Dev {
        #[command(subcommand)]
        command: ContainerDevCommands,
    },
}

#[derive(Subcommand)]
enum ContainerDevCommands {
    /// Start the dev registry + watcher and bootstrap the device.
    Up,
    /// One-shot re-push of the current watched image + notify the device.
    Sync,
    /// Report registry/watcher/last-sync state for the dev loop.
    Status,
    /// Stop the dev registry + watcher and tear down listeners.
    Down,
    /// Garbage-collect this project's Container Dev Mode registry store
    /// (distinct from the top-level `prune`, which removes Docker volumes).
    Prune,
}

#[derive(clap::Args)]
struct RubiconArgs {
    #[command(subcommand)]
    command: RubiconCommands,
    /// Project config (run profiles, `rubicon.default`, console rate).
    #[arg(short = 'C', long, default_value = "avocado.yaml", global = true)]
    config: String,
    /// Where to look for boards (auto: this machine's VM, then Connect).
    #[arg(long, value_enum, default_value_t = avocado_cli::commands::provision_remote::Via::Auto, global = true)]
    via: avocado_cli::commands::provision_remote::Via,
    /// Connect only: the VM, when several know a board.
    #[arg(long, global = true)]
    vm: Option<String>,
    /// Connect profile to use.
    #[arg(long, global = true)]
    connect_profile: Option<String>,
}

/// A board is named by its firmware name, label or address; omitted, the
/// project's `rubicon.default`.
#[derive(Subcommand)]
enum RubiconCommands {
    /// Boards reachable from here, with their state.
    List {
        /// `json`: one array of boards on stdout.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// One board in detail.
    Show {
        board: Option<String>,
        /// `json`: the board as one object on stdout.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        output: OutputFormat,
    },
    /// Add a board to this machine's VM by address.
    Add {
        address: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a board from this machine's VM.
    Remove { board: String },
    /// Set a board's label on this machine's VM.
    Label { board: String, label: String },
    /// Run one of the project's run profiles (`rubicon.run.<name>`) on a board.
    Run {
        /// The run profile.
        profile: String,
        #[arg(long)]
        board: Option<String>,
    },
    /// Interactive serial console of a board's DUT (Ctrl-] leaves). Without
    /// a terminal, piped stdin goes to the DUT as raw bytes (`printf
    /// '\033[B\r' | avocado rubicon console --for 5`).
    Console {
        board: Option<String>,
        /// Watch only; never send input.
        #[arg(long)]
        read_only: bool,
        /// Leave after this many seconds, releasing the console.
        #[arg(long = "for", value_name = "SECS")]
        for_secs: Option<u64>,
    },
    /// Claim a board for the Connect org: someone presses its SW2 within
    /// the minute. Claimed, the board accepts actions only with tokens.
    Claim { board: Option<String> },
    /// Put new firmware on a board (MCUboot test boot; the board keeps it
    /// only if it comes back healthy, else it rolls back by itself).
    Update {
        board: Option<String>,
        /// A signed image (`zephyr.signed.bin`).
        #[arg(long, conflicts_with = "version")]
        file: Option<std::path::PathBuf>,
        /// A released version (`0.1.0+83` or `0.1.0.83`).
        #[arg(long)]
        version: Option<String>,
        /// Every online board reachable from here (three at a time).
        #[arg(long, conflicts_with = "board")]
        all: bool,
    },
    /// What a board's DUT console printed recently.
    Logs {
        board: Option<String>,
        /// Keep printing as it prints.
        #[arg(short, long)]
        follow: bool,
    },
    /// Cancel a job on a board's hub: waiting, it leaves the queue; running,
    /// it is stopped and the board cleaned up. The job id (or its start) is
    /// in `avocado rubicon list`.
    Cancel {
        job: String,
        #[arg(long)]
        board: Option<String>,
    },
}

#[derive(Subcommand)]
enum VmRubiconCommands {
    /// Add a board by address (or update its label).
    Add {
        address: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// List configured boards with their live state.
    List,
    /// Stop managing a board.
    Remove { address: String },
}

/// `avocado connect provision` (boxed: the derived parser's frames grow
/// with each variant's size, and debug test threads have 2 MiB of stack).
#[derive(clap::Args)]
struct ConnectProvisionArgs {
    /// VM id (Connect's VMs page)
    #[arg(long)]
    pub vm: String,
    /// Rubicon address on that VM
    #[arg(long)]
    pub rubicon: String,
    /// Bundle id
    #[arg(long, required_unless_present = "runtime", conflicts_with = "runtime")]
    pub bundle: Option<String>,
    /// Runtime id: provision its attached provisioning assets (uploaded
    /// with `connect upload --provisionable`)
    #[arg(long)]
    pub runtime: Option<String>,
    /// Provision profile
    #[arg(long)]
    pub profile: Option<String>,
    /// Source repository (e.g. owner/name)
    #[arg(long)]
    pub repository: Option<String>,
    /// Pull request URL
    #[arg(long = "pr")]
    pub pr_url: Option<String>,
    /// Commit SHA
    #[arg(long)]
    pub commit: Option<String>,
    /// CI run URL
    #[arg(long)]
    pub run_url: Option<String>,
    /// Wait for the result, stream the log, fail unless it passed
    #[arg(long)]
    pub wait: bool,
    #[arg(long)]
    pub org: Option<String>,
    #[arg(long = "profile-name")]
    pub profile_name: Option<String>,
}

/// `avocado provision --rubicon ...` (boxed: the derived parser's frames
/// grow with each variant's size, and debug test threads have 2 MiB).
#[derive(clap::Args)]
struct ProvisionRemoteArgs {
    /// Provision the device behind this Rubicon (label, name or
    /// address) through the avocado-vm that drives it: this machine's
    /// VM if it has the board, otherwise through Connect. Syncs what the
    /// hub lacks, runs there, streams the log back. Without a value:
    /// the project's `rubicon.default`.
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub rubicon: Option<String>,
    /// With --rubicon: force the hub (auto: local VM first, then Connect).
    #[arg(long, value_enum, default_value_t = avocado_cli::commands::provision_remote::Via::Auto, requires = "rubicon")]
    pub via: avocado_cli::commands::provision_remote::Via,
    /// With --rubicon via Connect: the VM, when several know the board.
    #[arg(long, requires = "rubicon")]
    pub vm: Option<String>,
    /// With --rubicon via Connect: Connect profile to use.
    #[arg(long, requires = "rubicon")]
    pub connect_profile: Option<String>,
    /// With --rubicon: for a human at the board's console. Runs the
    /// recovery steps and the flash, then leaves the DUT powered on to boot:
    /// no boot check, no console in the job log, and your
    /// `avocado rubicon console` stays writable throughout. Without it
    /// (automation, for CI and tests) the job checks the boot and owns the
    /// console while it runs.
    #[arg(long, requires = "rubicon")]
    pub interactive: bool,
}

#[derive(Subcommand)]
enum ConnectBundleCommands {
    /// Upload a bundle file to Connect
    Upload {
        file: std::path::PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        profile: Option<String>,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
enum VmServiceCommands {
    /// Write ~/.config/systemd/user/avocado-vm.service, enable and start it.
    Install,
    /// Stop, disable and remove the unit.
    Uninstall,
    /// Show the unit's state, lingering, and `vm status`.
    Status,
}

#[derive(Subcommand)]
enum VmConfigCommands {
    /// Print the value of a dotted key (e.g. `network.dns`). Silent on
    /// missing keys; use `--output json` to disambiguate missing vs empty.
    Get {
        /// Dotted key path, e.g. `network.dns` or `network.dns_search`.
        key: String,
        /// Output format (human plain text or JSON `{key, value}`).
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
    /// Set a dotted key. Multiple values become a list (e.g.
    /// `vm config set network.dns 1.1.1.1 8.8.8.8`).
    Set {
        /// Dotted key path.
        key: String,
        /// One or more values. A single value is stored as a scalar; two
        /// or more are stored as a list. Use `vm config unset` to remove.
        #[arg(required = true, num_args = 1..)]
        values: Vec<String>,
    },
    /// Remove a dotted key. No-op if it doesn't exist.
    Unset {
        /// Dotted key path.
        key: String,
    },
    /// Print the entire config (YAML by default, JSON with `--output json`).
    /// The same JSON shape is what avocado-desktop reads to render its UI.
    List {
        #[arg(long, value_enum, default_value_t = avocado_cli::utils::output_format::OutputFormat::Human)]
        output: avocado_cli::utils::output_format::OutputFormat,
    },
}

#[derive(Subcommand)]
enum HitlCommands {
    /// Start a managed HITL NFS server for this project (detached; see `status`, `logs`, `stop`)
    Start {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config_path: String,
        /// Extensions to serve
        #[arg(short, long = "extension", required = true)]
        extensions: Vec<String>,
        /// Additional container arguments
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Target
        #[arg(short, long)]
        target: Option<String>,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// NFS port number to use
        #[arg(short, long)]
        port: Option<u16>,
        /// Disable stamp validation
        #[arg(long)]
        no_stamps: bool,
        /// Stay attached and stream the server log instead of detaching
        #[arg(long)]
        foreground: bool,
    },
    /// List HITL servers on this machine
    Status,
    /// Stop and remove this project's HITL server (or every one with --all)
    Stop {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config_path: String,
        /// Target
        #[arg(short, long)]
        target: Option<String>,
        /// Stop every HITL server, not just this project's
        #[arg(long)]
        all: bool,
    },
    /// Show this project's HITL server log
    Logs {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config_path: String,
        /// Target
        #[arg(short, long)]
        target: Option<String>,
        /// Follow the log
        #[arg(short, long)]
        follow: bool,
    },
    /// Re-run the extension lifecycle on a device after rebuilding what it is served
    Sync {
        /// Device as `[user@]host`, e.g. root@192.168.1.77
        #[arg(short, long)]
        device: String,
    },
    /// Start a HITL server in the foreground (alias for `start --foreground`)
    Server {
        /// Path to avocado.yaml configuration file
        #[arg(short = 'C', long, default_value = "avocado.yaml")]
        config_path: String,
        /// Extensions to create NFS exports for
        #[arg(short, long = "extension")]
        extensions: Vec<String>,
        /// Additional container arguments
        #[arg(long = "container-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        container_args: Option<Vec<String>>,
        /// Additional arguments to pass to DNF commands
        #[arg(long = "dnf-arg", num_args = 1, allow_hyphen_values = true, action = clap::ArgAction::Append)]
        dnf_args: Option<Vec<String>>,
        /// Target to build for
        #[arg(short, long)]
        target: Option<String>,
        /// Enable verbose output
        #[arg(short, long)]
        verbose: bool,
        /// NFS port number to use
        #[arg(short, long)]
        port: Option<u16>,
        /// Disable stamp validation
        #[arg(long)]
        no_stamps: bool,
    },
}

/// Set the process-wide offline mode from `--offline` or `AVOCADO_OFFLINE`.
///
/// The process environment is left alone: a child that needs offline mode
/// (the replay's `sdk install`, in `provision_bundle::sdk_install_env`) is
/// handed `AVOCADO_OFFLINE` explicitly. Only the lookups in `snapshot`,
/// `feeds` and `config` read offline mode, and the other self re-execs (the
/// VM supervisor, the builtin container-tool shim) reach none of them.
fn apply_offline(cli: &Cli) {
    utils::offline::set_offline(utils::offline::resolve(cli.offline));
}

/// Whether to spawn the background GitHub release check. `--offline` must not
/// touch the network, and `upgrade`/`completion` have no use for the notice.
fn should_check_for_updates(offline: bool, cmd_is_upgrade_or_completion: bool) -> bool {
    !offline && !cmd_is_upgrade_or_completion
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_sign_help_does_not_send_users_to_promote_root() {
        let helps = on_big_stack(|| {
            let cli = Cli::command();
            let top = cli.find_subcommand("deploy").unwrap().clone();
            let nested = cli
                .find_subcommand("runtime")
                .unwrap()
                .find_subcommand("deploy")
                .unwrap()
                .clone();
            [top, nested].map(|mut c| c.render_long_help().to_string())
        });
        for help in helps {
            assert!(help.contains("--connect-sign"), "{help}");
            assert!(help.contains("connect.server_key"), "{help}");
            assert!(!help.contains("promote-root"), "{help}");
        }
    }

    #[test]
    fn connect_sign_help_names_a_claimed_device() {
        // A device claimed in Connect holds the Connect server key as its trust anchor, so a
        // locally signed deploy is rejected before any OTA update.
        let helps = on_big_stack(|| {
            let cli = Cli::command();
            let top = cli.find_subcommand("deploy").unwrap().clone();
            let nested = cli
                .find_subcommand("runtime")
                .unwrap()
                .find_subcommand("deploy")
                .unwrap()
                .clone();
            [top, nested].map(|mut c| c.render_long_help().to_string())
        });
        for help in helps {
            assert!(help.contains("claimed"), "{help}");
        }
    }

    #[test]
    fn offline_skips_the_update_check() {
        assert!(!should_check_for_updates(true, false));
        assert!(!should_check_for_updates(false, true));
        assert!(!should_check_for_updates(true, true));
        assert!(should_check_for_updates(false, false));
    }
    #[test]
    #[serial_test::serial(offline)]
    fn offline_flag_and_env_reach_is_offline() {
        // The flag is global, so it is accepted after the subcommand too.
        let cases: [(&[&str], Option<&str>, bool); 5] = [
            (&["avocado", "--offline", "feed", "index", "d"], None, true),
            (&["avocado", "feed", "index", "d", "--offline"], None, true),
            (&["avocado", "feed", "index", "d"], Some("1"), true),
            (&["avocado", "feed", "index", "d"], Some("0"), false),
            (&["avocado", "feed", "index", "d"], None, false),
        ];
        let mut seen = Vec::new();
        for (args, env, _) in cases {
            match env {
                Some(v) => std::env::set_var("AVOCADO_OFFLINE", v),
                None => std::env::remove_var("AVOCADO_OFFLINE"),
            }
            let parsed = on_big_stack(move || {
                Cli::try_parse_from(args).map(|cli| {
                    apply_offline(&cli);
                    utils::offline::is_offline()
                })
            });
            seen.push(parsed.ok());
        }
        std::env::remove_var("AVOCADO_OFFLINE");
        utils::offline::set_offline(false);
        assert_eq!(seen, cases.map(|(_, _, want)| Some(want)).to_vec());
    }

    #[test]
    #[serial_test::serial(offline)]
    fn offline_flag_does_not_widen_the_process_environment() {
        std::env::remove_var("AVOCADO_OFFLINE");
        let parsed =
            on_big_stack(|| Cli::try_parse_from(["avocado", "--offline", "feed", "index", "d"]));
        let cli = parsed.expect("parses");
        apply_offline(&cli);
        assert!(utils::offline::is_offline());
        assert!(std::env::var("AVOCADO_OFFLINE").is_err());
        utils::offline::set_offline(false);
    }

    #[test]
    #[serial_test::serial(offline)]
    fn no_offline_flag_leaves_avocado_offline_unset() {
        std::env::remove_var("AVOCADO_OFFLINE");
        let parsed = on_big_stack(|| Cli::try_parse_from(["avocado", "feed", "index", "d"]));
        let cli = parsed.expect("parses");
        apply_offline(&cli);
        assert!(std::env::var("AVOCADO_OFFLINE").is_err());
        utils::offline::set_offline(false);
    }

    #[test]
    fn claim_tokens_create_expires_at_flags() {
        let base = [
            "avocado",
            "connect",
            "claim-tokens",
            "create",
            "--name",
            "t",
        ];
        let with = |extra: &[&str]| {
            let args: Vec<String> = base.iter().chain(extra).map(|s| s.to_string()).collect();
            on_big_stack(move || Cli::try_parse_from(args).map(|cli| cli.command))
        };

        match with(&["--expires-at", "2027-01-31"]).expect("parses") {
            Commands::Connect {
                command:
                    ConnectCommands::ClaimTokens {
                        command: ConnectClaimTokensCommands::Create { expires_at, .. },
                    },
            } => assert_eq!(
                expires_at.map(|e| e.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                Some("2027-01-31T23:59:59Z".to_string())
            ),
            _ => panic!("expected connect claim-tokens create"),
        }
        assert!(with(&["--expires-at", "2027-01-31", "--no-expiration"]).is_err());
        assert!(with(&["--expires-at", "not-a-date"]).is_err());
    }

    #[test]
    fn feed_index_parses_directory() {
        match parse_cli(&["avocado", "feed", "index", "/srv/rpms"]) {
            Commands::Feed {
                command: FeedCommands::Index { dir },
            } => assert_eq!(dir, std::path::PathBuf::from("/srv/rpms")),
            _ => panic!("expected feed index"),
        }
        assert!(on_big_stack(|| Cli::try_parse_from([
            "avocado", "feed", "index"
        ])
        .is_err()));
    }

    #[test]
    fn test_parse_env_vars() {
        let env_args = vec![
            "KEY1=value1".to_string(),
            "KEY2=value2".to_string(),
            "COMPLEX_KEY=value with spaces".to_string(),
        ];

        let result = parse_env_vars(Some(&env_args)).unwrap();

        assert_eq!(result.get("KEY1"), Some(&"value1".to_string()));
        assert_eq!(result.get("KEY2"), Some(&"value2".to_string()));
        assert_eq!(
            result.get("COMPLEX_KEY"),
            Some(&"value with spaces".to_string())
        );
    }

    #[test]
    fn test_parse_env_vars_invalid_format() {
        let env_args = vec![
            "VALID_KEY=valid_value".to_string(),
            "INVALID_FORMAT".to_string(),
            "ANOTHER_VALID=another_value".to_string(),
        ];

        let result = parse_env_vars(Some(&env_args)).unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result.get("VALID_KEY"), Some(&"valid_value".to_string()));
        assert_eq!(
            result.get("ANOTHER_VALID"),
            Some(&"another_value".to_string())
        );
        assert_eq!(result.get("INVALID_FORMAT"), None);
    }

    #[test]
    fn test_parse_env_vars_empty() {
        let result = parse_env_vars(None);
        assert_eq!(result, None);

        let empty_vec = vec![];
        let result = parse_env_vars(Some(&empty_vec));
        assert_eq!(result, Some(HashMap::new()));
    }

    #[test]
    fn test_build_env_vars_with_provision_profile_only() {
        let result = build_env_vars(Some(&"production".to_string()), None).unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(
            result.get("AVOCADO_PROVISION_PROFILE"),
            Some(&"production".to_string())
        );
    }

    #[test]
    fn test_build_env_vars_with_env_args_only() {
        let env_args = vec!["CUSTOM_VAR=custom_value".to_string()];

        let result = build_env_vars(None, Some(&env_args)).unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result.get("CUSTOM_VAR"), Some(&"custom_value".to_string()));
    }

    #[test]
    fn test_build_env_vars_combined() {
        let env_args = vec![
            "AVOCADO_DEVICE_ID=device123".to_string(),
            "AVOCADO_DEVICE_CERT=cert_data".to_string(),
        ];

        let result = build_env_vars(Some(&"staging".to_string()), Some(&env_args)).unwrap();

        assert_eq!(result.len(), 3);
        assert_eq!(
            result.get("AVOCADO_PROVISION_PROFILE"),
            Some(&"staging".to_string())
        );
        assert_eq!(
            result.get("AVOCADO_DEVICE_ID"),
            Some(&"device123".to_string())
        );
        assert_eq!(
            result.get("AVOCADO_DEVICE_CERT"),
            Some(&"cert_data".to_string())
        );
    }

    #[test]
    fn test_build_env_vars_empty() {
        let result = build_env_vars(None, None);
        assert_eq!(result, None);

        let empty_vec = vec![];
        let result = build_env_vars(None, Some(&empty_vec));
        assert_eq!(result, None);
    }

    /// `connect upload` talks to Docker (prerequisite stamp check +
    /// in-container artifact discovery), so it must route to the avocado-vm.
    /// The other `connect` subcommands are pure Connect-API calls and must
    /// NOT route: routing can auto-start the VM, which is wrong for e.g.
    /// `connect auth`/`deploy`. Pins the Docker-socket fix against regressions
    /// (dropping the upload arm, or over-broadly routing all of `Connect`).
    /// `--output json` must not imply `--force`.
    ///
    /// It did, for two reasons that are both gone: the TUI renderer was gated on
    /// `--force` because dnf could prompt without it, and `docker run -it`
    /// failed with no tty. Installs now always pass `-y`, and
    /// `utils::interactivity` decides the container's stdio from what the
    /// environment can actually support. With `--force` meaning
    /// reinstall-from-scratch, the coercion turned a request for machine-readable
    /// output into a full rebuild on every invocation.
    ///
    /// The needle is assembled at runtime so this assertion does not match its
    /// own source.
    #[test]
    fn provision_refuses_json_it_cannot_emit() {
        check_provision_output(OutputFormat::Json, false, false).unwrap();
        check_provision_output(OutputFormat::Human, true, true).unwrap();
        assert!(check_provision_output(OutputFormat::Json, true, false).is_err());
        assert!(check_provision_output(OutputFormat::Json, false, true).is_err());
    }

    #[test]
    fn json_output_does_not_imply_force() {
        let src = include_str!("main.rs");
        let needle = format!("force {}", "|| output.is_json()");
        for (n, line) in src.lines().enumerate() {
            assert!(
                !line.contains(&needle),
                "main.rs:{} makes --output json imply --force: {line}",
                n + 1
            );
        }
    }

    /// Parse on a thread with a binary's 8 MiB main-thread stack: a debug
    /// build's clap parse of the full `Cli` overflows a test thread's 2 MiB.
    fn parse_cli(args: &[&str]) -> Commands {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        on_big_stack(move || {
            Cli::try_parse_from(args)
                .expect("args should parse")
                .command
        })
    }

    /// Clap's parse of the full CLI outgrows a test thread's 2 MiB stack in
    /// debug builds; parse tests run on an 8 MiB one.
    fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    /// Every leaf subcommand of the CLI as a path, skipping clap's auto `help`.
    fn leaf_paths(cmd: &clap::Command, prefix: &[String], out: &mut Vec<Vec<String>>) {
        for sub in cmd.get_subcommands() {
            if sub.get_name() == "help" {
                continue;
            }
            let mut path = prefix.to_vec();
            path.push(sub.get_name().to_string());
            if sub.has_subcommands() {
                leaf_paths(sub, &path, out);
            } else {
                out.push(path);
            }
        }
    }

    /// Placeholder argv for the required arguments of `cmd` (ancestor
    /// arguments are emitted by the caller right after the ancestor's name).
    fn required_args(cmd: &clap::Command) -> Vec<String> {
        let mut argv = Vec::new();
        for arg in cmd.get_arguments().filter(|a| a.is_required_set()) {
            let value = arg
                .get_possible_values()
                .first()
                .map(|v| v.get_name().to_string())
                .unwrap_or_else(|| "1".to_string());
            if arg.is_positional() {
                argv.push(value);
                continue;
            }
            let flag = match (arg.get_long(), arg.get_short()) {
                (Some(l), _) => format!("--{l}"),
                (None, Some(s)) => format!("-{s}"),
                (None, None) => continue,
            };
            argv.push(flag);
            if arg.get_action().takes_values() {
                argv.push(value);
            }
        }
        argv
    }

    /// Parse a leaf path into its `Commands` value, supplying a placeholder
    /// for every required argument along the path. Arguments that are only
    /// conditionally required (`required_unless_present`, groups) are not
    /// flagged by `is_required_set`, so clap's own "missing" report is
    /// followed until the parse succeeds.
    fn parse_leaf(root: &clap::Command, path: &[String]) -> Commands {
        let mut argv = vec!["avocado".to_string()];
        let mut cur = root;
        for name in path {
            argv.push(name.clone());
            cur = cur.find_subcommand(name).expect("path is a real command");
            argv.extend(required_args(cur));
        }
        for _ in 0..8 {
            match Cli::try_parse_from(&argv) {
                Ok(cli) => return cli.command,
                Err(e) if e.kind() == clap::error::ErrorKind::MissingRequiredArgument => {
                    let missing = e
                        .get(clap::error::ContextKind::InvalidArg)
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    let before = argv.len();
                    for item in missing.split(", ") {
                        let mut words = item.split_whitespace();
                        match words.next() {
                            Some(first) if first.starts_with('-') => {
                                argv.push(first.to_string());
                                if words.next().is_some() {
                                    argv.push("1".to_string());
                                }
                            }
                            Some(_) => argv.push("1".to_string()),
                            None => {}
                        }
                    }
                    assert!(argv.len() > before, "cannot satisfy {argv:?}: {e}");
                }
                Err(e) => panic!("leaf {argv:?} should parse: {e}"),
            }
        }
        panic!("leaf {argv:?} still missing required arguments");
    }

    /// Leaf subcommands that never start a container, so `needs_vm_routing`
    /// is correctly false for them. A new leaf must be routed or listed here.
    const NO_CONTAINER_COMMANDS: &[&[&str]] = &[
        // `init` only scaffolds files from templates (init.rs has no engine call)
        &["init"],
        // `vm *` manages the avocado-vm itself; routing through the VM to manage the VM is circular (main() skips Vm)
        &["vm", "start"],
        &["vm", "stop"],
        &["vm", "status"],
        &["vm", "shell"],
        &["vm", "logs"],
        &["vm", "rebuild"],
        &["vm", "reset"],
        &["vm", "config", "get"],
        &["vm", "config", "set"],
        &["vm", "config", "unset"],
        &["vm", "config", "list"],
        &["vm", "connect"],
        &["vm", "rubicon", "add"],
        &["vm", "rubicon", "list"],
        &["vm", "rubicon", "remove"],
        &["vm", "service", "install"],
        &["vm", "service", "uninstall"],
        &["vm", "service", "status"],
        &["vm", "supervise"],
        &["vm", "update"],
        // hub-only `rubicon` actions talk to a Rubicon hub over the network; routing could auto-start the VM for them
        &["rubicon", "list"],
        &["rubicon", "add"],
        &["rubicon", "remove"],
        &["rubicon", "label"],
        &["rubicon", "claim"],
        &["rubicon", "update"],
        &["rubicon", "cancel"],
        // `container dev status` only reads the session record written by `up`; see the exclusion note in needs_vm_routing
        &["container", "dev", "status"],
        // config inspection and validation read avocado.yaml, no SDK container
        &["config", "show"],
        &["config", "schema"],
        &["config", "validate"],
        // `feed index` indexes a local directory in-process
        &["feed", "index"],
        // self-update and shell completion run on the host
        &["upgrade"],
        &["completion"],
        // signing-keys registry and var-key operate on the host keystore / config, no engine
        &["signing-keys", "create"],
        &["signing-keys", "import"],
        &["signing-keys", "list"],
        &["signing-keys", "remove"],
        &["var-key", "enroll"],
        &["var-key", "derive"],
        // `unlock` edits the lock file on the host
        &["unlock"],
        // `login` and `connect *` other than `connect upload` are Connect API calls (hub.rs, auth.rs, keys, trust, ...), no engine; `connect provision` submits a job to a hub
        &["login"],
        &["connect", "auth", "login"],
        &["connect", "auth", "logout"],
        &["connect", "auth", "status"],
        &["connect", "bundle", "upload"],
        &["connect", "provision"],
        &["connect", "init"],
        &["connect", "clean"],
        &["connect", "orgs", "list"],
        &["connect", "ext", "publish"],
        &["connect", "ext", "status"],
        &["connect", "ext", "list"],
        &["connect", "projects", "list"],
        &["connect", "projects", "create"],
        &["connect", "projects", "delete"],
        &["connect", "devices", "list"],
        &["connect", "devices", "create"],
        &["connect", "devices", "delete"],
        &["connect", "devices", "reclaim", "list"],
        &["connect", "devices", "reclaim", "approve"],
        &["connect", "devices", "reclaim", "deny"],
        &["connect", "devices", "reclaim", "delete"],
        &["connect", "cohorts", "list"],
        &["connect", "cohorts", "create"],
        &["connect", "cohorts", "delete"],
        &["connect", "runtimes", "list"],
        &["connect", "claim-tokens", "list"],
        &["connect", "claim-tokens", "create"],
        &["connect", "claim-tokens", "delete"],
        &["connect", "deploy"],
        &["connect", "server-key"],
        &["connect", "keys", "register"],
        &["connect", "keys", "approve"],
        &["connect", "keys", "list"],
        &["connect", "keys", "retire"],
        &["connect", "trust", "status"],
        &["connect", "trust", "promote-root"],
        &["connect", "trust", "rotate-server-key"],
    ];

    #[test]
    fn routing_every_leaf_subcommand_is_classified() {
        let (leaf_count, problems) = on_big_stack(|| {
            let root = Cli::command();
            let mut leaves = Vec::new();
            leaf_paths(&root, &[], &mut leaves);
            let mut problems: Vec<String> = Vec::new();
            for leaf in &leaves {
                let routed = needs_vm_routing(&parse_leaf(&root, leaf));
                let listed = NO_CONTAINER_COMMANDS
                    .iter()
                    .any(|p| p.iter().copied().eq(leaf.iter().map(String::as_str)));
                let name = leaf.join(" ");
                match (routed, listed) {
                    (false, false) => problems.push(format!(
                        "`{name}` is neither routed by needs_vm_routing nor in NO_CONTAINER_COMMANDS"
                    )),
                    (true, true) => problems.push(format!(
                        "`{name}` is routed AND listed in NO_CONTAINER_COMMANDS"
                    )),
                    _ => {}
                }
            }
            for entry in NO_CONTAINER_COMMANDS {
                let real = leaves
                    .iter()
                    .any(|l| l.iter().map(String::as_str).eq(entry.iter().copied()));
                if !real {
                    problems.push(format!(
                        "NO_CONTAINER_COMMANDS entry `{}` is not a real leaf subcommand (stale)",
                        entry.join(" ")
                    ));
                }
            }
            (leaves.len(), problems)
        });
        assert!(leaf_count > 0, "no leaf subcommands found");
        assert!(
            problems.is_empty(),
            "routing classification:\n{}",
            problems.join("\n")
        );
    }

    #[test]
    fn cli_definition_is_consistent() {
        on_big_stack(|| Cli::command().debug_assert());
    }

    /// `--interactive` is the flag the desktop drives; it needs `--rubicon`.
    #[test]
    fn provision_interactive_needs_a_rubicon() {
        match parse_cli(&["avocado", "provision", "--rubicon", "thor", "--interactive"]) {
            Commands::Provision { remote, .. } => {
                assert!(remote.interactive);
                assert_eq!(remote.rubicon.as_deref(), Some("thor"));
            }
            _ => panic!("not a provision"),
        }
        match parse_cli(&["avocado", "provision", "--rubicon", "thor"]) {
            Commands::Provision { remote, .. } => assert!(!remote.interactive),
            _ => panic!("not a provision"),
        }
        let alone = std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(|| Cli::try_parse_from(["avocado", "provision", "--interactive"]).is_err())
            .unwrap()
            .join()
            .unwrap();
        assert!(alone, "--interactive without --rubicon must not parse");
    }

    /// A hub job or a bundle carries no dry-run, so it would write the target.
    #[test]
    fn provision_dry_run_stays_local() {
        for extra in [
            &["--rubicon", "thor"][..],
            &["--pack", "out"],
            &["--bundle", "b"],
        ] {
            let mut args = vec!["avocado", "provision", "--dry-run"];
            args.extend_from_slice(extra);
            let refused = std::thread::Builder::new()
                .stack_size(8 << 20)
                .spawn(move || Cli::try_parse_from(args).is_err())
                .unwrap()
                .join()
                .unwrap();
            assert!(refused, "--dry-run with {extra:?} must not parse");
        }
        assert!(matches!(
            parse_cli(&["avocado", "provision", "--dry-run"]),
            Commands::Provision { dry_run: true, .. }
        ));
    }

    /// A replay would drop these flags: refuse them rather than ignore them.
    #[test]
    fn provision_bundle_refuses_flags_it_would_drop() {
        for extra in [
            &["--container-arg", "--privileged"][..],
            &["--dnf-arg", "--refresh"],
            &["--out", "o"],
            &["--force"],
            &["--target", "t"],
        ] {
            let mut args = vec!["avocado", "provision", "--bundle", "b"];
            args.extend_from_slice(extra);
            let refused = on_big_stack(move || Cli::try_parse_from(args).is_err());
            assert!(refused, "--bundle with {extra:?} must not parse");
        }
        // What the hub agent replays (avocado-vm `provision_args`), plain and
        // in its exec form: these must keep parsing.
        let hub = [
            "avocado",
            "provision",
            "--no-tui",
            "--bundle",
            "b",
            "--profile",
            "p",
            "--env",
            "K=V",
            "--env",
            "AVOCADO_PROVISION_DEVICE=/dev/sda",
        ];
        for tail in [&[][..], &["--", "flash.sh", "--usb"]] {
            let args: Vec<&str> = hub.iter().chain(tail).copied().collect();
            assert!(matches!(
                parse_cli(&args),
                Commands::Provision {
                    bundle: Some(_),
                    ..
                }
            ));
        }
    }

    #[test]
    fn init_minimal_conflicts_with_reference() {
        let kind = on_big_stack(|| {
            Cli::try_parse_from(["avocado", "init", "--minimal", "--reference", "x"])
                .err()
                .expect("--minimal has no effect on a reference project")
                .kind()
        });
        assert_eq!(kind, clap::error::ErrorKind::ArgumentConflict);
        parse_cli(&["avocado", "init", "--minimal"]);
    }

    #[test]
    fn ext_clean_skip_compile_is_opt_in() {
        let skip_compile = |args: &[&str]| match parse_cli(args) {
            Commands::Ext {
                command: ExtCommands::Clean { skip_compile, .. },
            } => skip_compile,
            _ => panic!("expected ext clean"),
        };
        assert!(!skip_compile(&["avocado", "ext", "clean", "app"]));
        assert!(skip_compile(&[
            "avocado",
            "ext",
            "clean",
            "app",
            "--skip-compile"
        ]));
    }

    #[test]
    fn needs_vm_routing_gates_connect_upload_only() {
        let cmd = |args: &[&str]| parse_cli(args);

        // connect upload → routes
        assert!(needs_vm_routing(&cmd(&[
            "avocado",
            "connect",
            "upload",
            "dev",
            "--version",
            "v0.0.1",
        ])));

        // other connect subcommands → do NOT route
        assert!(!needs_vm_routing(&cmd(&[
            "avocado",
            "connect",
            "deploy",
            "--runtime",
            "r",
            "--cohort",
            "c",
        ])));
        assert!(!needs_vm_routing(&cmd(&["avocado", "connect", "clean"])));

        // sanity: an existing docker command still routes
        assert!(needs_vm_routing(&cmd(&[
            "avocado",
            "build",
            "--target",
            "qemux86-64",
        ])));
    }

    /// `avocado login` is a shortcut for `connect auth login`: one argument
    /// struct, one command. Both are pure Connect-API calls and must not route
    /// to the VM, which could auto-start it for a login.
    #[test]
    fn login_is_a_shortcut_for_connect_auth_login() {
        let parse = |args: &[&str]| parse_cli(args);
        let short = parse(&[
            "avocado",
            "login",
            "--token",
            "t",
            "--profile",
            "p",
            "--org",
            "o",
            "--url",
            "https://connect.example",
            "--output",
            "json",
        ]);
        let long = parse(&[
            "avocado",
            "connect",
            "auth",
            "login",
            "--token",
            "t",
            "--profile",
            "p",
            "--org",
            "o",
            "--url",
            "https://connect.example",
            "--output",
            "json",
        ]);
        let Commands::Login(a) = &short else {
            panic!("`avocado login` must parse to Commands::Login");
        };
        let Commands::Connect {
            command:
                ConnectCommands::Auth {
                    command: ConnectAuthCommands::Login(b),
                },
        } = &long
        else {
            panic!("`connect auth login` must parse to ConnectAuthCommands::Login");
        };
        // Every shared field, not a sample. The point of the shared struct is that
        // the two spellings cannot diverge; a test covering three of five fields
        // would not notice the other two diverging.
        for args in [a, b] {
            assert_eq!(args.token.as_deref(), Some("t"));
            assert_eq!(args.profile.as_deref(), Some("p"));
            assert_eq!(args.org.as_deref(), Some("o"));
            assert_eq!(args.url.as_deref(), Some("https://connect.example"));
            assert!(matches!(args.output, OutputFormat::Json));
        }
        assert!(!needs_vm_routing(&short));
        assert!(!needs_vm_routing(&long));
    }

    /// The engine-driving `container dev` subcommands must route, or
    /// `ensure_routed_for_process` never runs for them, `DOCKER_HOST` is never
    /// set, and `HostTopology::sync_mode` cannot select the VM push path however
    /// many times the operator starts the VM. That made the ingest error's own
    /// remedy ("start the avocado-vm and route it") unreachable: following it
    /// produced the identical error, and the only escape was a manual
    /// `DOCKER_HOST` export.
    ///
    /// `status` must NOT route: it only reads the record `up` published, and
    /// routing may auto-start the VM, so gating it would make a read-only query
    /// boot a virtual machine.
    #[test]
    fn needs_vm_routing_gates_engine_driving_container_dev_subcommands() {
        let cmd = |args: &[&str]| parse_cli(args);

        for sub in ["up", "sync", "down", "prune"] {
            assert!(
                needs_vm_routing(&cmd(&["avocado", "container", "dev", sub])),
                "`container dev {sub}` drives the engine and must route"
            );
        }

        assert!(
            !needs_vm_routing(&cmd(&["avocado", "container", "dev", "status"])),
            "`container dev status` only reads the session record; routing it \
             would let a status query auto-start the VM"
        );
    }

    #[test]
    fn needs_vm_routing_gates_rubicon_commands_that_compose_the_project() {
        let routed = |args: &[&str]| needs_vm_routing(&parse_cli(args));
        for c in [
            &["run", "enter-recovery"][..],
            &["show"],
            &["console"],
            &["logs"],
        ] {
            let args = [&["avocado", "rubicon"][..], c].concat();
            assert!(routed(&args), "{args:?} reads BSPs from the SDK volume");
        }
        for c in [
            &["list"][..],
            &["list", "--output", "json"],
            &["show", "--output", "json"],
            &["show", "thor", "--output", "json"],
            &["add", "10.0.0.1"],
            &["claim"],
            &["cancel", "j"],
        ] {
            let args = [&["avocado", "rubicon"][..], c].concat();
            assert!(!routed(&args), "{args:?} only talks to hubs");
        }
    }

    /// `avocado update` runs an SDK container to drop the install stamps
    /// (`UpdateCommand::refresh_sdk_metadata`). Without an arm here,
    /// `ensure_routed_for_process` never runs, `DOCKER_HOST` is never pointed at
    /// the avocado-vm socket, and on macOS the container start hits the local
    /// Docker socket and fails. The pin advance still succeeds and the failure
    /// only prints at INFO, so the user sees success while the stamps still
    /// read current and the next install skips dnf.
    #[test]
    fn needs_vm_routing_gates_update() {
        let cmd = |args: &[&str]| parse_cli(args);

        assert!(
            needs_vm_routing(&cmd(&["avocado", "update"])),
            "`update` runs the stamp-dropping container and must route to the VM"
        );
        assert!(
            needs_vm_routing(&cmd(&["avocado", "update", "--target", "qemux86-64"])),
            "`update --target` must route too"
        );
    }

    /// `avocado fetch` re-fetches dnf repo metadata for the sysroots in a
    /// container (`FetchCommand`). Same class as `update`: without an arm in
    /// `needs_vm_routing`, `DOCKER_HOST` is never pointed at the avocado-vm and
    /// on macOS the container start fails against the local socket. Unlike
    /// `update`, `fetch` propagates the error, so it fails outright.
    #[test]
    fn needs_vm_routing_gates_fetch() {
        let cmd = |args: &[&str]| parse_cli(args);

        assert!(
            needs_vm_routing(&cmd(&["avocado", "fetch"])),
            "`fetch` runs the metadata container and must route to the VM"
        );
        assert!(
            needs_vm_routing(&cmd(&["avocado", "fetch", "--runtime", "dev"])),
            "`fetch --runtime` must route too"
        );
    }

    /// `save` and `load` read and write the state volume, so they must reach
    /// the daemon the build commands use. Unrouted, `save` on macOS archived an
    /// empty volume the local daemon created on the spot and still reported
    /// success, and `load` filled a volume the next routed build never saw.
    #[test]
    fn needs_vm_routing_gates_save_and_load() {
        let cmd = |args: &[&str]| parse_cli(args);

        assert!(
            needs_vm_routing(&cmd(&["avocado", "save", "-o", "state.tar.gz"])),
            "`save` reads the state volume and must route to the VM"
        );
        assert!(
            needs_vm_routing(&cmd(&["avocado", "load", "--input", "state.tar.gz"])),
            "`load` writes the state volume and must route to the VM"
        );
    }

    #[test]
    fn ext_publish_rejects_zero_wait_timeout() {
        let args = |t: &'static str| {
            on_big_stack(move || {
                Cli::try_parse_from([
                    "avocado",
                    "connect",
                    "ext",
                    "publish",
                    "x.rpm",
                    "--wait",
                    "--wait-timeout",
                    t,
                ])
                .is_ok()
            })
        };
        assert!(!args("0"));
        assert!(args("1"));
    }

    /// The value source of `--private-channel` for a publish command line, or
    /// None when the line does not parse.
    fn private_channel_source(
        extra: &'static [&'static str],
    ) -> Option<Option<clap::parser::ValueSource>> {
        use clap::CommandFactory;
        on_big_stack(move || {
            let mut argv = vec!["avocado", "connect", "ext", "publish", "x.rpm"];
            argv.extend_from_slice(extra);
            let matches = Cli::command().try_get_matches_from(argv).ok()?;
            let publish = matches
                .subcommand_matches("connect")?
                .subcommand_matches("ext")?
                .subcommand_matches("publish")?;
            Some(publish.value_source("private_channel"))
        })
    }

    #[test]
    fn ext_publish_private_channel_comes_from_the_command_line_only() {
        use clap::parser::ValueSource;
        // clap's `env` feature is off, so an `env =` attribute would not even
        // compile; what is left to pin is that there is no default either.
        assert_eq!(
            private_channel_source(&["--private-channel", "main"]),
            Some(Some(ValueSource::CommandLine))
        );
        assert_eq!(private_channel_source(&[]), Some(None));
        assert_eq!(private_channel_source(&["--private-channel"]), None);
    }

    /// What `publish_config_is_explicit` says for a full command line.
    fn config_is_explicit(argv: Vec<&'static str>) -> bool {
        use clap::CommandFactory;
        on_big_stack(move || {
            let matches = Cli::command().try_get_matches_from(argv).unwrap();
            publish_config_is_explicit(&matches)
        })
    }

    #[test]
    fn ext_publish_config_is_explicit_only_when_typed() {
        let publish = vec!["avocado", "connect", "ext", "publish", "x.rpm"];
        let with = |extra: &[&'static str]| [publish.clone(), extra.to_vec()].concat();
        // Every spelling is typed, and so is the default value typed by hand.
        for extra in [
            &["-C", "x.yaml"][..],
            &["-Cx.yaml"],
            &["--config", "x.yaml"],
            &["--config=x.yaml"],
            &["-C", "avocado.yaml"],
        ] {
            assert!(config_is_explicit(with(extra)), "{extra:?}");
        }
        // Omitted: clap fills in the default, which is not typed.
        assert!(!config_is_explicit(publish.clone()));
        // `-C` on another subcommand is not the publish command's.
        assert!(!config_is_explicit(vec![
            "avocado", "connect", "ext", "list", "-C", "x.yaml"
        ]));
    }
}
