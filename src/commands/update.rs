use anyhow::{Context, Result};
use std::path::Path;

use crate::utils::{
    config::Config,
    container::SdkContainer,
    lockfile::LockFile,
    output::{print_info, print_success, OutputLevel},
    snapshot,
    target::resolve_target_required,
};

/// `avocado update` — move a target forward to the latest feed state.
///
/// Cargo-style: re-resolves the lock against the newest published snapshot.
/// Concretely it (1) advances the target's snapshot pin to the channel's
/// current `latest` snapshot, and (2) clears the package + kernel version pins
/// so the next `avocado install`/`fetch` re-selects the latest versions within
/// that new snapshot and re-locks them.
///
/// Everyday `install`/`fetch` stay reproducible (they reuse the pins); this is
/// the deliberate, explicit "move forward" action.
pub struct UpdateCommand {
    config_path: String,
    target: Option<String>,
    verbose: bool,
}

impl UpdateCommand {
    pub fn new(config_path: String, target: Option<String>, verbose: bool) -> Self {
        Self {
            config_path,
            target,
            verbose,
        }
    }

    pub async fn execute(&self) -> Result<()> {
        // Loaded for this target, so a `distro.target-<name>:` release/channel
        // picks the feed the snapshot is resolved from.
        let config = Config::load_composed(&self.config_path, self.target.as_deref())
            .with_context(|| format!("Failed to load config from {}", self.config_path))?
            .config;
        let target = resolve_target_required(self.target.as_deref(), &config)?;

        let src_dir = config
            .get_resolved_src_dir(&self.config_path)
            .unwrap_or_else(|| {
                Path::new(&self.config_path)
                    .parent()
                    .unwrap_or(Path::new("."))
                    .to_path_buf()
            });

        let mut lock_file = LockFile::load(&src_dir)
            .with_context(|| format!("Failed to load lock file from {}", src_dir.display()))?;
        let old_snapshot = lock_file
            .get_repo_snapshot(&target)
            .map(|s| s.snapshot.clone());

        // Resolve the channel's current latest snapshot (no env/lock side effects).
        let latest = snapshot::resolve_latest(&config, &target).await?;

        // Re-resolve packages to latest by dropping the existing package +
        // kernel pins (and the old snapshot pin); the next build re-selects and
        // re-locks within the new snapshot.
        lock_file.clear_all(&target);

        // The install stamps cannot see a feed that changed under them, so a
        // stamp that still reads current would make the next install skip dnf.
        // "Move forward" has to include dropping them so the next install runs.
        // Best-effort: a missing SDK image or container is reported, not fatal.
        self.refresh_sdk_metadata(&config, &target).await;

        match latest {
            Some(new_pin) => {
                let new_id = new_pin.snapshot.clone();
                let feed = format!("{}/{}", new_pin.release, new_pin.channel);
                lock_file.set_repo_snapshot(&target, new_pin);
                lock_file
                    .save_replacing(&src_dir)
                    .with_context(|| "Failed to save lock file")?;

                match old_snapshot {
                    Some(old) if old == new_id => print_info(
                        &format!("Already on the latest {feed} snapshot '{new_id}'."),
                        OutputLevel::Normal,
                    ),
                    Some(old) => print_info(
                        &format!("Advanced {feed} snapshot '{old}' -> '{new_id}' for '{target}'."),
                        OutputLevel::Normal,
                    ),
                    None => print_info(
                        &format!("Pinned {feed} to latest snapshot '{new_id}' for '{target}'."),
                        OutputLevel::Normal,
                    ),
                }
                print_success(
                    &format!(
                        "Updated '{target}'. Run 'avocado install' to resolve and lock the latest \
                         package versions within snapshot '{new_id}'."
                    ),
                    OutputLevel::Normal,
                );
            }
            None => {
                // No snapshot to advance to (feed serves no snapshots, or
                // releasever is manually overridden). Still honor the
                // "move to latest" intent for packages: cleared pins mean the
                // next build resolves the latest available head.
                lock_file
                    .save_replacing(&src_dir)
                    .with_context(|| "Failed to save lock file")?;
                if self.verbose {
                    print_info(
                        "Feed serves no snapshots (or releasever is overridden); no snapshot pin to advance.",
                        OutputLevel::Normal,
                    );
                }
                print_success(
                    &format!(
                        "Cleared package pins for '{target}'. Run 'avocado install' to resolve and \
                         lock the latest available versions."
                    ),
                    OutputLevel::Normal,
                );
            }
        }

        Ok(())
    }

    async fn refresh_sdk_metadata(&self, config: &Config, target: &str) {
        let Some(container_image) = config.get_sdk_image() else {
            if self.verbose {
                print_info(
                    "No SDK image configured; not dropping the install stamps.",
                    OutputLevel::Normal,
                );
            }
            return;
        };
        let helper = match SdkContainer::from_config(&self.config_path, config) {
            Ok(h) => h.verbose(self.verbose),
            Err(e) => {
                print_info(
                    &format!("Not dropping the install stamps: {e}"),
                    OutputLevel::Normal,
                );
                return;
            }
        };
        // The entrypoint defines DNF_SDK_HOST & co. natively; sourcing the
        // environment file instead mangles those multi-line exports (the
        // sysroot installs run the same way).
        let dropped = crate::utils::stamps::drop_all_stamps(
            &helper,
            container_image,
            target,
            self.verbose,
            false,
        )
        .await;
        match dropped {
            Ok(true) => {
                if self.verbose {
                    print_info("Dropped the install stamps.", OutputLevel::Normal);
                }
            }
            Ok(false) => print_info(
                "Could not drop the install stamps; the next install may skip dnf and keep the previous feed contents.",
                OutputLevel::Normal,
            ),
            Err(e) => print_info(
                &format!("Could not drop the install stamps ({e}); the next install may skip dnf and keep the previous feed contents."),
                OutputLevel::Normal,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::utils::stamps::DROP_STAMPS_SCRIPT;

    #[test]
    fn update_drops_the_install_stamps_so_the_next_install_runs() {
        let s = DROP_STAMPS_SCRIPT;
        assert!(
            s.contains("rm -rf \"$AVOCADO_PREFIX/.stamps\""),
            "install stamps are dropped so the next install cannot skip dnf: {s}"
        );
        assert!(
            !s.contains("clean all") && !s.contains("rm -rf \"$DNF_SDK_HOST_PREFIX"),
            "downloaded packages and the dnf cache are left alone; `install --refresh` re-reads metadata: {s}"
        );
    }

    /// Under stacks the install stamps sit in the view's layers. `update` with no newer
    /// snapshot leaves every layer key where it was, so unless the view is marked dirty
    /// before the stamps go, the next install finds its layers in the view, runs nothing, and
    /// the build then fails on the missing stamps.
    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_the_stamps_dirties_the_stack_view_first() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let calls = dir.path().join("calls");
        let tool = dir.path().join("docker");
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$1\" in info) echo /fake ;; run) echo '{{}}' ;; esac\nexit 0\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool = tool.display().to_string();
        crate::utils::stacks::set_test_host(
            &tool,
            crate::utils::stacks::TestHost {
                active: Some("/stacks".into()),
                ..Default::default()
            },
        );
        let mut state =
            crate::utils::volume::VolumeState::new(dir.path().to_path_buf(), tool.clone());
        state.stacks = true;
        state.save_to_dir(dir.path()).unwrap();
        let mut helper = crate::utils::container::SdkContainer::new();
        helper.container_tool = tool;
        helper.cwd = dir.path().to_path_buf();

        // The stand-in may fail the container run; only the order of calls matters here.
        let _ = crate::utils::stamps::drop_all_stamps(&helper, "sdk:1", "qemux86-64", false, false)
            .await;
        let calls = std::fs::read_to_string(&calls).unwrap_or_default();
        let lines: Vec<&str> = calls.lines().collect();
        let taint = lines
            .iter()
            .position(|l| l.contains(&format!("taint {}-qemux86-64", state.volume_name)));
        let script = lines.iter().position(|l| l.contains(".stamps"));
        assert!(taint.is_some(), "the view is not marked dirty: {calls}");
        if let Some(script) = script {
            assert!(taint < Some(script), "{calls}");
        }
    }
}
