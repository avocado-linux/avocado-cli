//! Load command implementation for restoring avocado build state from an archive.

use anyhow::{Context, Result};
use flate2::read::MultiGzDecoder;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use crate::utils::lockfile::LockFile;
use crate::utils::output::{print_info, print_success, print_warning, OutputLevel};
use crate::utils::volume::{VolumeManager, VolumeState};

use super::save::ArchiveManifest;

/// Load build state from a compressed archive.
pub struct LoadCommand {
    input: String,
    config_path: String,
    verbose: bool,
    container_tool: String,
    force: bool,
}

impl LoadCommand {
    pub fn new(
        input: String,
        config_path: String,
        verbose: bool,
        container_tool: String,
        force: bool,
    ) -> Self {
        Self {
            input,
            config_path,
            verbose,
            container_tool,
            force,
        }
    }

    pub async fn execute(&self) -> Result<()> {
        let input_path = Path::new(&self.input);
        if !input_path.exists() {
            anyhow::bail!("Input file not found: {}", self.input);
        }

        let config_dir = Path::new(&self.config_path)
            .parent()
            .unwrap_or(Path::new("."));

        // Check for existing state
        if !self.force {
            if let Some(existing) = VolumeState::load_from_dir(config_dir)? {
                anyhow::bail!(
                    "Volume '{}' already exists for this project. Use --force to overwrite.",
                    existing.volume_name
                );
            }
        }
        // Read before the import, which can restore files into config_dir.
        let previous = VolumeState::load_from_dir(config_dir).ok().flatten();

        if self.verbose {
            print_info(
                &format!("Loading state from {}", self.input),
                OutputLevel::Normal,
            );
        }

        let input = self.input.clone();
        let config_path = PathBuf::from(&self.config_path);
        let container_tool = self.container_tool.clone();
        let force = self.force;
        let verbose = self.verbose;

        let (manifest, volume_name) = tokio::task::spawn_blocking(move || {
            import_archive(&input, &config_path, &container_tool, force, verbose)
        })
        .await??;

        // Write .avocado-state
        let config_dir_abs = if config_dir == Path::new(".") || config_dir == Path::new("") {
            std::env::current_dir()?
        } else if config_dir.is_absolute() {
            config_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(config_dir)
        };

        let volume_state = VolumeState {
            volume_name: volume_name.clone(),
            source_path: config_dir_abs.to_string_lossy().to_string(),
            container_tool: self.container_tool.clone(),
        };
        volume_state.save_to_dir(config_dir)?;

        // Only after the new state is written: a failed write must leave the
        // project pointing at a volume that still exists. A failed removal
        // only warns; the reaper later removes a volume replaced on this daemon.
        if let Some(previous) = previous.filter(|p| p.volume_name != volume_name) {
            let volumes = VolumeManager::new(self.container_tool.clone(), self.verbose);
            if let Err(e) = volumes.remove_volume(&previous.volume_name).await {
                print_warning(
                    &format!(
                        "{}. Remove the previous volume later with `{} volume rm {}`.",
                        format!("{e:#}").trim_end(),
                        self.container_tool,
                        previous.volume_name
                    ),
                    OutputLevel::Normal,
                );
            }
        }

        print_success(
            &format!(
                "Loaded state for target '{}' into volume '{}'",
                manifest.target, volume_name
            ),
            OutputLevel::Normal,
        );

        Ok(())
    }
}

fn spinner() -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg} ({bytes}, {elapsed})")
            .unwrap()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏-"),
    );
    pb.enable_steady_tick(std::time::Duration::from_millis(100));
    pb
}

fn import_archive(
    input_path: &str,
    config_path: &Path,
    container_tool: &str,
    force: bool,
    verbose: bool,
) -> Result<(ArchiveManifest, String)> {
    // Extract to temp directory
    let temp_dir = tempfile::tempdir().with_context(|| "Failed to create temp directory")?;
    let temp_path = temp_dir.path();

    let pb = spinner();
    pb.set_message("Extracting archive");

    let file = File::open(input_path).with_context(|| format!("Failed to open {input_path}"))?;
    let file_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let pb_reader = pb.wrap_read(file);
    let decoder = MultiGzDecoder::new(pb_reader);
    let mut archive = tar::Archive::new(decoder);
    if file_size > 0 {
        pb.set_length(file_size);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} {msg} [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
            )
            .unwrap()
            .progress_chars("#>-"),
        );
    }
    let has_volume = unpack_host_entries(&mut archive, temp_path)?;
    pb.finish_and_clear();

    // Read and validate manifest
    let manifest_path = temp_path.join("avocado-state/manifest.json");
    let manifest_content = fs::read_to_string(&manifest_path)
        .with_context(|| "Archive does not contain avocado-state/manifest.json")?;
    let manifest: ArchiveManifest =
        serde_json::from_str(&manifest_content).with_context(|| "Invalid manifest.json")?;

    if manifest.version != 1 {
        anyhow::bail!(
            "Unsupported archive version: {} (this CLI supports version 1)",
            manifest.version
        );
    }

    let current_version = env!("CARGO_PKG_VERSION");
    if manifest.cli_version != current_version {
        print_warning(
            &format!(
                "Archive was created with CLI v{}, current is v{}",
                manifest.cli_version, current_version
            ),
            OutputLevel::Normal,
        );
    }

    let config_dir = crate::utils::config::config_file_dir(config_path);

    check_archive_shape(temp_path, config_path)?;

    // Create new Docker volume
    let volume_name = format!("avo-{}", uuid::Uuid::new_v4());

    if verbose {
        print_info(
            &format!("Creating volume '{}'", volume_name),
            OutputLevel::Normal,
        );
    }

    let output = crate::utils::engine::std_command(container_tool)
        .args([
            "volume",
            "create",
            "--label",
            &format!("avocado.source_path={}", config_dir.display()),
            &volume_name,
        ])
        .output()
        .with_context(|| "Failed to create Docker volume")?;

    if !output.status.success() {
        anyhow::bail!(
            "Failed to create volume: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Import volume contents
    if !has_volume {
        anyhow::bail!("Archive does not contain volume data");
    }

    let pb = spinner();
    pb.set_message("Importing volume");

    // Over stdin rather than a bind mount: under the avocado-vm the daemon
    // cannot see a host temp directory, and would mount an empty one.
    // The CLI owns this stdin pipe, so `-i` without a TTY is the arrangement
    // whatever the terminal is.
    let mut child = crate::utils::engine::std_command(container_tool)
        .args(["run", "--rm"])
        .args(crate::utils::interactivity::ContainerStdio::StdinOnly.flags())
        .args([
            "-v",
            &format!("{volume_name}:/data"),
            "busybox",
            "tar",
            "xf",
            "-",
            "-C",
            "/data",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| "Failed to start container for volume import")?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to open container stdin"))?;
    // Drained on its own thread: tar prints a line per entry it cannot
    // create, and a full stderr pipe would stop it reading stdin while this
    // thread blocks writing it.
    let stderr_reader = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            stderr.read_to_string(&mut buf).ok();
            buf
        })
    });
    // A write error usually means the container exited early; its stderr
    // says why.
    let streamed = stream_volume_entries(Path::new(input_path), stdin);
    let status = child.wait()?;
    let stderr_text = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    pb.finish_and_clear();

    if !status.success() {
        // Clean up the volume on failure
        let _ = crate::utils::engine::std_command(container_tool)
            .args(["volume", "rm", &volume_name])
            .output();
        anyhow::bail!("Volume import failed: {}", stderr_text.trim());
    }
    if let Err(e) = streamed {
        let _ = crate::utils::engine::std_command(container_tool)
            .args(["volume", "rm", &volume_name])
            .output();
        return Err(e.context("Volume import failed"));
    }

    // Restore config files. After the volume import, which reads the input
    // archive a second time: a restored src_dir could overwrite that file.
    let archive_config_dir = temp_path.join("avocado-state/config");

    // Restore avocado.yaml
    let config_filename = config_path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("avocado.yaml"));
    let archive_yaml = archive_config_dir.join(config_filename);
    if archive_yaml.exists() {
        if config_path.exists() && !force {
            print_warning(
                &format!(
                    "{} already exists, skipping (use --force to overwrite)",
                    config_path.display()
                ),
                OutputLevel::Normal,
            );
        } else {
            refuse_symlink_destination(config_path)?;
            fs::copy(&archive_yaml, config_path)
                .with_context(|| format!("Failed to restore {}", config_path.display()))?;
        }
    }

    // Restore .avocado/ directory
    let archive_avocado_dir = archive_config_dir.join(".avocado");
    if archive_avocado_dir.is_dir() {
        let dest_avocado_dir = config_dir.join(".avocado");
        refuse_symlink_destination(&dest_avocado_dir)?;
        copy_dir_recursive(&archive_avocado_dir, &dest_avocado_dir)
            .with_context(|| "Failed to restore .avocado/ directory")?;
    }

    // Restore the lock file, normalized to the top-level avocado.lock. Prefer the
    // archive's top-level avocado.lock; fall back to a legacy .avocado/lock.json
    // from older bundles so their pins aren't silently ignored. Don't clobber an
    // existing local lock without --force (mirrors the avocado.yaml handling
    // above), then drop any restored legacy copy so the two can't diverge.
    let dest_lockfile = LockFile::get_path(config_dir);
    let archive_lockfile = {
        let top = archive_config_dir.join("avocado.lock");
        let legacy = archive_config_dir.join(".avocado").join("lock.json");
        if top.is_file() {
            Some(top)
        } else if legacy.is_file() {
            Some(legacy)
        } else {
            None
        }
    };
    if let Some(src) = archive_lockfile {
        if dest_lockfile.exists() && !force {
            print_warning(
                &format!(
                    "{} already exists, skipping (use --force to overwrite)",
                    dest_lockfile.display()
                ),
                OutputLevel::Normal,
            );
        } else {
            refuse_symlink_destination(&dest_lockfile)?;
            fs::copy(&src, &dest_lockfile).with_context(|| "Failed to restore avocado.lock")?;
        }
    }
    // The canonical lock now lives at the top level; drop any legacy copy the
    // .avocado/ restore brought in so `load()` can't read a divergent file.
    let restored_legacy = LockFile::legacy_path(config_dir);
    if !is_symlink(&config_dir.join(".avocado")) && restored_legacy.exists() {
        let _ = fs::remove_file(&restored_legacy);
    }

    // Restore src_dir if archive includes it
    let archive_src_dir = temp_path.join("avocado-state/src");
    if archive_src_dir.is_dir() {
        if verbose {
            print_info("Restoring src_dir...", OutputLevel::Normal);
        }
        copy_dir_recursive(&archive_src_dir, config_dir)
            .with_context(|| "Failed to restore src_dir")?;
    }

    Ok((manifest, volume_name))
}

/// Unpack host entries except generated overlay staging into `temp_path`.
/// Return whether the archive has volume entries. Those stream into the
/// volume from the archive itself (`stream_volume_entries`), which keeps their
/// owners, hardlinks and special files as `save` wrote them.
fn unpack_host_entries<R: Read>(archive: &mut tar::Archive<R>, temp_path: &Path) -> Result<bool> {
    let mut has_volume = false;
    let mut dir_modes: Vec<(PathBuf, u32, PathBuf)> = Vec::new();
    for entry in archive
        .entries()
        .with_context(|| "Failed to extract archive (corrupted or not a valid tar.gz?)")?
    {
        let mut entry = entry
            .with_context(|| "Failed to extract archive (corrupted or not a valid tar.gz?)")?;
        let path = entry.path()?.into_owned();
        if path.starts_with(VOLUME_PREFIX) {
            has_volume = true;
            continue;
        }
        // A `..`, root or prefix component would leave the extraction root;
        // `unpack_in` skips such an entry without an error, so refuse it here.
        if !path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            anyhow::bail!("Archive entry escapes the archive root: {}", path.display());
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_hard_link() {
            let escapes = entry.link_name()?.is_some_and(|l| {
                !l.components()
                    .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
            });
            if escapes {
                anyhow::bail!(
                    "Archive entry links outside the archive root: {}",
                    path.display()
                );
            }
        }
        // Both restore passes write into the same project. Omit generated
        // staging before either pass can copy it, including any verbatim
        // overlay symlinks. The staging root itself must be a directory.
        let relative = path.strip_prefix(".").unwrap_or(&path);
        if let Some(rest) = [
            "avocado-state/config/.avocado/overlay-staging",
            "avocado-state/src/.avocado/overlay-staging",
        ]
        .into_iter()
        .find_map(|root| relative.strip_prefix(root).ok())
        {
            if rest.as_os_str().is_empty() && !entry_type.is_dir() {
                anyhow::bail!("Expected an overlay staging directory: {}", path.display());
            }
            continue;
        }
        // The restore reads these directories with `read_dir`, which follows a
        // symlink, so one of them as a symlink entry would pull whatever it
        // points at into the project.
        if entry_type.is_symlink() && is_restore_root(&path) {
            anyhow::bail!(
                "Archive entry is a symlink, not a directory: {}",
                path.display()
            );
        }
        // As `Archive::unpack` does, a directory gets its mode only after its
        // children are written, so a read-only one does not refuse them.
        if entry_type.is_dir() {
            let dir = temp_path.join(&path);
            create_dir_below_root(temp_path, &path)?;
            if let Ok(mode) = entry.header().mode() {
                dir_modes.push((dir, mode, path));
            }
            continue;
        }
        let unpacked = entry
            .unpack_in(temp_path)
            .with_context(|| "Failed to extract archive (corrupted or not a valid tar.gz?)")?;
        if !unpacked {
            anyhow::bail!(
                "Archive entry resolves outside the archive root: {}",
                path.display()
            );
        }
    }
    #[cfg(unix)]
    for (dir, mode, entry) in dir_modes.iter().rev() {
        use std::os::unix::fs::PermissionsExt;
        // A later entry may have replaced the directory with a symlink, which
        // `set_permissions` would follow.
        if fs::symlink_metadata(dir)?.file_type().is_symlink() {
            anyhow::bail!(
                "Archive entry resolves outside the archive root: {}",
                entry.display()
            );
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(*mode))?;
    }
    #[cfg(not(unix))]
    let _ = dir_modes;
    Ok(has_volume)
}

/// The archive directories `import_archive` restores from.
fn is_restore_root(path: &Path) -> bool {
    let parts: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    matches!(
        parts.join("/").to_ascii_lowercase().as_str(),
        "avocado-state"
            | "avocado-state/config"
            | "avocado-state/src"
            | "avocado-state/config/.avocado"
    )
}

/// Create `rel` under `root` one component at a time, refusing any component
/// that already exists as a symlink: following one could create directories
/// anywhere the archive's own symlink points.
fn create_dir_below_root(root: &Path, rel: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in rel.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => anyhow::bail!(
                "Archive entry resolves outside the archive root: {}",
                rel.display()
            ),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&current)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Where `save` puts the volume's contents in the archive.
const VOLUME_PREFIX: &str = "avocado-state/volume";

/// Re-write the archive's volume entries, relative to the volume root, as a
/// tar stream into `out`. The inverse of `save`'s re-prefixing: headers are
/// kept, and hardlink targets lose the prefix too.
fn stream_volume_entries(input_path: &Path, out: impl Write) -> Result<()> {
    let file = File::open(input_path)
        .with_context(|| format!("Failed to open {}", input_path.display()))?;
    let mut archive = tar::Archive::new(MultiGzDecoder::new(file));
    let mut tar = tar::Builder::new(out);
    for entry in archive.entries()? {
        let mut entry = entry.with_context(|| "Failed to read entry from archive")?;
        let path = entry.path()?.into_owned();
        let Ok(rel) = path.strip_prefix(VOLUME_PREFIX) else {
            continue;
        };
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".").to_path_buf()
        } else {
            rel.to_path_buf()
        };
        let mut header = entry.header().clone();
        let entry_type = header.entry_type();
        if entry_type.is_hard_link() || entry_type.is_symlink() {
            let link = entry
                .link_name()?
                .ok_or_else(|| anyhow::anyhow!("link entry missing link target"))?
                .into_owned();
            // Symlink targets are filesystem paths and stay as they are.
            let link = if entry_type.is_hard_link() {
                link.strip_prefix(VOLUME_PREFIX)
                    .map(Path::to_path_buf)
                    .unwrap_or(link)
            } else {
                link
            };
            tar.append_link(&mut header, &rel, &link)?;
        } else if entry_type.is_dir() {
            tar.append_data(&mut header, &rel, std::io::empty())?;
        } else {
            tar.append_data(&mut header, &rel, &mut entry)?;
        }
    }
    tar.into_inner()?.flush()?;
    Ok(())
}

/// Refuse an archive that carries a symlink where the restore expects a file or
/// a project-level name. Runs before the volume exists and before any project
/// file is written, so a refusal leaves nothing half restored.
fn check_archive_shape(temp_path: &Path, config_path: &Path) -> Result<()> {
    let archive_config_dir = temp_path.join("avocado-state/config");
    let config_filename = config_path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("avocado.yaml"));
    if is_symlink(&archive_config_dir.join(config_filename)) {
        anyhow::bail!("Archive entry is a symlink, not a file: avocado.yaml");
    }
    for lock in [
        archive_config_dir.join("avocado.lock"),
        archive_config_dir.join(".avocado").join("lock.json"),
    ] {
        if is_symlink(&lock) {
            anyhow::bail!("Archive entry is a symlink, not a file: avocado.lock");
        }
    }
    // The src restore runs last and recreates symlinks, so a symlink at one of
    // these names would sit in the project for the next restore, or for the
    // command that writes there, to write through.
    let archive_src_dir = temp_path.join("avocado-state/src");
    for name in [
        config_filename,
        std::ffi::OsStr::new(".avocado"),
        std::ffi::OsStr::new("avocado.lock"),
        std::ffi::OsStr::new(".avocado-state"),
    ] {
        if is_symlink(&archive_src_dir.join(name)) {
            anyhow::bail!(
                "Archive entry is a symlink, not a project file: {}",
                name.to_string_lossy()
            );
        }
    }
    // Both trees land in the project's `.avocado/`, where later runs create
    // directories and write files (the feed set under `.avocado/feeds`). A
    // symlink there that leaves the tree would be written through.
    for dir in [
        archive_config_dir.join(".avocado"),
        archive_src_dir.join(".avocado"),
    ] {
        refuse_escaping_symlinks(&dir, &dir)?;
    }
    Ok(())
}

/// Refuse a symlink under `dir` whose target is absolute or climbs with `..`.
/// A relative target made of plain components stays inside the tree, whatever
/// chain of such links it follows, so those keep round-tripping.
fn refuse_escaping_symlinks(dir: &Path, root: &Path) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // An archive without the tree has nothing to check. Any other failure,
        // or a missing directory below the top, could be hiding a link.
        Err(e) if dir == root && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            // Let TempDir remove the rejected directory and its contents.
            // Only relax permissions on a real directory in the private
            // extraction tree, never on a symlink target.
            #[cfg(unix)]
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            return Err(e).with_context(|| {
                format!(
                    "Cannot read archive directory to check its symlinks: .avocado/{}",
                    dir.strip_prefix(root).unwrap_or(dir).display()
                )
            });
        }
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            let target = fs::read_link(&path)?;
            // Existing project staging can contain arbitrary overlay links.
            // A restored link must not make it reachable from another name.
            if dir == root
                && target
                    .components()
                    .next()
                    .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case("overlay-staging"))
            {
                anyhow::bail!(
                    "Archive symlink points into overlay staging: .avocado/{} -> {}",
                    entry.file_name().to_string_lossy(),
                    target.display()
                );
            }
            if target.is_absolute()
                || target
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                anyhow::bail!(
                    "Archive symlink leaves the project: .avocado/{} -> {}",
                    path.strip_prefix(root).unwrap_or(&path).display(),
                    target.display()
                );
            }
        } else if file_type.is_dir() {
            refuse_escaping_symlinks(&path, root)?;
        }
    }
    Ok(())
}

/// A destination the restore is about to write through. A symlink here was
/// planted by an earlier restore or an earlier archive and points outside.
fn refuse_symlink_destination(path: &Path) -> Result<()> {
    if is_symlink(path) {
        anyhow::bail!(
            "Refusing to write through a symlink in the project: {}",
            path.display()
        );
    }
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Recursively copy a directory tree, recreating symlinks rather than
/// following them.
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    // `src` lives in the extraction directory, where a symlink can only come
    // from the archive. Matching the restore root by name misses a differently
    // cased entry on a case-insensitive filesystem, so check what is on disk.
    if is_symlink(src) {
        anyhow::bail!(
            "Archive entry is a symlink, not a directory: {}",
            src.display()
        );
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() {
            // Recreated, never followed: copying would pull the target's
            // content (a host file, or a whole tree) into the project.
            #[cfg(unix)]
            {
                let target = fs::read_link(entry.path())?;
                if fs::symlink_metadata(&dst_path).is_ok() {
                    fs::remove_file(&dst_path)?;
                }
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            anyhow::bail!("Archive contains a symlink: {}", entry.path().display());
        } else {
            // The destination may be a symlink an earlier restore pass made
            // from the archive; `create_dir_all` and `fs::copy` both follow
            // it and would put the archive's bytes wherever it points.
            if is_symlink(&dst_path) {
                anyhow::bail!(
                    "Refusing to write through a symlink from the archive: {}",
                    dst_path.display()
                );
            }
            if file_type.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path)?;
            } else {
                fs::copy(entry.path(), &dst_path)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The import streams the archive's volume entries instead of
    /// bind-mounting a host directory the avocado-vm cannot see. The stream
    /// has to be the volume as `save` wrote it: prefix gone (hardlink targets
    /// too), symlink targets untouched, owners and modes kept, other entries
    /// left out.
    /// The import must not deadlock when the container floods stderr before it
    /// has read all of stdin (tar prints a line per entry it cannot create).
    /// The fake tool writes 1 MiB to stderr before reading stdin, against a
    /// 1 MiB volume: with stderr read only after `wait`, both sides block.
    #[cfg(unix)]
    #[test]
    fn import_survives_a_container_that_floods_stderr() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let tool = temp.path().join("fake-docker");
        fs::write(
            &tool,
            "#!/bin/sh\n\
             case \"$1\" in\n\
             run) head -c 1048576 /dev/zero >&2; cat >/dev/null; exit 0 ;;\n\
             *) exit 0 ;;\n\
             esac\n",
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let archive = temp.path().join("state.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(
                File::create(&archive).unwrap(),
                flate2::Compression::fast(),
            );
            let mut tar = tar::Builder::new(gz);
            let mut add = |path: &str, data: &[u8]| {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                tar.append_data(&mut h, path, data).unwrap();
            };
            let manifest = format!(
                r#"{{"version":1,"created_at":"x","cli_version":"{}","target":"t","container_tool":"docker","volume_contents_path":"volume","include_src":false}}"#,
                env!("CARGO_PKG_VERSION")
            );
            add("avocado-state/manifest.json", manifest.as_bytes());
            add("avocado-state/volume/big", &vec![7u8; 1 << 20]);
            tar.into_inner().unwrap().finish().unwrap();
        }
        let project = temp.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let config = project.join("avocado.yaml");

        let (tx, rx) = std::sync::mpsc::channel();
        let (archive, tool) = (archive.display().to_string(), tool.display().to_string());
        std::thread::spawn(move || {
            let _ = tx.send(import_archive(&archive, &config, &tool, false, false).map(|_| ()));
        });
        rx.recv_timeout(std::time::Duration::from_secs(30))
            .expect("load hung with the container blocked on stderr")
            .unwrap();
    }

    /// Write a minimal `save` archive with one volume entry to `path`.
    #[cfg(unix)]
    fn write_state_archive(path: &Path) {
        let gz =
            flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        let mut add = |name: &str, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            tar.append_data(&mut h, name, data).unwrap();
        };
        let manifest = format!(
            r#"{{"version":1,"created_at":"x","cli_version":"{}","target":"t","container_tool":"docker","volume_contents_path":"volume","include_src":false}}"#,
            env!("CARGO_PKG_VERSION")
        );
        add("avocado-state/manifest.json", manifest.as_bytes());
        add("avocado-state/volume/file", b"data");
        tar.into_inner().unwrap().finish().unwrap();
    }

    /// Run `load --force` over a project whose state names `avo-previous`,
    /// with a tool that logs its calls and fails `volume rm` with `rm_error`
    /// when given. Returns the logged calls and the volume now recorded.
    #[cfg(unix)]
    async fn force_load_over_previous_volume(rm_error: Option<&str>) -> (String, String) {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let calls = temp.path().join("calls");
        let rm = match rm_error {
            Some(err) => format!("echo \"{err}\" >&2; exit 1"),
            None => "exit 0".to_string(),
        };
        let tool = temp.path().join("fake-docker");
        fs::write(
            &tool,
            format!(
                "#!/bin/sh\n\
                 echo \"$*\" >> \"{}\"\n\
                 case \"$1 $2\" in\n\
                 \"volume rm\") {rm} ;;\n\
                 run*) cat >/dev/null; exit 0 ;;\n\
                 *) exit 0 ;;\n\
                 esac\n",
                calls.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let archive = temp.path().join("state.tar.gz");
        write_state_archive(&archive);
        let project = temp.path().join("project");
        fs::create_dir_all(&project).unwrap();
        VolumeState {
            volume_name: "avo-previous".to_string(),
            source_path: project.display().to_string(),
            container_tool: "docker".to_string(),
        }
        .save_to_dir(&project)
        .unwrap();

        LoadCommand::new(
            archive.display().to_string(),
            project.join("avocado.yaml").display().to_string(),
            false,
            tool.display().to_string(),
            true,
        )
        .execute()
        .await
        .unwrap();

        let recorded = VolumeState::load_from_dir(&project).unwrap().unwrap();
        (fs::read_to_string(&calls).unwrap(), recorded.volume_name)
    }

    /// `load --force` replaces the project's volume. The new state is the
    /// only reference the old volume had, so the old volume goes with it.
    #[cfg(unix)]
    #[tokio::test]
    async fn force_load_removes_the_previous_volume() {
        let (calls, recorded) = force_load_over_previous_volume(None).await;

        assert_ne!(recorded, "avo-previous");
        assert!(calls.contains("volume rm avo-previous\n"), "{calls}");
        assert!(!calls.contains(&format!("volume rm {recorded}")), "{calls}");
    }

    /// The import already succeeded, so a previous volume that cannot be
    /// removed (held by a container, say) only warns: the new state is
    /// still written.
    #[cfg(unix)]
    #[tokio::test]
    async fn force_load_still_records_the_new_volume_when_removal_fails() {
        let (calls, recorded) = force_load_over_previous_volume(Some(
            "Error response from daemon: remove avo-previous: volume is in use - [0123456789ab]",
        ))
        .await;

        assert_ne!(recorded, "avo-previous");
        assert!(calls.contains("volume rm avo-previous\n"), "{calls}");
    }

    /// `save` in 1.3.0 and earlier archived overlay staging, device nodes included.
    #[test]
    fn host_entries_from_older_archives_unpack_without_overlay_staging() {
        let mut buf = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut buf);
            let mut add = |kind: tar::EntryType, path: &str| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(kind);
                h.set_size(0);
                h.set_mode(0o755);
                tar.append_data(&mut h, path, std::io::empty()).unwrap();
            };
            for root in ["avocado-state/config", "avocado-state/src"] {
                let staging = format!("{root}/.avocado/overlay-staging");
                add(tar::EntryType::Directory, &staging);
                add(tar::EntryType::Regular, &format!("{staging}/rt/app.conf"));
                add(
                    tar::EntryType::Char,
                    &format!("{staging}/rt/masked.service"),
                );
                add(tar::EntryType::Regular, &format!("{root}/.avocado/kept"));
            }
            tar.finish().unwrap();
        }
        let temp = TempDir::new().unwrap();

        unpack_host_entries(&mut tar::Archive::new(&buf[..]), temp.path()).unwrap();

        for root in ["avocado-state/config", "avocado-state/src"] {
            let avocado = temp.path().join(root).join(".avocado");
            assert!(avocado.join("kept").is_file());
            assert!(!avocado.join("overlay-staging").exists());
        }
    }

    /// A read-only directory in an included src_dir gets its mode only after
    /// its children are written, as `Archive::unpack` does; unpacking entry by
    /// entry applied 0555 first and the child failed with Permission denied.
    /// Volume entries are reported, not unpacked.
    #[cfg(unix)]
    #[test]
    fn host_entries_unpack_under_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let mut buf = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut buf);
            let mut add = |kind: tar::EntryType, path: &str, mode: u32, data: &[u8]| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(kind);
                h.set_size(data.len() as u64);
                h.set_mode(mode);
                tar.append_data(&mut h, path, data).unwrap();
            };
            add(
                tar::EntryType::Directory,
                "avocado-state/src/ro",
                0o555,
                b"",
            );
            add(
                tar::EntryType::Regular,
                "avocado-state/src/ro/file",
                0o644,
                b"x",
            );
            add(
                tar::EntryType::Regular,
                "avocado-state/volume/sysroot/f",
                0o644,
                b"v",
            );
            tar.finish().unwrap();
        }
        let temp = TempDir::new().unwrap();
        let has_volume =
            unpack_host_entries(&mut tar::Archive::new(&buf[..]), temp.path()).unwrap();

        assert!(has_volume);
        let ro = temp.path().join("avocado-state/src/ro");
        assert_eq!(fs::read_to_string(ro.join("file")).unwrap(), "x");
        assert_eq!(
            fs::metadata(&ro).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert!(!temp.path().join("avocado-state/volume").exists());
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn volume_entries_stream_relative_to_the_volume_root() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("state.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(
                File::create(&archive_path).unwrap(),
                flate2::Compression::fast(),
            );
            let mut tar = tar::Builder::new(gz);
            let mut add = |kind: tar::EntryType, path: &str, link: Option<&str>, data: &[u8]| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(kind);
                h.set_size(data.len() as u64);
                h.set_mode(0o4755);
                h.set_uid(0);
                h.set_gid(0);
                match link {
                    Some(l) => tar.append_link(&mut h, path, l).unwrap(),
                    None => tar.append_data(&mut h, path, data).unwrap(),
                }
            };
            add(
                tar::EntryType::Regular,
                "avocado-state/manifest.json",
                None,
                b"{}",
            );
            add(
                tar::EntryType::Directory,
                "avocado-state/volume/.",
                None,
                b"",
            );
            add(
                tar::EntryType::Directory,
                "avocado-state/volume/sysroot/bin",
                None,
                b"",
            );
            add(
                tar::EntryType::Regular,
                "avocado-state/volume/sysroot/bin/su",
                None,
                b"elf",
            );
            add(
                tar::EntryType::Link,
                "avocado-state/volume/sysroot/bin/su2",
                Some("avocado-state/volume/sysroot/bin/su"),
                b"",
            );
            add(
                tar::EntryType::Symlink,
                "avocado-state/volume/sysroot/sh",
                Some("/bin/su"),
                b"",
            );
            add(
                tar::EntryType::Regular,
                "avocado-state/config/avocado.yaml",
                None,
                b"x",
            );
            tar.into_inner().unwrap().finish().unwrap();
        }

        let mut out = Vec::new();
        stream_volume_entries(&archive_path, &mut out).unwrap();

        let mut got = Vec::new();
        for e in tar::Archive::new(&out[..]).entries().unwrap() {
            let mut e = e.unwrap();
            let h = e.header().clone();
            let link = e.link_name().unwrap().map(|l| l.display().to_string());
            let mut body = String::new();
            e.read_to_string(&mut body).unwrap();
            assert_eq!((h.uid().unwrap(), h.mode().unwrap()), (0, 0o4755));
            got.push((e.path().unwrap().display().to_string(), link, body));
        }
        let s = |v: &str| v.to_string();
        assert_eq!(
            got,
            vec![
                (s("."), None, s("")),
                (s("sysroot/bin"), None, s("")),
                (s("sysroot/bin/su"), None, s("elf")),
                (s("sysroot/bin/su2"), Some(s("sysroot/bin/su")), s("")),
                (s("sysroot/sh"), Some(s("/bin/su")), s("")),
            ]
        );
    }

    #[test]
    fn test_copy_dir_recursive() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let dst_path = dst_dir.path().join("output");

        // Create source structure
        fs::write(src_dir.path().join("file1.txt"), "hello").unwrap();
        fs::create_dir(src_dir.path().join("subdir")).unwrap();
        fs::write(src_dir.path().join("subdir/file2.txt"), "world").unwrap();

        copy_dir_recursive(src_dir.path(), &dst_path).unwrap();

        assert!(dst_path.join("file1.txt").exists());
        assert!(dst_path.join("subdir/file2.txt").exists());
        assert_eq!(
            fs::read_to_string(dst_path.join("file1.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            fs::read_to_string(dst_path.join("subdir/file2.txt")).unwrap(),
            "world"
        );
    }

    #[test]
    fn test_load_nonexistent_file() {
        let cmd = LoadCommand::new(
            "/nonexistent/file.tar.gz".to_string(),
            "avocado.yaml".to_string(),
            false,
            "docker".to_string(),
            false,
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(cmd.execute());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }
}
