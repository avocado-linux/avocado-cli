//! Save command implementation for archiving avocado build state.

use anyhow::{Context, Result};
use chrono::Utc;
use gzp::deflate::Gzip;
use gzp::par::compress::{ParCompress, ParCompressBuilder};
use gzp::ZWriter;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::utils::config::Config;
use crate::utils::lockfile::LockFile;
use crate::utils::output::{print_info, print_success, OutputLevel};
use crate::utils::target::resolve_target_required;
use crate::utils::volume::VolumeState;

/// Prefix for all paths inside the archive
const ARCHIVE_PREFIX: &str = "avocado-state";

/// Current archive manifest version
const MANIFEST_VERSION: u32 = 1;

/// Metadata stored in the archive describing its contents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveManifest {
    /// Archive format version
    pub version: u32,
    /// ISO 8601 timestamp of archive creation
    pub created_at: String,
    /// CLI version that created the archive
    pub cli_version: String,
    /// Target architecture
    pub target: String,
    /// Container tool used (docker/podman)
    pub container_tool: String,
    /// Relative path within archive to volume contents
    pub volume_contents_path: String,
    /// Whether the archive includes the source directory
    #[serde(default)]
    pub include_src: bool,
}

/// Save the current build state to a compressed archive.
pub struct SaveCommand {
    output: String,
    config_path: String,
    target: Option<String>,
    verbose: bool,
    container_tool: String,
    include_src: bool,
}

impl SaveCommand {
    pub fn new(
        output: String,
        config_path: String,
        target: Option<String>,
        verbose: bool,
        container_tool: String,
        include_src: bool,
    ) -> Self {
        Self {
            output,
            config_path,
            target,
            verbose,
            container_tool,
            include_src,
        }
    }

    pub async fn execute(&self) -> Result<()> {
        let config = Config::load(&self.config_path)
            .with_context(|| format!("Failed to load config from {}", self.config_path))?;
        let target = resolve_target_required(self.target.as_deref(), &config)?;

        let config_dir = Path::new(&self.config_path)
            .parent()
            .unwrap_or(Path::new("."));
        let volume_state = VolumeState::load_from_dir(config_dir)?.ok_or_else(|| {
            anyhow::anyhow!(
                "No .avocado-state found. Run 'avocado install' or 'avocado build' first."
            )
        })?;

        if self.verbose {
            print_info(
                &format!(
                    "Saving volume '{}' for target '{}'",
                    volume_state.volume_name, target
                ),
                OutputLevel::Normal,
            );
        }

        let src_dir = if self.include_src {
            let resolved = config
                .get_resolved_src_dir(&self.config_path)
                .unwrap_or_else(|| {
                    let parent = Path::new(&self.config_path)
                        .parent()
                        .unwrap_or(Path::new("."));
                    if parent.as_os_str().is_empty() {
                        PathBuf::from(".")
                    } else {
                        parent.to_path_buf()
                    }
                });
            if !resolved.is_dir() {
                anyhow::bail!("src_dir '{}' does not exist", resolved.display());
            }
            if self.verbose {
                print_info(
                    &format!("Including src_dir: {}", resolved.display()),
                    OutputLevel::Normal,
                );
            }
            Some(resolved)
        } else {
            None
        };

        let output_path = PathBuf::from(&self.output);
        let config_path = PathBuf::from(&self.config_path);
        let volume_name = volume_state.volume_name.clone();
        let container_tool = self.container_tool.clone();
        let target_clone = target.clone();
        let include_src = self.include_src;

        tokio::task::spawn_blocking(move || {
            build_save_archive(
                &output_path,
                &config_path,
                &volume_name,
                &target_clone,
                &container_tool,
                include_src,
                src_dir.as_deref(),
            )
        })
        .await??;

        let metadata = fs::metadata(&self.output)?;
        let size_mb = metadata.len() as f64 / (1024.0 * 1024.0);
        print_success(
            &format!("Saved to {} ({:.1} MB)", self.output, size_mb),
            OutputLevel::Normal,
        );

        Ok(())
    }
}

/// Add `.avocado/`, without the overlay staging that `load` discards. Its links
/// belong to a target rootfs and may not resolve on the host.
fn append_avocado_dir<W: Write>(
    tar: &mut tar::Builder<W>,
    name: &Path,
    dir: &Path,
    output: &Path,
) -> Result<()> {
    tar.append_dir(name, dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let (path, file_name) = (entry.path(), entry.file_name());
        if file_name == "overlay-staging" || is_output(&path, output) {
            continue;
        }
        if path.is_dir() {
            tar.append_dir_all(name.join(file_name), &path)?;
        } else {
            append_file(tar, &name.join(file_name), &path)?;
        }
    }
    Ok(())
}

/// Add a source directory. Links are followed, because older releases can't load
/// a linked directory and Windows can't load any link. Only a link that can't be
/// followed stays one: it dangles, or leads back to a directory in `parents`.
/// `output` is the archive being written, which would otherwise grow forever.
fn append_src_dir<W: Write>(
    tar: &mut tar::Builder<W>,
    name: &Path,
    dir: &Path,
    parents: &mut Vec<PathBuf>,
    output: &Path,
) -> Result<()> {
    tar.append_dir(name, dir)?;
    // A very long path can be read but not canonicalized.
    parents.push(dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()));
    // Collected first, so no directory handle stays open while descending.
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.push((entry.path(), entry.file_name(), entry.file_type()?));
    }
    for (path, file_name, file_type) in entries {
        if is_output(&path, output) {
            continue;
        }
        let entry_name = name.join(&file_name);
        let stays_link = file_type.is_symlink()
            && match fs::metadata(&path) {
                Ok(_) => path
                    .canonicalize()
                    .is_ok_and(|target| parents.contains(&target)),
                Err(err) => err.kind() != std::io::ErrorKind::PermissionDenied,
            };
        if stays_link {
            tar.follow_symlinks(false);
            let added = tar.append_path_with_name(&path, &entry_name);
            tar.follow_symlinks(true);
            added?;
        } else if !path.is_dir() {
            append_file(tar, &entry_name, &path)?;
        } else if parents.len() == 1 && file_name == ".avocado" {
            append_avocado_dir(tar, &entry_name, &path, output)?;
        } else {
            append_src_dir(tar, &entry_name, &path, parents, output)?;
        }
    }
    parents.pop();
    Ok(())
}

fn is_output(path: &Path, output: &Path) -> bool {
    path.file_name() == output.file_name() && path.canonicalize().is_ok_and(|p| p == output)
}

/// Like `append_path_with_name`, which stores a device or FIFO under its own path.
fn append_file<W: Write>(tar: &mut tar::Builder<W>, name: &Path, path: &Path) -> Result<()> {
    let metadata =
        fs::metadata(path).with_context(|| format!("Failed to archive {}", path.display()))?;
    if metadata.is_file() {
        tar.append_path_with_name(path, name)?;
    } else {
        let mut header = tar::Header::new_gnu();
        header.set_metadata(&metadata);
        header.set_size(0);
        tar.append_data(&mut header, name, std::io::empty())?;
    }
    Ok(())
}

fn build_save_archive(
    output_path: &Path,
    config_path: &Path,
    volume_name: &str,
    target: &str,
    container_tool: &str,
    include_src: bool,
    src_dir: Option<&Path>,
) -> Result<()> {
    let file = File::create(output_path)
        .with_context(|| format!("Failed to create {}", output_path.display()))?;
    let output = output_path
        .canonicalize()
        .unwrap_or_else(|_| output_path.to_path_buf());
    let encoder: ParCompress<'static, Gzip, File> = ParCompressBuilder::new()
        .num_threads(num_cpus::get())
        .map_err(|e| anyhow::anyhow!("Failed to configure parallel compression: {e}"))?
        .from_writer(file);
    let mut tar = tar::Builder::new(encoder);

    // 1. Add manifest.json
    let manifest = ArchiveManifest {
        version: MANIFEST_VERSION,
        created_at: Utc::now().to_rfc3339(),
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        target: target.to_string(),
        container_tool: container_tool.to_string(),
        volume_contents_path: "volume".to_string(),
        include_src,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    tar.append_data(
        &mut header,
        format!("{ARCHIVE_PREFIX}/manifest.json"),
        &manifest_bytes[..],
    )?;

    // 2. Add avocado.yaml
    if config_path.exists() {
        let config_name = config_path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("avocado.yaml"));
        tar.append_path_with_name(
            config_path,
            format!("{ARCHIVE_PREFIX}/config/{}", config_name.to_string_lossy()),
        )?;
    }

    // 3. Add .avocado/ directory if present.
    //
    // First migrate any legacy `.avocado/lock.json` to the top-level
    // `avocado.lock` so the bundle ships exactly one (canonical) lock file —
    // otherwise the `.avocado/` archive below and step 3b would both carry a lock
    // and they could disagree on restore. `load()` + `save_replacing()` writes
    // `avocado.lock` and (via `write_to_disk`) drops the legacy file.
    let config_dir = crate::utils::config::config_file_dir(config_path);
    if LockFile::legacy_path(config_dir).exists() {
        if let Ok(mut lock) = LockFile::load(config_dir) {
            let _ = lock.save_replacing(config_dir);
        }
    }

    let avocado_dir = config_dir.join(".avocado");
    if avocado_dir.is_dir() {
        let name = format!("{ARCHIVE_PREFIX}/config/.avocado");
        append_avocado_dir(&mut tar, Path::new(&name), &avocado_dir, &output)?;
    }

    // 3b. Add the top-level avocado.lock (relocated out of .avocado/) if present.
    let lockfile = LockFile::get_path(config_dir);
    if lockfile.is_file() {
        tar.append_path_with_name(&lockfile, format!("{ARCHIVE_PREFIX}/config/avocado.lock"))?;
    }

    // 4. Add src_dir if requested
    if let Some(src_dir) = src_dir {
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::with_template("{spinner:.green} {msg}")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏-"),
        );
        pb.set_message("Packing src_dir...");
        pb.enable_steady_tick(std::time::Duration::from_millis(100));
        let name = format!("{ARCHIVE_PREFIX}/src");
        append_src_dir(
            &mut tar,
            Path::new(&name),
            src_dir,
            &mut Vec::new(),
            &output,
        )?;
        pb.finish_and_clear();
    }

    // 5. Query volume size for progress bar
    // `du` and the `tar` below share a shape, so they share one container. The
    // SDK image is already local because every build step uses it; `busybox` is
    // only the fallback for a project whose config names no image.
    let volume_spec = format!("{volume_name}:/data:ro");
    let image = Config::load(config_path)
        .ok()
        .and_then(|c| c.get_sdk_image().cloned())
        .filter(|img| !img.contains("{{"))
        .unwrap_or_else(|| "busybox".to_string());
    let volume_size = crate::utils::container::SessionContainers::volume_exec(
        container_tool,
        &volume_spec,
        &image,
        &["du", "-sb", "/data"],
    )
    .ok()
    .and_then(|o| {
        if o.status.success() {
            let out = String::from_utf8_lossy(&o.stdout);
            out.split_whitespace().next()?.parse::<u64>().ok()
        } else {
            None
        }
    });

    // 6. Stream entire volume contents from container
    let pb = if let Some(total) = volume_size {
        let pb = ProgressBar::new(total);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} Packing volume [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
            )
            .unwrap()
            .progress_chars("#>-"),
        );
        pb
    } else {
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::with_template("{spinner:.green} Packing volume ({bytes}, {elapsed})")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏-"),
        );
        pb
    };
    pb.enable_steady_tick(std::time::Duration::from_millis(100));
    let session = crate::utils::container::SessionContainers::volume_container(
        container_tool,
        &volume_spec,
        &image,
    )?;
    let mut child = crate::utils::engine::std_command(container_tool)
        .args(["exec", &session, "tar", "cf", "-", "-C", "/data", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| "Failed to start container for volume export")?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to capture container stdout"))?;
    let stderr_handle = child.stderr.take();

    let mut inner_archive = tar::Archive::new(stdout);
    let mut bytes_written: u64 = 0;
    for entry_result in inner_archive.entries()? {
        let mut entry =
            entry_result.with_context(|| "Failed to read entry from volume tar stream")?;
        let original_path = entry.path()?.to_path_buf();
        let new_path = PathBuf::from(format!("{ARCHIVE_PREFIX}/volume")).join(&original_path);
        let entry_size = entry.header().size().unwrap_or(0);

        let mut new_header = entry.header().clone();
        let entry_type = entry.header().entry_type();

        if entry_type.is_hard_link() {
            // Hardlink targets reference other entries in the archive — re-prefix so
            // they resolve to the new path layout. Use `Entry::link_name()` to read
            // through any GNU/PAX long-name extensions, and `Builder::append_link`
            // to write through them (re-prefixing can push targets past the 100-byte
            // header field).
            let original_link = entry
                .link_name()?
                .ok_or_else(|| anyhow::anyhow!("hardlink entry missing link target"))?;
            let new_link =
                PathBuf::from(format!("{ARCHIVE_PREFIX}/volume")).join(original_link.as_ref());
            tar.append_link(&mut new_header, &new_path, &new_link)?;
        } else if entry_type.is_symlink() {
            // Symlink targets are filesystem paths (not archive paths), so we don't
            // re-prefix them. Still use `append_link` to preserve any long-name
            // encoding through the proper API.
            let original_link = entry
                .link_name()?
                .ok_or_else(|| anyhow::anyhow!("symlink entry missing link target"))?;
            tar.append_link(&mut new_header, &new_path, original_link.as_ref())?;
        } else if entry_type.is_dir() {
            tar.append_data(&mut new_header, &new_path, std::io::empty())?;
        } else {
            tar.append_data(&mut new_header, &new_path, &mut entry)?;
        }

        bytes_written += entry_size;
        pb.set_position(bytes_written);
    }

    let status = child.wait()?;
    pb.finish_and_clear();

    if !status.success() {
        let stderr_text = if let Some(mut stderr) = stderr_handle {
            let mut buf = String::new();
            stderr.read_to_string(&mut buf).ok();
            buf
        } else {
            String::new()
        };
        anyhow::bail!("Volume export failed: {}", stderr_text.trim());
    }

    let mut encoder = tar.into_inner()?;
    encoder
        .finish()
        .map_err(|e| anyhow::anyhow!("Failed to finish compression: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_archive_manifest_serialization() {
        let manifest = ArchiveManifest {
            version: 1,
            created_at: "2026-04-01T12:00:00Z".to_string(),
            cli_version: "0.33.0".to_string(),
            target: "aarch64".to_string(),
            container_tool: "docker".to_string(),
            volume_contents_path: "volume".to_string(),
            include_src: false,
        };

        let json = serde_json::to_string_pretty(&manifest).unwrap();
        let parsed: ArchiveManifest = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.target, "aarch64");
        assert_eq!(parsed.container_tool, "docker");
        assert!(!parsed.include_src);
    }

    #[test]
    fn test_archive_manifest_round_trip() {
        let manifest = ArchiveManifest {
            version: MANIFEST_VERSION,
            created_at: Utc::now().to_rfc3339(),
            cli_version: env!("CARGO_PKG_VERSION").to_string(),
            target: "x86_64".to_string(),
            container_tool: "podman".to_string(),
            volume_contents_path: "volume".to_string(),
            include_src: true,
        };

        let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let parsed: ArchiveManifest = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(parsed.version, manifest.version);
        assert_eq!(parsed.cli_version, manifest.cli_version);
        assert_eq!(parsed.target, manifest.target);
    }
}
