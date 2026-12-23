//! SDK packages that travel in a bundle, for a replay that cannot reach the
//! package feed.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

use super::{is_sha256, plain_name, BlobRef, WORK_DIR};
use crate::utils::output::{print_info, OutputLevel};

/// The repository that a replay makes of the set, by its dnf id.
const REPO: &str = "avocado-bundle";
/// Where it is, under `WORK_DIR`.
const DIR: &str = "packages";
/// The id of the set that the SDK was installed from, under `WORK_DIR`.
const INSTALLED_ID: &str = "sdk-packages.id";
/// Present while the SDK may hold packages of a set that is not recorded.
const UNFINISHED: &str = "sdk-packages.unfinished";

/// The format of a bundle with SDK packages. A CLI that does not know them
/// would ignore the field and ask the feed, so it has to refuse the bundle.
pub const FORMAT_WITH_PACKAGES: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SdkPackages {
    /// Identity of the whole set, the packages in `archive` included.
    pub id: String,
    /// CPU architecture of the SDK, as `std::env::consts::ARCH` spells it.
    pub arch: String,
    /// The feed release that the packing machine used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Only the packages that are blobs of their own.
    pub files: Vec<PackageFile>,
    /// All other packages and the repository index, as a tar.gz.
    pub archive: BlobRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackageFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

impl SdkPackages {
    /// Refuse a set that a machine of `host_arch` cannot use. The id and the
    /// names become paths in a replay, so nothing may use them before this.
    pub fn check(&self, host_arch: &str) -> Result<()> {
        if !is_sha256(&self.id) {
            bail!("bundle SDK package set id {:?} is not a sha256", self.id);
        }
        let mut seen = HashSet::new();
        for f in &self.files {
            if !plain_name(&f.name) || !f.name.ends_with(".rpm") {
                bail!("bundle SDK package name {:?} is not valid", f.name);
            }
            if !is_sha256(&f.sha256) {
                bail!(
                    "bundle SDK package {:?} has a digest that is not a sha256",
                    f.name
                );
            }
            if !seen.insert(&f.name) {
                bail!("bundle SDK package {:?} is listed twice", f.name);
            }
        }
        if !is_sha256(&self.archive.sha256) {
            bail!("bundle SDK package archive has a digest that is not a sha256");
        }
        if self.arch != host_arch {
            // The spelling that `--sdk-arch` documents.
            let option = match host_arch {
                "x86_64" => "x86-64",
                other => other,
            };
            bail!(
                "the bundle carries SDK packages for {}, but this machine is {host_arch}; \
                 pack it with --sdk-arch {option}, or on a machine of that architecture",
                self.arch
            );
        }
        Ok(())
    }

    /// What `sdk install` gets so that dnf reads this set and nothing else.
    pub fn install_args(&self) -> Vec<String> {
        vec![
            "--host-packages-only".to_string(),
            format!(
                "--dnf-arg=--repofrompath={REPO},file:///opt/src/{WORK_DIR}/{DIR}/{}",
                self.id
            ),
            // For this repository alone: every blob was checked by its digest,
            // and packing compared each file with an installed package.
            format!("--dnf-arg=--setopt={REPO}.gpgcheck=0"),
            "--dnf-arg=--disablerepo=*".to_string(),
            format!("--dnf-arg=--enablerepo={REPO}"),
        ]
    }
}

/// What a replay finds in its directory before it installs the SDK.
pub struct InstalledSet {
    /// The set that the SDK holds, when the last replay installed one.
    pub id: Option<String>,
    /// The SDK may hold packages of a set, whole or in part.
    pub any: bool,
}

/// Take the record of the set that the SDK in this directory was installed
/// from. Until [`finish_install`], the directory only says that packages of a
/// set may be here, so a replay that fails leaves no id to trust, and the next
/// one of either kind starts from an empty SDK.
pub fn begin_install(work: &Path, carried: bool) -> Result<InstalledSet> {
    let (file, unfinished) = (work.join(INSTALLED_ID), work.join(UNFINISHED));
    // One that cannot be read says nothing about the set, only that one is here.
    let id = std::fs::read_to_string(&file).ok();
    let any = file.exists() || unfinished.exists();
    if any || carried {
        std::fs::write(&unfinished, "")
            .with_context(|| format!("write {}", unfinished.display()))?;
    }
    removed(std::fs::remove_file(&file), &file)?;
    Ok(InstalledSet { id, any })
}

/// Record what the SDK in this directory holds now: exactly the set `id`, or
/// no carried package at all.
pub fn finish_install(work: &Path, id: Option<&str>) -> Result<()> {
    if let Some(id) = id {
        let file = work.join(INSTALLED_ID);
        std::fs::write(&file, id).with_context(|| format!("write {}", file.display()))?;
    }
    let unfinished = work.join(UNFINISHED);
    removed(std::fs::remove_file(&unfinished), &unfinished)
}

/// Remove the package repository that an earlier carried replay left.
pub fn remove_unpacked(work: &Path) -> Result<()> {
    let packages = work.join(DIR);
    removed(std::fs::remove_dir_all(&packages), &packages)
}

fn removed(result: std::io::Result<()>, path: &Path) -> Result<()> {
    match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Lay the set out as a package repository at `<work>/packages/<id>`, from the
/// blobs in `cache`. Only for a set that passed [`SdkPackages::check`].
pub fn unpack(set: &SdkPackages, work: &Path, cache: &Path) -> Result<()> {
    // A leftover file could mix with this set, so a failed removal stops here.
    remove_unpacked(work)?;
    let dir = work.join(DIR).join(&set.id);
    std::fs::create_dir_all(&dir)?;
    let f = std::fs::File::open(cache.join(&set.archive.sha256))?;
    tar::Archive::new(flate2::read::GzDecoder::new(f))
        .unpack(&dir)
        .context("unpack the SDK package archive")?;
    for f in &set.files {
        let dest = dir.join(&f.name);
        // Not `exists`: it follows a symlink, and a copy would write through it.
        if dest.symlink_metadata().is_ok() {
            bail!(
                "bundle SDK package {:?} is also in the package archive",
                f.name
            );
        }
        let blob = cache.join(&f.sha256);
        if std::fs::hard_link(&blob, &dest).is_err() {
            std::fs::copy(&blob, &dest).with_context(|| format!("copy {}", f.name))?;
        }
    }
    let count = std::fs::read_dir(&dir)?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "rpm"))
        .count();
    print_info(
        &format!("Installing the SDK from the bundle: {count} packages"),
        OutputLevel::Normal,
    );
    Ok(())
}
