//! SDK packages that travel in a bundle, for a replay that cannot reach the
//! package feed.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::{is_sha256, plain_name, BlobRef};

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
}
