//! Collects the SDK packages for a bundle on the packing machine: the files of
//! exactly the packages that are installed in its SDK.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::packages::{PackageFile, SdkPackages};
use super::{hex_sha256, is_sha256, plain_name, sha256_file, tar_dir, BlobRef, LARGE_FILE};
use crate::commands::rubicon::sh_quote;
use crate::utils::config::ComposedConfig;
use crate::utils::container::{RunConfig, SdkContainer};
use crate::utils::feeds::FeedStage;
use crate::utils::output::{print_info, OutputLevel};

/// What [`collect`] needs from the provision that packs.
pub struct CollectRun<'a> {
    pub composed: &'a ComposedConfig,
    pub config_path: &'a str,
    pub target: &'a str,
    pub runtime: &'a str,
    pub src_dir: &'a Path,
    /// Directories under the SDK volume's `includes/` to copy.
    pub trees: Vec<String>,
    pub container_args: Option<&'a Vec<String>>,
    pub dnf_args: Option<&'a Vec<String>>,
    pub sdk_arch: Option<&'a String>,
    pub verbose: bool,
}

/// A stage whose packages are the installed ones, as [`check`] found.
pub struct Collected {
    /// The stage directory on this machine.
    pub stage: PathBuf,
    /// The feed release that the packages came from.
    pub release: Option<String>,
    /// The extension sources in `<stage>/ext`.
    pub trees: Vec<String>,
}

/// The body of [`script`]. `STAGE` and the tree names, as the positional
/// parameters, are set before it.
const COLLECT: &str = r#"
set -e
export LC_ALL=C RPM_ETCCONFIGDIR="$AVOCADO_SDK_PREFIX" RPM_CONFIGDIR="$AVOCADO_SDK_PREFIX/usr/lib/rpm"
fields='%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SHA256HEADER}\n'

# One line for every package file: name and version, then the header digest.
# A file that rpm cannot read has no line, so the lists differ.
list_files() {
    set -- "$STAGE"/rpms/*.rpm
    [ -e "$1" ] || return 0
    rpm -qp --nosignature --qf "$fields" "$@" | sort
}

mkdir -p "$STAGE/rpms"
# Through a file, not a pipe: a failing query must not leave a shorter list.
rpm -qa --qf "$fields" >"$STAGE/installed.all"
# An imported signing key is listed as a package that no feed has.
sed '/^gpg-pubkey-/d' "$STAGE/installed.all" | sort >"$STAGE/installed.tsv"
rm -f "$STAGE/installed.all"
if [ ! -s "$STAGE/installed.tsv" ]; then
    echo "[ERROR] The SDK has no installed package. Run 'avocado install', then pack again." >&2
    exit 1
fi
list_files >"$STAGE/packed.tsv"
if cmp -s "$STAGE/installed.tsv" "$STAGE/packed.tsv"; then
    echo "[INFO] The SDK's packages are here from the last pack."
else
    rm -rf "$STAGE/rpms" "$STAGE/download"
    mkdir -p "$STAGE/rpms" "$STAGE/download"
    root=$(mktemp -d)
    # shellcheck disable=SC2046,SC2086
    $DNF_SDK_HOST $DNF_NO_SCRIPTS $DNF_SDK_HOST_OPTS $DNF_SDK_COMBINED_REPO_CONF \
        --setopt=install_weak_deps=0 --installroot="$root" -y \
        install --downloadonly --destdir="$STAGE/download" $(cut -f1 "$STAGE/installed.tsv") || {
        echo "[ERROR] The project's feeds no longer have every installed SDK package; the lines above name the missing ones. Run 'avocado update' and 'avocado install', build again, then pack again." >&2
        exit 1
    }
    # The public feed names its files by checksum: name each one after its package.
    for f in "$STAGE"/download/*.rpm; do
        name=$(rpm -qp --nosignature --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$f")
        mv "$f" "$STAGE/rpms/$name"
    done
    rm -rf "$STAGE/download"
    list_files >"$STAGE/packed.tsv"
fi
uname -m >"$STAGE/arch"

rm -rf "$STAGE/ext"
mkdir -p "$STAGE/ext"
: >"$STAGE/missing-ext"
for tree in "$@"; do
    if [ -d "$AVOCADO_PREFIX/includes/$tree" ]; then
        cp -R --preserve=mode "$AVOCADO_PREFIX/includes/$tree" "$STAGE/ext/$tree"
    else
        printf '%s\n' "$tree" >>"$STAGE/missing-ext"
    fi
done
"#;

/// The shell that fills `stage`, a directory as the SDK container sees it, and
/// copies the extension sources `trees` from the SDK volume.
pub fn script(stage: &str, trees: &[String]) -> String {
    let trees: String = trees.iter().map(|t| format!(" {}", sh_quote(t))).collect();
    format!("\nSTAGE={}\nset --{trees}{COLLECT}", sh_quote(stage))
}

/// Collect the installed SDK packages and the extension sources in the stage,
/// which stays there so that the next pack of the same SDK downloads nothing.
pub async fn collect(run: CollectRun<'_>) -> Result<Collected> {
    if let Some(tree) = run.trees.iter().find(|t| !plain_name(t)) {
        bail!("extension source {tree:?} is not a plain directory name");
    }
    let config = &run.composed.config;
    let rel = format!(".avocado/bundle-packages/{}-{}", run.runtime, run.target);
    let release = config.get_sdk_repo_release();
    let run_config = RunConfig {
        container_image: config
            .get_sdk_image()
            .context("No SDK container image specified in configuration")?
            .clone(),
        target: run.target.to_string(),
        command: script(&format!("/opt/src/{rel}"), &run.trees),
        verbose: run.verbose,
        source_environment: true,
        interactive: false,
        repo_url: config.get_sdk_repo_url(),
        repo_release: release.clone(),
        feeds: config
            .materialize_feeds(run.target, FeedStage::Sdk, run.config_path)
            .await?,
        container_args: config.merge_sdk_container_args(run.container_args),
        dnf_args: run.dnf_args.cloned(),
        disable_weak_dependencies: config.get_sdk_disable_weak_dependencies(),
        sdk_arch: run.sdk_arch.cloned(),
        ..Default::default()
    };
    print_info(
        "Collecting the SDK packages for the bundle.",
        OutputLevel::Normal,
    );
    let container = SdkContainer::from_config(run.config_path, config)?.verbose(run.verbose);
    if !container.run_in_container(run_config).await? {
        bail!("Failed to collect the SDK packages for the bundle");
    }

    let stage = run.src_dir.join(rel);
    let read = |name: &str| {
        let path = stage.join(name);
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
    };
    check(&read("installed.tsv")?, &read("packed.tsv")?)?;
    if let Some(name) = read("missing-ext")?.lines().next() {
        bail!(
            "the source of extension '{name}' is not in the SDK volume; \
             run 'avocado install' and pack again"
        );
    }
    Ok(Collected {
        stage,
        release,
        trees: run.trees,
    })
}

/// Write the repository index of the collected packages.
pub fn index(stage: &Path) -> Result<()> {
    let rpms = stage.join("rpms");
    for (_, path) in package_files(&rpms)? {
        // The newest time becomes the revision of the index.
        normalize(&path)?;
    }
    remove_dir(&rpms.join("repodata"))?;
    crate::commands::feed::index::run(&rpms)
}

/// Write the indexed packages of `stage` as blobs: each large package alone,
/// all others with the index in one archive. A signed address for every single
/// package would make the hub command too large for Connect.
pub fn split(stage: &Path, release: Option<String>, blobs: &Path) -> Result<SdkPackages> {
    let arch = std::fs::read_to_string(stage.join("arch"))
        .with_context(|| format!("read {}", stage.join("arch").display()))?;
    let rpms = stage.join("rpms");
    let archive = stage.join("archive");
    remove_dir(&archive)?;
    std::fs::create_dir_all(archive.join("repodata"))?;
    // The archive records the mode, and the umask must not decide it.
    #[cfg(unix)]
    std::fs::set_permissions(
        archive.join("repodata"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )?;
    std::fs::create_dir_all(blobs)?;

    let mut list = String::new();
    let mut files = Vec::new();
    for (name, path) in package_files(&rpms)? {
        let sha256 = sha256_file(&path)?;
        list.push_str(&format!("{name} {sha256}\n"));
        let size = path.metadata()?.len();
        if size >= LARGE_FILE {
            link_or_copy(&path, &blobs.join(&sha256))?;
            files.push(PackageFile { name, sha256, size });
        } else {
            let dest = archive.join(&name);
            link_or_copy(&path, &dest)?;
            normalize(&dest)?;
        }
    }
    let repodata = rpms.join("repodata");
    for entry in
        std::fs::read_dir(&repodata).with_context(|| format!("read {}", repodata.display()))?
    {
        let entry = entry?;
        let dest = archive.join("repodata").join(entry.file_name());
        link_or_copy(&entry.path(), &dest)?;
        normalize(&dest)?;
    }
    let bytes = tar_dir(&archive)?;
    let sha256 = hex_sha256(&bytes);
    std::fs::write(blobs.join(&sha256), &bytes)?;
    Ok(SdkPackages {
        id: hex_sha256(list.as_bytes()),
        arch: arch.trim().to_string(),
        release,
        files,
        archive: BlobRef {
            sha256,
            size: bytes.len() as u64,
        },
    })
}

/// The packages in `dir` with their names, sorted by name.
fn package_files(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "rpm") {
            let name = path.file_name().and_then(|n| n.to_str());
            let name = name.with_context(|| format!("{} is not UTF-8", path.display()))?;
            found.insert(name.to_string(), path);
        }
    }
    Ok(found)
}

/// Give a file the time 0 and the mode 0644, so that equal content packs to
/// equal bytes.
fn normalize(path: &Path) -> Result<()> {
    let set = || {
        #[cfg(unix)]
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        // Windows sets a time only through a writable handle.
        std::fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(std::time::UNIX_EPOCH)
    };
    set().with_context(|| format!("set the time and mode of {}", path.display()))
}

fn link_or_copy(from: &Path, to: &Path) -> Result<()> {
    // `to` can be a link to `from` already, and a copy onto itself empties it.
    if !to.exists() && std::fs::hard_link(from, to).is_err() {
        std::fs::copy(from, to).with_context(|| format!("copy {}", from.display()))?;
    }
    Ok(())
}

fn remove_dir(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// Compare the installed packages with the collected files. Each list has a
/// package and its header digest per line.
pub fn check(installed: &str, packed: &str) -> Result<()> {
    let installed = parse_list(installed)?;
    let packed = parse_list(packed)?;
    let changed = names(&installed, |p, digest| {
        packed.get(p).is_some_and(|d| *d != digest)
    });
    if !changed.is_empty() {
        bail!(
            "the feed now has other content under the version of these installed SDK packages: \
             {}; run 'avocado sdk clean' and 'avocado install', then pack again",
            listed(&changed)
        );
    }
    let missing = names(&installed, |p, _| !packed.contains_key(p));
    if !missing.is_empty() {
        bail!(
            "installed SDK packages that were not collected: {}; \
             run 'avocado update' and 'avocado install', build again, then pack again",
            listed(&missing)
        );
    }
    let extra = names(&packed, |p, _| !installed.contains_key(p));
    if !extra.is_empty() {
        bail!(
            "collected packages that are not installed in the SDK: {}; \
             run 'avocado install', then pack again",
            listed(&extra)
        );
    }
    Ok(())
}

fn parse_list(tsv: &str) -> Result<BTreeMap<&str, &str>> {
    tsv.lines()
        .map(|line| match line.split_once('\t') {
            // rpm prints `(none)` for a package without a digest, and two of
            // those would pass for equal content.
            Some((package, digest)) if is_sha256(digest) => Ok((package, digest)),
            _ => bail!("SDK package without a header digest: {line:?}"),
        })
        .collect()
}

fn names<'a>(list: &BTreeMap<&'a str, &'a str>, keep: impl Fn(&str, &str) -> bool) -> Vec<&'a str> {
    list.iter()
        .filter(|(package, digest)| keep(package, digest))
        .map(|(package, _)| *package)
        .collect()
}

/// At most 10 names, and the number of the others.
fn listed(names: &[&str]) -> String {
    let shown = names[..names.len().min(10)].join(", ");
    match names.len().saturating_sub(10) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}
