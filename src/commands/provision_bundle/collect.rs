//! Collects the SDK packages for a bundle on the packing machine: the files of
//! exactly the packages that are installed in its SDK.

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde_yaml::{Mapping, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::packages::{PackageFile, SdkPackages};
use super::{
    hex_sha256, is_sha256, plain_name, sha256_file, tar_dir, unpack_ext, BlobRef, ExtSourceArchive,
    LARGE_FILE, WORK_DIR,
};
use crate::commands::rubicon::sh_quote;
use crate::utils::config::{ComposedConfig, Config, ExtensionSource};
use crate::utils::container::{RunConfig, SdkContainer};
use crate::utils::feeds::FeedStage;
use crate::utils::interpolation::{interpolate_config, preprocess_text, AvocadoContext};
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

/// The directories under the SDK volume's `includes/` that hold the extensions
/// in `required`, sorted. That directory also has the package manager's own
/// files, so the names come from the configuration and not from a listing.
pub fn fetched_trees(
    composed: &ComposedConfig,
    config_path: &Path,
    target: &str,
    required: &HashSet<String>,
) -> Result<Vec<String>> {
    let declared: HashMap<String, ExtensionSource> =
        Config::discover_remote_extensions(&config_path.to_string_lossy(), Some(target))?
            .into_iter()
            .collect();
    let ctx = AvocadoContext::from_main_config(&composed.merged_value, Some(target), None);
    // A fetched file's keys are recorded as written, so they can be templates.
    let defined_in = |name: &str| {
        composed.extension_sources.get(name).or_else(|| {
            composed
                .extension_sources
                .iter()
                .find(|(key, _)| {
                    preprocess_text(key, &composed.merged_value, &ctx).is_ok_and(|k| k == name)
                })
                .map(|(_, file)| file)
        })
    };
    let includes = format!("/opt/_avocado/{target}/includes/");
    let mut trees = BTreeSet::new();
    for name in required.iter().collect::<BTreeSet<_>>() {
        let remote = matches!(
            declared.get(name),
            Some(ExtensionSource::Package { .. } | ExtensionSource::Git { .. })
        );
        let file = match defined_in(name) {
            Some(file) if !remote || *file != composed.config_path => file,
            _ => bail!(
                "the source of extension '{name}' was never fetched; \
                 run `avocado install` and pack again"
            ),
        };
        if remote {
            // Another extension's file can define it too and be the recorded
            // one. Its own source would then still point at a feed.
            trees.insert(name.clone());
        }
        if let Some((tree, _)) = file
            .strip_prefix(&includes)
            .and_then(|rest| rest.split_once('/'))
        {
            trees.insert(tree.to_string());
        }
    }
    Ok(trees.into_iter().collect())
}

/// The configuration text of a carried bundle: `yaml`, as `pack_ext_sources`
/// returns it, without any feed and with the extensions in `trees` read from
/// their copies in the bundle.
pub fn bundled_config(yaml: &str, target: &str, trees: &[String]) -> Result<String> {
    let original: Value = serde_yaml::from_str(yaml)?;
    let mut doc = original.clone();
    let mut resolved = original.clone();
    interpolate_config(&mut resolved, Some(target), None)?;
    let ctx = AvocadoContext::from_main_config(&resolved, Some(target), None);

    let mut removed = Vec::new();
    remove_feeds(&mut doc, &mut removed);
    remove_feeds(&mut resolved.clone(), &mut removed);

    let mut undeclared: BTreeSet<&str> = trees.iter().map(String::as_str).collect();
    for (key, ext) in children(&mut doc, "extensions") {
        let name = preprocess_text(key.as_str().unwrap_or_default(), &resolved, &ctx)?;
        if trees.contains(&name) {
            undeclared.remove(name.as_str());
            let include = ext.get("source").and_then(|s| s.get("include")).cloned();
            ext["source"] = copy_source(&name, include);
        } else if let Some(source) = ext.get_mut("source").and_then(Value::as_mapping_mut) {
            source.remove("repo_name");
        }
    }
    for name in undeclared {
        doc["extensions"][name]["source"] = copy_source(name, None);
    }

    // A shared value, such as `{{ config.mirror }}`, stays when the feed that
    // used it is gone.
    if let Some(place) = shared_value(&original, &doc, &removed).or_else(|| copy_of(&doc, &removed))
    {
        bail!(
            "a setting of a package feed is also in the configuration at `{place}:`, and a bundle \
             that carries the SDK must not hold a feed's address or credentials; write the value \
             only in the feed's own settings, or take it from the environment"
        );
    }
    let text = serde_yaml::to_string(&doc)?;
    // The replay does the same, but there nobody can correct the project.
    interpolate_config(&mut doc, Some(target), None).context(
        "a bundle that carries the SDK carries no feed settings, and a value refers to one",
    )?;
    Ok(text)
}

/// Compose the bundle's configuration `yaml` with the extension `sources` it
/// carries, as the replay does. An extension's own file can also refer to a
/// setting that [`bundled_config`] removed, and the hub would see that only
/// after the upload.
pub(super) fn check_composes(
    yaml: &str,
    sources: &[ExtSourceArchive],
    blobs: &Path,
    composed: &ComposedConfig,
    target: &str,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    unpack_ext(sources, dir.path(), blobs)?;

    // The hub has no other source, but this machine can: in its SDK volume,
    // which the composition also reads, or at an absolute path.
    let absent = || path_source(format!("{WORK_DIR}/absent"), None);
    let mut doc: Value = serde_yaml::from_str(yaml)?;
    let mut resolved = doc.clone();
    interpolate_config(&mut resolved, Some(target), None)?;
    let carried = format!("{WORK_DIR}/ext/");
    for (_, ext) in children(&mut doc, "extensions") {
        if let Some(source) = ext.get_mut("source") {
            let path = source.get("path").and_then(Value::as_str);
            if !path.is_some_and(|p| p.starts_with(&carried)) {
                *source = absent();
            }
        }
    }
    for (name, file) in &composed.extension_sources {
        let own = format!("/opt/_avocado/{target}/includes/{name}/");
        let declared = resolved.get("extensions").and_then(|e| e.get(name));
        if file.starts_with(&own) && declared.is_none() {
            doc["extensions"][name.as_str()]["source"] = absent();
        }
    }

    let config = dir.path().join("avocado.yaml");
    std::fs::write(&config, serde_yaml::to_string(&doc)?)?;
    Config::load_composed(&config, Some(target)).context(
        "the hub could not read this bundle's configuration; a bundle that carries the SDK \
         carries no feed settings, so an extension's avocado.yaml must not refer to one",
    )?;
    Ok(())
}

fn copy_source(tree: &str, include: Option<Value>) -> Value {
    path_source(format!("{WORK_DIR}/ext/{tree}"), include)
}

fn path_source(path: String, include: Option<Value>) -> Value {
    let mut source = Mapping::new();
    source.insert("type".into(), "path".into());
    source.insert("path".into(), path.into());
    if let Some(include) = include {
        source.insert("include".into(), include);
    }
    source.into()
}

/// Remove every feed setting, also in the overrides for one target, and add
/// the values that were in them to `removed`.
fn remove_feeds(doc: &mut Value, removed: &mut Vec<Scalar>) {
    const DISTRO: &[&str] = &["repo", "feeds", "org"];
    const SDK: &[&str] = &["repo_url"];
    // Often the organization of the private feed.
    const CONNECT: &[&str] = &["org"];
    let mut remove = |from: &mut Value, keys: &[&str]| {
        for key in keys {
            if let Some(value) = from.as_mapping_mut().and_then(|m| m.remove(*key)) {
                scalars(key, key, &value, removed);
            }
        }
    };
    remove(doc, &["repos"]);
    for (key, block) in children(doc, "distro") {
        if key.as_str().is_some_and(|k| k.starts_with("target-")) {
            remove(block, DISTRO);
        }
    }
    for (_, block) in children(doc, "sdk") {
        remove(block, SDK);
    }
    for (_, block) in children(doc, "connect") {
        remove(block, CONNECT);
    }
    for (key, block) in doc.as_mapping_mut().into_iter().flatten() {
        match key.as_str() {
            Some("distro") => remove(block, DISTRO),
            Some(k) if k == "sdk" || k.starts_with("sdk.") => remove(block, SDK),
            Some("connect") => remove(block, CONNECT),
            _ => {}
        }
    }
}

fn children<'a>(
    doc: &'a mut Value,
    section: &str,
) -> impl Iterator<Item = (&'a Value, &'a mut Value)> {
    doc.get_mut(section)
        .and_then(Value::as_mapping_mut)
        .into_iter()
        .flatten()
}

/// One value or key of a document, as text.
struct Scalar {
    path: String,
    /// The nearest key above a value; `None` for a key.
    field: Option<String>,
    text: String,
}

fn scalars(path: &str, field: &str, value: &Value, out: &mut Vec<Scalar>) {
    let text = match value {
        Value::Mapping(map) => {
            for (key, value) in map {
                let key = match key {
                    Value::String(s) => s.clone(),
                    other => serde_yaml::to_string(other).unwrap_or_default(),
                };
                let key = key.trim_end();
                let child = match path {
                    "" => key.to_string(),
                    _ => format!("{path}.{key}"),
                };
                // The place is the parent: the key can be what must not show.
                out.push(Scalar {
                    path: path.to_string(),
                    field: None,
                    text: key.to_string(),
                });
                scalars(&child, key, value, out);
            }
            return;
        }
        Value::Sequence(list) => {
            for (i, value) in list.iter().enumerate() {
                scalars(&format!("{path}[{i}]"), field, value, out);
            }
            return;
        }
        Value::Tagged(tagged) => return scalars(path, field, &tagged.value, out),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => return,
    };
    out.push(Scalar {
        path: path.to_string(),
        field: Some(field.to_string()),
        text,
    });
}

/// The place of a value in `doc` that a private field in `removed` took its
/// text from, directly or through other values. `original` still has the feeds.
fn shared_value(original: &Value, doc: &Value, removed: &[Scalar]) -> Option<String> {
    const PRIVATE: &[&str] = &[
        "password", "username", "url", "repo_url", "gpgkey", "org", "path", "ca",
    ];
    // Part of most feed addresses, and no secret.
    const PUBLIC: &[&str] = &["distro.release", "distro.version", "distro.channel"];
    let reference = Regex::new(r"\{\{\s*config\.([^}]+)\}\}").unwrap();
    let template = Regex::new(r"\{\{[^}]*\}\}").unwrap();
    let referred = |text: &str| -> Vec<String> {
        reference
            .captures_iter(text)
            .map(|c| c[1].trim().to_string())
            .collect()
    };
    let mut todo: Vec<String> = removed
        .iter()
        .filter(|s| s.field.as_deref().is_some_and(|f| PRIVATE.contains(&f)))
        .flat_map(|s| referred(&s.text))
        .collect();
    let mut seen = HashSet::new();
    while let Some(path) = todo.pop() {
        if PUBLIC.contains(&path.as_str()) || !seen.insert(path.clone()) {
            continue;
        }
        if let Some(kept) = values_at(doc, &path)
            .into_iter()
            .find(|s| !template.replace_all(&s.text, "").trim().is_empty())
        {
            return Some(kept.path);
        }
        for value in values_at(original, &path) {
            todo.extend(referred(&value.text));
        }
    }
    None
}

/// The values that `{{ config.<path> }}` can stand for.
fn values_at(doc: &Value, path: &str) -> Vec<Scalar> {
    let mut out = Vec::new();
    let mut add = |from: &Value, rest: &str, place: &str| {
        if let Some(value) = rest.split('.').try_fold(from, |v, key| v.get(key)) {
            scalars(place, "", value, &mut out);
        }
    };
    add(doc, path, path);
    // The block of the target is laid over `distro` before a value is resolved.
    if let (Some(rest), Some(distro)) = (
        path.strip_prefix("distro."),
        doc.get("distro").and_then(Value::as_mapping),
    ) {
        for (key, block) in distro {
            if let Some(key) = key.as_str().filter(|k| k.starts_with("target-")) {
                add(block, rest, &format!("distro.{key}.{rest}"));
            }
        }
    }
    out.retain(|s| s.field.is_some());
    out
}

/// The place in `doc` that repeats an address or a credential in `removed`.
fn copy_of(doc: &Value, removed: &[Scalar]) -> Option<String> {
    let mut kept = Vec::new();
    scalars("", "", doc, &mut kept);
    let known = |r: &&Scalar| !r.text.is_empty() && !r.text.contains("{{");
    for r in removed.iter().filter(known) {
        let address = r.text.trim_end_matches('/');
        let is_address = address.contains("://");
        let copy = kept.iter().find(|k| {
            let is_value = k.field.is_some();
            (is_address && has_address(&k.text, address))
                || match r.field.as_deref() {
                    Some("password") => is_value && k.text.contains(&r.text),
                    // Often a common word, so only the whole value counts.
                    Some("username") => is_value && k.text == r.text,
                    _ => false,
                }
        });
        if let Some(copy) = copy {
            return Some(copy.path.clone());
        }
    }
    None
}

/// Whether `text` has `address` and not only a longer host, port or name that
/// starts with it.
fn has_address(text: &str, address: &str) -> bool {
    text.match_indices(address).any(|(at, _)| {
        let mut rest = text[at + address.len()..].chars();
        match rest.next() {
            None => true,
            // A dot or a colon also ends a sentence; it extends the address
            // only when more of a host or a port follows.
            Some('.' | ':') => !rest.next().is_some_and(|c| c.is_alphanumeric()),
            Some(c) => !(c.is_alphanumeric() || "-_%~@".contains(c)),
        }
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
pub(super) fn package_files(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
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
