use std::{
    cmp::min,
    env,
    fs::{remove_file, rename},
    io::{Cursor, ErrorKind, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{anyhow, bail, Context};
use clap::Parser;
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::{Client, ClientBuilder, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::utils::install_method::{detect_install_method, InstallMethod};

const GITHUB_API: &str = "https://api.github.com/repos/avocado-linux/avocado-cli";

/// How long any one network step may go without progress before the upgrade
/// fails. Applies to the lookup, the checksum fetch and every chunk of the
/// archive download.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 4 * 1024;
const MAX_RELEASE_JSON_BYTES: u64 = 4 * 1024 * 1024;

// Test-only overrides: the release API base URL, the path of the executable to
// replace, and the stall timeout in seconds. They are honored ONLY when the
// base URL is a loopback address (127.0.0.1, ::1 or localhost), and then every
// asset URL, including the checksum, must be on that same host and port. A
// non-loopback value is ignored whole, so the override cannot redirect a real
// self-upgrade to another server or make it replace another file.
const ENV_TEST_BASE_URL: &str = "AVOCADO_UPGRADE_TEST_BASE_URL";
const ENV_TEST_INSTALL_PATH: &str = "AVOCADO_UPGRADE_TEST_INSTALL_PATH";
const ENV_TEST_TIMEOUT_SECS: &str = "AVOCADO_UPGRADE_TEST_TIMEOUT_SECS";

#[derive(Deserialize, Debug)]
struct GithubAssetResponse {
    browser_download_url: String,
    name: String,
}

#[derive(Deserialize, Debug)]
struct GithubResponse {
    tag_name: String,
    assets: Vec<GithubAssetResponse>,
}

#[derive(Parser, Debug)]
pub struct UpgradeCommand {
    /// Controls what version to upgrade to.
    ///
    /// If not specified, the latest version will be used.
    #[arg(long)]
    pub version: Option<String>,
}

/// Where the upgrade talks to and what it replaces.
struct Target {
    api_base: String,
    /// Set only under the loopback test override.
    install_path: Option<PathBuf>,
    /// Set only under the loopback test override: assets must come from here.
    pinned_origin: Option<Url>,
    stall_timeout: Duration,
}

fn is_loopback(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
}

/// The release lookup URL: `releases/latest`, or `releases/tags/<version>`.
///
/// The version becomes one path segment under the repository, so it is held to
/// a tag's characters. Anything else (a `..` segment, `/`, `?`, `#`, an
/// escape) would let URL normalization point the lookup at another
/// repository's release.
fn release_url(api_base: &str, version: Option<&str>) -> anyhow::Result<String> {
    match version {
        Some(v) => {
            let tag_chars = v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
            if v.is_empty() || v == "." || v == ".." || !tag_chars {
                bail!("Invalid version '{v}': expected a release tag such as 1.2.3 or v1.2.3");
            }
            Ok(format!("{api_base}/releases/tags/{v}"))
        }
        None => Ok(format!("{api_base}/releases/latest")),
    }
}

impl Target {
    fn resolve() -> Target {
        Self::resolve_with(|key| env::var_os(key))
    }

    /// `resolve` over any variable lookup, so a test can drive it without
    /// touching the process environment.
    fn resolve_with(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Target {
        let real = Target {
            api_base: GITHUB_API.to_string(),
            install_path: None,
            pinned_origin: None,
            stall_timeout: STALL_TIMEOUT,
        };
        let Some(base) = var(ENV_TEST_BASE_URL).and_then(|v| v.into_string().ok()) else {
            return real;
        };
        let Ok(origin) = Url::parse(&base) else {
            return real;
        };
        if !is_loopback(&origin) {
            return real;
        }
        Target {
            api_base: base.trim_end_matches('/').to_string(),
            install_path: var(ENV_TEST_INSTALL_PATH).map(PathBuf::from),
            pinned_origin: Some(origin),
            stall_timeout: var(ENV_TEST_TIMEOUT_SECS)
                .and_then(|s| s.into_string().ok())
                .and_then(|s| s.parse().ok())
                .map(Duration::from_secs)
                .unwrap_or(STALL_TIMEOUT),
        }
    }

    /// Refuse an asset URL that leaves the pinned loopback origin.
    fn check_asset_url(&self, url: &str) -> anyhow::Result<()> {
        let Some(pinned) = &self.pinned_origin else {
            return Ok(());
        };
        let parsed = Url::parse(url).with_context(|| format!("invalid asset URL '{url}'"))?;
        if parsed.scheme() == pinned.scheme()
            && parsed.host_str() == pinned.host_str()
            && parsed.port_or_known_default() == pinned.port_or_known_default()
        {
            Ok(())
        } else {
            bail!("refusing asset URL '{url}': outside the test override host")
        }
    }
}

impl UpgradeCommand {
    pub async fn run(self) -> anyhow::Result<()> {
        let target = Target::resolve();
        let client = ClientBuilder::new()
            .use_rustls_tls()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .context("failed to build the HTTP client")?;

        let resp = Self::get_release_info(&client, &target, self.version.as_deref()).await?;

        let current_version = env!("CARGO_PKG_VERSION");

        // no need to update
        if resp.tag_name == current_version {
            println!("CLI already up to date");
            return Ok(());
        }

        let name = format!("avocado-{}_{}.tar.gz", resp.tag_name, env!("TARGET"));

        let Some(archive_asset) = resp.assets.iter().find(|x| x.name == name) else {
            bail!(
                "version {} does not include a pre-built binary for target {}",
                resp.tag_name,
                env!("TARGET")
            );
        };

        let checksum_name = format!("{name}.sha256");
        let Some(checksum_asset) = resp.assets.iter().find(|x| x.name == checksum_name) else {
            bail!(
                "checksum unavailable: release {} publishes no {checksum_name}, refusing to install an unverified binary",
                resp.tag_name
            );
        };

        target.check_asset_url(&archive_asset.browser_download_url)?;
        target.check_asset_url(&checksum_asset.browser_download_url)?;

        let expected = Self::fetch_checksum(&client, &target, checksum_asset)
            .await
            .context("checksum unavailable, refusing to install an unverified binary")?;

        let archive = Self::download(&client, &target, archive_asset).await?;

        let actual = hex(&Sha256::digest(&archive));
        if actual != expected {
            bail!(
                "checksum mismatch for {name}: expected {expected}, downloaded file is {actual}; the executable was not changed"
            );
        }

        let install_path = match target.install_path {
            Some(p) => p,
            None => env::current_exe().context("Can't retrieve the current cli directory")?,
        };

        Self::apply_update(&archive, &install_path, &resp.tag_name).await
    }

    /// Replace `install_path` with the executable inside `archive`, keeping the
    /// old one until the new one runs `--version`.
    async fn apply_update(archive: &[u8], install_path: &Path, tag: &str) -> anyhow::Result<()> {
        let install_method = detect_install_method(install_path);
        let dir = install_path
            .parent()
            .ok_or_else(|| anyhow!("{} has no parent directory", install_path.display()))?;

        let write_err = |err: std::io::Error| -> anyhow::Error {
            if err.kind() == ErrorKind::PermissionDenied {
                anyhow!(
                    "CLI failed to upgrade: permission denied writing to {}",
                    install_path.display()
                )
            } else {
                anyhow!(
                    "CLI failed to upgrade: error writing to {}: {err}",
                    install_path.display()
                )
            }
        };

        // Stage next to the target so the final rename is atomic.
        let mut staged = tempfile::Builder::new()
            .prefix(".avocado-upgrade-")
            .tempfile_in(dir)
            .map_err(write_err)?;
        Self::extract_executable(archive, staged.as_file_mut())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staged
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(write_err)?;
        }

        let mut backup_name = install_path.as_os_str().to_owned();
        backup_name.push(".bak");
        let backup = PathBuf::from(backup_name);

        rename(install_path, &backup).map_err(write_err)?;
        if let Err(err) = staged.persist(install_path) {
            return Err(match rename(&backup, install_path) {
                Ok(()) => write_err(err.error),
                Err(restore) => write_err(err.error).context(format!(
                    "and the previous executable could not be restored ({restore}); it is at {}",
                    backup.display()
                )),
            });
        }

        if let Err(cause) = Self::check_version(install_path).await {
            return match rename(&backup, install_path) {
                Ok(()) => Err(cause.context(
                    "the new executable failed its --version check; the previous executable was restored",
                )),
                Err(err) => Err(cause.context(format!(
                    "the new executable failed its --version check and the previous executable could not be restored ({err}); it is at {}",
                    backup.display()
                ))),
            };
        }

        if let Err(err) = remove_file(&backup) {
            eprintln!(
                "warning: could not remove the previous executable {}: {err}",
                backup.display()
            );
        }

        println!("CLI upgraded successfully ({tag})");

        if install_method == InstallMethod::Homebrew {
            println!(
                "Note: Homebrew install detected. Run `brew upgrade avocado-cli` to keep Homebrew in sync (next `brew upgrade` will otherwise reset this binary to the formula version)."
            );
        }

        Ok(())
    }

    /// Copy the archive's `avocado` executable into `out`; nothing else in the
    /// archive is written anywhere.
    fn extract_executable(archive: &[u8], out: &mut std::fs::File) -> anyhow::Result<()> {
        let mut tar = Archive::new(GzDecoder::new(Cursor::new(archive)));
        let entries = tar
            .entries()
            .context("Error while reading the downloaded archive")?;
        for entry in entries {
            let entry = entry.context("Error while reading the downloaded archive")?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let is_cli = entry
                .path()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_os_string()))
                .is_some_and(|n| n == "avocado" || n == "avocado.exe");
            if !is_cli {
                continue;
            }
            let mut limited = entry.take(MAX_ARCHIVE_BYTES);
            std::io::copy(&mut limited, out).context("Error while saving the updated file")?;
            return Ok(());
        }
        bail!("the downloaded archive does not contain an avocado executable")
    }

    async fn check_version(exe: &Path) -> anyhow::Result<()> {
        let child = tokio::process::Command::new(exe)
            .arg("--version")
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(VERSION_CHECK_TIMEOUT, child).await {
            Err(_) => bail!(
                "`{} --version` did not finish within {}s",
                exe.display(),
                VERSION_CHECK_TIMEOUT.as_secs()
            ),
            Ok(Err(err)) => bail!("could not run `{} --version`: {err}", exe.display()),
            Ok(Ok(out)) if !out.status.success() => {
                bail!("`{} --version` exited with {}", exe.display(), out.status)
            }
            Ok(Ok(_)) => Ok(()),
        }
    }

    async fn fetch_checksum(
        client: &Client,
        target: &Target,
        asset: &GithubAssetResponse,
    ) -> anyhow::Result<String> {
        let body = fetch_bytes(
            client,
            &asset.browser_download_url,
            target.stall_timeout,
            MAX_CHECKSUM_BYTES,
            None,
        )
        .await?;
        let text = String::from_utf8(body).context("checksum file is not UTF-8")?;
        let token = text
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("checksum file is empty"))?
            .to_ascii_lowercase();
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("checksum file does not start with a SHA-256 hex digest");
        }
        Ok(token)
    }

    async fn download(
        client: &Client,
        target: &Target,
        asset: &GithubAssetResponse,
    ) -> anyhow::Result<Vec<u8>> {
        let pb = ProgressBar::new(0);
        pb.set_style(ProgressStyle::with_template("{msg}\n{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")
            .unwrap()
            .progress_chars("#>-"));
        let result = fetch_bytes(
            client,
            &asset.browser_download_url,
            target.stall_timeout,
            MAX_ARCHIVE_BYTES,
            Some(&pb),
        )
        .await;
        pb.finish_and_clear();
        result
    }

    async fn get_release_info(
        client: &Client,
        target: &Target,
        version: Option<&str>,
    ) -> anyhow::Result<GithubResponse> {
        let url = release_url(&target.api_base, version)?;

        let send = client
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "avocado-linux/avocado-cli")
            .send();
        let resp = tokio::time::timeout(target.stall_timeout, send)
            .await
            .map_err(|_| timed_out("release lookup", &url, target.stall_timeout))?
            .map_err(|err| anyhow!("release lookup failed for '{url}': {err}"))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            if let Some(v) = version {
                bail!("No releases match version '{v}'");
            }
        }
        if !status.is_success() {
            bail!("release lookup failed for '{url}': HTTP status {status}");
        }

        let body = read_body(resp, target.stall_timeout, MAX_RELEASE_JSON_BYTES, None)
            .await
            .with_context(|| format!("release lookup failed for '{url}'"))?;
        serde_json::from_slice(&body)
            .with_context(|| format!("release lookup returned an unreadable response from '{url}'"))
    }
}

fn timed_out(what: &str, url: &str, after: Duration) -> anyhow::Error {
    anyhow!(
        "{what} timed out after {}s with no data from '{url}'",
        after.as_secs()
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// GET `url` and return the body, failing on a non-success status, on a stall
/// of `stall` with no data, or on a body larger than `max`.
async fn fetch_bytes(
    client: &Client,
    url: &str,
    stall: Duration,
    max: u64,
    pb: Option<&ProgressBar>,
) -> anyhow::Result<Vec<u8>> {
    let send = client
        .get(url)
        .header("User-Agent", "avocado-linux/avocado-cli")
        .send();
    let res = tokio::time::timeout(stall, send)
        .await
        .map_err(|_| timed_out("download", url, stall))?
        .map_err(|err| anyhow!("Failed to GET from '{url}': {err}"))?;
    let status = res.status();
    if !status.is_success() {
        bail!("Failed to GET from '{url}': HTTP status {status}");
    }
    read_body(res, stall, max, pb)
        .await
        .with_context(|| format!("while downloading '{url}'"))
}

async fn read_body(
    res: reqwest::Response,
    stall: Duration,
    max: u64,
    pb: Option<&ProgressBar>,
) -> anyhow::Result<Vec<u8>> {
    let total = res.content_length();
    if let Some(total) = total {
        if total > max {
            bail!("response is {total} bytes, over the {max} byte limit");
        }
        if let Some(pb) = pb {
            pb.set_length(total);
        }
    }

    let mut stream = res.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let next = tokio::time::timeout(stall, stream.next())
            .await
            .map_err(|_| anyhow!("download timed out after {}s with no data", stall.as_secs()))?;
        let Some(item) = next else { break };
        let chunk = item.map_err(|err| anyhow!("Error while downloading file: {err}"))?;
        if buf.len() as u64 + chunk.len() as u64 > max {
            bail!("response is over the {max} byte limit");
        }
        buf.extend_from_slice(&chunk);
        if let (Some(pb), Some(total)) = (pb, total) {
            pb.set_position(min(buf.len() as u64, total));
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| OsString::from(v))
        }
    }

    /// A non-loopback base URL must make the whole override inert: the real
    /// release API, the running executable as the install path and the stock
    /// timeout. Driving the binary this way would reach api.github.com.
    #[test]
    fn a_non_loopback_base_url_ignores_the_whole_override() {
        let target = Target::resolve_with(vars(&[
            (ENV_TEST_BASE_URL, "http://192.0.2.1:9"),
            (ENV_TEST_INSTALL_PATH, "/tmp/avocado-under-test"),
            (ENV_TEST_TIMEOUT_SECS, "2"),
        ]));

        assert_eq!(target.api_base, GITHUB_API);
        assert_eq!(target.install_path, None);
        assert!(target.pinned_origin.is_none());
        assert_eq!(target.stall_timeout, STALL_TIMEOUT);
    }

    #[test]
    fn a_loopback_base_url_applies_the_override() {
        let target = Target::resolve_with(vars(&[
            (ENV_TEST_BASE_URL, "http://127.0.0.1:4321/"),
            (ENV_TEST_INSTALL_PATH, "/tmp/avocado-under-test"),
            (ENV_TEST_TIMEOUT_SECS, "2"),
        ]));

        assert_eq!(target.api_base, "http://127.0.0.1:4321");
        assert_eq!(
            target.install_path,
            Some(PathBuf::from("/tmp/avocado-under-test"))
        );
        assert_eq!(
            target.pinned_origin.as_ref().map(Url::as_str),
            Some("http://127.0.0.1:4321/")
        );
        assert_eq!(target.stall_timeout, Duration::from_secs(2));
    }

    #[test]
    fn no_override_variables_resolve_to_the_real_target() {
        let target = Target::resolve_with(vars(&[]));

        assert_eq!(target.api_base, GITHUB_API);
        assert_eq!(target.install_path, None);
        assert!(target.pinned_origin.is_none());
    }

    #[test]
    fn release_url_names_the_latest_release_or_one_tag() {
        assert_eq!(
            release_url("https://api.example/repo", None).unwrap(),
            "https://api.example/repo/releases/latest"
        );
        for tag in ["1.2.3", "v1.2.3", "1.2.3-rc.1+build5", "nightly_2026"] {
            assert_eq!(
                release_url("https://api.example/repo", Some(tag)).unwrap(),
                format!("https://api.example/repo/releases/tags/{tag}")
            );
        }
    }

    #[test]
    fn release_url_refuses_a_version_that_is_not_one_tag_segment() {
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "../../../../other/repo/releases/latest",
            "a/b",
            "a?b",
            "a#b",
            "a b",
            "%2e%2e",
        ] {
            let err = release_url("https://api.example/repo", Some(bad)).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("Invalid version '{bad}': expected a release tag such as 1.2.3 or v1.2.3")
            );
        }
    }
}
