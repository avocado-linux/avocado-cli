//! Reproducible channel snapshots — auto-pinning the lock file to an immutable
//! point-in-time view of a feed channel.
//!
//! Background: every dnf baseurl is composed as `${repo_url}/$releasever/...`
//! where `$releasever` is `{release}/{channel}` (e.g. `2026/edge`). The serving
//! side publishes an immutable copy of each channel's metadata under
//! `{release}/{channel}/snapshots/<id>/...` (sharing the content-addressed
//! `_pkgs` pool) plus a small mutable pointer
//! `{release}/{channel}/target/<machine>/snapshots-latest.json` naming the
//! newest snapshot.
//!
//! Snapshot pinning therefore reduces to injecting one path segment into
//! `releasever`: `2026/edge` -> `2026/edge/snapshots/<id>`. We resolve the pin
//! once per command and expose it via the `AVOCADO_RELEASEVER` env var, which
//! [`Config::get_releasever`] already honors ahead of the derived
//! `{release}/{channel}` — so every downstream sysroot fetch freezes together
//! with no per-call-site plumbing (mirrors [`Config::promote_repo_tls_env`]).
//!
//! Behavior (confirmed in the feature plan):
//! - **Auto-pin on first fetch**: with no pin recorded, resolve the channel's
//!   current `latest` snapshot, record it in the lock file, and fetch against
//!   it. A later `avocado clean` + rebuild reproduces it exactly.
//! - **Reuse on later fetches**: a recorded pin is reused verbatim.
//! - **Feed without snapshots**: if the pointer 404s, fall back to tracking the
//!   live head (pre-snapshot behavior) and record nothing.
//! - **Manual releasever override**: if the user pins `releasever` explicitly
//!   (config or env), we never auto-pin — they own resolution.
//! - **Changed release/channel**: a stale pin (config moved to a different
//!   feed) is ignored with a warning telling the user to run `avocado update`.

use anyhow::{Context, Result};
use std::env;
use std::path::Path;

use crate::utils::config::Config;
use crate::utils::feeds::{
    mint_feed_token, url_has_userinfo, FeedToken, OrgFeedRef, ResolvedFeedSet,
};
use crate::utils::lockfile::{LockFile, RepoSnapshot};
use crate::utils::output::{print_info, print_info_stderr, OutputLevel};

/// The mutable pointer published per (channel, target) naming the newest
/// immutable snapshot. Served at
/// `{release}/{channel}/target/<machine>/snapshots-latest.json`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SnapshotPointer {
    /// Snapshot id — the immutable `snapshots/<id>` path segment.
    pub id: String,
    /// Snapshot mint time (provenance only).
    #[serde(default)]
    pub created: Option<String>,
}

/// Whether a recorded pin still applies to the configured feed.
#[derive(Debug, PartialEq, Eq)]
pub enum PinStatus {
    /// No pin recorded for this target.
    None,
    /// Pin matches the configured release+channel+repo URL — reuse it.
    Matches,
    /// Pin is for a different release/channel/repo URL than the config now names.
    Mismatch,
}

/// Whether `pin` was recorded for exactly this release, channel and org: the
/// three that name a feed's channel. [`pin_status`] adds the repo URL on top.
pub fn pin_is_for(pin: &RepoSnapshot, release: &str, channel: &str, org: Option<&str>) -> bool {
    pin.release == release && pin.channel == channel && pin.org.as_deref() == org
}

/// Whether `id` can be one path segment of a snapshot URL. It is interpolated
/// into a URL and into a generated `.repo`, where a slash reshapes the path and
/// a newline injects an option, so a pointer or a lock file does not get to
/// name anything else. Same character rule as a feed name.
pub(crate) fn is_safe_snapshot_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Classify a recorded pin against the configured feed. Pure — unit-tested.
/// A pin recorded without a URL (older lock files) matches any URL.
pub fn pin_status(
    pin: Option<&RepoSnapshot>,
    release: &str,
    channel: &str,
    org: Option<&str>,
    repo_url: &str,
) -> PinStatus {
    let url_matches = |p: &RepoSnapshot| match &p.repo_url {
        None => true,
        Some(recorded) => recorded.trim_end_matches('/') == repo_url.trim_end_matches('/'),
    };
    match pin {
        None => PinStatus::None,
        Some(p) if pin_is_for(p, release, channel, org) && url_matches(p) => PinStatus::Matches,
        Some(_) => PinStatus::Mismatch,
    }
}

/// The releasever path segment for a pinned snapshot. Pure — unit-tested.
pub fn effective_releasever(release: &str, channel: &str, snapshot: &str) -> String {
    format!("{release}/{channel}/snapshots/{snapshot}")
}

/// Machine short name as it appears in feed paths (`target/<machine>/...`).
/// Mirrors `avocado-arch-utils.bbclass`: strip a leading `avocado-`.
fn machine_short(target: &str) -> &str {
    target.strip_prefix("avocado-").unwrap_or(target)
}

/// URL of the per-(channel, target) latest-snapshot pointer.
pub fn pointer_url(repo_url: &str, release: &str, channel: &str, target: &str) -> String {
    let base = repo_url.trim_end_matches('/');
    let machine = machine_short(target);
    format!("{base}/{release}/{channel}/target/{machine}/snapshots-latest.json")
}

/// URL of a snapshot's target repomd — used to pre-flight a recorded pin so a
/// GC'd snapshot produces an actionable error rather than a raw dnf failure.
pub fn repomd_url(
    repo_url: &str,
    release: &str,
    channel: &str,
    target: &str,
    snapshot: &str,
) -> String {
    let base = repo_url.trim_end_matches('/');
    let machine = machine_short(target);
    format!("{base}/{release}/{channel}/snapshots/{snapshot}/target/{machine}/repodata/repomd.xml")
}

/// True when the user has taken explicit control of `releasever` (config or
/// env), in which case we must not auto-pin. This also covers the
/// already-applied case: a parent command that set `AVOCADO_RELEASEVER` to a
/// snapshot path makes children no-op.
fn releasever_is_overridden(config: &Config) -> bool {
    if env::var_os("AVOCADO_RELEASEVER").is_some()
        || env::var_os("AVOCADO_SDK_REPO_RELEASE").is_some()
    {
        return true;
    }
    let distro_override = config
        .distro
        .as_ref()
        .and_then(|d| d.repo_inline())
        .and_then(|r| r.releasever.as_ref())
        .or_else(|| config.distro_feed_def().and_then(|d| d.releasever.as_ref()))
        .is_some();
    let sdk_override = config
        .sdk
        .as_ref()
        .and_then(|s| s.repo_release.as_ref())
        .is_some();
    distro_override || sdk_override
}

/// Build an HTTP client honoring the repo's CA bundle / insecure setting,
/// matching the TLS posture dnf uses for the same endpoint.
pub(crate) fn build_client(config: &Config) -> Result<reqwest::Client> {
    build_client_with(config, reqwest::header::HeaderMap::new())
}

fn build_client_with(
    config: &Config,
    headers: reqwest::header::HeaderMap,
) -> Result<reqwest::Client> {
    // Snapshot resolution reaches the feed on its own, not through
    // `ResolvedFeedSet`, so the credentials-in-the-URL rule has to be enforced
    // here too or it is enforced only on the path that happens to run first.
    // This one persists: the resolved URL is recorded in the lock as
    // `repo-snapshot.repo_url`, and it reaches error contexts, so a userinfo
    // URL would put a password in a file people commit and in the output.
    if crate::utils::feeds::url_has_userinfo(&config.effective_repo_url()) {
        anyhow::bail!(
            "the distro feed URL carries credentials in the URL — put them in \
             `username`/`password` on a named feed instead. A URL is recorded in \
             the lock's snapshot pin, the canonical document and dnf's logs."
        );
    }
    let mut builder = reqwest::ClientBuilder::new()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(crate::utils::feeds::user_agent());
    if config.get_repo_insecure() {
        builder = builder.danger_accept_invalid_certs(true);
    }
    if let Some(ca_path) = config.get_repo_ca() {
        let pem = std::fs::read(&ca_path)
            .with_context(|| format!("Failed to read repo CA bundle: {ca_path}"))?;
        // A bundle may carry multiple certs; add each.
        for cert in reqwest::Certificate::from_pem_bundle(&pem)
            .with_context(|| format!("Failed to parse repo CA bundle: {ca_path}"))?
        {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().context("Failed to build HTTP client")
}

/// [`build_client`] that also authenticates as dnf will: under `distro.org`
/// the feed answers only requests carrying the org's feed token, which is
/// minted here (once per process, shared with every repo dnf reads).
pub(crate) async fn feed_client(config: &Config) -> Result<reqwest::Client> {
    let Some((user, token)) = crate::utils::feeds::distro_credential(config).await? else {
        return build_client(config);
    };
    build_client_with(config, basic_auth_headers(&user, &token)?)
}

/// The `Authorization: Basic` header of a feed credential.
fn basic_auth_headers(user: &str, token: &str) -> Result<reqwest::header::HeaderMap> {
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"));
    let mut value = reqwest::header::HeaderValue::from_str(&format!("Basic {basic}"))
        .context("building the feed authorization header")?;
    // Keeps the value out of reqwest's Debug output.
    value.set_sensitive(true);
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(reqwest::header::AUTHORIZATION, value);
    Ok(headers)
}

/// Outcome of resolving the channel's latest snapshot.
enum LatestResult {
    /// Pointer present — the named snapshot id (+ provenance).
    Found(SnapshotPointer),
    /// Pointer 404 — the feed does not serve snapshots.
    Unsupported,
}

/// GET the latest-snapshot pointer. 404 -> `Unsupported` (degrade to head);
/// transport/other errors propagate (don't silently lose reproducibility).
async fn fetch_latest(
    client: &reqwest::Client,
    repo_url: &str,
    release: &str,
    channel: &str,
    target: &str,
) -> Result<LatestResult> {
    fetch_latest_at(client, &pointer_url(repo_url, release, channel, target)).await
}

/// [`fetch_latest`] for a pointer whose URL the caller already built.
async fn fetch_latest_at(client: &reqwest::Client, url: &str) -> Result<LatestResult> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to fetch snapshot pointer: {url}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(LatestResult::Unsupported);
    }
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        anyhow::bail!(
            "{}",
            crate::utils::feed_limit::rate_limit_message(
                crate::utils::feed_limit::retry_after_secs(resp.headers()),
                crate::utils::feeds::is_identified(),
            )
        );
    }
    // A client that does not follow redirects (the org feed pointer client does
    // not, to keep its token with the host the mint named) sees one. Say so,
    // rather than fail to parse the empty body of a 3xx.
    if resp.status().is_redirection() {
        anyhow::bail!(
            "the feed answered {} (a redirect) for the snapshot pointer {url}",
            resp.status()
        );
    }
    let resp = resp
        .error_for_status()
        .with_context(|| format!("Snapshot pointer request failed: {url}"))?;
    let pointer: SnapshotPointer = resp
        .json()
        .await
        .with_context(|| format!("Failed to parse snapshot pointer: {url}"))?;
    Ok(LatestResult::Found(pointer))
}

/// Build a [`RepoSnapshot`] pin from a resolved pointer.
fn build_pin(
    release: &str,
    channel: &str,
    org: Option<&str>,
    repo_url: &str,
    pointer: &SnapshotPointer,
) -> RepoSnapshot {
    RepoSnapshot {
        release: release.to_string(),
        channel: channel.to_string(),
        snapshot: pointer.id.clone(),
        repo_url: Some(repo_url.to_string()),
        created: pointer.created.clone(),
        org: org.map(str::to_string),
    }
}

/// Resolve the channel's current latest snapshot into a pin, without touching
/// the lock file or the process env. Used by `avocado update` to advance the
/// pin. Returns `None` when releasever is manually overridden or the feed does
/// not serve snapshots (pointer 404s).
pub async fn resolve_latest(config: &Config, target: &str) -> Result<Option<RepoSnapshot>> {
    if releasever_is_overridden(config) {
        return Ok(None);
    }
    let (Some(release), Some(channel)) = (config.get_distro_release(), config.get_distro_channel())
    else {
        return Ok(None);
    };
    let org = config.get_distro_org();
    let feed_channel = config.get_distro_feed_channel().unwrap_or(channel.clone());
    if crate::utils::offline::is_offline() {
        anyhow::bail!(
            "--offline: `avocado update` looks up the channel's latest snapshot over the network; run it without --offline"
        );
    }
    let repo_url = config.effective_repo_url();
    let client = feed_client(config).await?;
    match fetch_latest(&client, &repo_url, &release, &feed_channel, target).await? {
        LatestResult::Unsupported => Ok(None),
        LatestResult::Found(pointer) => Ok(Some(build_pin(
            &release,
            &channel,
            org.as_deref(),
            &repo_url,
            &pointer,
        ))),
    }
}

/// Pre-flight a recorded pin: confirm the snapshot's repomd is still served.
/// A definitive 404 means the snapshot aged out of retention -> actionable
/// error. Transport errors (offline) are tolerated so a cached/offline rebuild
/// against a still-valid pin isn't blocked.
async fn verify_pin_available(
    client: &reqwest::Client,
    repo_url: &str,
    snap: &RepoSnapshot,
    target: &str,
) -> Result<()> {
    let url = repomd_url(
        repo_url,
        &snap.release,
        &snap.feed_channel(),
        target,
        &snap.snapshot,
    );
    match client.head(&url).send().await {
        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => anyhow::bail!(
            "Snapshot '{}' for {}/{} is no longer available (retention horizon). \
             Run 'avocado update' to re-pin to the latest snapshot.",
            snap.snapshot,
            snap.release,
            snap.channel
        ),
        // Reachable (2xx/redirect) or non-404 status: proceed.
        Ok(_) => Ok(()),
        // Transport error (offline, DNS, timeout): don't block a pinned rebuild.
        Err(_) => Ok(()),
    }
}

/// Warning for a pin that no longer applies. When release and channel are
/// unchanged the URL is the only difference, so say that rather than claiming
/// the config names a different release/channel.
fn mismatch_warning(snap: &RepoSnapshot, release: &str, channel: &str, repo_url: &str) -> String {
    let tail = "Tracking the live channel head; run 'avocado update' to re-pin.";
    if snap.release == release && snap.channel == channel {
        format!(
            "[WARNING] Lock file is pinned to snapshot '{}' for {}/{} on a different feed URL than \
             the config now names ({}). {tail}",
            snap.snapshot, release, channel, repo_url
        )
    } else {
        format!(
            "[WARNING] Lock file is pinned to snapshot for {}/{} but config now names {}/{}. {tail}",
            snap.release, snap.channel, release, channel
        )
    }
}

/// One line naming the pinned and latest snapshots when they differ. Tolerant:
/// any fetch or parse failure, a feed without snapshots, or an up-to-date pin
/// yields `None`, so an advisory never fails or slows a pinned rebuild.
async fn newer_snapshot_notice(
    client: &reqwest::Client,
    repo_url: &str,
    release: &str,
    channel: &str,
    target: &str,
    pinned: &RepoSnapshot,
) -> Option<String> {
    newer_snapshot_notice_within(
        client,
        repo_url,
        release,
        channel,
        target,
        pinned,
        NEWER_SNAPSHOT_NOTICE_LIMIT,
    )
    .await
}

/// The notice is advisory, so a slow feed must not hold up a pinned rebuild.
const NEWER_SNAPSHOT_NOTICE_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);

async fn newer_snapshot_notice_within(
    client: &reqwest::Client,
    repo_url: &str,
    release: &str,
    channel: &str,
    target: &str,
    pinned: &RepoSnapshot,
    limit: std::time::Duration,
) -> Option<String> {
    let latest = tokio::time::timeout(
        limit,
        fetch_latest(client, repo_url, release, channel, target),
    )
    .await
    .ok()?;
    match latest {
        Ok(LatestResult::Found(latest)) if latest.id != pinned.snapshot => Some(format!(
            "Pinned to snapshot '{}'; latest for {release}/{channel} is '{}'. \
             Run 'avocado update' to move the pin.",
            pinned.snapshot, latest.id
        )),
        _ => None,
    }
}

/// Set once the offline pin line has been printed.
static OFFLINE_PIN_PRINTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Print which pin an offline run uses, once per process. The line says no
/// newer-snapshot check was made so a stale pin is never silent.
fn announce_offline_pin(
    printed: &std::sync::atomic::AtomicBool,
    release: &str,
    channel: &str,
    snapshot: &str,
) {
    if printed.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    print_info_stderr(&format!(
        "Offline: using locked pin {release}/{channel} snapshot '{snapshot}'; \
         no newer-snapshot check was made."
    ));
}

/// What avocado itself last exported to `AVOCADO_RELEASEVER` in this process.
/// Exporter and consumer share a process, so a value differing from this one
/// was set by the user.
static EXPORTED_RELEASEVER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Set once the offline "no pin, custom feed" line has been printed.
static OFFLINE_UNPINNED_PRINTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Set once the "pin ignored" line has been printed.
static PIN_IGNORED_PRINTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn set_exported_record(value: Option<String>) {
    *EXPORTED_RELEASEVER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = value;
}

/// The notice for a user-set `AVOCADO_RELEASEVER` that shadows a locked pin.
/// `None` when the variable is unset, equals avocado's own export, or no
/// locked pin applies to this config.
fn pin_ignored_notice(config: &Config, src_dir: &Path, target: &str) -> Option<String> {
    let value = env::var("AVOCADO_RELEASEVER").ok()?;
    let own = EXPORTED_RELEASEVER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if own.as_deref() == Some(value.as_str()) {
        return None;
    }
    let release = config.get_distro_release()?;
    let channel = config.get_distro_channel()?;
    let org = config.get_distro_org();
    let repo_url = config.effective_repo_url();
    let lock = LockFile::load(src_dir).ok()?;
    let snap = lock.get_repo_snapshot(target);
    if !matches!(
        pin_status(snap, &release, &channel, org.as_deref(), &repo_url),
        PinStatus::Matches
    ) {
        return None;
    }
    let snap = snap?;
    let pin = effective_releasever(&snap.release, &snap.feed_channel(), &snap.snapshot);
    if value == pin {
        return None;
    }
    Some(format!(
        "pin ignored: AVOCADO_RELEASEVER is set to {value}; the locked pin {pin} is not used"
    ))
}

/// Print the [`pin_ignored_notice`] once per process. Returns true when it
/// printed. Reads the lock file and the environment only and opens no
/// connection, so a command that never resolves a pin, such as `ext fetch`,
/// can announce an override without adding a snapshot request.
pub fn announce_pin_ignored(config: &Config, src_dir: &Path, target: &str) -> bool {
    if !releasever_is_overridden(config) {
        return false;
    }
    let Some(msg) = pin_ignored_notice(config, src_dir, target) else {
        return false;
    };
    if PIN_IGNORED_PRINTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    print_info_stderr(&msg);
    true
}

/// Resolve the snapshot pin for `target` and, when one applies, expose it via
/// `AVOCADO_RELEASEVER` so every downstream `get_releasever()` fetches against
/// the frozen snapshot subtree. Auto-pins (and persists) on first fetch.
///
/// Call once at the entry of feed-touching commands; idempotent across the
/// in-process install task graph (children see the parent's env and no-op).
pub async fn resolve_and_apply(config: &Config, src_dir: &Path, target: &str) -> Result<()> {
    if releasever_is_overridden(config) {
        announce_pin_ignored(config, src_dir, target);
        return Ok(());
    }
    let (Some(release), Some(channel)) = (config.get_distro_release(), config.get_distro_channel())
    else {
        // No release/channel to derive a feed from — nothing to pin.
        return Ok(());
    };
    config.validate_distro_org()?;
    let org = config.get_distro_org();
    let feed_channel = config.get_distro_feed_channel().unwrap_or(channel.clone());
    let repo_url = config.effective_repo_url();

    let mut lock = LockFile::load(src_dir)
        .with_context(|| format!("Failed to load lock file from {}", src_dir.display()))?;

    let effective = match pin_status(
        lock.get_repo_snapshot(target),
        &release,
        &channel,
        org.as_deref(),
        &repo_url,
    ) {
        PinStatus::Matches => {
            let snap = lock.get_repo_snapshot(target).expect("matched");
            if crate::utils::offline::is_offline() {
                announce_offline_pin(
                    &OFFLINE_PIN_PRINTED,
                    &snap.release,
                    &snap.channel,
                    &snap.snapshot,
                );
            } else {
                let client = feed_client(config).await?;
                verify_pin_available(&client, &repo_url, snap, target).await?;
                if let Some(notice) =
                    newer_snapshot_notice(&client, &repo_url, &release, &feed_channel, target, snap)
                        .await
                {
                    print_info(&notice, OutputLevel::Normal);
                }
            }
            effective_releasever(&snap.release, &snap.feed_channel(), &snap.snapshot)
        }
        PinStatus::Mismatch => {
            let snap = lock.get_repo_snapshot(target).expect("mismatch");
            print_info(
                &mismatch_warning(snap, &release, &channel, &repo_url),
                OutputLevel::Normal,
            );
            return Ok(());
        }
        PinStatus::None => {
            if crate::utils::offline::is_offline() {
                // Only the default avocado feed is known to publish snapshots;
                // a custom feed that serves none can never have a pin, so
                // erroring would make offline unusable for it.
                if repo_url.trim_end_matches('/') != Config::DEFAULT_REPO_URL {
                    if !OFFLINE_UNPINNED_PRINTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        print_info_stderr(&format!(
                            "Offline: no locked pin for {release}/{channel} on {repo_url}; \
                             using the configured release unpinned"
                        ));
                    }
                    return Ok(());
                }
                anyhow::bail!(
                    "--offline needs a locked snapshot pin for {release}/{channel} on '{target}', \
                     and none is recorded. Run `avocado update` online to create one."
                );
            }
            let client = feed_client(config).await?;
            match fetch_latest(&client, &repo_url, &release, &feed_channel, target).await? {
                LatestResult::Unsupported => return Ok(()),
                LatestResult::Found(pointer) => {
                    let snap = build_pin(&release, &channel, org.as_deref(), &repo_url, &pointer);
                    let eff =
                        effective_releasever(&snap.release, &snap.feed_channel(), &snap.snapshot);
                    lock.set_repo_snapshot(target, snap);
                    lock.save(src_dir)
                        .with_context(|| "Failed to record snapshot pin in lock file")?;
                    print_info(
                        &format!("Pinned {release}/{channel} to snapshot '{}'.", pointer.id),
                        OutputLevel::Normal,
                    );
                    eff
                }
            }
        }
    };

    set_exported_record(Some(effective.clone()));
    env::set_var("AVOCADO_RELEASEVER", effective);
    Ok(())
}

/// The releasever [`resolve_and_apply`] would export for `target`, read from
/// the recorded pin — no network, no lock write. For callers that must
/// reproduce an install's inputs without performing one.
///
/// `None` in exactly the branches where [`resolve_and_apply`] leaves
/// `AVOCADO_RELEASEVER` alone, so the caller falls back to the plain
/// configured value as the install did.
pub fn pinned_releasever(config: &Config, lock: &LockFile, target: &str) -> Option<String> {
    if releasever_is_overridden(config) {
        return None;
    }
    let (release, channel) = (config.get_distro_release()?, config.get_distro_channel()?);
    let snap = lock.get_repo_snapshot(target)?;
    match pin_status(
        Some(snap),
        &release,
        &channel,
        config.get_distro_org().as_deref(),
        &config.effective_repo_url(),
    ) {
        PinStatus::Matches => Some(effective_releasever(
            &snap.release,
            &snap.feed_channel(),
            &snap.snapshot,
        )),
        PinStatus::None | PinStatus::Mismatch => None,
    }
}

/// Convenience entry for commands that hold a `config_path` string: resolves
/// `src_dir` the same way the install/clean commands do, then delegates to
/// [`resolve_and_apply`]. One line per command call site.
pub async fn resolve_and_apply_for(config: &Config, config_path: &str, target: &str) -> Result<()> {
    let src_dir = config.get_resolved_src_dir(config_path).unwrap_or_else(|| {
        Path::new(config_path)
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf()
    });
    resolve_and_apply(config, &src_dir, target).await
}

/// The line printed for each new org feed pin.
fn pinned_notice(name: &str, release: &str, org: &str, branch: &str, id: &str) -> String {
    format!("Pinned repos.{name} ({release}/orgs/{org}/{branch}) to snapshot '{id}'.")
}

/// The line printed when an org feed is pinned again after its release or
/// channel changed in avocado.yaml. It ends by saying the locked package
/// versions did not move: the next install asks for those versions from the
/// new snapshot. `avocado update` is how they get re-resolved, by dropping
/// every package, kernel and feed pin of the target (and moving the distro
/// snapshot); the install after it resolves and locks them again.
fn re_pinned_notice(
    name: &str,
    old: &RepoSnapshot,
    release: &str,
    branch: &str,
    id: &str,
) -> String {
    format!(
        "Re-pinned repos.{name}: {}/{} changed to {release}/{branch}, snapshot {} -> {id}. \
         Package versions stay locked; `avocado update` drops every pin and the next install \
         re-resolves them.",
        old.release, old.channel, old.snapshot
    )
}

/// The error for an org channel that serves no pointer. `status` is what a
/// non-404 refusal answered; a 403 is what a private CDN says for a missing
/// object, so it reads as no pointer, not as a bad token.
fn no_pointer_message(
    feed: &OrgFeedRef<'_>,
    url: &str,
    status: Option<reqwest::StatusCode>,
) -> String {
    let (name, org, branch) = (feed.name, feed.org, feed.branch);
    let status = status
        .map(|s| format!(" (HTTP {})", s.as_u16()))
        .unwrap_or_default();
    format!(
        "repos.{name}: the org feed orgs/{org}/{branch} serves no snapshot pointer at {url}{status}, \
         so it cannot be pinned in avocado.lock. Every feed a project reads is pinned and there is \
         no unpinned fallback. Publish a snapshot to this channel, scope repos.{name} to the \
         machines the channel serves with `targets:`, or remove repos.{name} from avocado.yaml."
    )
}

/// What of a recorded pin no longer names the feed `repos:` names now.
fn moved_fields(feed: &OrgFeedRef<'_>, pin: &RepoSnapshot) -> Vec<&'static str> {
    [
        ("release", pin.release != feed.release),
        ("channel", pin.channel != feed.branch),
        ("org", pin.org.as_deref() != Some(feed.org)),
    ]
    .into_iter()
    .filter_map(|(what, moved)| moved.then_some(what))
    .collect()
}

/// The error for a recorded pin that is not for the feed `repos:` names now and
/// that the step may not replace by itself. Names what moved, never a URL: a
/// hand-edited lock could carry credentials in one.
fn pin_mismatch_message(feed: &OrgFeedRef<'_>, pin: &RepoSnapshot, target: &str) -> String {
    let moved = moved_fields(feed, pin);
    format!(
        "repos.{}: avocado.lock pins snapshot '{}' of {}/{}, but this feed now resolves to \
         {}/orgs/{}/{} ({} changed; only a change of release or channel re-pins by itself, and \
         not under --locked). {}",
        feed.name,
        pin.snapshot,
        pin.release,
        pin.feed_channel(),
        feed.release,
        feed.org,
        feed.branch,
        moved.join(", "),
        repin_advice(target)
    )
}

/// What to run to replace a pin the CLI will not replace by itself. `avocado
/// update` does not record a pin: it drops every pin of the target and
/// re-resolves its packages, and the next install pins the feed again.
pub(crate) fn repin_advice(target: &str) -> String {
    format!(
        "Run `avocado update`, then `avocado install`: update drops every pin of `{target}` (not \
         just this feed's) and re-resolves every package of `{target}`, and install pins this feed \
         again."
    )
}

/// The status of a request refusal in `err`'s chain, when it is the one a
/// private feed's CDN answers for a pointer that is not there: 403, which it
/// uses to hide that an object is missing (404 arrives as `Unsupported`). A 5xx
/// is an outage, not a missing pointer, and is not matched.
fn missing_pointer_status(err: &anyhow::Error) -> Option<reqwest::StatusCode> {
    err.chain()
        .filter_map(|e| e.downcast_ref::<reqwest::Error>())
        .filter_map(|e| e.status())
        .find(|s| *s == reqwest::StatusCode::FORBIDDEN)
}

/// Read the snapshot pointer of an org feed's channel and turn it into a pin.
async fn read_org_pointer(
    feed: &OrgFeedRef<'_>,
    minted: &FeedToken,
    target: &str,
) -> Result<RepoSnapshot> {
    let subject = format!("repos.{}", feed.name);
    // The token goes out with this request, and dnf would send it just the same
    // with verification off; but this is the one request the CLI makes itself, and
    // it does not hand a credential to a peer it did not verify.
    if !feed.tls_verify {
        anyhow::bail!(
            "{subject}: `tls_verify: false` is not supported on an `org:` feed. The CLI reads the \
             feed's snapshot pointer with the feed token to pin it and does not send the token \
             over a connection it did not verify; trust a private CA with `ca:` instead."
        );
    }
    let channel = format!("orgs/{}/{}", feed.org, feed.branch);
    let url = pointer_url(&minted.feed_url, feed.release, &channel, target);
    let builder = reqwest::ClientBuilder::new()
        .default_headers(basic_auth_headers(&minted.key_id, &minted.token)?)
        .timeout(std::time::Duration::from_secs(20))
        // The token is for the host the mint named; a redirect is not followed.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(crate::utils::feeds::user_agent_for(
            Some(&minted.key_id),
            minted.tier,
        ));
    let client = crate::utils::feeds::trust_feed_ca(builder, feed.ca, &subject)?
        .build()
        .context("Failed to build HTTP client")?;
    let pointer = match fetch_latest_at(&client, &url).await {
        Ok(LatestResult::Found(pointer)) => pointer,
        Ok(LatestResult::Unsupported) => anyhow::bail!(no_pointer_message(feed, &url, None)),
        Err(e) => match missing_pointer_status(&e) {
            Some(status) => anyhow::bail!(no_pointer_message(feed, &url, Some(status))),
            // The feed did not answer, answered a 5xx, or answered something
            // unreadable: say so, and name the channel, rather than guess that it
            // has no pointer and send the user to a config that may be fine.
            None => {
                return Err(e.context(format!(
                    "{subject}: reading the snapshot pointer of {channel}"
                )))
            }
        },
    };
    if !is_safe_snapshot_id(&pointer.id) {
        anyhow::bail!(
            "{subject}: the snapshot pointer at {url} names the id {:?}, which is not one path \
             segment",
            pointer.id
        );
    }
    Ok(build_pin(
        feed.release,
        feed.branch,
        Some(feed.org),
        &minted.feed_url,
        &pointer,
    ))
}

/// Pin every `org:` feed of `set` in the lock, before anything reads one.
///
/// An org feed read without a pin follows the channel head, and a build that
/// does that cannot be reproduced. So each feed is pinned the first time it is
/// used, from the pointer of its own channel, and there is no unpinned
/// fallback: a channel that serves no pointer is an error, and so is a pin
/// for another org (`avocado update` resolves it; the host is compared at the
/// mint, see `ResolvedFeedSet::resolve_connect_credentials`). A pin whose
/// release or channel no longer matches was changed by an edit of
/// avocado.yaml, so that feed alone is pinned again from the new pointer. One pin covers both
/// repositories of a feed, which are published in one snapshot.
///
/// `only` names the feeds to pin, which the caller takes from the stage it
/// materializes, so a feed the command never reads is not minted for; `None`
/// pins every org feed of the set. A feed that already has a pin is not minted for and not
/// asked about. A feed with none mints (the per-process mint dnf reuses) and
/// reads its pointer. Offline pins nothing: it can neither mint nor read, and a
/// feed it needs still fails at its own mint.
///
/// With `locked` (`ext fetch --locked`) the step never records anything: a feed
/// with a pin is used as it is, and one without is an error that asks nothing of
/// the feed and leaves the lock untouched.
pub(crate) async fn pin_org_feeds(
    set: &ResolvedFeedSet,
    src_dir: &Path,
    locked: bool,
    only: Option<&[String]>,
) -> Result<()> {
    for notice in pin_org_feeds_noticing(set, src_dir, locked, only).await? {
        // `avocado install` starts the progress renderer before the step that
        // pins a feed, and `print_info` prints nothing while one is active.
        print_info_stderr(&notice);
    }
    Ok(())
}

/// [`pin_org_feeds`], returning the lines it reports instead of printing them.
async fn pin_org_feeds_noticing(
    set: &ResolvedFeedSet,
    src_dir: &Path,
    locked: bool,
    only: Option<&[String]>,
) -> Result<Vec<String>> {
    let feeds: Vec<_> = set
        .org_feeds()
        .into_iter()
        .filter(|f| only.is_none_or(|names| names.iter().any(|n| n == f.name)))
        .collect();
    if feeds.is_empty() || crate::utils::offline::is_offline() {
        return Ok(Vec::new());
    }
    let target = set.target.as_str();
    let mut lock = LockFile::load(src_dir)
        .with_context(|| format!("Failed to load lock file from {}", src_dir.display()))?;
    let mut notices = Vec::new();
    for feed in &feeds {
        let subject = format!("repos.{}", feed.name);
        let mut replaced = None;
        match lock.get_feed_snapshot(target, feed.name) {
            // A pin for this feed needs no request at all. The host it was recorded
            // against is compared where the feed is minted for a stage that reads
            // it (`resolve_connect_credentials`), so a stage that does not read the
            // feed needs no login for it.
            Some(pin) if pin_is_for(pin, feed.release, feed.branch, Some(feed.org)) => continue,
            // An edit of `release:` or `channel:` is explicit: the feed is pinned
            // again from the new channel's pointer, as for a first pin. A snapshot
            // id of another org is not comparable, and a locked run records nothing.
            Some(pin) if locked || moved_fields(feed, pin).contains(&"org") => {
                anyhow::bail!(pin_mismatch_message(feed, pin, target))
            }
            Some(pin) => replaced = Some(pin.clone()),
            // A run that must not write the lock records no first pin: it asks
            // nothing of the feed and says what records one.
            None if locked => anyhow::bail!(
                "{subject}: avocado.lock has no snapshot pin for this org feed, and --locked \
                 forbids recording one. Run `avocado install` to record it."
            ),
            None => {}
        }
        let minted = mint_feed_token(feed.org, &subject).await?;
        // The URL is recorded in the lock, which people commit, and it reaches
        // error messages.
        if url_has_userinfo(&minted.feed_url) {
            anyhow::bail!(
                "{subject}: the feed URL Connect returned carries credentials in the URL, and \
                 the lock records that URL. Fix the Connect deployment's feed_url."
            );
        }
        let pin = read_org_pointer(feed, &minted, target).await?;
        notices.push(match &replaced {
            Some(old) => re_pinned_notice(feed.name, old, feed.release, feed.branch, &pin.snapshot),
            None => pinned_notice(
                feed.name,
                feed.release,
                feed.org,
                feed.branch,
                &pin.snapshot,
            ),
        });
        lock.set_feed_snapshot(target, feed.name, pin);
    }
    if notices.is_empty() {
        return Ok(notices);
    }
    lock.save(src_dir)
        .with_context(|| "Failed to record snapshot pin in lock file")?;
    Ok(notices)
}

/// A loopback server standing in for Connect's feed-token mint and an org feed, for the
/// tests of the pin step and of what calls it.
#[cfg(test)]
pub(crate) mod mock_feed {
    use std::env;
    use std::sync::{Arc, Mutex};

    pub(crate) const ORG: &str = "0190a0b1-0000-7000-8000-00000000c0de";
    pub(crate) const OTHER_ORG: &str = "0190a0b1-0000-7000-8000-0000000000aa";
    pub(crate) const MINTED_TOKEN: &str = "eyJhbGciOi.payload-x_y.sig";

    pub(crate) type Seen = Arc<Mutex<Vec<String>>>;

    /// The `feed_url` the mint hands back.
    pub(crate) enum MintUrl {
        /// The server itself.
        Own,
        /// The server, with credentials in the URL.
        WithUserinfo,
        Fixed(String),
    }

    pub(crate) struct MockFeed {
        pub(crate) url: String,
        pub(crate) seen: Seen,
    }

    impl MockFeed {
        /// Request heads that start with `prefix`.
        pub(crate) fn requests(&self, prefix: &str) -> Vec<String> {
            let seen = self.seen.lock().unwrap();
            seen.iter()
                .filter(|r| r.starts_with(prefix))
                .cloned()
                .collect()
        }

        pub(crate) fn count(&self, prefix: &str) -> usize {
            self.requests(prefix).len()
        }

        pub(crate) fn total(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    /// Serves the mint (`POST /api/orgs/<org>/feed-tokens`) and hands every
    /// other request to `handler` as (method, path) -> (status, body), and
    /// records each request head.
    pub(crate) async fn serve_feed(
        mint: MintUrl,
        handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> MockFeed {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let mint_url = match mint {
            MintUrl::Own => url.clone(),
            MintUrl::WithUserinfo => format!("http://user:secret@{addr}"),
            MintUrl::Fixed(u) => u,
        };
        let seen: Seen = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.lock().unwrap().push(head.clone());
                let mut words = head.split_whitespace();
                let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                let (status, body) = if method == "POST" && path.ends_with("/feed-tokens") {
                    (
                        200,
                        format!(r#"{{"token":"{MINTED_TOKEN}","tier":2,"feed_url":"{mint_url}"}}"#),
                    )
                } else {
                    handler(method, path)
                };
                let sent = if method == "HEAD" { "" } else { &body };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{sent}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        MockFeed { url, seen }
    }

    /// Run `f` with the Connect credential pointed at `api`.
    pub(crate) async fn with_connect<T, F: std::future::Future<Output = T>>(api: &str, f: F) -> T {
        env::set_var("AVOCADO_CONNECT_TOKEN", "account-token");
        env::set_var("AVOCADO_CONNECT_URL", api);
        env::remove_var("AVOCADO_DISTRO_ORG");
        let out = f.await;
        env::remove_var("AVOCADO_CONNECT_TOKEN");
        env::remove_var("AVOCADO_CONNECT_URL");
        out
    }
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn rate_limited_pointer_explains_instead_of_a_bare_http_error() {
        let url = crate::utils::feed_limit::serve(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n",
        );
        let client = reqwest::Client::new();
        let err = match fetch_latest(&client, &url, "2026", "edge", "qemux86-64").await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a 429 must not resolve a snapshot"),
        };
        assert!(err.contains("HTTP 429"), "{err}");
        assert!(err.contains("30 s"), "{err}");
    }

    /// Snapshot resolution reaches the feed without going through
    /// `ResolvedFeedSet`, so it needs its own copy of the no-credentials-in-the-URL
    /// rule. This one is the worse leak of the two: the resolved URL is written
    /// into the lock as `repo-snapshot.repo_url`, a file people commit.
    #[test]
    fn the_snapshot_client_refuses_credentials_in_the_repo_url() {
        let load =
            |yaml: &str| -> super::Config { serde_yaml::from_str(yaml).expect("yaml parses") };
        let with = load(
            "distro:\n  release: 2026\n  channel: next\n  repo:\n    url: https://u:p@repo.example\n",
        );
        let err = super::build_client(&with).unwrap_err().to_string();
        assert!(err.contains("credentials in the URL"), "{err}");

        let without = load(
            "distro:\n  release: 2026\n  channel: next\n  repo:\n    url: https://repo.example\n",
        );
        assert!(super::build_client(&without).is_ok());
    }
    use super::*;

    fn snap(release: &str, channel: &str, id: &str, url: Option<&str>) -> RepoSnapshot {
        RepoSnapshot {
            release: release.to_string(),
            channel: channel.to_string(),
            snapshot: id.to_string(),
            repo_url: url.map(str::to_string),
            created: None,
            org: None,
        }
    }

    const URL: &str = "https://repo.example.com";

    #[test]
    fn effective_releasever_injects_snapshot_segment() {
        assert_eq!(
            effective_releasever("2026", "edge", "20260531T120000Z-qemux86-64"),
            "2026/edge/snapshots/20260531T120000Z-qemux86-64"
        );
    }

    #[test]
    fn pin_status_none_when_unpinned() {
        assert_eq!(pin_status(None, "2026", "edge", None, URL), PinStatus::None);
    }

    /// The pin that `Config::load_composed` reads from the lock is not an
    /// explicit releasever. If it were, install would skip the check that the
    /// snapshot is still served, and `avocado update` could not advance it.
    #[test]
    #[serial_test::serial]
    fn a_pin_read_at_load_is_not_an_override() {
        env::remove_var("AVOCADO_RELEASEVER");
        env::remove_var("AVOCADO_SDK_REPO_RELEASE");
        let mut config: Config =
            serde_yaml::from_str("distro:\n  release: 2026\n  channel: next\n").unwrap();
        config.locked_releasever = Some(effective_releasever("2026", "next", "320"));
        assert!(!releasever_is_overridden(&config));
    }

    #[test]
    fn pin_status_matches_same_feed() {
        let p = snap("2026", "edge", "X", Some(URL));
        assert_eq!(
            pin_status(Some(&p), "2026", "edge", None, URL),
            PinStatus::Matches
        );
        let slashed = format!("{URL}/");
        assert_eq!(
            pin_status(Some(&p), "2026", "edge", None, &slashed),
            PinStatus::Matches
        );
        let unrecorded = snap("2026", "edge", "X", None);
        assert_eq!(
            pin_status(Some(&unrecorded), "2026", "edge", None, URL),
            PinStatus::Matches
        );
    }

    #[test]
    fn pin_with_other_url_is_not_matching() {
        let p = snap("2026", "edge", "X", Some(URL));
        assert_eq!(
            pin_status(Some(&p), "2026", "edge", None, "https://mirror.example.com"),
            PinStatus::Mismatch
        );
    }

    #[test]
    fn pin_is_for_compares_release_channel_and_org() {
        let mut p = snap("2026", "main", "X", Some(URL));
        p.org = Some("o".to_string());
        assert!(pin_is_for(&p, "2026", "main", Some("o")));
        assert!(!pin_is_for(&p, "2027", "main", Some("o")));
        assert!(!pin_is_for(&p, "2026", "next", Some("o")));
        assert!(!pin_is_for(&p, "2026", "main", Some("other")));
        assert!(!pin_is_for(&p, "2026", "main", None));
    }

    /// A snapshot id becomes one path segment of a URL and of a generated .repo.
    #[test]
    fn a_snapshot_id_is_one_path_segment() {
        for ok in ["42", "20260531T120000Z-qemux86-64", "a.b_c-d"] {
            assert!(is_safe_snapshot_id(ok), "{ok:?}");
        }
        for bad in ["", "../x", "a/b", "a b", "a\nb", ".hidden", "-x"] {
            assert!(!is_safe_snapshot_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn pin_status_mismatch_on_channel_change() {
        let p = snap("2026", "edge", "X", Some(URL));
        assert_eq!(
            pin_status(Some(&p), "2026", "stable", None, URL),
            PinStatus::Mismatch
        );
        assert_eq!(
            pin_status(Some(&p), "2027", "edge", None, URL),
            PinStatus::Mismatch
        );
    }

    #[test]
    fn pointer_url_strips_avocado_prefix_and_trailing_slash() {
        assert_eq!(
            pointer_url(
                "https://repo.example.com/",
                "2026",
                "edge",
                "avocado-qemux86-64"
            ),
            "https://repo.example.com/2026/edge/target/qemux86-64/snapshots-latest.json"
        );
    }

    #[test]
    fn repomd_url_points_into_snapshot_subtree() {
        assert_eq!(
            repomd_url("https://r.io", "2026", "edge", "qemux86-64", "SNAP"),
            "https://r.io/2026/edge/snapshots/SNAP/target/qemux86-64/repodata/repomd.xml"
        );
    }

    #[test]
    fn url_only_change_does_not_claim_release_or_channel_changed() {
        let p = snap("2026", "edge", "X", Some(URL));
        let msg = mismatch_warning(&p, "2026", "edge", "https://mirror.example.com");
        assert!(msg.contains("different feed URL"), "{msg}");
        assert!(msg.contains("https://mirror.example.com"), "{msg}");
        assert!(!msg.contains("config now names 2026/edge"), "{msg}");
    }

    #[test]
    fn channel_change_still_names_both_feeds() {
        let p = snap("2026", "edge", "X", Some(URL));
        let msg = mismatch_warning(&p, "2026", "stable", URL);
        assert!(
            msg.contains("pinned to snapshot for 2026/edge but config now names 2026/stable"),
            "{msg}"
        );
    }

    /// Serve one canned HTTP response on a loopback port, then return its base URL.
    fn serve_once(status: &str, body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_string();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn newer_latest_names_pinned_latest_and_update_command() {
        let url = serve_once("200 OK", r#"{"id":"NEW"}"#);
        let p = snap("2026", "edge", "OLD", Some(&url));
        let msg = newer_snapshot_notice(
            &reqwest::Client::new(),
            &url,
            "2026",
            "edge",
            "qemux86-64",
            &p,
        )
        .await
        .expect("a differing latest yields a notice");
        assert!(msg.contains("'OLD'") && msg.contains("'NEW'"), "{msg}");
        assert!(msg.contains("avocado update"), "{msg}");
    }

    #[tokio::test]
    async fn latest_equal_to_pin_prints_nothing() {
        let url = serve_once("200 OK", r#"{"id":"SAME"}"#);
        let p = snap("2026", "edge", "SAME", Some(&url));
        let msg = newer_snapshot_notice(
            &reqwest::Client::new(),
            &url,
            "2026",
            "edge",
            "qemux86-64",
            &p,
        )
        .await;
        assert_eq!(msg, None);
    }

    #[tokio::test]
    async fn unreachable_latest_prints_nothing() {
        // Bind then drop, so the port is closed when the client connects.
        let url = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let p = snap("2026", "edge", "OLD", Some(&url));
        let msg = newer_snapshot_notice(
            &reqwest::Client::new(),
            &url,
            "2026",
            "edge",
            "qemux86-64",
            &p,
        )
        .await;
        assert_eq!(msg, None);
    }

    #[tokio::test]
    async fn hung_latest_endpoint_is_abandoned_within_the_limit() {
        // Accepts the connection and never answers.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let p = snap("2026", "edge", "OLD", Some(&url));
        let started = std::time::Instant::now();
        let msg = newer_snapshot_notice_within(
            &reqwest::Client::new(),
            &url,
            "2026",
            "edge",
            "qemux86-64",
            &p,
            std::time::Duration::from_millis(300),
        )
        .await;
        assert_eq!(msg, None);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "advisory held the command for {:?}",
            started.elapsed()
        );
        drop(l);
    }

    /// A listener that records connections without answering. A connection made
    /// before this is polled sits in the accept backlog, so a nonblocking
    /// `accept` afterwards proves whether anything dialed it.
    fn silent_listener() -> (std::net::TcpListener, String) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
    }

    fn offline_config(url: &str) -> Config {
        serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: edge\n  repo:\n    url: {url}\n"
        ))
        .unwrap()
    }

    /// Runs `resolve_and_apply` offline and always restores the global flag and
    /// the env var it exports, so a failing assertion cannot leak either.
    async fn run_offline(config: &Config, dir: &Path) -> (Result<()>, Option<String>) {
        env::remove_var("AVOCADO_RELEASEVER");
        env::remove_var("AVOCADO_SDK_REPO_RELEASE");
        crate::utils::offline::set_offline(true);
        let res = resolve_and_apply(config, dir, "qemux86-64").await;
        crate::utils::offline::set_offline(false);
        let release = env::var("AVOCADO_RELEASEVER").ok();
        env::remove_var("AVOCADO_RELEASEVER");
        (res, release)
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn resolve_and_apply_offline_uses_lock_pin() {
        let (listener, url) = silent_listener();
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::load(dir.path()).unwrap();
        lock.set_repo_snapshot("qemux86-64", snap("2026", "edge", "PINNED", Some(&url)));
        lock.save(dir.path()).unwrap();

        let (res, release) = run_offline(&offline_config(&url), dir.path()).await;

        res.expect("an offline run with a pin succeeds");
        assert_eq!(
            release.as_deref(),
            Some("2026/edge/snapshots/PINNED"),
            "the locked pin is the release in use"
        );
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "offline made a request"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn update_lookup_refuses_offline_before_any_request() {
        let (listener, url) = silent_listener();
        crate::utils::offline::set_offline(true);
        let res = resolve_latest(&offline_config(&url), "qemux86-64").await;
        crate::utils::offline::set_offline(false);
        let err = res.expect_err("update needs the network").to_string();
        assert!(err.contains("--offline"), "{err}");
        assert!(err.contains("avocado update"), "{err}");
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "offline made a request"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn update_lookup_offline_with_overridden_releasever_needs_no_network() {
        // An override means there is nothing to look up, so offline is irrelevant.
        let config: Config = serde_yaml::from_str(
            "distro:\n  release: 2026\n  channel: edge\n  repo:\n    releasever: 2026/next\n",
        )
        .unwrap();
        crate::utils::offline::set_offline(true);
        let res = resolve_latest(&config, "qemux86-64").await;
        crate::utils::offline::set_offline(false);
        assert!(res.expect("override needs no lookup").is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn offline_without_pin_names_the_pin() {
        // The default avocado repo always publishes snapshots, so a missing pin
        // is a real gap that `avocado update` can fill.
        let config: Config =
            serde_yaml::from_str("distro:\n  release: 2026\n  channel: edge\n").unwrap();
        let dir = tempfile::tempdir().unwrap();

        let (res, release) = run_offline(&config, dir.path()).await;

        let err = res.expect_err("no pin offline must fail").to_string();
        assert!(err.contains("pin"), "{err}");
        assert!(err.contains("avocado update"), "{err}");
        assert_eq!(release, None);
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn offline_without_pin_on_custom_feed_proceeds() {
        // A custom feed may publish no snapshots, so no pin can ever exist.
        let (listener, url) = silent_listener();
        let dir = tempfile::tempdir().unwrap();

        let (res, release) = run_offline(&offline_config(&url), dir.path()).await;

        res.expect("a custom feed without a pin proceeds offline");
        assert_eq!(release, None, "no pin is exported");
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "offline made a request"
        );
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn release_equal_to_pin_prints_no_notice() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        env::set_var("AVOCADO_RELEASEVER", "2026/edge/snapshots/PINNED");
        let msg = pin_ignored_notice(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        assert_eq!(msg, None);
    }

    /// Lock with a pin for `qemux86-64` in a fresh dir.
    fn pinned_dir(url: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut lock = LockFile::load(dir.path()).unwrap();
        lock.set_repo_snapshot("qemux86-64", snap("2026", "edge", "PINNED", Some(url)));
        lock.save(dir.path()).unwrap();
        dir
    }

    fn reset_notice_state() {
        env::remove_var("AVOCADO_RELEASEVER");
        env::remove_var("AVOCADO_SDK_REPO_RELEASE");
        set_exported_record(None);
        PIN_IGNORED_PRINTED.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn user_releasever_prints_pin_ignored_notice() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        env::set_var("AVOCADO_RELEASEVER", "custom/rel");
        let msg = pin_ignored_notice(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        assert_eq!(
            msg.as_deref(),
            Some(
                "pin ignored: AVOCADO_RELEASEVER is set to custom/rel; the locked pin \
                 2026/edge/snapshots/PINNED is not used"
            )
        );
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn own_export_prints_no_notice() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        // Differs from the pin, so only the export record can silence it.
        set_exported_record(Some("2026/edge/snapshots/OLDER".into()));
        env::set_var("AVOCADO_RELEASEVER", "2026/edge/snapshots/OLDER");
        let msg = pin_ignored_notice(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        set_exported_record(None);
        assert_eq!(msg, None);
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn no_pin_no_notice() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = tempfile::tempdir().unwrap();
        env::set_var("AVOCADO_RELEASEVER", "custom/rel");
        let msg = pin_ignored_notice(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        assert_eq!(msg, None);
    }

    /// `ext fetch` never calls `resolve_and_apply`, so it needs a notice-only
    /// entry that reads the lock and the environment and opens no connection.
    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn announce_pin_ignored_prints_once_for_an_override() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        let config = offline_config(url);
        env::set_var("AVOCADO_RELEASEVER", "custom/rel");
        let first = announce_pin_ignored(&config, dir.path(), "qemux86-64");
        let second = announce_pin_ignored(&config, dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        assert!(first, "the first call prints the notice");
        assert!(!second, "the once-guard suppresses the second call");
        assert!(PIN_IGNORED_PRINTED.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn announce_pin_ignored_is_silent_for_own_export_and_equal_pin() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        let config = offline_config(url);

        set_exported_record(Some("2026/edge/snapshots/PINNED".into()));
        env::set_var("AVOCADO_RELEASEVER", "2026/edge/snapshots/PINNED");
        let own = announce_pin_ignored(&config, dir.path(), "qemux86-64");
        set_exported_record(None);

        env::set_var("AVOCADO_RELEASEVER", "2026/edge/snapshots/PINNED");
        let equal = announce_pin_ignored(&config, dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");

        assert!(!own, "avocado's own export is not an override");
        assert!(!equal, "a value equal to the pin changes nothing");
        assert!(!PIN_IGNORED_PRINTED.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn announce_pin_ignored_is_silent_without_a_pin() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = tempfile::tempdir().unwrap();
        env::set_var("AVOCADO_RELEASEVER", "custom/rel");
        let printed = announce_pin_ignored(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        assert!(!printed);
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn override_release_unchanged_by_notice() {
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        let config = offline_config(url);
        reset_notice_state();
        let tui = ActiveRenderer::new();
        let mut seen = Vec::new();
        for _ in 0..3 {
            env::set_var("AVOCADO_RELEASEVER", "custom/rel");
            resolve_and_apply(&config, dir.path(), "qemux86-64")
                .await
                .expect("override never refuses");
            seen.push((
                env::var("AVOCADO_RELEASEVER").unwrap(),
                tui.count("pin ignored: AVOCADO_RELEASEVER is set to custom/rel"),
            ));
        }
        reset_notice_state();
        // The release stays the override, and the notice prints on the first
        // call only.
        assert_eq!(
            seen,
            [1, 1, 1].map(|n| ("custom/rel".to_string(), n)).to_vec()
        );
    }

    /// An offline run makes no request, so a CA bundle it cannot read must not
    /// stop it.
    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn offline_pin_ignores_an_unreadable_repo_ca() {
        let (_listener, url) = silent_listener();
        let dir = pinned_dir(&url);
        let missing = dir.path().join("no-such-ca.pem");
        let config: Config = serde_yaml::from_str(&format!(
            "distro:\n  release: 2026\n  channel: edge\n  repo:\n    url: {url}\n    ca: {}\n",
            missing.display()
        ))
        .unwrap();
        env::remove_var("AVOCADO_REPO_CA");

        let (res, release) = run_offline(&config, dir.path()).await;

        res.expect("an offline run with a pin needs no CA bundle");
        assert_eq!(release.as_deref(), Some("2026/edge/snapshots/PINNED"));
    }

    /// The pin avocado exports itself must be recorded, or the next command in
    /// the same process would read it back as a user override.
    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn own_pin_export_is_not_reported_as_override() {
        reset_notice_state();
        let (_listener, url) = silent_listener();
        let dir = pinned_dir(&url);
        let config = offline_config(&url);
        crate::utils::offline::set_offline(true);
        let res = resolve_and_apply(&config, dir.path(), "qemux86-64").await;
        crate::utils::offline::set_offline(false);
        res.unwrap();
        let exported = env::var("AVOCADO_RELEASEVER").ok();
        // Shift the pin so only the export record, not value == pin, can
        // silence the notice.
        let mut lock = LockFile::load(dir.path()).unwrap();
        lock.set_repo_snapshot("qemux86-64", snap("2026", "edge", "NEWER", Some(&url)));
        lock.save(dir.path()).unwrap();
        let msg = pin_ignored_notice(&config, dir.path(), "qemux86-64");
        reset_notice_state();
        assert_eq!(exported.as_deref(), Some("2026/edge/snapshots/PINNED"));
        assert_eq!(msg, None);
    }

    #[test]
    fn offline_pin_line_prints_once() {
        let tui = ActiveRenderer::new();
        let flag = std::sync::atomic::AtomicBool::new(false);
        announce_offline_pin(&flag, "2026", "edge", "ONCE");
        announce_offline_pin(&flag, "2026", "edge", "ONCE");
        assert_eq!(tui.count("snapshot 'ONCE'"), 1);
    }

    /// A test renderer registered as the process-wide active one, as
    /// `sdk install`, `ext install` and `runtime install` have before they
    /// resolve the pin. Holds the lock the tui tests take, since the active
    /// renderer is global.
    struct ActiveRenderer {
        renderer: std::sync::Arc<crate::utils::tui::TaskRenderer>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl ActiveRenderer {
        fn new() -> Self {
            let lock = crate::utils::tui::tests::GLOBAL_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let renderer = std::sync::Arc::new(crate::utils::tui::TaskRenderer::new_test());
            crate::utils::tui::set_active_renderer(&renderer);
            Self {
                renderer,
                _lock: lock,
            }
        }

        /// How many lines the renderer printed that contain `needle`.
        fn count(&self, needle: &str) -> usize {
            self.renderer
                .get_test_output()
                .iter()
                .filter(|l| l.contains(needle))
                .count()
        }
    }

    impl Drop for ActiveRenderer {
        fn drop(&mut self) {
            crate::utils::tui::clear_active_renderer();
        }
    }

    #[test]
    fn offline_pin_line_reaches_an_active_renderer() {
        let tui = ActiveRenderer::new();
        let flag = std::sync::atomic::AtomicBool::new(false);
        announce_offline_pin(&flag, "2026", "edge", "RENDERED");
        assert_eq!(
            tui.count("Offline: using locked pin 2026/edge snapshot 'RENDERED'"),
            1
        );
    }

    #[test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    fn pin_ignored_notice_reaches_an_active_renderer() {
        reset_notice_state();
        let url = "http://127.0.0.1:1";
        let dir = pinned_dir(url);
        let tui = ActiveRenderer::new();
        env::set_var("AVOCADO_RELEASEVER", "custom/rel");
        announce_pin_ignored(&offline_config(url), dir.path(), "qemux86-64");
        env::remove_var("AVOCADO_RELEASEVER");
        reset_notice_state();
        assert_eq!(
            tui.count("pin ignored: AVOCADO_RELEASEVER is set to custom/rel"),
            1
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    #[serial_test::serial(offline)]
    async fn offline_unpinned_notice_reaches_an_active_renderer() {
        let (_listener, url) = silent_listener();
        let dir = tempfile::tempdir().unwrap();
        OFFLINE_UNPINNED_PRINTED.store(false, std::sync::atomic::Ordering::SeqCst);
        let tui = ActiveRenderer::new();
        let (res, _) = run_offline(&offline_config(&url), dir.path()).await;
        res.expect("a custom feed without a pin proceeds offline");
        assert_eq!(
            tui.count(&format!("Offline: no locked pin for 2026/edge on {url}")),
            1
        );
    }

    /// The pin step for `org:` feeds, against one loopback server that answers
    /// the Connect mint and the feed.
    mod org_pins {
        use super::*;
        use crate::utils::feeds::ResolvedFeedSet;
        use crate::utils::snapshot::mock_feed::*;

        const POINTER: &str =
            "/2026/orgs/0190a0b1-0000-7000-8000-00000000c0de/main/target/t/snapshots-latest.json";

        /// A feed whose pointer for `acme` answers `id`, and nothing else.
        async fn feed_with_pointer(id: &'static str) -> MockFeed {
            serve_feed(MintUrl::Own, move |m, p| {
                if m == "GET" && p == POINTER {
                    (
                        200,
                        format!(r#"{{"id":"{id}","created":"2026-12-15T12:00:00Z"}}"#),
                    )
                } else {
                    (404, String::new())
                }
            })
            .await
        }

        /// `repos.acme` is an org feed on `main`; `extra` adds keys under it.
        fn org_config(extra: &str) -> Config {
            serde_yaml::from_str(&format!(
                "distro:\n  release: 2026\n  channel: next\n  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    channel: main\n{extra}"
            ))
            .unwrap()
        }

        fn set_for(config: &Config, dir: &Path) -> ResolvedFeedSet {
            ResolvedFeedSet::resolve(config, "t", dir, None)
                .unwrap()
                .unwrap()
        }

        fn org_pin(id: &str, url: &str) -> RepoSnapshot {
            RepoSnapshot {
                release: "2026".to_string(),
                channel: "main".to_string(),
                snapshot: id.to_string(),
                repo_url: Some(url.to_string()),
                created: None,
                org: Some(ORG.to_string()),
            }
        }

        fn record(dir: &Path, f: impl FnOnce(&mut LockFile)) {
            let mut lock = LockFile::load(dir).unwrap();
            f(&mut lock);
            lock.save(dir).unwrap();
        }

        fn lock_path(dir: &Path) -> std::path::PathBuf {
            LockFile::get_path(dir)
        }

        #[test]
        fn the_pin_notice_names_the_feed_and_its_channel() {
            assert_eq!(
                pinned_notice("acme", "2026", ORG, "main", "42"),
                format!("Pinned repos.acme (2026/orgs/{ORG}/main) to snapshot '42'.")
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn the_first_use_pins_the_org_feed_from_its_pointer() {
            let feed = feed_with_pointer("42").await;
            let dir = tempfile::tempdir().unwrap();
            record(dir.path(), |l| {
                l.set_repo_snapshot("t", snap("2026", "next", "DISTRO", Some(URL)))
            });
            let set = set_for(&org_config(""), dir.path());

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();

            assert_eq!(feed.count("POST /api/orgs/"), 1, "one mint");
            let reads = feed.requests(&format!("GET {POINTER} "));
            assert_eq!(reads.len(), 1, "one pointer read: {:?}", feed.seen);
            let auth = reads[0]
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .expect("the pointer read is authenticated");
            let basic = auth.split_once("Basic ").expect("Basic scheme").1.trim();
            use base64::Engine as _;
            let decoded = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(basic)
                    .unwrap(),
            )
            .unwrap();
            let (key_id, token) = decoded.split_once(':').unwrap();
            assert_eq!(token, MINTED_TOKEN);
            assert_eq!(key_id.len(), 12, "the key id, not an email or the token");

            let lock = LockFile::load(dir.path()).unwrap();
            assert_eq!(
                lock.get_feed_snapshot("t", "acme"),
                Some(&RepoSnapshot {
                    release: "2026".to_string(),
                    channel: "main".to_string(),
                    snapshot: "42".to_string(),
                    repo_url: Some(feed.url.clone()),
                    created: Some("2026-12-15T12:00:00Z".to_string()),
                    org: Some(ORG.to_string()),
                })
            );
            assert_eq!(
                lock.get_repo_snapshot("t"),
                Some(&snap("2026", "next", "DISTRO", Some(URL))),
                "the distro pin is not touched"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_recorded_pin_is_used_without_reading_the_pointer() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            record(dir.path(), |l| {
                l.set_feed_snapshot("t", "acme", org_pin("42", &feed.url))
            });
            let before = std::fs::read_to_string(lock_path(dir.path())).unwrap();
            let set = set_for(&org_config(""), dir.path());

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();

            assert_eq!(
                feed.total(),
                0,
                "a recorded pin needs neither a mint nor a pointer read: {:?}",
                feed.seen
            );
            assert_eq!(
                std::fs::read_to_string(lock_path(dir.path())).unwrap(),
                before,
                "nothing is written"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_channel_without_a_pointer_stops_the_install() {
            for status in [404u16, 403] {
                let feed = serve_feed(MintUrl::Own, move |_, _| (status, String::new())).await;
                let dir = tempfile::tempdir().unwrap();
                let set = set_for(&org_config(""), dir.path());

                let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                    .await
                    .expect_err(&format!("{status} must not resolve a pin"));
                let msg = format!("{err:#}");
                for needle in [
                    "repos.acme",
                    &format!("orgs/{ORG}/main"),
                    &format!("{}{POINTER}", feed.url),
                    "there is no unpinned fallback",
                    "Publish a snapshot to this channel",
                    "`targets:`",
                ] {
                    assert!(msg.contains(needle), "{status}: {needle:?} not in {msg}");
                }
                if status != 404 {
                    assert!(msg.contains(&format!("HTTP {status}")), "{status}: {msg}");
                }
                assert!(!lock_path(dir.path()).exists(), "{status}: lock written");
            }
        }

        /// A 5xx says the feed is unavailable, not that the config is wrong: it
        /// names the feed, the channel and the status, and advises no config change.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn an_unavailable_feed_does_not_send_the_user_to_their_config() {
            for status in [500u16, 502, 503] {
                let feed = serve_feed(MintUrl::Own, move |_, _| (status, String::new())).await;
                let dir = tempfile::tempdir().unwrap();
                let set = set_for(&org_config(""), dir.path());

                let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                    .await
                    .expect_err(&format!("{status} must not resolve a pin"));
                let msg = format!("{err:#}");
                for needle in [
                    "repos.acme",
                    &format!("orgs/{ORG}/main"),
                    &status.to_string(),
                    "reading the snapshot pointer",
                ] {
                    assert!(msg.contains(needle), "{status}: {needle:?} not in {msg}");
                }
                for advice in ["Publish a snapshot", "`targets:`", "remove repos.acme"] {
                    assert!(!msg.contains(advice), "{status}: {advice:?} in {msg}");
                }
                assert!(!lock_path(dir.path()).exists(), "{status}: lock written");
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn an_unreadable_pointer_is_an_error_and_never_an_unpinned_read() {
            // A body with no id.
            let feed = serve_feed(MintUrl::Own, |_, _| (200, "{}".to_string())).await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("a pointer with no id is not a pin");
            assert!(!lock_path(dir.path()).exists());

            // A server nobody listens on.
            let closed = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                format!("http://{}", l.local_addr().unwrap())
            };
            let feed = serve_feed(MintUrl::Fixed(closed), |_, _| (200, String::new())).await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("an unreachable feed is not an unpinned read");
            assert!(!lock_path(dir.path()).exists());
        }

        /// A pin for another org is not comparable with this feed's snapshots: a
        /// snapshot id of another tenant means nothing here. It stays an error that
        /// names the field, asks nothing of the feed and leaves the lock alone.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_pin_for_another_org_is_an_error() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            let mut pin = org_pin("42", &feed.url);
            pin.org = Some(OTHER_ORG.to_string());
            record(dir.path(), |l| l.set_feed_snapshot("t", "acme", pin));
            let before = std::fs::read(lock_path(dir.path())).unwrap();
            let set = set_for(&org_config(""), dir.path());

            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("a changed org must be refused");
            let msg = format!("{err:#}");
            for needle in [
                "repos.acme",
                "org changed",
                "only a change of release or channel re-pins by itself",
                "but this feed now resolves to 2026/orgs/",
                "Run `avocado update`, then `avocado install`",
                "every pin of `t`",
                "every package of `t`",
            ] {
                assert!(msg.contains(needle), "{needle:?} not in {msg}");
            }
            assert_eq!(feed.total(), 0, "the feed was asked: {:?}", feed.seen);
            assert_eq!(std::fs::read(lock_path(dir.path())).unwrap(), before);
        }

        /// An edit of `release:` or `channel:` in avocado.yaml is explicit, so the
        /// feed is pinned again from the new channel's pointer, as for a first pin.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_changed_release_or_channel_re_pins_the_feed() {
            type Change = fn(&mut RepoSnapshot);
            let changes: [(&str, Change); 2] = [
                ("release", |p| p.release = "2025".to_string()),
                ("channel", |p| p.channel = "stable".to_string()),
            ];
            for (what, change) in changes {
                let feed = feed_with_pointer("99").await;
                let dir = tempfile::tempdir().unwrap();
                let mut pin = org_pin("42", &feed.url);
                change(&mut pin);
                record(dir.path(), |l| l.set_feed_snapshot("t", "acme", pin));
                let set = set_for(&org_config(""), dir.path());

                with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                    .await
                    .unwrap_or_else(|e| panic!("{what}: {e:#}"));

                let lock = LockFile::load(dir.path()).unwrap();
                let pin = lock.get_feed_snapshot("t", "acme").expect(what);
                assert_eq!(
                    (
                        pin.release.as_str(),
                        pin.channel.as_str(),
                        pin.snapshot.as_str()
                    ),
                    ("2026", "main", "99"),
                    "{what}"
                );
                assert_eq!(pin.org.as_deref(), Some(ORG), "{what}");
                assert_eq!(feed.requests("GET").len(), 1, "{what}: {:?}", feed.seen);
            }
        }

        /// Only the feed whose release or channel changed is read again. A second
        /// feed's pin is neither asked about nor rewritten.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn re_pinning_one_feed_leaves_the_pin_of_another_alone() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            let vendor_pin = RepoSnapshot {
                release: "2027".to_string(),
                channel: "stable".to_string(),
                snapshot: "7".to_string(),
                repo_url: Some(feed.url.clone()),
                created: Some("2026-12-01T00:00:00Z".to_string()),
                org: Some(OTHER_ORG.to_string()),
            };
            let mut acme_pin = org_pin("42", &feed.url);
            acme_pin.channel = "stable".to_string();
            record(dir.path(), |l| {
                l.set_feed_snapshot("t", "acme", acme_pin);
                l.set_feed_snapshot("t", "vendor", vendor_pin.clone());
            });
            let config: Config = serde_yaml::from_str(&format!(
                "distro:\n  release: 2026\n  channel: next\n  feeds: [acme, vendor]\nrepos:\n  acme:\n    org: {ORG}\n    channel: main\n  vendor:\n    org: {OTHER_ORG}\n    release: 2027\n    channel: stable\n"
            ))
            .unwrap();
            let set = set_for(&config, dir.path());

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();

            let lock = LockFile::load(dir.path()).unwrap();
            assert_eq!(lock.get_feed_snapshot("t", "acme").unwrap().snapshot, "99");
            assert_eq!(
                serde_json::to_string(lock.get_feed_snapshot("t", "vendor").unwrap()).unwrap(),
                serde_json::to_string(&vendor_pin).unwrap(),
                "the other feed's pin changed"
            );
            assert_eq!(feed.requests("GET").len(), 1, "{:?}", feed.seen);
        }

        /// What the step reports: a first pin says `Pinned`, a pin replaced after
        /// an edit of `channel:` says `Re-pinned`, and a feed that is already
        /// pinned says nothing.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn the_step_reports_a_first_pin_and_a_re_pin_differently() {
            let feed = feed_with_pointer("99").await;

            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());
            let notices = with_connect(
                &feed.url,
                pin_org_feeds_noticing(&set, dir.path(), false, None),
            )
            .await
            .unwrap();
            assert_eq!(
                notices,
                [format!(
                    "Pinned repos.acme (2026/orgs/{ORG}/main) to snapshot '99'."
                )]
            );

            let mut stale = org_pin("42", &feed.url);
            stale.channel = "stable".to_string();
            record(dir.path(), |l| l.set_feed_snapshot("t", "acme", stale));
            let notices = with_connect(
                &feed.url,
                pin_org_feeds_noticing(&set, dir.path(), false, None),
            )
            .await
            .unwrap();
            assert_eq!(
                notices,
                ["Re-pinned repos.acme: 2026/stable changed to 2026/main, snapshot 42 -> 99. Package versions stay locked; `avocado update` drops every pin and the next install re-resolves them."]
            );

            let notices = with_connect(
                &feed.url,
                pin_org_feeds_noticing(&set, dir.path(), false, None),
            )
            .await
            .unwrap();
            assert!(notices.is_empty(), "{notices:?}");
        }

        /// `avocado install` registers the progress renderer before the step that
        /// pins an org feed, and `print_info` prints nothing while one is active,
        /// so the pin notices have to go through the renderer to be seen at all.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn the_pin_notices_reach_an_active_renderer() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());
            let tui = ActiveRenderer::new();

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();
            assert_eq!(tui.count("Pinned repos.acme"), 1);
            assert_eq!(tui.count("Re-pinned repos.acme"), 0);

            let mut stale = org_pin("42", &feed.url);
            stale.channel = "stable".to_string();
            record(dir.path(), |l| l.set_feed_snapshot("t", "acme", stale));
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();
            assert_eq!(tui.count("Re-pinned repos.acme"), 1);
        }

        /// The re-pin notice says package versions stay locked, so pin that: a
        /// re-pin replaces the feed's pin and nothing else in the lock.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_re_pin_keeps_the_package_and_kernel_locks() {
            use crate::utils::lockfile::SysrootType;
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());
            let mut stale = org_pin("42", &feed.url);
            stale.channel = "stable".to_string();
            record(dir.path(), |l| {
                l.set_feed_snapshot("t", "acme", stale);
                l.set_locked_version("t", &SysrootType::Rootfs, "curl", "8.0.0-r0");
                l.set_kernel_version("t", &SysrootType::Rootfs, "6.12.1");
            });

            with_connect(
                &feed.url,
                pin_org_feeds_noticing(&set, dir.path(), false, None),
            )
            .await
            .unwrap();

            let lock = LockFile::load(dir.path()).unwrap();
            assert_eq!(lock.get_feed_snapshot("t", "acme").unwrap().snapshot, "99");
            assert_eq!(
                lock.get_locked_version("t", &SysrootType::Rootfs, "curl")
                    .map(String::as_str),
                Some("8.0.0-r0")
            );
            assert_eq!(
                lock.get_kernel_version("t", &SysrootType::Rootfs)
                    .map(String::as_str),
                Some("6.12.1")
            );
        }

        #[test]
        fn the_re_pin_notice_names_what_moved_and_both_snapshots() {
            let mut old = org_pin("42", "https://feed.example");
            old.release = "2025".to_string();
            old.channel = "stable".to_string();
            assert_eq!(
                re_pinned_notice("acme", &old, "2026", "main", "99"),
                "Re-pinned repos.acme: 2025/stable changed to 2026/main, snapshot 42 -> 99. Package versions stay locked; `avocado update` drops every pin and the next install re-resolves them."
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn distro_and_org_pins_drift_independently() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            record(dir.path(), |l| {
                l.set_repo_snapshot("t", snap("2026", "next", "DISTRO", Some(URL)));
                l.set_feed_snapshot("t", "acme", org_pin("42", &feed.url));
            });
            let distro_pin = snap("2026", "next", "DISTRO", Some(URL));
            let config = |distro_channel: &str, org_channel: &str| -> Config {
                serde_yaml::from_str(&format!(
                    "distro:\n  release: 2026\n  channel: {distro_channel}\n  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    channel: {org_channel}\n"
                ))
                .unwrap()
            };
            let lock_pins = || {
                let lock = LockFile::load(dir.path()).unwrap();
                (
                    lock.get_repo_snapshot("t").cloned(),
                    lock.get_feed_snapshot("t", "acme").cloned(),
                )
            };

            // The distro moves channel: its own pin no longer matches, but the org
            // feed's does, so the org pin step neither fails nor asks, and it
            // leaves the distro pin on disk as it was.
            assert_eq!(
                pin_status(Some(&distro_pin), "2026", "stable", None, URL),
                PinStatus::Mismatch
            );
            let set = set_for(&config("stable", "main"), dir.path());
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect("the org pin still matches while the distro moved");
            assert_eq!(feed.total(), 0);
            assert_eq!(lock_pins().0, Some(distro_pin.clone()));

            // The org feed moves channel: its pin is replaced only after a pointer
            // is read, and the distro pin that matches its own channel is not
            // touched by that. This feed serves no pointer there, so it fails.
            assert_eq!(
                pin_status(Some(&distro_pin), "2026", "next", None, URL),
                PinStatus::Matches
            );
            let set = set_for(&config("next", "stable"), dir.path());
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("the new channel serves no pointer");
            assert_eq!(lock_pins().0, Some(distro_pin));
            assert_eq!(
                lock_pins().1.map(|p| p.snapshot),
                Some("42".to_string()),
                "a failed re-pin does not rewrite the pin"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn two_org_feeds_are_pinned_per_name() {
            let other_pointer =
                format!("/2027/orgs/{OTHER_ORG}/stable/target/t/snapshots-latest.json");
            let feed = serve_feed(MintUrl::Own, move |m, p| {
                if m != "GET" {
                    (404, String::new())
                } else if p == POINTER {
                    (200, r#"{"id":"42"}"#.to_string())
                } else if p == other_pointer {
                    (200, r#"{"id":"7"}"#.to_string())
                } else {
                    (404, String::new())
                }
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let config: Config = serde_yaml::from_str(&format!(
                "distro:\n  release: 2026\n  channel: next\n  feeds: [acme, vendor]\nrepos:\n  acme:\n    org: {ORG}\n    channel: main\n  vendor:\n    org: {OTHER_ORG}\n    release: 2027\n    channel: stable\n"
            ))
            .unwrap();
            let set = set_for(&config, dir.path());

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .unwrap();

            assert_eq!(feed.count("POST /api/orgs/"), 2, "one mint per org");
            assert_eq!(feed.count("GET "), 2, "one pointer read per feed");
            let lock = LockFile::load(dir.path()).unwrap();
            let acme = lock.get_feed_snapshot("t", "acme").unwrap();
            assert_eq!(
                (
                    acme.release.as_str(),
                    acme.channel.as_str(),
                    acme.snapshot.as_str()
                ),
                ("2026", "main", "42")
            );
            assert_eq!(acme.org.as_deref(), Some(ORG));
            let vendor = lock.get_feed_snapshot("t", "vendor").unwrap();
            assert_eq!(
                (
                    vendor.release.as_str(),
                    vendor.channel.as_str(),
                    vendor.snapshot.as_str()
                ),
                ("2027", "stable", "7")
            );
            assert_eq!(vendor.org.as_deref(), Some(OTHER_ORG));
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_mint_url_with_credentials_is_never_recorded() {
            let feed = serve_feed(MintUrl::WithUserinfo, |_, _| {
                (200, r#"{"id":"42"}"#.to_string())
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());

            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("a feed URL with credentials must be refused");
            let msg = format!("{err:#}");
            assert!(msg.contains("repos.acme"), "{msg}");
            assert!(msg.contains("credentials"), "{msg}");
            assert!(
                !msg.contains("secret"),
                "the error leaks the password: {msg}"
            );
            assert_eq!(feed.count("GET "), 0, "a pointer was read from it");
            assert!(!lock_path(dir.path()).exists(), "the lock was written");
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn offline_does_not_pin() {
            let feed = feed_with_pointer("42").await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());

            crate::utils::offline::set_offline(true);
            let res = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None)).await;
            crate::utils::offline::set_offline(false);

            res.expect("offline is not an error here");
            assert_eq!(feed.total(), 0, "offline sent requests: {:?}", feed.seen);
            assert!(!lock_path(dir.path()).exists());
        }

        /// An extension-only snapshot has `target/<t>-ext` and no `target/<t>`,
        /// so the distro's repomd probe would call a good pin a lost one.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn an_extension_only_snapshot_is_not_probed_for_its_target_repository() {
            let feed = serve_feed(MintUrl::Own, |m, p| {
                let base = format!("/2026/orgs/{ORG}/main/snapshots/42/target/t");
                match (m, p) {
                    ("GET", p) if p == POINTER => (200, r#"{"id":"42"}"#.to_string()),
                    ("HEAD", p) if p == format!("{base}/repodata/repomd.xml") => {
                        (404, String::new())
                    }
                    ("HEAD", p) if p == format!("{base}-ext/repodata/repomd.xml") => {
                        (200, String::new())
                    }
                    _ => (404, String::new()),
                }
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());

            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect("the first use pins");
            let set = set_for(&org_config(""), dir.path());
            let again = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None)).await;

            let msg = format!("{again:?}");
            assert!(again.is_ok(), "{msg}");
            assert!(!msg.contains("no longer available"), "{msg}");
            assert_eq!(feed.count("HEAD "), 0, "probed: {:?}", feed.seen);
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_pointer_id_that_is_not_one_path_segment_is_refused() {
            for bad in ["../x", "a/b", ""] {
                let body = format!(r#"{{"id":"{bad}"}}"#);
                let feed = serve_feed(MintUrl::Own, move |_, _| (200, body.clone())).await;
                let dir = tempfile::tempdir().unwrap();
                let set = set_for(&org_config(""), dir.path());

                let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                    .await
                    .expect_err(&format!("id {bad:?} must be refused"));
                assert!(format!("{err:#}").contains("repos.acme"), "{bad:?}");
                assert!(!lock_path(dir.path()).exists(), "{bad:?}: lock written");
            }
        }

        /// A command that must not write the lock (`ext fetch --locked`) never
        /// records a first pin: it makes no request and leaves the lock exactly
        /// as it was, and says what records the pin.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn locked_mode_refuses_a_feed_with_no_pin_and_touches_nothing() {
            let feed = feed_with_pointer("42").await;
            let dir = tempfile::tempdir().unwrap();
            record(dir.path(), |l| {
                l.set_repo_snapshot("t", snap("2026", "next", "DISTRO", Some(URL)));
                l.set_locked_version(
                    "t",
                    &crate::utils::lockfile::SysrootType::Rootfs,
                    "curl",
                    "8.0.0-r0",
                );
            });
            let before = std::fs::read(lock_path(dir.path())).unwrap();
            let set = set_for(&org_config(""), dir.path());

            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), true, None))
                .await
                .expect_err("a locked run does not record a first pin");

            let msg = format!("{err:#}");
            for needle in [
                "repos.acme",
                "no snapshot pin",
                "--locked",
                "Run `avocado install` to record it",
            ] {
                assert!(msg.contains(needle), "{needle:?} not in {msg}");
            }
            // `avocado update` clears pins, it does not record one.
            assert!(!msg.contains("avocado update"), "{msg}");
            assert_eq!(feed.total(), 0, "a request was made: {:?}", feed.seen);
            assert_eq!(std::fs::read(lock_path(dir.path())).unwrap(), before);

            // With no lock file at all, none appears.
            let empty = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), empty.path());
            with_connect(&feed.url, pin_org_feeds(&set, empty.path(), true, None))
                .await
                .expect_err("no pin, no lock");
            assert!(!lock_path(empty.path()).exists());
        }

        /// With a pin recorded a locked run behaves as any other run does: no
        /// mint, no pointer read, no write. One that names another channel is
        /// refused, and the lock is not touched either.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn locked_mode_uses_a_recorded_pin_and_refuses_a_stale_one() {
            let feed = feed_with_pointer("99").await;
            let dir = tempfile::tempdir().unwrap();
            record(dir.path(), |l| {
                l.set_feed_snapshot("t", "acme", org_pin("42", &feed.url))
            });
            let before = std::fs::read(lock_path(dir.path())).unwrap();
            let set = set_for(&org_config(""), dir.path());
            with_connect(&feed.url, pin_org_feeds(&set, dir.path(), true, None))
                .await
                .expect("a recorded pin is used as it is");
            assert_eq!(feed.total(), 0, "{:?}", feed.seen);
            assert_eq!(std::fs::read(lock_path(dir.path())).unwrap(), before);

            let moved: Config = serde_yaml::from_str(&format!(
                "distro:\n  release: 2026\n  channel: next\n  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    channel: stable\n"
            ))
            .unwrap();
            let set = set_for(&moved, dir.path());
            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), true, None))
                .await
                .expect_err("a pin for another channel is refused");
            assert!(format!("{err:#}").contains("repos.acme"));
            assert_eq!(feed.total(), 0);
            assert_eq!(std::fs::read(lock_path(dir.path())).unwrap(), before);
        }

        /// The token goes only to the host the mint named. A pointer URL that
        /// redirects is not followed, so it cannot carry the token elsewhere, and
        /// the answer is not a pointer, so nothing is pinned.
        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn a_redirected_pointer_is_not_followed() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let elsewhere = feed_with_pointer("42").await;
            let target = format!("{}{POINTER}", elsewhere.url);
            let redirector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redirector_url = format!("http://{}", redirector.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = redirector.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nlocation: {target}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
            let feed =
                serve_feed(MintUrl::Fixed(redirector_url), |_, _| (404, String::new())).await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config(""), dir.path());

            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("a redirect is not a pointer");
            let msg = format!("{err:#}");
            assert!(msg.contains("redirect"), "{msg}");
            assert!(msg.contains("repos.acme"), "{msg}");

            assert_eq!(
                elsewhere.total(),
                0,
                "the redirect was followed: {:?}",
                elsewhere.seen
            );
            assert!(!lock_path(dir.path()).exists());
        }

        #[tokio::test]
        #[serial_test::serial]
        #[serial_test::serial(offline)]
        async fn tls_verification_cannot_be_disabled_for_the_pointer_read() {
            let feed = feed_with_pointer("42").await;
            let dir = tempfile::tempdir().unwrap();
            let set = set_for(&org_config("    tls_verify: false\n"), dir.path());

            let err = with_connect(&feed.url, pin_org_feeds(&set, dir.path(), false, None))
                .await
                .expect_err("the token is not sent over an unverified connection");
            let msg = format!("{err:#}");
            assert!(msg.contains("repos.acme"), "{msg}");
            assert!(msg.contains("tls_verify"), "{msg}");
            assert_eq!(feed.count("GET "), 0, "the pointer was read");
            assert!(!lock_path(dir.path()).exists());
        }
    }
}
