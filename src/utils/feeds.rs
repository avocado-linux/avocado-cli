//! Named package feeds: resolution, `.repo` generation, and the canonical
//! resolved-feed-set document.
//!
//! Config declares feeds in `repos:` (definitions — a map, so composed configs
//! merge by name) and orders/enables them in `distro.feeds:` (a list; position
//! is dnf priority, first wins). Exactly one feed is the *distro* feed: it
//! drives `$releasever` and the `.repo` files baked into the SDK image. Every
//! other enabled feed gets a `.repo` generated here with a fully expanded
//! baseurl, so it can point anywhere — a third-party RPM repo, a local mirror,
//! or a directory on disk.
//!
//! Secrets (`username`/`password`) reach dnf only through the generated
//! `.repo` files, which live in a per-run tempdir bind-mounted read-only into
//! the container and dropped when it exits. dnf reads them from that mount
//! directly — it is appended to every `reposdir` list — so nothing is copied
//! into the shared, persistent sysroot: concurrent stages (`sdk install` runs
//! the rootfs and initramfs installs at once) cannot race on one directory,
//! and credentials never land in the docker volume. The canonical document written to
//! `.avocado/feeds/<target>.json` never contains them — it is what the build
//! cache hashes (fast-rebuilds/plan.md §4.0), so it records credential
//! *identity*, never the credential.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::utils::config::{Config, DistroRepoRef, RepoDef};

/// Recipe version of the canonical document. Bump whenever its fields or
/// their derivation change; the build cache folds it into its key so a recipe
/// change invalidates cached sysroots exactly once.
pub const CANONICAL_VERSION: u32 = 1;

/// Name the distro feed answers to when `distro.repo` is inline or absent.
pub const DEFAULT_DISTRO_FEED_NAME: &str = "avocado";

/// Built-in feed that can be re-scoped by name without a locator. It is the
/// `<machine>-target-ext` repo the SDK metadata RPM emits last.
pub const BUILTIN_EXT_FEED: &str = "avocado-ext";
const BUILTIN_EXT_REPO_GLOB: &str = "*-target-ext";

/// Suffix of the SDK half of an add-on feed (`distro.feeds: [<name>]` with no
/// `repos:` entry): `<name>` serves `target/<target>-<name>`, `<name>-sdk`
/// serves `sdk/<target>-<name>`.
const ADDON_SDK_SUFFIX: &str = "-sdk";

/// Prefix of every generated `.repo`/CA file. Earlier builds copied these into
/// the sysroot's `yum.repos.d`; the entrypoint still purges that prefix there
/// so volumes from those builds don't keep serving a stale feed set.
const GENERATED_PREFIX: &str = "avocado-feed-";

/// In-container mount point for the generated repo files and `path:` feeds.
pub const CONTAINER_FEEDS_DIR: &str = "/run/avocado-feeds";

/// Host alias a loopback feed URL is rewritten to so dnf inside the container
/// reaches the developer's machine rather than the container itself.
pub const HOST_GATEWAY_ALIAS: &str = "host.docker.internal";

/// True if `args` request host networking, in either the `--network=host` /
/// `--net=host` form or the space-separated `--network host` / `--net host`
/// form.
///
/// Each element is split on spaces first, as the container run does, so a
/// single `"--network host"` element counts.
pub fn args_have_host_network(args: &[String]) -> bool {
    let args: Vec<String> = args
        .iter()
        .flat_map(|a| crate::utils::container::SdkContainer::parse_container_arg(a))
        .collect();
    args.iter().enumerate().any(|(i, a)| {
        a == "--network=host"
            || a == "--net=host"
            || ((a == "--network" || a == "--net")
                && args.get(i + 1).map(|v| v == "host").unwrap_or(false))
    })
}

/// True when host networking cannot share the developer machine's loopback:
/// on Docker Desktop and under the avocado VM the container's "host" is a VM,
/// and the deploy path strips `--network=host` there.
pub fn host_network_is_isolated_from_developer_loopback() -> bool {
    crate::utils::container::is_docker_desktop() || crate::utils::container::is_vm_routing_active()
}

/// True iff `args` request host networking AND it is in effect, so a
/// `localhost` URL on the host is reachable from the container unchanged.
/// `loopback_isolated` comes from
/// [`host_network_is_isolated_from_developer_loopback`].
pub fn host_network_shares_loopback(args: &[String], loopback_isolated: bool) -> bool {
    !loopback_isolated && args_have_host_network(args)
}

/// The `--add-host` entry for [`HOST_GATEWAY_ALIAS`]. Under the avocado-vm,
/// docker's `host-gateway` is the VM itself, so point the alias at QEMU's
/// user-net address for this machine instead.
pub fn host_gateway_add_host(vm_routing: bool) -> String {
    if vm_routing {
        format!(
            "{HOST_GATEWAY_ALIAS}:{}",
            crate::utils::container_dev::tls::VM_HOST_IP
        )
    } else {
        format!("{HOST_GATEWAY_ALIAS}:host-gateway")
    }
}

/// The User-Agent every feed request carries. Version always; when a Connect
/// profile is logged in, a non-secret per-token key id so usage attributes to
/// an account (fast, per-machine counters at the edge; roll-up to org via
/// `user_api_tokens.token_hash`). Space-free on purpose: it rides in
/// `$DNF_SDK_HOST`, which the entrypoint word-splits.
///
/// The key id is the first 12 hex chars of SHA-256(token) — the same digest
/// Connect already stores as `token_hash`, so it joins server-side with no
/// new endpoint, and reveals nothing about the token. `AVOCADO_CONNECT_TOKEN`
/// takes precedence over the profile store so CI runners identify without a
/// `credentials.json`.
pub fn user_agent() -> String {
    user_agent_with_tier(None)
}

/// The identity header, carrying the tier Connect actually issued.
///
/// `tier/1` means "authenticated, tier not yet assigned": it is the floor for a
/// logged-in client, not a claim. The edge routes rate limits on `tier/<n>`, so
/// a client that omits it shares the anonymous bucket — and one that reports the
/// wrong tier lands in the wrong bucket, which is why the value has to come from
/// the mint rather than from a constant. `None` keeps the floor, for a project
/// with no `org:` feed and therefore no minted tier.
pub fn user_agent_with_tier(tier: Option<u32>) -> String {
    user_agent_for(None, tier)
}

/// The identity header for a specific credential.
///
/// `key_id` names the credential that actually made the request. It matters when
/// an `org:` feed resolved through a non-default Connect profile: the default
/// profile's id would attribute those requests, in both the rate limiter and the
/// access log, to a credential that never made them.
pub fn user_agent_for(key_id: Option<&str>, tier: Option<u32>) -> String {
    let base = concat!("avocado-cli/", env!("CARGO_PKG_VERSION"));
    let id = key_id.map(str::to_string).or_else(feed_key_id);
    match id {
        // Clamped here, at the point the header is rendered, so the floor holds
        // whatever the tier came from. `tier/0` on an authenticated request would
        // place it in the anonymous bucket, which is worse than an unassigned
        // tier — and `tier/1` already means "authenticated, not yet assigned".
        Some(id) => format!("{base};key/{id};tier/{}", tier.unwrap_or(1).max(1)),
        None => base.to_string(),
    }
}

/// Whether feed requests carry a Connect key id: logged in, or
/// `AVOCADO_CONNECT_TOKEN` set. Decides which bucket the edge counts them in.
pub fn is_identified() -> bool {
    feed_key_id().is_some()
}

fn feed_key_id() -> Option<String> {
    let token = match std::env::var("AVOCADO_CONNECT_TOKEN") {
        Ok(t) if !t.is_empty() => t,
        _ => {
            let cfg = crate::commands::connect::client::load_stored_config().ok()??;
            let (_, profile) = cfg.resolve_profile(None, None).ok()?;
            profile.token.clone()
        }
    };
    Some(short_sha256(token.as_bytes()))
}

/// Priority step between consecutive `distro.feeds` entries. The distro feed's
/// built-in repos keep their relative order inside one step (sdk, target, tune,
/// noarch, ext = base+0..4), so a step of 10 leaves headroom.
const PRIORITY_STEP: u32 = 10;

/// Build stage a feed applies to. Matches the command surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedStage {
    Sdk,
    Rootfs,
    Runtime,
    Ext,
    Initramfs,
    /// The target sysroot that `sdk install` fills with compile dependencies.
    /// Not a `stages:` value: it takes the `sdk` scope, but its dnf reads the
    /// target reposdir, so its `.repo` files need their own directory. Writing
    /// them into `sdk/target` instead would show every feed twice, under one
    /// repoid, to the combined conf that reads both scope dirs.
    #[serde(skip)]
    SdkTarget,
}

impl FeedStage {
    /// Every stage, for a caller (`install`) that runs all of them.
    pub const ALL: &'static [FeedStage] = &[
        FeedStage::Sdk,
        FeedStage::SdkTarget,
        FeedStage::Rootfs,
        FeedStage::Runtime,
        FeedStage::Ext,
        FeedStage::Initramfs,
    ];

    /// `sdk`-stage feeds land in the host reposdir (seen by the bootstrap and
    /// combined dnf confs); every other stage's dnf reads the target reposdir.
    fn is_host(self) -> bool {
        matches!(self, FeedStage::Sdk)
    }

    /// The `stages:` value that decides which feeds this stage sees.
    fn scope(self) -> FeedStage {
        match self {
            FeedStage::SdkTarget => FeedStage::Sdk,
            s => s,
        }
    }

    /// The stage's subdirectory under the invocation's feeds root. Stages share
    /// one mount so every container has the same shape; this is what keeps their
    /// `.repo` sets apart inside it, which is what makes `stages:` scoping real
    /// rather than advisory.
    fn dir_name(self) -> &'static str {
        match self {
            FeedStage::Sdk => "sdk",
            FeedStage::Rootfs => "rootfs",
            FeedStage::Runtime => "runtime",
            FeedStage::Ext => "ext",
            FeedStage::Initramfs => "initramfs",
            FeedStage::SdkTarget => "sdk-target",
        }
    }
}

impl std::fmt::Display for FeedStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            FeedStage::Sdk => "sdk",
            FeedStage::Rootfs => "rootfs",
            FeedStage::Runtime => "runtime",
            FeedStage::Ext => "ext",
            FeedStage::Initramfs => "initramfs",
            // Its `stages:` scope, which is what messages and projections want.
            FeedStage::SdkTarget => "sdk",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeedKind {
    /// The distro feed — served by the SDK image's baked `.repo` files.
    Distro,
    Url,
    Path,
    /// A private feed hosted by Connect, addressed by `org:`. Its URL and its
    /// credential are both issued at materialize time, so neither is a config input.
    Connect,
    /// A built-in repo re-scoped by name (`avocado-ext`).
    Builtin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Locality {
    Shared,
    /// Content comes from inside the project (`path:` feeds). Never cache-publishable.
    ProjectLocal,
}

/// What the feed-token mint returns. `tier` is an entitlement the server
/// computes from the organization; the CLI mirrors it into the User-Agent and
/// never requests one.
#[derive(Debug, serde::Deserialize)]
struct MintedFeedToken {
    token: String,
    #[serde(default)]
    tier: Option<u32>,
    feed_url: String,
    #[serde(default)]
    #[allow(dead_code)]
    expires_at: Option<i64>,
}

/// A feed token as one invocation uses it: the dnf credential (key id as the
/// username, token as the password), plus what the mint said about it.
#[derive(Debug, Clone)]
pub(crate) struct FeedToken {
    pub(crate) key_id: String,
    pub(crate) token: String,
    pub(crate) tier: Option<u32>,
    pub(crate) feed_url: String,
}

/// Tokens minted by this process, keyed by `(api url, org, account key id)`.
/// A token is good for hours and an invocation runs minutes, so every repo
/// that needs one (an `org:` feed, the distro feed under `distro.org`, its
/// add-ons, and the host-side snapshot and probe requests) shares a single
/// mint. Keyed on the Connect endpoint and credential too, so a test that
/// stands up its own mint server never sees another's token.
type MintCache = tokio::sync::Mutex<HashMap<(String, String, String), FeedToken>>;
static MINTED: std::sync::OnceLock<MintCache> = std::sync::OnceLock::new();

/// The characters a minted token may contain. It is written into a `.repo`
/// file and read back by the entrypoint shell, so anything else (a newline, a
/// space, a quote) could inject an option or a command. JWTs and opaque
/// base64 tokens fit.
fn token_is_safe(token: &str) -> bool {
    !token.is_empty()
        && token.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~' | '+' | '/' | '=')
        })
}

/// Exchange the account credential for `org`'s feed token, once per process.
///
/// `subject` names what asked for it in errors (`repos.acme`, `distro.org`).
/// The account credential is `AVOCADO_CONNECT_TOKEN`/`_URL` when set (CI),
/// else the stored profile for the org, else the default profile.
pub(crate) async fn mint_feed_token(org: &str, subject: &str) -> Result<FeedToken> {
    // A token is short-lived and minted over HTTPS, so nothing recorded can
    // stand in for it. Fail before any socket opens, naming what needed it.
    if crate::utils::offline::is_offline() {
        bail!(
            "--offline cannot mint the Connect feed token for {subject}; run without --offline or disable the feed for this stage"
        );
    }
    // Env wins, so CI can authenticate without a stored profile — the same
    // precedence the User-Agent key id already uses.
    let env_token = std::env::var("AVOCADO_CONNECT_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let (api_url, account_token) = match env_token {
        Some(t) => (
            std::env::var("AVOCADO_CONNECT_URL")
                .unwrap_or_else(|_| "https://connect.peridio.com".to_string()),
            t,
        ),
        None => {
            let cfg = crate::commands::connect::client::load_stored_config()
                .ok()
                .flatten()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{subject}: `org: {org}` is a private feed and you are not logged in.\n\
                         Run `avocado login`, or set AVOCADO_CONNECT_TOKEN for CI."
                    )
                })?;
            let (_, profile) = cfg
                .find_profile_by_org(org)
                .or_else(|| cfg.resolve_profile(None, None).ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{subject}: no Connect profile for org '{org}'.\n\
                         Run `avocado login --org {org}`."
                    )
                })?;
            (profile.api_url.clone(), profile.token.clone())
        }
    };
    // The username is for log correlation only; the verifier reads the
    // password. Using the same key id the User-Agent carries lets an operator
    // join a feed request to the client that made it.
    let key_id = short_sha256(account_token.as_bytes());
    let key = (api_url.clone(), org.to_string(), key_id.clone());
    let cache = MINTED.get_or_init(Default::default);
    // Held across the request: two stages starting at once must not both mint.
    let mut cache = cache.lock().await;
    if let Some(t) = cache.get(&key) {
        return Ok(t.clone());
    }

    // No fixed User-Agent on the client: the header is set per request, from
    // the credential that request actually uses. A client-wide `user_agent()`
    // reads the default profile, so a mint performed with an org-specific
    // profile would be attributed — and rate limited — as the default one.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .context("building the HTTP client for the feed-token mint")?;
    let url = format!(
        "{}/api/orgs/{org}/feed-tokens",
        api_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .header(
            reqwest::header::USER_AGENT,
            user_agent_for(Some(&key_id), None),
        )
        .bearer_auth(&account_token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .with_context(|| format!("{subject}: requesting a feed token from {url}"))?;

    let status = resp.status();
    if !status.is_success() {
        let hint = match status.as_u16() {
            401 => " — the stored credential was rejected. Run `avocado login` to refresh it.",
            403 => " — this account is not entitled to that org's private feed",
            404 => " — this Connect deployment does not serve feed tokens yet",
            _ => "",
        };
        bail!("{subject}: feed-token request returned {status}{hint}");
    }
    let minted: MintedFeedToken = resp
        .json()
        .await
        .with_context(|| format!("{subject}: parsing the feed-token response"))?;
    if !token_is_safe(&minted.token) {
        // Never print the token itself, even a malformed one.
        bail!("{subject}: the feed-token response carried a token with unexpected characters");
    }
    let token = FeedToken {
        key_id,
        token: minted.token,
        tier: minted.tier,
        feed_url: minted.feed_url,
    };
    cache.insert(key, token.clone());
    Ok(token)
}

/// The dnf credential for the distro feed under `distro.org`, minted once per
/// process; `None` for Avocado's public feed. For requests the CLI makes
/// itself (the snapshot pointer, preflight probes, the add-on index), which
/// must authenticate exactly as dnf will.
pub async fn distro_credential(config: &Config) -> Result<Option<(String, String)>> {
    let Some(org) = config.get_distro_org() else {
        return Ok(None);
    };
    config.validate_distro_org()?;
    let t = mint_feed_token(&org, "distro.org").await?;
    Ok(Some((t.key_id, t.token)))
}

/// A feed's URL as the host reaches it, with the TLS settings and credential
/// dnf uses for it, so a probe from the host is answered as dnf was.
#[derive(Debug, Clone, Default)]
pub struct FeedEndpoint {
    pub url: String,
    pub ca: Option<PathBuf>,
    pub tls_verify: bool,
    pub credential: Option<(String, String)>,
}

impl FeedEndpoint {
    /// A feed known only by its URL: the SDK repository, verified with the
    /// global repo TLS settings alone.
    pub fn plain(url: String) -> Self {
        Self {
            url,
            tls_verify: true,
            ..Default::default()
        }
    }
}

/// A feed after resolution: everything dnf will see, plus what the cache needs.
/// `#[serde(skip)]` marks the fields that must never reach the canonical document.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedFeed {
    pub name: String,
    pub kind: FeedKind,
    /// Fully expanded baseurl as dnf sees it (in-container path for `path:` feeds).
    /// For the distro feed: the `{repo_url}/{releasever}` prefix its repos hang off.
    /// For a built-in re-scope: the repoid glob passed to `--disablerepo`.
    pub baseurl: String,
    pub priority: u32,
    pub gpgcheck: bool,
    pub gpgkey: Option<String>,
    /// Empty = every stage.
    pub stages: BTreeSet<FeedStage>,
    pub locality: Locality,
    /// Who resolves this feed: `none`, `basic:<sha256(username)[:12]>`, or (Phase 3)
    /// an org/profile name. Identity for cache keys — never the secret, and not the
    /// raw username either, which is often an email or a token.
    pub credential_identity: String,
    pub tls_verify: bool,
    /// The organization for an `org:` feed. Recorded because it is the stable
    /// identity of the feed; the URL and token it resolves to are not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// `path:` feeds only — the path as written in config (project-relative) and
    /// the full sha256 of its `repodata/repomd.xml`. The local analogue of the
    /// snapshot pin: a different directory or new RPMs must move the stamp hash.
    ///
    /// Full, not the 12-character prefix used for identifiers elsewhere in this
    /// module. A truncated identifier only has to be unlikely to collide by
    /// accident; this one decides whether a rebuild happens, and the content it
    /// digests can come from a feed someone else controls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(skip)]
    credential: Option<(String, String)>,
    #[serde(skip)]
    ca: Option<PathBuf>,
    /// Host directory to bind-mount for `path:` feeds.
    #[serde(skip)]
    pub mount: Option<PathBuf>,
    #[serde(skip)]
    loopback_rewritten: bool,
    /// Whether this feed's loopback host is rewritten for the container, decided
    /// at resolve time from project configuration alone. Kept so the Connect path,
    /// which has no URL until the mint returns, applies the same decision.
    #[serde(skip)]
    rewrite_loopback: bool,
    /// True only for the derived `<name>-ext` half of an `org:` feed. It is not a
    /// `repos:` entry, so the lock leaves it out. `#[serde(skip)]`: the canonical
    /// document and the stamp hash already carry the half as its own feed, and a
    /// new field there would move every hash.
    #[serde(skip)]
    extension_half: bool,
    /// `(release, branch)` of an `org:` feed, set on both halves: with `org` it
    /// names the channel `<release>/orgs/<org>/<branch>` whose snapshot the lock
    /// pins. `#[serde(skip)]` for the same reason as `extension_half`: the
    /// canonical document and the stamp hash already carry the path.
    #[serde(skip)]
    org_channel: Option<(String, String)>,
    /// The `feed_url` the lock's pin for this `org:` feed was recorded against,
    /// when a pin applies. Compared with the minted one where the feed is minted
    /// for a stage that reads it, so a stage that does not read the feed needs no
    /// login to check it. `#[serde(skip)]` like the two fields above.
    #[serde(skip)]
    pinned_feed_url: Option<String>,
    /// The locator as configured, for the lock: a `url:` with `$releasever` and
    /// `$target` expanded but WITHOUT the loopback rewrite, or a `path:` exactly
    /// as written. `baseurl` is the container's view — `host.docker.internal` on
    /// an ephemeral port, or a `file://` path inside the mount — which is
    /// plumbing, not provenance, and would make the lock churn on every run.
    /// `#[serde(skip)]`: the canonical document records `baseurl` and feeds the
    /// stamp hash, so adding a field there would move every hash.
    #[serde(skip)]
    configured_locator: String,
    /// Which dnf sees the feed. Only an add-on's halves set it: its target half is
    /// for target installs (rootfs, extensions, the SDK's target sysroot) and its SDK
    /// half for the SDK host, the same split the distro feed's baked repos have.
    /// Recorded only when set, so no other feed's canonical document changes.
    #[serde(skip_serializing_if = "Placement::is_any")]
    pub placement: Placement,
}

/// The first enabled custom feed (`url:`, `path:`, `org:`) with no recorded content identity.
/// Today only a `path:` feed has one (the digest of its `repodata/repomd.xml`); a `url:` or
/// `org:` feed can change under the same name. The distro feed, built-in re-scopes and distro
/// add-ons are not custom feeds: all sit under the snapshot pin, and an add-on is the only feed
/// whose placement is not `Any`.
pub fn first_unpinned_feed(feeds: &[ResolvedFeed]) -> Option<String> {
    feeds
        .iter()
        .filter(|f| matches!(f.kind, FeedKind::Url | FeedKind::Path | FeedKind::Connect))
        .filter(|f| f.placement == Placement::Any)
        .find(|f| f.content_digest.is_none())
        .map(|f| f.name.clone())
}

/// A `path:` feed's content identity as the layer key saw it: the digest of
/// `<dir>/repodata/repomd.xml` when the feed set was resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentPin {
    pub name: String,
    pub dir: PathBuf,
    pub digest: String,
}

/// The first feed whose `repodata/repomd.xml` no longer has its pinned digest (changed or
/// gone), re-read now.
pub fn first_moved_feed(pins: &[ContentPin]) -> Option<&str> {
    pins.iter()
        .find(|p| {
            fs::read(p.dir.join("repodata").join("repomd.xml"))
                .map(|b| full_sha256(&b))
                .ok()
                .as_ref()
                != Some(&p.digest)
        })
        .map(|p| p.name.as_str())
}

/// Which side of a stage's dnf a feed is written for. See `ResolvedFeed::placement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Placement {
    #[default]
    Any,
    Host,
    Target,
}

impl Placement {
    fn is_any(&self) -> bool {
        *self == Placement::Any
    }

    fn admits(self, stage: FeedStage) -> bool {
        match self {
            Placement::Any => true,
            Placement::Host => stage.is_host(),
            Placement::Target => !stage.is_host(),
        }
    }
}

impl ResolvedFeed {
    /// The feed's URL as this host reaches it, or `None` when it has none:
    /// a path or built-in feed, a Connect feed not minted yet, or one whose
    /// loopback host was rewritten for the container.
    fn host_url(&self) -> Option<&str> {
        match self.kind {
            FeedKind::Url => Some(&self.configured_locator),
            FeedKind::Connect
                if !self.baseurl.starts_with("connect://") && !self.loopback_rewritten =>
            {
                Some(&self.baseurl)
            }
            _ => None,
        }
    }

    fn applies_to(&self, stage: FeedStage) -> bool {
        (self.stages.is_empty() || self.stages.contains(&stage.scope()))
            && self.placement.admits(stage)
    }

    /// A feed `stage` uses that is served by Connect and has no token yet, so
    /// one must be minted: an `org:` feed, or under `distro.org` the distro feed
    /// and its add-ons (which carry the distro's org).
    fn needs_minted_token(&self, stage: FeedStage) -> bool {
        matches!(
            self.kind,
            FeedKind::Connect | FeedKind::Distro | FeedKind::Url
        ) && self.org.is_some()
            && self.applies_to(stage)
            && self.credential.is_none()
    }

    fn repo_file(&self, ca_in_container: Option<&str>) -> String {
        let mut s = format!(
            "[{name}]\nname={name}\nbaseurl={base}\nenabled=1\ngpgcheck={gpg}\n",
            name = self.name,
            base = self.baseurl,
            gpg = u8::from(self.gpgcheck),
        );
        if let Some(k) = &self.gpgkey {
            s.push_str(&format!("gpgkey={k}\n"));
        }
        s.push_str(&format!("priority={}\n", self.priority));
        // A path feed keeps one baseurl while its directory is rebuilt in place,
        // and every dnf call sets check_config_file_age=0, so dnf would serve
        // the cached metadata until its default 48 h expiry. Reading a local
        // directory is cheap, so expire it on every run.
        if self.kind == FeedKind::Path {
            s.push_str("metadata_expire=0\n");
        }
        // The target half is optional because an organization may publish only
        // extensions. The extension half is required because the server always
        // publishes one. Both are written because the SDK image's dnf.conf sets
        // skip_if_unavailable=True, so leaving the extension half unset would
        // make a missing extension repository skippable too.
        if self.kind == FeedKind::Connect {
            s.push_str(if self.extension_half {
                "skip_if_unavailable=0\n"
            } else {
                "skip_if_unavailable=1\n"
            });
        }
        if let Some((u, p)) = &self.credential {
            s.push_str(&format!("username={u}\npassword={p}\n"));
        }
        if let Some(ca) = ca_in_container {
            s.push_str(&format!("sslcacert={ca}\n"));
        }
        if !self.tls_verify {
            s.push_str("sslverify=0\n");
        }
        s
    }
}

/// Every enabled feed for one target, in priority order, across all stages.
/// One document per target; consumers project it per stage by filtering on
/// `stages` (see fast-rebuilds/plan.md §4.0).
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedFeedSet {
    pub version: u32,
    pub target: String,
    pub feeds: Vec<ResolvedFeed>,
    /// True when any feed's content comes from inside the project.
    pub any_project_local: bool,
    /// True when any feed is fetched with a credential.
    pub any_credentialed: bool,
    /// Set when something precedes the distro feed, so its built-in repos must
    /// be renumbered above it at runtime.
    #[serde(skip)]
    distro_priority_base: Option<u32>,
    /// Key id of the account credential the mint actually used. When an `org:`
    /// feed resolves through a non-default profile, that is a different token
    /// than `feed_key_id()` would find, and reporting the default profile's id
    /// would attribute the requests to a credential that never made them.
    #[serde(skip)]
    minted_key_id: Option<String>,
    /// Lowest tier the mint issued this invocation. Deliberately not serialized:
    /// it is assigned by the server and can change between builds, so it must not
    /// reach the canonical document or the stamp hash.
    #[serde(skip)]
    minted_tier: Option<u32>,
    /// Add-on feeds `distro.feeds` named, checked against the distro feed's
    /// `targets.json` before the first dnf run so a typo is a clear error with
    /// a suggestion rather than a 404 from dnf.
    #[serde(skip)]
    addons: Vec<String>,
    /// `<distro feed>/<releasever>/targets.json`.
    #[serde(skip)]
    addon_index_url: Option<String>,
    /// `<distro url>/<releasever>` when the releasever is not the channel itself,
    /// i.e. a snapshot pin: the add-ons must be in that snapshot, whatever the
    /// channel's index lists today.
    #[serde(skip)]
    addon_pinned_root: Option<String>,
}

/// An `org:` feed as the pin step needs it: which channel's snapshot to pin
/// and how to reach that channel.
pub(crate) struct OrgFeedRef<'a> {
    /// The feed's name under `repos:`, which is also its key in the lock.
    pub name: &'a str,
    pub org: &'a str,
    pub release: &'a str,
    /// The branch segment of `<release>/orgs/<org>/<branch>`.
    pub branch: &'a str,
    pub ca: Option<&'a Path>,
    pub tls_verify: bool,
}

/// What a container run needs to see the resolved feeds. The tempdir holds
/// the generated `.repo` files (secrets included) and is dropped with the
/// last clone.
#[derive(Debug, Clone)]
pub struct FeedMaterialization {
    _tempdir: Arc<tempfile::TempDir>,
    /// `(host_path, container_path)` read-only bind mounts, outermost first.
    pub mounts: Vec<(PathBuf, String)>,
    pub env: Vec<(String, String)>,
    pub dnf_args: Vec<String>,
    /// The tier the mint issued, for the identity header. `None` when nothing was
    /// minted, which keeps the authenticated floor.
    pub tier: Option<u32>,
    /// Key id of the credential the mint used, when it differs from the default
    /// profile's.
    pub key_id: Option<String>,
    /// Each written feed as the host reaches it (see `ResolvedFeed::host_url`),
    /// by repo id, for probing the feed a `--repo=` restricted run used.
    pub host_feeds: HashMap<String, FeedEndpoint>,
    /// `--add-host` entries the container needs.
    pub add_hosts: Vec<String>,
    /// SHA-256 of the stage projection this was materialized from. Lets
    /// process-level caches keyed on the feed identity (kernel_resolver) tell
    /// two feed sets apart without re-deriving anything.
    pub fingerprint: String,
    /// [`first_unpinned_feed`] over the whole set this was materialized from (every stage,
    /// not only this one): the layer-sharing decision, from the same set as `fingerprint`.
    pub first_unpinned_feed: Option<String>,
    /// Every content-addressed feed in the set, with the digest the fingerprint hashed, so a
    /// layer can be checked against its feeds before it is committed.
    pub content_pins: Vec<ContentPin>,
}

impl ResolvedFeedSet {
    /// Resolve the feed set, or `None` when the project declares no feeds
    /// (the zero-cost path: behaviour is exactly today's single implicit feed).
    ///
    /// `releasever` overrides what `Config::get_releasever()` would return. It
    /// exists for the stamp hash: install commands export the snapshot pin into
    /// `AVOCADO_RELEASEVER` before hashing, `runtime build` does not — it reads
    /// the pin from the lock and passes it explicitly. Both sides must expand
    /// `$releasever` identically or every pinned project reads as stale at build
    /// time right after install declared it current. Materialization passes
    /// `None` (env, which at install time *is* the pin).
    pub fn resolve(
        config: &Config,
        target: &str,
        config_dir: &Path,
        releasever: Option<&str>,
    ) -> Result<Option<Self>> {
        let args = Config::process_container_args(config.get_sdk_container_args().as_ref())
            .unwrap_or_default();
        Self::resolve_with_container_args(config, target, config_dir, releasever, &args)
    }

    /// [`Self::resolve`] with the container arguments docker will receive from
    /// the project: variables expanded and `sdk.<target>.container_args`
    /// merged. Production callers use this one; the plain form reads only the
    /// base `sdk.container_args`.
    ///
    /// Command-line `--container-arg`s are not part of it. The resolved set is
    /// hashed into the stamp and pinned once per target per invocation, and
    /// install and build must stamp the same baseurl although each command has
    /// its own command line.
    pub fn resolve_with_container_args(
        config: &Config,
        target: &str,
        config_dir: &Path,
        releasever: Option<&str>,
        container_args: &[String],
    ) -> Result<Option<Self>> {
        Self::resolve_inner(
            config,
            target,
            config_dir,
            releasever,
            container_args,
            host_network_is_isolated_from_developer_loopback(),
        )
    }

    /// [`Self::resolve`] with the environment probe supplied by the caller:
    /// `loopback_isolated` is true when host networking would not share the
    /// developer machine's loopback (Docker Desktop, the avocado VM).
    #[cfg(test)]
    fn resolve_with_loopback_isolated(
        config: &Config,
        target: &str,
        config_dir: &Path,
        releasever: Option<&str>,
        loopback_isolated: bool,
    ) -> Result<Option<Self>> {
        let args = Config::process_container_args(config.get_sdk_container_args().as_ref())
            .unwrap_or_default();
        Self::resolve_inner(
            config,
            target,
            config_dir,
            releasever,
            &args,
            loopback_isolated,
        )
    }

    fn resolve_inner(
        config: &Config,
        target: &str,
        config_dir: &Path,
        releasever: Option<&str>,
        container_args: &[String],
        loopback_isolated: bool,
    ) -> Result<Option<Self>> {
        let repos = config.repos.as_ref();
        let distro = config.distro.as_ref();
        let feeds_list = distro.and_then(|d| d.feeds.as_ref());
        let distro_name = match distro.and_then(|d| d.repo.as_ref()) {
            Some(DistroRepoRef::Named(n)) => n.as_str(),
            _ => DEFAULT_DISTRO_FEED_NAME,
        };
        // Before the early return, so it covers every project that uses the feeds
        // system. The distro feed's URL arrives by a different route than
        // `repos.*.url` — the inline `distro.repo` block, `AVOCADO_REPO_URL`, or
        // the legacy `sdk.repo_url` — and none of those passed the userinfo check
        // named feeds get. A URL reaches the canonical document, the stamp hash
        // and dnf's own logs, so the rule has to hold wherever it came from.
        // The distro releasever is substituted into every distro-shaped baseurl, so
        // it is an INI-injection vector even though it never appears in `repos:`.
        // It can arrive from `distro.release`/`channel`, an explicit `releasever`,
        // or `AVOCADO_RELEASEVER`.
        if let Some(rv) = releasever
            .map(str::to_string)
            .or_else(|| config.get_releasever())
        {
            if rv.contains(['\n', '\r']) {
                bail!("the distro releasever must not contain a newline — it is substituted into every generated .repo");
            }
        }
        if url_has_userinfo(&config.effective_repo_url()) {
            bail!(
                "the distro feed URL carries credentials in the URL — put them in \
                 `username`/`password` on a named feed instead. A URL is recorded in \
                 the canonical document, the stamp hash and dnf's logs."
            );
        }
        config.validate_distro_org()?;
        let distro_org = config.get_distro_org();
        // `distro.org` needs the feed set even with no named feeds: it is what
        // carries the feed token to the distro's repos.
        if repos.is_none()
            && feeds_list.is_none()
            && distro_name == DEFAULT_DISTRO_FEED_NAME
            && distro_org.is_none()
        {
            return Ok(None);
        }
        let empty = HashMap::new();
        let repos = repos.unwrap_or(&empty);
        let host_network = host_network_shares_loopback(container_args, loopback_isolated);

        // Validate definitions once, independent of enablement — in name order so
        // the first error reported is the same every run.
        let mut names: Vec<&String> = repos.keys().collect();
        names.sort();
        for name in names {
            let def = &repos[name];
            if !is_valid_feed_name(name) {
                bail!("repos.{name}: feed names must match [A-Za-z0-9][A-Za-z0-9._-]* (they become dnf repo ids and file names)");
            }
            // Values are written verbatim into an INI file: a newline would inject options.
            for (field, value) in [
                ("url", &def.url),
                ("gpgkey", &def.gpgkey),
                ("username", &def.username),
                ("password", &def.password),
                ("ca", &def.ca),
                ("path", &def.path),
                // These reach the .repo through `$releasever` substitution in the
                // baseurl, so a newline in one injects an option just as surely as
                // a newline in the url itself.
                ("channel", &def.channel),
                ("releasever", &def.releasever),
            ] {
                if value.as_deref().is_some_and(|v| v.contains(['\n', '\r'])) {
                    bail!("repos.{name}: `{field}` must not contain a newline");
                }
            }
            if def
                .release
                .as_deref()
                .is_some_and(|v| v.contains(['\n', '\r']))
            {
                bail!("repos.{name}: `release` must not contain a newline");
            }
            let locators = [def.url.is_some(), def.org.is_some(), def.path.is_some()]
                .iter()
                .filter(|b| **b)
                .count();
            if name == BUILTIN_EXT_FEED {
                // The message said "only `stages` may be set" while the check only
                // looked at locators, so username, gpgkey, targets and the rest were
                // accepted and then silently ignored — the built-in's .repo file is
                // baked into the SDK image and the CLI never writes one. Silently
                // ignoring a field a user deliberately set is worse than refusing it.
                let ignored: Vec<&str> = [
                    ("url", def.url.is_some()),
                    ("org", def.org.is_some()),
                    ("path", def.path.is_some()),
                    ("release", def.release.is_some()),
                    ("channel", def.channel.is_some()),
                    ("releasever", def.releasever.is_some()),
                    ("gpgkey", def.gpgkey.is_some()),
                    ("gpgcheck", def.gpgcheck.is_some()),
                    ("targets", def.targets.is_some()),
                    ("username", def.username.is_some()),
                    ("password", def.password.is_some()),
                    ("ca", def.ca.is_some()),
                    ("tls_verify", def.tls_verify.is_some()),
                    ("rewrite_loopback", def.rewrite_loopback.is_some()),
                ]
                .into_iter()
                .filter_map(|(k, set)| set.then_some(k))
                .collect();
                if !ignored.is_empty() {
                    bail!(
                        "repos.{name}: '{BUILTIN_EXT_FEED}' is a built-in feed served by the SDK \
                         image's baked .repo files; only `stages` may be set on it, but {} {} set",
                        ignored.join(", "),
                        if ignored.len() == 1 { "is" } else { "are" }
                    );
                }
                continue;
            }
            if locators != 1 {
                bail!("repos.{name}: exactly one of `url`, `org`, or `path` is required");
            }
            if name == DEFAULT_DISTRO_FEED_NAME
                && matches!(
                    distro.and_then(|d| d.repo.as_ref()),
                    Some(DistroRepoRef::Inline(_))
                )
            {
                bail!("repos.{name}: conflicts with the inline `distro.repo` block; use `distro.repo: {name}` or drop one");
            }
            if let Some(url) = &def.url {
                if name != distro_name
                    && (def.release.is_some() || def.channel.is_some() || def.releasever.is_some())
                    && !url.contains("$releasever")
                {
                    bail!(
                        "repos.{name}: `release`/`channel` are set but `url` has no `$releasever` — write the layout explicitly, e.g. {url}/$releasever/target/$target"
                    );
                }
            }
            if def.url.as_deref().is_some_and(url_has_userinfo) {
                bail!("repos.{name}: put credentials in `username`/`password`, not in the URL — a URL is recorded in the canonical document, the stamp hash and dnf's logs");
            }
            if name == distro_name {
                let unsupported: Vec<&str> = [
                    ("path", def.path.is_some()),
                    ("username", def.username.is_some()),
                    ("password", def.password.is_some()),
                    ("gpgkey", def.gpgkey.is_some()),
                    ("gpgcheck", def.gpgcheck.is_some()),
                    ("targets", def.targets.is_some()),
                    ("stages", def.stages.is_some()),
                    ("rewrite_loopback", def.rewrite_loopback.is_some()),
                ]
                .into_iter()
                .filter_map(|(k, set)| set.then_some(k))
                .collect();
                if !unsupported.is_empty() {
                    bail!(
                        "repos.{name}: the distro feed is served by the SDK image's baked .repo files and supports only url/release/channel/releasever/ca/tls_verify; unsupported here: {}",
                        unsupported.join(", ")
                    );
                }
                // The distro feed's URL is a *base*: the CLI appends the
                // releasever and the baked .repo files hang their own paths off
                // it. A `$releasever` or `$target` written here is not expanded —
                // the substitution only runs for named feeds — so it survives
                // verbatim into a baseurl like `.../$releasever/.../2026/next`.
                // Easy to write by copying a `repos:` example, and it fails as a
                // 404 rather than as a config error, so refuse it here.
                if let Some(url) = &def.url {
                    if let Some(var) = ["$releasever", "$target"]
                        .into_iter()
                        .find(|v| url.contains(v))
                    {
                        bail!(
                            "repos.{name}: the distro feed's `url` is a base URL and must not contain `{var}` —                              the release path is appended and the SDK image's baked .repo files add the rest.                              Write just the host and any prefix, e.g. https://repo.avocadolinux.org"
                        );
                    }
                }
            }
            if def.stages.as_ref().is_some_and(|s| s.is_empty()) {
                bail!("repos.{name}: `stages` must not be empty; omit it to enable the feed at every stage");
            }
            // Both halves, not just the empty one: a `username` with no `password`
            // key at all reaches `credential` as `(user, String::new())` and writes
            // a bare `password=` into the .repo, which is the same broken auth the
            // empty check exists to prevent — just arrived at differently.
            if def.org.is_some() && (def.username.is_some() || def.password.is_some()) {
                // Before the generic credential rules: "remove username/password,
                // Connect provides it" is more use than "password is missing".
                // Minting is skipped for a feed that already has a credential, so
                // an `org:` feed carrying one would keep its `connect://<org>/...`
                // stand-in baseurl and dnf would fail to resolve it.
                bail!(
                    "repos.{name}: an `org:` feed gets its credential from Connect; \
                     remove `username`/`password` (they are for feeds Connect knows \
                     nothing about)"
                );
            }
            if def.username.is_some() && def.password.as_deref().is_none_or(str::is_empty) {
                bail!(
                    "repos.{name}: `username` is set but `password` is empty or missing — \
                     an unset environment variable interpolates to \"\""
                );
            }
            // `org` is interpolated into the mint URL, into the generated baseurl,
            // and into the .repo file. A value with a slash, whitespace or a
            // newline could reshape the request path or inject an extra line into
            // the .repo, so it has to be one URL-safe segment. Same rule as feed
            // names, for the same reason.
            if def.org.is_some() {
                // `<name>-ext` is the derived extension half of this feed; a
                // `repos:` entry with that name would resolve under the same
                // repoid.
                if repos.contains_key(&format!("{name}-ext")) {
                    bail!(
                        "repos.{name}-ext: the name is taken by the extension half of the \
                         `org:` feed `{name}`; rename it"
                    );
                }
                // The built-in re-scope disables repos by `BUILTIN_EXT_REPO_GLOB`;
                // a derived half matching it would be dropped by dnf.
                if format!("{name}-ext").ends_with(BUILTIN_EXT_REPO_GLOB.trim_start_matches('*')) {
                    bail!(
                        "repos.{name}: the extension half `{name}-ext` of this `org:` feed \
                         matches the built-in `{BUILTIN_EXT_REPO_GLOB}` repository glob and \
                         would be dropped by dnf; rename the feed so it does not end in `-target`"
                    );
                }
                // `channel` becomes the branch segment in
                // `.../orgs/<org>/<branch>/...`, so it needs exactly the same rule
                // as the org: a slash or a space produces a malformed path, and the
                // server parses those segments.
                if let Some(branch) = &def.channel {
                    if !is_valid_feed_name(branch) {
                        bail!(
                            "repos.{name}: `channel: {branch}` is the branch segment of a \
                             Connect feed path and must match [A-Za-z0-9][A-Za-z0-9._-]*"
                        );
                    }
                }
            }
            if let Some(org) = &def.org {
                Config::validate_org_uuid_case(org, &format!("repos.{name}.org"))?;
                if !is_valid_feed_name(org) {
                    bail!(
                        "repos.{name}: `org: {org}` must be a single path segment matching \
                         [A-Za-z0-9][A-Za-z0-9._-]* — it is interpolated into a URL and into \
                         the generated .repo"
                    );
                }
            }
            if def.password.is_some() && def.username.is_none() {
                bail!("repos.{name}: `password` requires `username`");
            }
        }
        // Under `distro.org` the built-in repos carry the org's token. A named
        // feed is written as a repo of the same id, so one that shares a
        // built-in id would shadow or be shadowed by it: refuse the ids the
        // SDK image and the SDK metadata RPM use.
        if distro_org.is_some() {
            let target_prefix = format!("{target}-");
            let mut names: Vec<&String> = repos.keys().collect();
            names.sort();
            if let Some(name) = names
                .into_iter()
                .filter(|n| n.as_str() != BUILTIN_EXT_FEED)
                .find(|n| n.as_str() == "avocado-sdk" || n.starts_with(&target_prefix))
            {
                bail!(
                    "repos.{name}: with `distro.org` set, the names `avocado-sdk` and \
                     `{target_prefix}*` belong to the distro's own repositories, which \
                     carry the org's feed token; rename this feed"
                );
            }
            // Not caught above (`<target>` has no `<target>-` prefix), yet the
            // derived `<target>-ext` half falls inside that reserved namespace.
            if repos.get(target).is_some_and(|d| d.org.is_some()) {
                bail!(
                    "repos.{target}: with `distro.org` set, the extension half `{target}-ext` \
                     of this `org:` feed falls under the distro's own `{target}-*` \
                     repositories; rename this feed"
                );
            }
        }
        if distro_name != DEFAULT_DISTRO_FEED_NAME && !repos.contains_key(distro_name) {
            bail!("distro.repo names '{distro_name}' but repos: does not define it");
        }

        // Enablement order: distro.feeds, with the distro feed implicitly first
        // unless the user placed it explicitly.
        let repo_url = config.effective_repo_url();
        let mut order: Vec<String> = Vec::new();
        let mut addons: HashMap<String, RepoDef> = HashMap::new();
        let mut addon_names: Vec<String> = Vec::new();
        let mut addon_placement: HashMap<String, Placement> = HashMap::new();
        for n in feeds_list.cloned().unwrap_or_default() {
            if n == BUILTIN_EXT_FEED {
                bail!("distro.feeds: '{BUILTIN_EXT_FEED}' is a built-in; re-scope it under repos:, don't list it");
            }
            if n == distro_name || repos.contains_key(&n) {
                order.push(n);
                continue;
            }
            // A name `repos:` does not define is an add-on the distro feed
            // publishes beside its own repos: `target/<target>-<name>` and
            // `sdk/<target>-<name>`, always both, so the project names it once
            // and never says where it lives.
            //
            // A near-miss of a name `repos:` does define is far likelier a typo than
            // an add-on, and reading it as one would turn a config error into a 404.
            let limit = (n.chars().count() / 3).max(1);
            if let Some(near) = repos
                .keys()
                .map(|k| {
                    (
                        strsim::osa_distance(&n.to_lowercase(), &k.to_lowercase()),
                        k,
                    )
                })
                .filter(|(d, _)| *d <= limit)
                .min()
                .map(|(_, k)| k)
            {
                bail!(
                    "distro.feeds names '{n}' but repos: does not define it; did you mean '{near}'? \
                     (A name repos: does not define is read as an add-on feed of the distro.)"
                );
            }
            if !is_valid_feed_name(&n) {
                bail!("distro.feeds: '{n}' must match [A-Za-z0-9][A-Za-z0-9._-]* (it names a repo id and a feed path)");
            }
            if let Some(base) = n.strip_suffix(ADDON_SDK_SUFFIX) {
                bail!("distro.feeds: list the add-on '{base}', not '{n}': an add-on's SDK half comes with it");
            }
            if n == "ext" || n.ends_with("-ext") {
                bail!("distro.feeds: '{n}' is not an add-on name: the <target>-ext repo is the built-in extension feed");
            }
            let sdk = format!("{n}{ADDON_SDK_SUFFIX}");
            if repos.contains_key(&sdk) {
                bail!("distro.feeds: '{n}' is an add-on feed, whose SDK half is named '{sdk}'; repos: defines '{sdk}' too");
            }
            addon_names.push(n.clone());
            for (name, scope, placement) in [
                (&n, "target", Placement::Target),
                (&sdk, "sdk", Placement::Host),
            ] {
                let url = format!(
                    "{}/$releasever/{scope}/$target-{n}",
                    repo_url.trim_end_matches('/')
                );
                // Served beside the distro feed, so reached with its TLS settings
                // and, from an org's private feed, its token. The org is not a
                // locator here (the URL is): it only marks the feed as minted.
                addons.insert(
                    name.clone(),
                    RepoDef {
                        url: Some(url),
                        ca: config.get_repo_ca(),
                        tls_verify: Some(!config.get_repo_insecure()),
                        org: distro_org.clone(),
                        ..Default::default()
                    },
                );
                addon_placement.insert(name.clone(), placement);
                order.push(name.clone());
            }
        }
        if !order.iter().any(|n| n == distro_name) {
            order.insert(0, distro_name.to_string());
        }
        {
            let mut seen = BTreeSet::new();
            for n in &order {
                if !seen.insert(n) {
                    bail!("distro.feeds lists '{n}' more than once");
                }
            }
        }

        let distro_releasever = releasever
            .map(str::to_string)
            .or_else(|| config.get_releasever());
        let mut feeds = Vec::new();
        let mut distro_priority_base = None;
        // The pins an `org:` feed reads its snapshot from. Read here, and not
        // handed in, because every caller that resolves the set (the stamp hash,
        // the preflight, the materialization) has to land on the same paths.
        let feed_pins = if repos.values().any(|d| d.org.is_some()) {
            Some(
                crate::utils::lockfile::LockFile::load(config_dir).with_context(|| {
                    format!("reading the org feed pins in {}", config_dir.display())
                })?,
            )
        } else {
            None
        };

        for (k, name) in order.iter().enumerate() {
            let priority = PRIORITY_STEP * (k as u32 + 1);
            if name == distro_name {
                if k > 0 {
                    distro_priority_base = Some(priority);
                }
                feeds.push(ResolvedFeed {
                    configured_locator: match &distro_releasever {
                        Some(rv) => format!("{}/{rv}", repo_url.trim_end_matches('/')),
                        None => repo_url.clone(),
                    },
                    name: name.clone(),
                    kind: FeedKind::Distro,
                    baseurl: match &distro_releasever {
                        Some(rv) => format!("{}/{rv}", repo_url.trim_end_matches('/')),
                        None => repo_url.clone(),
                    },
                    priority,
                    gpgcheck: false,
                    gpgkey: None,
                    stages: BTreeSet::new(),
                    locality: Locality::Shared,
                    // Same identity rule as an `org:` feed: the org, never the
                    // token, which changes every mint.
                    credential_identity: match &distro_org {
                        Some(o) => format!("connect:{o}"),
                        None => "none".into(),
                    },
                    tls_verify: !config.get_repo_insecure(),
                    org: distro_org.clone(),
                    source: None,
                    content_digest: None,
                    credential: None,
                    ca: None,
                    mount: None,
                    loopback_rewritten: false,
                    rewrite_loopback: false,
                    extension_half: false,
                    org_channel: None,
                    pinned_feed_url: None,
                    placement: Placement::Any,
                });
                continue;
            }
            let def = repos.get(name).unwrap_or_else(|| &addons[name]);
            if let Some(targets) = &def.targets {
                if !targets.iter().any(|t| t == target) {
                    continue;
                }
            }
            let stages: BTreeSet<FeedStage> = def.stages.iter().flatten().copied().collect();
            let feed_releasever = def
                .releasever
                .clone()
                .or_else(|| match (&def.release, &def.channel) {
                    (Some(r), Some(c)) => Some(format!("{r}/{c}")),
                    _ => None,
                })
                .or_else(|| distro_releasever.clone());
            let credential = def
                .username
                .as_ref()
                .map(|u| (u.clone(), def.password.clone().unwrap_or_default()));
            let credential_identity = match (&def.org, &def.username) {
                // The org is the stable identity of a Connect feed. The token it
                // resolves to changes every build and must never appear here: this
                // string goes into the canonical document and the stamp hash.
                (Some(o), _) => format!("connect:{o}"),
                (None, Some(u)) => format!("basic:{}", short_sha256(u.as_bytes())),
                (None, None) => "none".to_string(),
            };
            // From project configuration alone: command-line container args are
            // not consulted, so install and build stamp the same baseurl. An
            // explicit key wins over detection.
            let rewrite = def.rewrite_loopback.unwrap_or(!host_network);
            let common = |kind,
                          baseurl,
                          locality,
                          mount: Option<PathBuf>,
                          loopback_rewritten,
                          configured_locator: String| {
                ResolvedFeed {
                    configured_locator,
                    org: def.org.clone(),
                    source: def.path.clone(),
                    // Digest of the repodata as it stands now. Absent repodata is reported
                    // at materialize time; here it simply leaves the digest unset.
                    content_digest: mount
                        .as_ref()
                        .and_then(|m| fs::read(m.join("repodata").join("repomd.xml")).ok())
                        .map(|b| full_sha256(&b)),
                    name: name.clone(),
                    kind,
                    baseurl,
                    priority,
                    gpgcheck: def.gpgcheck.unwrap_or(def.gpgkey.is_some()),
                    gpgkey: def.gpgkey.clone(),
                    stages: stages.clone(),
                    locality,
                    credential_identity: credential_identity.clone(),
                    tls_verify: def.tls_verify.unwrap_or(true),
                    credential: credential.clone(),
                    ca: def.ca.as_ref().map(|c| resolve_relative(config_dir, c)),
                    mount,
                    loopback_rewritten,
                    rewrite_loopback: rewrite,
                    extension_half: false,
                    org_channel: None,
                    pinned_feed_url: None,
                    placement: addon_placement.get(name).copied().unwrap_or_default(),
                }
            };

            if let Some(url) = &def.url {
                let mut expanded = url.replace("$target", target);
                if let Some(rv) = &feed_releasever {
                    expanded = expanded.replace("$releasever", rv);
                }
                // The pre-rewrite form is what the lock records: the rewrite is
                // container reachability, and on an ephemeral port it would make
                // the lock churn every run.
                let configured = expanded.clone();
                let (expanded, rewritten) = if rewrite {
                    rewrite_loopback(&expanded)
                } else {
                    (expanded, false)
                };
                feeds.push(common(
                    FeedKind::Url,
                    expanded,
                    Locality::Shared,
                    None,
                    rewritten,
                    configured,
                ));
            } else if let Some(org) = &def.org {
                // The private tree mirrors the public one, so an org feed is just a
                // distro-shaped feed whose releasever is `<rel>/orgs/<org>/<branch>`.
                // That is why no new path construction is needed here.
                let rel = def
                    .release
                    .clone()
                    .or_else(|| config.get_distro_release())
                    .unwrap_or_else(|| "2026".to_string());
                let branch = def.channel.clone().unwrap_or_else(|| "main".to_string());
                let path = format!("{rel}/orgs/{org}/{branch}/target/{target}");
                // A stand-in host, replaced with the minted `feed_url` at
                // materialize time. Recording it rather than the real URL keeps the
                // canonical document stable across builds and keeps a server-side
                // URL change out of the stamp hash — the org is the input, the host
                // is a detail of how it was served today.
                let placeholder = format!("connect://{org}/{path}");
                // The snapshot the lock pins for this feed moves it, and its
                // extension half, under `snapshots/<id>`, which mirrors the
                // channel's tree. A pin recorded for another release, channel or
                // org is not applied here: the pin step refuses it, so a feed
                // never silently reads the head instead. The lock keeps the
                // unpinned `configured_locator`, so a new pin does not churn it.
                let pin = feed_pins
                    .as_ref()
                    .and_then(|lock| lock.get_feed_snapshot(target, name))
                    .filter(|p| crate::utils::snapshot::pin_is_for(p, &rel, &branch, Some(org)));
                let pinned_feed_url = pin.and_then(|p| p.repo_url.clone());
                let baseurl = match pin {
                    Some(p) if !crate::utils::snapshot::is_safe_snapshot_id(&p.snapshot) => bail!(
                        "repos.{name}: avocado.lock pins snapshot {:?}, which is not one path \
                         segment. Run `avocado update` to re-pin.",
                        p.snapshot
                    ),
                    Some(p) => format!(
                        "connect://{org}/{rel}/orgs/{org}/{branch}/snapshots/{}/target/{target}",
                        p.snapshot
                    ),
                    None => placeholder.clone(),
                };
                let mut target_half = common(
                    FeedKind::Connect,
                    baseurl,
                    Locality::Shared,
                    None,
                    false,
                    placeholder,
                );
                target_half.org_channel = Some((rel, branch));
                target_half.pinned_feed_url = pinned_feed_url;
                // Extension packages are published beside the target tree under
                // `<target>-ext`. The clone keeps every other field, so it takes no
                // priority slot of its own and the per-process mint cache serves
                // both halves with one token.
                let mut ext_half = target_half.clone();
                ext_half.name = format!("{name}-ext");
                ext_half.extension_half = true;
                ext_half.baseurl = format!("{}-ext", target_half.baseurl);
                ext_half.configured_locator = format!("{}-ext", target_half.configured_locator);
                feeds.push(target_half);
                feeds.push(ext_half);
            } else if let Some(p) = &def.path {
                let host = resolve_relative(config_dir, p);
                let in_container = format!("{CONTAINER_FEEDS_DIR}/paths/{name}");
                feeds.push(common(
                    FeedKind::Path,
                    format!("file://{in_container}"),
                    Locality::ProjectLocal,
                    Some(host),
                    false,
                    // As written in the config, not the in-container mount path.
                    p.clone(),
                ));
            }
        }

        // Built-in re-scopes ride along at the distro feed's slot for the record.
        if let Some(def) = repos.get(BUILTIN_EXT_FEED) {
            let distro_prio = feeds
                .iter()
                .find(|f| f.kind == FeedKind::Distro)
                .map(|f| f.priority)
                .unwrap_or(PRIORITY_STEP);
            feeds.push(ResolvedFeed {
                configured_locator: BUILTIN_EXT_REPO_GLOB.into(),
                name: BUILTIN_EXT_FEED.into(),
                kind: FeedKind::Builtin,
                baseurl: BUILTIN_EXT_REPO_GLOB.into(),
                priority: distro_prio + 4,
                gpgcheck: false,
                gpgkey: None,
                stages: def.stages.iter().flatten().copied().collect(),
                locality: Locality::Shared,
                credential_identity: "none".into(),
                tls_verify: true,
                org: None,
                source: None,
                content_digest: None,
                credential: None,
                ca: None,
                mount: None,
                loopback_rewritten: false,
                extension_half: false,
                org_channel: None,
                pinned_feed_url: None,
                rewrite_loopback: false,
                placement: Placement::Any,
            });
        }

        // The channel's index, not the releasever's: a snapshot pin resolves feeds
        // under `<release>/<channel>/snapshots/<id>`, which carries no targets.json.
        let addon_index_root = match (
            config.get_distro_release(),
            config.get_distro_feed_channel(),
        ) {
            (Some(r), Some(c)) => Some(format!("{r}/{c}")),
            _ => distro_releasever.clone(),
        };
        let addon_pinned_root = match (&addon_index_root, &distro_releasever) {
            (Some(channel), Some(rv)) if channel != rv => {
                Some(format!("{}/{rv}", repo_url.trim_end_matches('/')))
            }
            _ => None,
        };
        let addon_index_url = addon_index_root
            .map(|rv| format!("{}/{rv}/targets.json", repo_url.trim_end_matches('/')));
        Ok(Some(Self {
            minted_tier: None,
            minted_key_id: None,
            addons: addon_names,
            addon_index_url,
            addon_pinned_root,
            version: CANONICAL_VERSION,
            target: target.to_string(),
            any_project_local: feeds.iter().any(|f| f.locality == Locality::ProjectLocal),
            any_credentialed: feeds.iter().any(|f| f.credential.is_some()),
            feeds,
            distro_priority_base,
        }))
    }

    /// The `org:` feeds of this set, one per `repos:` entry: the target half,
    /// which stands for the extension half too, since both are published in the
    /// same snapshot.
    pub(crate) fn org_feeds(&self) -> Vec<OrgFeedRef<'_>> {
        self.feeds
            .iter()
            .filter(|f| f.kind == FeedKind::Connect && !f.extension_half)
            .filter_map(|f| {
                let (release, branch) = f.org_channel.as_ref()?;
                Some(OrgFeedRef {
                    name: &f.name,
                    org: f.org.as_deref()?,
                    release,
                    branch,
                    ca: f.ca.as_deref(),
                    tls_verify: f.tls_verify,
                })
            })
            .collect()
    }

    /// The [`Self::org_feeds`] that `stage` reads: the ones its `stages:` scope
    /// admits, which are the only ones a command materializing `stage` mints for
    /// and so the only ones it pins.
    pub(crate) fn org_feeds_for(&self, stage: FeedStage) -> Vec<OrgFeedRef<'_>> {
        let applies: Vec<&str> = self
            .feeds
            .iter()
            .filter(|f| f.applies_to(stage))
            .map(|f| f.name.as_str())
            .collect();
        self.org_feeds()
            .into_iter()
            .filter(|f| applies.contains(&f.name))
            .collect()
    }

    /// Take the pins `fresh` resolved for feeds this set has not minted yet.
    /// A set adopted for the invocation by a stage that did not read an `org:`
    /// feed still carries it unpinned, and a later stage that does read it pins it
    /// in the lock; without this that stage would read the live channel head.
    /// Returns whether anything changed, so the caller can write the document again.
    pub(crate) fn adopt_pins_from(&mut self, fresh: &ResolvedFeedSet) -> bool {
        let mut changed = false;
        for f in &mut self.feeds {
            if f.credential.is_some() || f.pinned_feed_url.is_some() {
                continue;
            }
            let pinned = fresh.feeds.iter().find(|g| {
                g.name == f.name
                    && g.extension_half == f.extension_half
                    && g.pinned_feed_url.is_some()
            });
            if let Some(g) = pinned {
                f.baseurl = g.baseurl.clone();
                f.pinned_feed_url = g.pinned_feed_url.clone();
                changed = true;
            }
        }
        changed
    }

    /// The canonical document: deterministic, secret-free, what the cache hashes.
    pub fn canonical_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("serializing feed set")
    }

    /// The per-stage view the build cache hashes: the feeds visible at `stage`,
    /// with each feed's `stages` field dropped so two stages that see the same
    /// feed set hash identically. Same serialization as [`Self::canonical_json`];
    /// the drop-`stages` rule lives here, next to the struct whose field order
    /// defines it (fast-rebuilds/plan.md §4.0).
    pub fn stage_projection_json(&self, stage: FeedStage) -> Result<String> {
        self.projection_json(stage, false)
    }

    /// The stage projection with each content-addressed feed (a `path:` feed that has a
    /// `content_digest`) identified by that digest alone: its `baseurl` (a mount path
    /// that does not move when the RPMs do) and `source` are dropped. This is what the
    /// layer key hashes, so a changed directory changes the key and the same content
    /// at another path shares it. The stamp hash keeps the full projection.
    fn layer_key_projection_json(&self, stage: FeedStage) -> Result<String> {
        self.projection_json(stage, true)
    }

    /// SHA-256 of [`Self::layer_key_projection_json`]: `FeedMaterialization::fingerprint`.
    /// Needs no minted token, so a test can key an `org:` feed without the network.
    pub(crate) fn layer_key_fingerprint(&self, stage: FeedStage) -> Result<String> {
        Ok(full_sha256(
            self.layer_key_projection_json(stage)?.as_bytes(),
        ))
    }

    fn projection_json(&self, stage: FeedStage, content_addressed: bool) -> Result<String> {
        let mut v = serde_json::to_value(self).context("serializing feed set")?;
        let stage_name = stage.to_string();
        if let Some(feeds) = v.get_mut("feeds").and_then(|f| f.as_array_mut()) {
            // A built-in that does NOT apply to this stage is not absent from the
            // build — it is actively disabled with `--disablerepo`, which changes
            // what dnf resolves. Dropping it here would make "avocado-ext scoped
            // away from rootfs" hash identically to "no re-scope at all", so the
            // rootfs sysroot would not rebuild when a user scopes the extension
            // repositories out of it. Mark it instead of removing it.
            for f in feeds.iter_mut() {
                let applies = f.get("stages").and_then(|s| s.as_array()).is_none_or(|s| {
                    s.is_empty() || s.iter().any(|x| x.as_str() == Some(&stage_name))
                });
                let builtin = f.get("kind").and_then(|k| k.as_str()) == Some("builtin");
                if builtin && !applies {
                    if let Some(o) = f.as_object_mut() {
                        o.insert("disabled_at_stage".into(), serde_json::Value::Bool(true));
                    }
                }
            }
            let host = stage.is_host();
            feeds.retain(|f| match f.get("placement").and_then(|p| p.as_str()) {
                Some("host") => host,
                Some("target") => !host,
                _ => true,
            });
            feeds.retain(|f| {
                if f.get("disabled_at_stage").is_some() {
                    return true;
                }
                f.get("stages").and_then(|s| s.as_array()).is_none_or(|s| {
                    s.is_empty() || s.iter().any(|x| x.as_str() == Some(&stage_name))
                })
            });
            for f in feeds.iter_mut() {
                if let Some(o) = f.as_object_mut() {
                    o.remove("stages");
                    if content_addressed && o.contains_key("content_digest") {
                        o.remove("baseurl");
                        o.remove("source");
                    }
                }
            }
        }
        serde_json::to_string_pretty(&v).context("serializing feed projection")
    }

    /// Check every add-on feed against the channel's `targets.json`, with a client
    /// carrying the distro feed's TLS settings. The index is advisory: when it
    /// cannot be read the check is skipped with a warning and dnf reports whatever
    /// is really missing.
    pub async fn check_addons(&self, client: &reqwest::Client) -> Result<()> {
        if self.addons.is_empty() || crate::utils::offline::is_offline() {
            return Ok(());
        }
        let Some(url) = self.addon_index_url.clone() else {
            crate::utils::output::print_info(
                "no distro release/channel, so add-on feeds are not checked against targets.json",
                crate::utils::output::OutputLevel::Normal,
            );
            return Ok(());
        };
        // Under `distro.org` the index sits behind the org's feed token.
        let cred = self
            .feeds
            .iter()
            .find(|f| f.kind == FeedKind::Distro)
            .and_then(|f| f.org.as_deref());
        let cred = match cred {
            Some(org) => {
                let t = mint_feed_token(org, "distro.org").await?;
                Some((t.key_id, t.token))
            }
            None => None,
        };
        let fetched = async {
            authorize_feed(client.get(&url), cred.as_ref())
                .send()
                .await?
                .error_for_status()?
                .json::<HashMap<String, Vec<String>>>()
                .await
        }
        .await;
        let index = match fetched {
            Ok(index) => Some(index),
            Err(e) => {
                crate::utils::output::print_warning(
                    &format!("could not read {url} to check add-on feeds ({e}); dnf will report any that are missing"),
                    crate::utils::output::OutputLevel::Normal,
                );
                None
            }
        };
        let Some(pin) = &self.addon_pinned_root else {
            return index.map_or(Ok(()), |i| {
                check_addons_against(&i, &self.target, &self.addons)
            });
        };
        // Pinned: what counts is the snapshot, which keeps the add-ons it was published
        // with even after the channel's index moves on. The index only explains a miss.
        for addon in &self.addons {
            for scope in ["target", "sdk"] {
                let repomd = format!("{pin}/{scope}/{}-{addon}/repodata/repomd.xml", self.target);
                match authorize_feed(client.head(&repomd), cred.as_ref())
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => continue,
                    Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => {
                        if let Some(index) = &index {
                            check_addons_against(index, &self.target, std::slice::from_ref(addon))?;
                        }
                        bail!(
                            "distro.feeds: the pinned snapshot {pin} has no add-on feed '{addon}' for {}; \
                             `avocado update` moves the pin to the channel's current snapshot",
                            self.target
                        );
                    }
                    other => {
                        crate::utils::output::print_warning(
                            &format!("could not check {repomd} ({other:?}); dnf will report it if it is missing"),
                            crate::utils::output::OutputLevel::Normal,
                        );
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Exchange the account credential for a short-lived feed token for every
    /// `org:` feed, and adopt the base URL the mint hands back.
    ///
    /// Deliberately **not** part of `resolve`. The token changes on every mint, so
    /// letting it near the stamp hash or the canonical document would invalidate
    /// every cached sysroot once per build. `resolve` records `connect:<org>` as
    /// the credential identity and a `connect://` stand-in as the URL; this
    /// fills in the real host and the secret, in memory, for the life of one
    /// invocation. The canonical document is written before this runs.
    ///
    /// Runs per stage: only feeds in scope for `stage` are minted, and only when
    /// they have no token yet.
    ///
    /// Returns the **lowest** tier issued, which the caller mirrors into the
    /// User-Agent so the edge can pick a rate-limit bucket. Lowest, not highest:
    /// dnf sends one header for every feed in a run, so claiming the best tier
    /// would ask for a ceiling one of the feeds was never granted. The CLI never
    /// *asks* for a tier either way — it is an entitlement the server computes.
    pub async fn resolve_connect_credentials(&mut self, stage: FeedStage) -> Result<Option<u32>> {
        // Only what this stage will actually use, and only once per feed. Minting
        // every `org:` feed regardless of stage made `stages:` mean less for a
        // private feed than for any other kind: a command whose stage excluded the
        // feed still needed a login and a network round trip. Later stages reuse
        // what earlier ones minted, so a feed is minted at most once per
        // invocation, and never at all if no stage needs it.
        if !self.feeds.iter().any(|f| f.needs_minted_token(stage)) {
            return Ok(self.minted_tier);
        }
        // A token is short-lived and minted over HTTPS, so nothing recorded can
        // stand in for it. Fail before any socket opens, naming the feed.
        if crate::utils::offline::is_offline() {
            let names: Vec<&str> = self
                .feeds
                .iter()
                .filter(|f| f.needs_minted_token(stage))
                .map(|f| f.name.as_str())
                .collect();
            anyhow::bail!(
                "--offline cannot mint the Connect feed token for {}; run without --offline or disable the feed for this stage",
                names
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        // The lowest tier, not the highest: the tier is a claim the edge uses to
        // pick a rate-limit bucket, and over-claiming would ask for a ceiling one
        // of the feeds was never granted. Under-claiming only costs throughput.
        // Seeded from whatever an earlier stage already minted, so a later stage
        // does not forget it.
        let mut lowest: Option<u32> = self.minted_tier;
        let mut self_key_id: Option<String> = self.minted_key_id.clone();
        let mut key_seen = self.minted_key_id.is_some();
        for feed in self
            .feeds
            .iter_mut()
            .filter(|f| f.needs_minted_token(stage))
        {
            let org = feed.org.clone().ok_or_else(|| {
                anyhow::anyhow!("repos.{}: a Connect feed without an org", feed.name)
            })?;
            // The distro feed and its add-ons are configured by `distro.org`;
            // naming them `repos.<name>` would point at a block that isn't there.
            let subject = if feed.kind == FeedKind::Connect {
                format!("repos.{}", feed.name)
            } else {
                "distro.org".to_string()
            };
            let minted = mint_feed_token(&org, &subject).await?;

            // The pin was recorded against a feed host. Read from another one
            // it is not the pin that was recorded, and the lock's way out is a
            // re-pin. Checked here, where the feed is minted for a stage that
            // reads it, and not where the pin is found, so a stage that does
            // not read the feed needs no login for it.
            if let Some(recorded) = &feed.pinned_feed_url {
                if recorded.trim_end_matches('/') != minted.feed_url.trim_end_matches('/') {
                    bail!(
                        "{subject}: avocado.lock pins this feed's snapshot from a different feed \
                         host than Connect serves it from now (feed host changed; only a change of \
                         release or channel re-pins by itself). {}",
                        crate::utils::snapshot::repin_advice(&self.target)
                    );
                }
            }

            // Only an `org:` feed takes its URL from the mint. The distro feed and
            // its add-ons already point at the private base, through the SDK
            // image's built-in repo files and `repo_url`, and need just the token.
            if feed.kind == FeedKind::Connect {
                // `connect://<org>/<path>` -> `<feed_url>/<path>`.
                // Fail loudly. `unwrap_or_default()` here would yield an empty path and
                // a baseurl pointing at the feed ROOT rather than the org's subtree —
                // dnf would then read someone else's metadata, or nothing, and report
                // it as a broken feed. A Connect feed reaching this point without its
                // stand-in is a logic error in resolve, not a user mistake.
                let prefix = format!("connect://{org}/");
                let path = feed
                    .baseurl
                    .strip_prefix(&prefix)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "repos.{}: internal error — expected the placeholder {prefix:?} but found {:?}",
                            feed.name,
                            feed.baseurl
                        )
                    })?
                    .to_string();
                // The mint hands back a host the CLI can reach; dnf reaches it from
                // inside the container, where loopback means the container itself.
                // `url:` feeds are rewritten at resolve time, but a Connect feed has no
                // URL until now, so it has to happen here or a local Connect silently
                // resolves to nothing.
                let minted_url = format!("{}/{path}", minted.feed_url.trim_end_matches('/'));
                let (baseurl, rewritten) = if feed.rewrite_loopback {
                    rewrite_loopback(&minted_url)
                } else {
                    (minted_url, false)
                };
                feed.baseurl = baseurl;
                feed.loopback_rewritten = rewritten;
            }
            // The identity header must name the credential that actually made the
            // request. `feed_key_id()` reads the default profile; an `org:` feed
            // may have resolved through a different one, and then the rate limiter
            // and the access log would both be attributing to the wrong client.
            //
            // dnf sends ONE User-Agent for every feed in a run, so with two `org:`
            // feeds minted under different credentials there is no honest single
            // answer. Claiming the last one attributes the other's traffic to a
            // credential that never made it, so a disagreement clears the field
            // and the header falls back to the default profile.
            match &self_key_id {
                None if !key_seen => self_key_id = Some(minted.key_id.clone()),
                Some(seen) if seen == &minted.key_id => {}
                _ => self_key_id = None,
            }
            key_seen = true;
            feed.credential = Some((minted.key_id, minted.token));
            if let Some(t) = minted.tier {
                lowest = Some(lowest.map_or(t, |l: u32| l.min(t)));
            }
        }
        self.minted_tier = lowest;
        self.minted_key_id = self_key_id;
        Ok(lowest)
    }

    /// The feed set as a lockfile record, in priority order.
    ///
    /// The whole set, not the stage-filtered view: `stages:` decides which feeds a
    /// given step sees, but the lock answers "what was this target resolved
    /// against", so each feed carries its own stage list instead.
    ///
    /// Built-in re-scopes are left out. They are served by the `.repo` files baked
    /// into the SDK image and have a repoid glob rather than a URL, so recording
    /// one as a source would describe something that is not one. Their effect on
    /// resolution is already in the stamp projection. The derived extension half
    /// of an `org:` feed is left out too: it is not a `repos:` entry, so the lock
    /// keeps one record per entry and the target half's url implies it.
    pub fn locked_feeds(&self) -> Vec<crate::utils::lockfile::LockedFeed> {
        self.feeds
            .iter()
            .filter(|f| f.kind != FeedKind::Builtin && !f.extension_half)
            .map(|f| crate::utils::lockfile::LockedFeed {
                name: f.name.clone(),
                position: f.priority,
                url: f.configured_locator.clone(),
                digest: f.content_digest.clone(),
                stages: if f.stages.is_empty() {
                    None
                } else {
                    Some(f.stages.iter().map(|s| s.to_string()).collect())
                },
            })
            .collect()
    }

    /// Write the canonical document to `<config_dir>/.avocado/feeds/<target>.json`.
    pub fn write_canonical(&self, config_dir: &Path) -> Result<PathBuf> {
        let dir = config_dir.join(".avocado").join("feeds");
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join(format!("{}.json", self.target));
        // Write-then-rename, with a UNIQUE temp name. A fixed `<target>.json.tmp`
        // was not actually atomic across processes: two avocado runs resolving the
        // same target would write the same temp path and one could rename the
        // other's half-written file into place, or rename it out from under the
        // other's rename. `NamedTempFile` gives each writer its own.
        let mut tmp = tempfile::Builder::new()
            .prefix(&format!("{}.json.", self.target))
            .suffix(".tmp")
            .tempfile_in(&dir)
            .with_context(|| format!("creating a temp file in {}", dir.display()))?;
        std::io::Write::write_all(tmp.as_file_mut(), self.canonical_json()?.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        tmp.persist(&path)
            .with_context(|| format!("replacing {}", path.display()))?;
        Ok(path)
    }

    /// Generate the per-stage `.repo` files and everything the container run
    /// needs to see them.
    /// Materialize into a fresh throwaway root. Tests want isolation; production
    /// deliberately shares one root per invocation (see `materialize_in`).
    #[cfg(test)]
    pub fn materialize(&self, stage: FeedStage) -> Result<FeedMaterialization> {
        let root = Arc::new(
            tempfile::Builder::new()
                .prefix("avocado-feeds-test-")
                .tempdir()
                .context("creating a test feeds dir")?,
        );
        self.materialize_in(stage, &root)
    }

    /// Write this stage's `.repo` files under `root`, and describe the mount and
    /// environment a container needs to see them.
    ///
    /// `root` is one directory per **invocation**, not per step, and it is the
    /// mount for every container the invocation starts. That matters for more
    /// than tidiness: the mount list is part of a container's shape, so a
    /// per-step directory would give every dnf step a unique shape and defeat
    /// container reuse exactly where it is most valuable. Each stage gets its own
    /// subdirectory and `AVOCADO_FEEDS_DIR` selects it, so the shape is identical
    /// across steps while dnf still sees only the feeds scoped to its stage.
    ///
    /// The trade this makes, deliberately: every step in an invocation can read
    /// every stage's credentials from the mount, where a per-step directory
    /// showed each step only its own. For a developer building their own project
    /// that is the same trust boundary as the source tree already being executed.
    /// It would not be acceptable if extension builds ever run untrusted code in
    /// that container, which is the condition that would invalidate this.
    pub fn materialize_in(
        &self,
        stage: FeedStage,
        root: &Arc<tempfile::TempDir>,
    ) -> Result<FeedMaterialization> {
        let root = root.clone();
        let root_path = root.path();
        let stage_dir = root_path.join(stage.dir_name());
        // Both scope dirs always exist: the entrypoint appends them to the dnf
        // reposdir lists unconditionally whenever AVOCADO_FEEDS_DIR is set.
        let scope = if stage.is_host() { "host" } else { "target" };
        fs::create_dir_all(stage_dir.join("host"))?;
        fs::create_dir_all(stage_dir.join("target"))?;
        let dir = stage_dir.join(scope);

        let container_stage_dir = format!("{CONTAINER_FEEDS_DIR}/{}", stage.dir_name());
        let mut mounts = vec![(root_path.to_path_buf(), CONTAINER_FEEDS_DIR.to_string())];
        let mut env = vec![("AVOCADO_FEEDS_DIR".to_string(), container_stage_dir.clone())];
        let mut dnf_args = Vec::new();
        let mut add_hosts = Vec::new();
        let mut host_feeds = HashMap::new();

        if let Some(base) = self.distro_priority_base {
            env.push(("AVOCADO_DISTRO_PRIORITY_BASE".to_string(), base.to_string()));
        }
        for feed in &self.feeds {
            match feed.kind {
                FeedKind::Distro => {
                    if feed.org.is_some() {
                        let Some(cred) = &feed.credential else {
                            bail!(
                                "distro.org: no feed token was issued before materialization \
                                 (internal error: resolve_connect_credentials did not run)"
                            );
                        };
                        write_distro_auth(&stage_dir, cred)?;
                    }
                    continue;
                }
                FeedKind::Builtin => {
                    if !feed.applies_to(stage) {
                        dnf_args.push(format!("--disablerepo={}", feed.baseurl));
                    }
                    continue;
                }
                FeedKind::Connect => {
                    // Checked only for a feed this stage will actually write. One
                    // scoped away from this stage is never materialized and is
                    // deliberately never minted, so demanding a token for it would
                    // make `stages:` weaker for a private feed than for any other.
                    //
                    // For a feed that IS in scope, a missing token is a bug rather
                    // than a user error: minting runs first and fails loudly. A
                    // .repo pointing at `connect://<org>` would simply fail to
                    // resolve, reading as a broken feed rather than a broken CLI.
                    if feed.applies_to(stage) && feed.credential.is_none() {
                        bail!(
                            "repos.{}: no feed token was issued before materialization \
                             (internal error: resolve_connect_credentials did not run)",
                            feed.name
                        );
                    }
                }
                FeedKind::Url | FeedKind::Path => {}
            }
            if !feed.applies_to(stage) {
                continue;
            }
            let ca_in_container = match &feed.ca {
                Some(ca) => {
                    let fname = format!("{GENERATED_PREFIX}{}.ca.pem", feed.name);
                    fs::copy(ca, dir.join(&fname)).with_context(|| {
                        format!("repos.{}: reading ca {}", feed.name, ca.display())
                    })?;
                    Some(format!("{container_stage_dir}/{scope}/{fname}"))
                }
                None => None,
            };
            let repo_path = dir.join(format!("{GENERATED_PREFIX}{}.repo", feed.name));
            fs::write(&repo_path, feed.repo_file(ca_in_container.as_deref()))?;
            if let Some(url) = feed.host_url() {
                host_feeds.insert(
                    feed.name.clone(),
                    FeedEndpoint {
                        url: url.to_string(),
                        ca: feed.ca.clone(),
                        tls_verify: feed.tls_verify,
                        credential: feed.credential.clone(),
                    },
                );
            }
            #[cfg(unix)]
            if feed.credential.is_some() {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&repo_path, fs::Permissions::from_mode(0o600))?;
            }
            if let Some(host) = &feed.mount {
                // Checked here, not at resolve time: the stamp hash resolves too, and a
                // `runtime build` over a cleaned output dir must compare stamps, not die.
                if !host.join("repodata").join("repomd.xml").is_file() {
                    bail!(
                        "repos.{}: {} has no repodata/repomd.xml; run `createrepo_c` on it first",
                        feed.name,
                        host.display()
                    );
                }
                check_in_vm_share(
                    &feed.name,
                    host,
                    crate::utils::container::vm_workspace().as_deref(),
                )?;
                // The outer mount is read-only, so docker cannot create this
                // mountpoint itself; it has to exist in the tempdir already.
                // At the root, not under the stage dir: a path feed's bind is the
                // same for every stage, so keeping it out of the per-stage tree
                // keeps the mount list identical across steps.
                fs::create_dir_all(root_path.join("paths").join(&feed.name))?;
                mounts.push((
                    host.clone(),
                    format!("{CONTAINER_FEEDS_DIR}/paths/{}", feed.name),
                ));
            }
            if feed.loopback_rewritten {
                crate::utils::output::print_info(
                    &format!(
                        "feed '{}': loopback URL rewritten to {HOST_GATEWAY_ALIAS} so the container reaches this machine",
                        feed.name
                    ),
                    crate::utils::output::OutputLevel::Normal,
                );
                if add_hosts.is_empty() {
                    add_hosts.push(host_gateway_add_host(
                        crate::utils::container::is_vm_routing_active(),
                    ));
                }
            }
        }

        let fingerprint = self.layer_key_fingerprint(stage)?;
        Ok(FeedMaterialization {
            tier: self.minted_tier,
            key_id: self.minted_key_id.clone(),
            _tempdir: root,
            mounts,
            env,
            dnf_args,
            add_hosts,
            host_feeds,
            fingerprint,
            first_unpinned_feed: first_unpinned_feed(&self.feeds),
            content_pins: self
                .feeds
                .iter()
                .filter_map(|f| {
                    Some(ContentPin {
                        name: f.name.clone(),
                        dir: f.mount.clone()?,
                        digest: f.content_digest.clone()?,
                    })
                })
                .collect(),
        })
    }
}

/// File, in a stage's directory under the feeds mount, that carries the distro
/// feed's credential to the entrypoint (see [`FEEDS_SETUP_SNIPPET`]).
pub const DISTRO_AUTH_FILE: &str = "distro.auth";

/// Write the distro feed's credential for the entrypoint, which adds it to
/// private copies of the built-in repo files (never to dnf's argv, which dnf
/// logs).
///
/// A file, not an environment variable: a container's environment is recorded
/// in its configuration (`docker inspect`) and outlives the run when the
/// container is reused, while this file lives in the per-run tempdir with the
/// generated `.repo` files and goes when the invocation ends.
///
/// Line 1 is the username, line 2 the password.
fn write_distro_auth(stage_dir: &Path, cred: &(String, String)) -> Result<()> {
    let (user, pass) = cred;
    // Both values are read back by the shell and spliced into dnf options.
    if !token_is_safe(user) || !token_is_safe(pass) {
        bail!("distro.org: the feed credential has unexpected characters");
    }
    let path = stage_dir.join(DISTRO_AUTH_FILE);
    fs::write(&path, format!("{user}\n{pass}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// One repository metadata index to probe before anything is downloaded.
struct Probe<'a> {
    /// Names the failing feed in the error, e.g. `feed 'local'`.
    subject: String,
    /// The `repodata/repomd.xml` URL, from the locator as configured so it is
    /// reachable from the host, not the container's rewritten view.
    url: String,
    ca: Option<PathBuf>,
    tls_verify: bool,
    credential: Option<&'a (String, String)>,
}

/// A feed's own CA added to a probe's client, as dnf trusts it for the feed.
pub(crate) fn trust_feed_ca(
    mut builder: reqwest::ClientBuilder,
    ca: Option<&Path>,
    subject: &str,
) -> Result<reqwest::ClientBuilder> {
    if let Some(ca) = ca {
        for cert in load_ca_certificates(ca, subject)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder)
}

/// A probe request sent with the feed's credential, as dnf sends it.
pub(crate) fn authorize_feed(
    req: reqwest::RequestBuilder,
    credential: Option<&(String, String)>,
) -> reqwest::RequestBuilder {
    match credential {
        Some((user, pass)) => req.basic_auth(user, Some(pass)),
        None => req,
    }
}

/// Every certificate in the CA file. A bundle may carry several, and dnf
/// trusts all of them, so the probe must as well.
fn load_ca_certificates(ca: &Path, subject: &str) -> Result<Vec<reqwest::Certificate>> {
    let pem = fs::read(ca).with_context(|| format!("{subject}: reading ca {}", ca.display()))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("{subject}: parsing ca {}", ca.display()))?;
    // An empty or non-PEM (e.g. DER) file parses to no certificates; trusting
    // nothing extra would quietly fall back to the system roots.
    if certs.is_empty() {
        bail!("{subject}: no PEM certificates in ca {}", ca.display());
    }
    Ok(certs)
}

impl Probe<'_> {
    /// One client per probe: `ca`, `tls_verify` and the credential differ per feed.
    async fn run(&self) -> Result<()> {
        // The probe never disables certificate verification. A feed that opts
        // out of it is left to dnf, which honours the setting.
        if !self.tls_verify {
            crate::utils::output::print_warning_stderr(&format!(
                "{}: not probed because TLS verification is disabled for it; \
                 dnf will report it if the feed is unusable",
                self.subject
            ));
            return Ok(());
        }
        let builder = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(20))
            .user_agent(user_agent());
        let client = trust_feed_ca(builder, self.ca.as_deref(), &self.subject)?
            .build()
            .with_context(|| format!("{}: building the HTTP client", self.subject))?;
        let req = authorize_feed(client.get(&self.url), self.credential);
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => bail!("{}: cannot connect to {} ({e})", self.subject, self.url),
        };
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE {
            bail!(
                "{}: not found at {} (the feed serves no repository metadata there)",
                self.subject,
                self.url
            );
        }
        if !status.is_success() {
            // The feed answered, so it is reachable and may well serve dnf (a probe
            // rejected by rate limiting or a proxy says nothing about the repo).
            // Only a definite "no metadata" or "no server" stops the command.
            crate::utils::output::print_warning_stderr(&format!(
                "{}: {} answered {status}; continuing, dnf will report it if the feed is unusable",
                self.subject, self.url
            ));
        }
        Ok(())
    }
}

/// dnf expands what is left of `$releasever`/`$basearch` inside the container
/// and reads `file://` and every other non-HTTP locator itself; the host can
/// check neither, so those are left to dnf.
fn host_can_probe(locator: &str) -> bool {
    (locator.starts_with("http://") || locator.starts_with("https://")) && !locator.contains('$')
}

/// Fail before the first download when a feed repository is unreachable,
/// naming the feed.
///
/// Probes the metadata index of each `http(s)` URL feed in `feeds` that applies
/// to one of `stages` and whose locator has no `$` variable left for dnf to
/// expand, and the extension
/// repository (`<repo url>/<releasever>/target/<target>-ext`, through the distro
/// feed's TLS settings) only when `needs_extension_repo`. The caller decides
/// that from the runtime extensions it will fetch, `enabled: false` ones
/// included, since they are fetched regardless of the flag. A `path:` feed is
/// checked on disk and never probed over the network. A project that needs no
/// extension repository is not asked to serve one.
///
/// Unlike [`ResolvedFeedSet::check_addons`], which tolerates an unreadable
/// index with a warning, an unreachable feed here is an error: dnf would
/// otherwise fail the same way later with less to say about which feed.
pub async fn preflight_feeds(
    config: &Config,
    feeds: Option<&ResolvedFeedSet>,
    target: &str,
    stages: &[FeedStage],
    needs_extension_repo: bool,
) -> Result<()> {
    // The probes run before any stage mints, so the distro's org feed (and the
    // add-ons beside it) are probed with the same process-wide token dnf gets.
    let distro_cred = distro_credential(config).await?;
    for feed in feeds.into_iter().flat_map(|s| s.feeds.iter()) {
        // A feed scoped away from every stage the caller will run never reaches
        // its dnf, so its reachability cannot matter to this command.
        if !stages.iter().any(|&s| feed.applies_to(s)) {
            continue;
        }
        // An add-on is checked against the channel's index (or the pinned
        // snapshot) by `check_addons`, whose message names what was mistyped. A
        // bare metadata probe here would pre-empt it with a less useful one. With
        // no index to check against, `check_addons` does nothing, so probe.
        let addon_base = feed
            .name
            .strip_suffix(ADDON_SDK_SUFFIX)
            .unwrap_or(&feed.name);
        if feeds.is_some_and(|s| {
            s.addon_index_url.is_some()
                && s.addons.iter().any(|a| a == &feed.name || a == addon_base)
        }) {
            continue;
        }
        let subject = format!("feed '{}'", feed.name);
        let locator = match feed.kind {
            FeedKind::Path => {
                let host = feed
                    .mount
                    .as_ref()
                    .with_context(|| format!("{subject}: a path feed without a directory"))?;
                if !host.join("repodata").join("repomd.xml").is_file() {
                    bail!(
                        "{subject}: {} has no repodata/repomd.xml; run `createrepo_c` on it first",
                        host.display()
                    );
                }
                continue;
            }
            _ => match feed.host_url() {
                Some(url) => url,
                None => continue,
            },
        };
        if !host_can_probe(locator) {
            continue;
        }
        Probe {
            subject,
            url: format!("{}/repodata/repomd.xml", locator.trim_end_matches('/')),
            ca: feed.ca.clone(),
            tls_verify: feed.tls_verify,
            credential: feed.credential.as_ref().or(match feed.kind {
                // An add-on of the org's distro feed: not minted yet.
                FeedKind::Url if feed.org.is_some() => distro_cred.as_ref(),
                _ => None,
            }),
        }
        .run()
        .await?;
    }
    if needs_extension_repo {
        let repo_url = config.effective_repo_url();
        // Without a releasever the container falls back to the image's
        // os-release, which this host cannot see; a URL built without one would
        // 404 on a feed that serves the repository fine.
        let Some(rv) = config.get_releasever() else {
            crate::utils::output::print_info_stderr(
                "skipping the extension repository probe: no releasever is configured, so its URL cannot be known here",
            );
            return Ok(());
        };
        let root = format!("{}/{rv}", repo_url.trim_end_matches('/'));
        let distro_feed = match config.distro.as_ref().and_then(|d| d.repo.as_ref()) {
            Some(DistroRepoRef::Named(n)) => n.as_str(),
            _ => DEFAULT_DISTRO_FEED_NAME,
        };
        let url = format!("{root}/target/{target}-ext/repodata/repomd.xml");
        if !host_can_probe(&url) {
            return Ok(());
        }
        Probe {
            subject: format!("feed '{distro_feed}' extension repository"),
            url,
            ca: config.get_repo_ca().map(PathBuf::from),
            tls_verify: !config.get_repo_insecure(),
            credential: distro_cred.as_ref(),
        }
        .run()
        .await?;
    }
    Ok(())
}

/// Under the avocado-vm, docker only sees the shared workspace. A `path:` feed
/// outside it mounts empty and fails with a cryptic error, so fail here instead.
fn check_in_vm_share(feed: &str, host: &Path, vm_workspace: Option<&Path>) -> Result<()> {
    if let Some(ws) = vm_workspace {
        crate::utils::vm::share::translate_to_vm(host, ws)
            .with_context(|| format!("repos.{feed}: the avocado-vm cannot see this feed"))?;
    }
    Ok(())
}

/// Relative to the project root, and always absolute: these paths become
/// docker bind-mount sources, which must not depend on the CLI's cwd.
fn resolve_relative(config_dir: &Path, p: &str) -> PathBuf {
    let joined = config_dir.join(p);
    std::path::absolute(&joined).unwrap_or(joined)
}

/// dnf runs inside the container, so a developer's `http://localhost:8080`
/// would resolve to the container itself. Rewrite loopback hosts to the
/// Rewrite a loopback URL for container reachability and say so — once.
///
/// The distro feed's URL is rewritten at four container-start sites, so logging
/// at each would repeat the same line several times in one build. Named feeds
/// report their rewrites at materialization, which happens once; this gives the
/// distro feed the same single report. Saying nothing was the previous
/// behaviour, and it made an unreachable localhost feed look like a feed that
/// was simply down.
///
/// `host_network` is the decision derived from `sdk.container_args`: under host
/// networking the container shares the host's loopback, so the URL is left alone.
/// The `repos.*.rewrite_loopback` key does not apply to the distro feed.
pub fn rewrite_loopback_reported(url: &str, host_network: bool) -> String {
    static REPORTED: std::sync::Once = std::sync::Once::new();
    if host_network {
        return url.to_string();
    }
    let (rewritten, changed) = rewrite_loopback(url);
    if changed {
        let msg = rewritten.clone();
        REPORTED.call_once(|| {
            crate::utils::output::print_info(
                &format!(
                    "distro feed: loopback URL rewritten to {msg} so the container can reach the host"
                ),
                crate::utils::output::OutputLevel::Normal,
            );
        });
    }
    rewritten
}

/// Full sha256, hex. For digests that gate a rebuild, where a truncation would
/// be a correctness question rather than a readability one.
fn full_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// host-gateway alias and tell the caller so it can add the `--add-host`.
pub fn rewrite_loopback(url: &str) -> (String, bool) {
    let Some(scheme_end) = url.find("://") else {
        return (url.to_string(), false);
    };
    let rest = &url[scheme_end + 3..];
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..host_end];
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (&authority[..=i], &authority[i + 1..]),
        None => ("", authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        match stripped.find(']') {
            Some(i) => (&hostport[..=i + 1], &hostport[i + 2..]),
            None => (hostport, ""),
        }
    } else {
        match hostport.find(':') {
            Some(i) => (&hostport[..i], &hostport[i..]),
            None => (hostport, ""),
        }
    };
    if !is_loopback_host(host) {
        return (url.to_string(), false);
    }
    let rewritten = format!(
        "{}{userinfo}{HOST_GATEWAY_ALIAS}{port}{}",
        &url[..scheme_end + 3],
        &rest[host_end..]
    );
    (rewritten, true)
}

fn short_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_end_matches('.');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Feed names become dnf repo ids, `.repo` file names and mount path segments.
fn is_valid_feed_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The add-on feeds a `targets.json` lists for `target`: every
/// `target/<target>-<name>` repo, except the built-in `-ext`, whose SDK half
/// `sdk/<target>-<name>` is listed too.
fn published_addons<'a>(index: &'a HashMap<String, Vec<String>>, target: &str) -> Vec<&'a str> {
    let prefix = format!("target/{target}-");
    let repos = index.get(target);
    let mut names: Vec<&str> = repos
        .into_iter()
        .flatten()
        .filter_map(|r| r.strip_prefix(&prefix))
        .filter(|n| *n != "ext")
        .filter(|n| repos.is_some_and(|rs| rs.iter().any(|r| *r == format!("sdk/{target}-{n}"))))
        .collect();
    names.sort_unstable();
    names
}

/// Refuse an add-on the distro feed does not publish for `target`, saying
/// what it does publish, the nearest name, and where else the add-on exists.
fn check_addons_against(
    index: &HashMap<String, Vec<String>>,
    target: &str,
    addons: &[String],
) -> Result<()> {
    let available = published_addons(index, target);
    for addon in addons {
        if available.contains(&addon.as_str()) {
            continue;
        }
        let mut msg = format!(
            "distro.feeds: '{addon}' is not defined in repos: and is not an add-on feed published for {target}"
        );
        let limit = (addon.chars().count() / 3).max(1);
        if let Some((_, near)) = available
            .iter()
            .map(|a| {
                (
                    strsim::osa_distance(&addon.to_lowercase(), &a.to_lowercase()),
                    a,
                )
            })
            .filter(|(d, _)| *d <= limit)
            .min()
        {
            msg.push_str(&format!("; did you mean '{near}'?"));
        }
        if available.is_empty() {
            msg.push_str(&format!("\n  {target} has no add-on feeds"));
        } else {
            msg.push_str(&format!(
                "\n  published for {target}: {}",
                available.join(", ")
            ));
        }
        let mut elsewhere: Vec<&str> = index
            .keys()
            .filter(|t| {
                t.as_str() != target && published_addons(index, t).contains(&addon.as_str())
            })
            .map(String::as_str)
            .collect();
        if !elsewhere.is_empty() {
            elsewhere.sort_unstable();
            msg.push_str(&format!(
                "\n  '{addon}' is published for: {}",
                elsewhere.join(", ")
            ));
        }
        bail!(msg);
    }
    Ok(())
}

/// `https://user:pass@host/...` — credentials belong in `username`/`password`.
pub fn url_has_userinfo(url: &str) -> bool {
    let Some(i) = url.find("://") else {
        return false;
    };
    let rest = &url[i + 3..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    authority.contains('@')
}

/// Shell appended to the container entrypoint after `$DNF_SDK_HOST` and the
/// reposdirs exist and before the first dnf call. Driven by env from
/// [`FeedMaterialization`]. The entrypoint has no `set -e`, so every write
/// fails closed explicitly.
pub const FEEDS_SETUP_SNIPPET: &str = r##"
# --- feed identity: every dnf request carries the CLI version and, when
# logged in, a non-secret key id (see utils::feeds::user_agent) ---
if [ -n "${AVOCADO_FEED_UA:-}" ]; then
    export DNF_SDK_HOST="${DNF_SDK_HOST} --setopt=user_agent=${AVOCADO_FEED_UA}"
fi
# --- named feeds (repos: / distro.feeds) ---
# Generated .repo files are served straight from the read-only per-run mount,
# which the reposdir lists above already include when AVOCADO_FEEDS_DIR is set.
# Earlier builds copied them into the sysroot's yum.repos.d; drop any leftovers
# so a volume from then does not keep serving a stale feed set.
rm -f "${DNF_SDK_HOST_PREFIX}"/etc/yum.repos.d/avocado-feed-*.repo \
      "${DNF_SDK_HOST_PREFIX}"/etc/yum.repos.d/avocado-feed-*.ca.pem \
      "${DNF_SDK_TARGET_PREFIX}"/etc/yum.repos.d/avocado-feed-*.repo \
      "${DNF_SDK_TARGET_PREFIX}"/etc/yum.repos.d/avocado-feed-*.ca.pem 2>/dev/null
# --- distro.org: the private distro feed's token on every built-in repo ---
# The SDK image and the SDK metadata RPM write the distro's repos without
# credentials, and the token must never reach dnf's argv: dnf logs its command
# line to dnf.log and history.sqlite in the SDK volume, and argv is visible in
# ps. So DNF_SDK_HOST runs a wrapper from a container-private directory. On
# every call it copies each built-in repo directory named in reposdir, adds
# username/password to the sections whose baseurl hangs off $repo_url (the
# distro's own repos, never a repo some package dropped in, never a generated
# feed), and runs dnf on the copies. Copying per call picks up repo files a
# run creates mid-way, like the target repos `sdk install` writes.
if [ -n "${AVOCADO_FEEDS_DIR:-}" ] && [ -r "${AVOCADO_FEEDS_DIR}/distro.auth" ]; then
    _shm=/dev/shm; [ -d "$_shm" ] && [ -w "$_shm" ] || _shm=/tmp
    _auth_dir=$(umask 077; mktemp -d "$_shm/avocado-distro-auth.XXXXXX")
    (umask 077; cp "${AVOCADO_FEEDS_DIR}/distro.auth" "$_auth_dir/auth")
    cat > "$_auth_dir/dnf" <<'AVOCADO_DNF_WRAPPER'
#!/bin/sh
# dnf with the private distro feed's credential on the distro's own repos.
# The credential never reaches an argv (awk reads it from the file), and only
# the copies get the private umask; dnf runs with the caller's.
d=$(dirname "$0")
mirror() (
    umask 077
    rm -rf "$2"; mkdir -p "$2"
    for f in "$1"/*.repo; do
        [ -e "$f" ] || continue
        awk -v a="$d/auth" '
            BEGIN { getline u < a; getline p < a; close(a) }
            function flush() { if (sec && auth) { print "username=" u; print "password=" p } }
            /^[ \t]*\[/ { flush(); sec = 1; auth = 0; print; next }
            /^[ \t]*baseurl[ \t]*=/ && (index($0, "$repo_url") || index($0, "${repo_url}")) { auth = 1 }
            { print }
            END { flush() }' "$f" > "$2/${f##*/}"
    done
)
n=0
first=1
for a do
    if [ "$first" = 1 ]; then set --; first=0; fi
    case "$a" in
        --setopt=reposdir=*)
            out=""
            rest="${a#--setopt=reposdir=},"
            while [ -n "$rest" ]; do
                dir="${rest%%,*}"; rest="${rest#*,}"
                case "$dir" in
                    */etc/yum.repos.d)
                        n=$((n + 1)); mirror "$dir" "$d/r$n"; dir="$d/r$n" ;;
                esac
                out="${out:+$out,}$dir"
            done
            a="--setopt=reposdir=$out" ;;
    esac
    set -- "$@" "$a"
done
exec dnf "$@"
AVOCADO_DNF_WRAPPER
    # Run through sh: docker mounts /dev/shm noexec.
    case "$DNF_SDK_HOST" in
        dnf\ *) export DNF_SDK_HOST="sh $_auth_dir/dnf ${DNF_SDK_HOST#dnf }" ;;
    esac
    unset _shm _auth_dir
fi
if [ -n "${AVOCADO_DISTRO_PRIORITY_BASE:-}" ]; then
    # Something precedes the distro feed: lift every built-in repo above it,
    # preserving their relative order (sdk, target, tune, noarch, ext).
    _i=0
    for _f in "${DNF_SDK_HOST_PREFIX}"/etc/yum.repos.d/*.repo "${DNF_SDK_TARGET_PREFIX}"/etc/yum.repos.d/*.repo; do
        [ -e "$_f" ] || continue
        for _id in $(grep -o '^\[[^]]*\]' "$_f" | tr -d '[]'); do
            export DNF_SDK_HOST="${DNF_SDK_HOST} --setopt=${_id}.priority=$((AVOCADO_DISTRO_PRIORITY_BASE + _i))"
            _i=$((_i + 1))
        done
    done
fi
"##;

#[cfg(test)]
// Resolution reads AVOCADO_RELEASEVER through the config, and config.rs's
// #[serial] tests set it process-wide; unserialized, these raced them.
#[serial_test::serial]
mod tests {
    use super::*;

    fn sv(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_args_have_host_network_eq_form() {
        assert!(args_have_host_network(&sv(&[
            "--privileged",
            "--network=host"
        ])));
        assert!(args_have_host_network(&sv(&["--net=host"])));
    }

    #[test]
    fn test_args_have_host_network_space_form() {
        assert!(args_have_host_network(&sv(&["--network", "host"])));
        assert!(args_have_host_network(&sv(&["--net", "host"])));
    }

    #[test]
    fn test_args_have_host_network_single_element_with_a_space() {
        // Each element is split on spaces before docker sees it.
        assert!(args_have_host_network(&sv(&["--network host"])));
        assert!(args_have_host_network(&sv(&["--privileged", "--net host"])));
        assert!(!args_have_host_network(&sv(&["--network bridge"])));
    }

    #[test]
    fn named_feed_loopback_kept_for_a_single_element_network_host() {
        let set = local_feed_set("", Some("\"--network host\""));
        assert_eq!(local_baseurl(&set), "http://localhost:8080");
    }

    #[test]
    fn test_args_have_host_network_none() {
        assert!(!args_have_host_network(&sv(&["--privileged"])));
        // `--network` followed by something other than host is not host networking.
        assert!(!args_have_host_network(&sv(&["--network", "bridge"])));
        assert!(!args_have_host_network(&sv(&[])));
    }

    fn load(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("yaml parses")
    }

    /// Under the avocado-vm, docker's `host-gateway` is the VM, so the alias
    /// must point at QEMU's address for this machine instead.
    #[test]
    fn host_gateway_points_at_qemu_host_under_vm() {
        assert_eq!(
            host_gateway_add_host(false),
            "host.docker.internal:host-gateway"
        );
        assert_eq!(host_gateway_add_host(true), "host.docker.internal:10.0.2.2");
    }

    const BASE: &str = r#"
distro:
  release: 2026
  channel: next
"#;

    /// dnf sends one User-Agent for every feed in a run, so two `org:` feeds
    /// minted under different credentials have no honest single identity, and two
    /// different tiers have no honest single claim. The header must not attribute
    /// one feed's traffic to the other's credential, and must not ask for a
    /// ceiling a feed was never granted.
    #[test]
    fn a_single_header_never_over_claims_across_feeds() {
        // Same credential and tier: the header can speak for both.
        assert!(user_agent_for(Some("abc"), Some(3)).contains("tier/3"));
        // No minted tier at all keeps the authenticated floor rather than
        // inventing one.
        assert!(user_agent_for(Some("abc"), None).contains("tier/1"));
        // The identity is the credential's, not the default profile's.
        assert!(user_agent_for(Some("abc"), Some(2)).contains("key/abc"));
    }

    /// `org` reaches a URL and the generated .repo, so it has to be one URL-safe
    /// segment. A slash reshapes the request path; a newline injects a line into
    /// the .repo.
    #[test]
    fn org_must_be_a_single_url_safe_segment() {
        for bad in ["a/b", "a b", "a\nb", "../x", ""] {
            let c = load(&format!(
                "{BASE}  feeds: [f]\nrepos:\n  f:\n    org: {:?}\n",
                bad
            ));
            assert!(
                ResolvedFeedSet::resolve(&c, "t", Path::new("."), None).is_err(),
                "org {bad:?} should be rejected"
            );
        }
    }

    /// An `org:` feed resolves without contacting anything: a stand-in URL that
    /// shows the layout, and the org as the credential identity. Both are stable
    /// across builds, which is what keeps a per-build token out of the stamp hash.
    #[test]
    fn org_feed_resolves_to_a_placeholder_and_records_the_org() {
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: 01a071ea\n    channel: main\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
            .unwrap()
            .unwrap();
        let feed = set.feeds.iter().find(|f| f.name == "acme").unwrap();
        assert_eq!(feed.kind, FeedKind::Connect);
        assert_eq!(feed.credential_identity, "connect:01a071ea");
        // release before org, mirroring the public tree — see edge-contract.md S3.
        assert_eq!(
            feed.baseurl,
            "connect://01a071ea/2026/orgs/01a071ea/main/target/qemux86-64"
        );
        assert!(feed.credential.is_none(), "no token before the mint runs");
    }

    /// The canonical document is written before the mint and must never carry a
    /// token, a host, or anything else that changes per build.
    #[test]
    fn org_feed_canonical_document_carries_no_secret() {
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: acme\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
            .unwrap()
            .unwrap();
        let doc = set.canonical_json().unwrap();
        assert!(
            doc.contains("\"connect:acme\""),
            "records the org identity: {doc}"
        );
        assert!(
            doc.contains("connect://acme/"),
            "records the placeholder: {doc}"
        );
        for leak in ["token", "Bearer", "password", "eyJ"] {
            assert!(
                !doc.contains(leak),
                "canonical document leaked {leak:?}: {doc}"
            );
        }
    }

    /// Defaults: no `channel:` means the org's `main` branch, and the release
    /// falls back to the distro's.
    #[test]
    fn org_feed_defaults_to_the_main_branch() {
        let c = load(&format!("{BASE}  feeds: [a]\nrepos:\n  a:\n    org: o\n"));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let feed = set.feeds.iter().find(|f| f.name == "a").unwrap();
        assert_eq!(feed.baseurl, "connect://o/2026/orgs/o/main/target/t");
    }

    /// An org's extension packages live in the `<target>-ext` sibling of the
    /// target tree, so every `org:` feed also resolves that half. The two share
    /// one org, one credential identity and one priority slot, which is what
    /// lets a single mint serve both.
    #[test]
    fn an_org_feed_also_reads_the_extension_repository_of_its_channel() {
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: 01a071ea\n    channel: main\n    stages: [rootfs, ext]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
            .unwrap()
            .unwrap();
        let names: Vec<&str> = set.feeds.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, [DEFAULT_DISTRO_FEED_NAME, "acme", "acme-ext"]);

        let target = set.feeds.iter().find(|f| f.name == "acme").unwrap();
        let ext = set.feeds.iter().find(|f| f.name == "acme-ext").unwrap();
        assert_eq!(
            target.baseurl,
            "connect://01a071ea/2026/orgs/01a071ea/main/target/qemux86-64"
        );
        assert_eq!(
            ext.baseurl,
            "connect://01a071ea/2026/orgs/01a071ea/main/target/qemux86-64-ext"
        );
        assert_eq!(ext.configured_locator, ext.baseurl);
        for f in [target, ext] {
            assert_eq!(f.kind, FeedKind::Connect);
            assert_eq!(f.credential_identity, "connect:01a071ea");
            assert!(f.credential.is_none(), "no token before the mint runs");
        }
        assert_eq!(ext.priority, target.priority);
        assert_eq!(ext.stages, target.stages);
        assert_eq!(ext.placement, target.placement);

        let doc = set.canonical_json().unwrap();
        for leak in ["token", "Bearer", "password", "eyJ"] {
            assert!(
                !doc.contains(leak),
                "canonical document leaked {leak:?}: {doc}"
            );
        }
    }

    fn org_pin(id: &str) -> crate::utils::lockfile::RepoSnapshot {
        crate::utils::lockfile::RepoSnapshot {
            release: "2026".to_string(),
            channel: "main".to_string(),
            snapshot: id.to_string(),
            repo_url: Some("https://repos.example/private".to_string()),
            created: None,
            org: Some(ORG.to_string()),
        }
    }

    /// Resolve the org feed `acme` at target `t` with `pins` (target, feed,
    /// pin) recorded in the lock beside it.
    fn resolve_pinned(
        pins: &[(&str, &str, crate::utils::lockfile::RepoSnapshot)],
    ) -> Result<ResolvedFeedSet> {
        resolve_pinned_with("", pins)
    }

    /// [`resolve_pinned`] with `extra` lines under `repos.acme`.
    fn resolve_pinned_with(
        extra: &str,
        pins: &[(&str, &str, crate::utils::lockfile::RepoSnapshot)],
    ) -> Result<ResolvedFeedSet> {
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    channel: main\n{extra}"
        ));
        let dir = tempfile::tempdir().unwrap();
        let mut lock = crate::utils::lockfile::LockFile::new();
        for (target, feed, pin) in pins {
            lock.set_feed_snapshot(target, feed, pin.clone());
        }
        lock.save(dir.path()).unwrap();
        ResolvedFeedSet::resolve(&c, "t", dir.path(), None).map(|s| s.unwrap())
    }

    fn feed_named<'a>(set: &'a ResolvedFeedSet, name: &str) -> &'a ResolvedFeed {
        set.feeds.iter().find(|f| f.name == name).unwrap()
    }

    /// A recorded pin moves both repositories of the feed into its snapshot.
    /// The snapshot mirrors the channel's tree, so only the prefix changes.
    #[test]
    fn a_recorded_org_pin_moves_both_halves_into_its_snapshot() {
        let pinned = resolve_pinned(&[("t", "acme", org_pin("42"))]).unwrap();
        let head = format!("connect://{ORG}/2026/orgs/{ORG}/main");
        assert_eq!(
            feed_named(&pinned, "acme").baseurl,
            format!("{head}/snapshots/42/target/t")
        );
        assert_eq!(
            feed_named(&pinned, "acme-ext").baseurl,
            format!("{head}/snapshots/42/target/t-ext")
        );

        let unpinned = resolve_pinned(&[]).unwrap();
        assert_eq!(
            feed_named(&unpinned, "acme").baseurl,
            format!("{head}/target/t")
        );
        assert_eq!(
            feed_named(&unpinned, "acme-ext").baseurl,
            format!("{head}/target/t-ext")
        );
    }

    /// The lock records the feed as configured, so a pin appearing or moving
    /// must not change that record.
    #[test]
    fn the_lock_record_keeps_the_unpinned_placeholder_under_a_pin() {
        let placeholder = format!("connect://{ORG}/2026/orgs/{ORG}/main/target/t");
        for pins in [vec![], vec![("t", "acme", org_pin("42"))]] {
            let set = resolve_pinned(&pins).unwrap();
            let locked = set.locked_feeds();
            let acme = locked.iter().find(|f| f.name == "acme").unwrap();
            assert_eq!(acme.url, placeholder, "with {} pin(s)", pins.len());
            assert!(locked.iter().all(|f| f.name != "acme-ext"));
        }
    }

    /// An install stamp is keyed on the stage projection, so it has to move
    /// when the pin moves.
    #[test]
    fn the_stage_projection_differs_between_two_pins() {
        let projection = |id: &str| {
            resolve_pinned(&[("t", "acme", org_pin(id))])
                .unwrap()
                .stage_projection_json(FeedStage::Rootfs)
                .unwrap()
        };
        let (first, second) = (projection("42"), projection("43"));
        assert!(first.contains("/snapshots/42/"), "{first}");
        assert!(second.contains("/snapshots/43/"), "{second}");
        assert_ne!(first, second);
    }

    /// Only a pin for this feed, in this target, at this release, channel and
    /// org is applied. Any other is left for the pin step to refuse.
    #[test]
    fn a_pin_for_another_feed_is_not_applied_at_resolve() {
        let unpinned = format!("connect://{ORG}/2026/orgs/{ORG}/main/target/t");
        let mut other_release = org_pin("42");
        other_release.release = "2027".to_string();
        let mut other_channel = org_pin("42");
        other_channel.channel = "next".to_string();
        let mut other_org = org_pin("42");
        other_org.org = Some("another-org".to_string());
        let mut no_org = org_pin("42");
        no_org.org = None;
        for (what, pins) in [
            ("release", vec![("t", "acme", other_release)]),
            ("channel", vec![("t", "acme", other_channel)]),
            ("org", vec![("t", "acme", other_org)]),
            ("no org", vec![("t", "acme", no_org)]),
            ("target", vec![("u", "acme", org_pin("42"))]),
            ("feed name", vec![("t", "vendor", org_pin("42"))]),
        ] {
            let set = resolve_pinned(&pins).unwrap();
            assert_eq!(feed_named(&set, "acme").baseurl, unpinned, "{what}");
            assert_eq!(
                feed_named(&set, "acme-ext").baseurl,
                format!("{unpinned}-ext"),
                "{what}"
            );
        }
    }

    /// A pin is recorded against the host Connect served the feed from. It is
    /// compared where the feed is minted for a stage that reads it, so a stage
    /// that does not read the feed needs no login to check it.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn a_pin_recorded_for_another_host_is_refused_where_the_feed_is_minted() {
        let pin_at = |url: &str| {
            let mut p = org_pin("42");
            p.repo_url = Some(url.to_string());
            p
        };

        // The mint answers https://repos.example/private.
        for (what, url, ok) in [
            ("same host", "https://repos.example/private", true),
            ("trailing slash", "https://repos.example/private/", true),
            ("another host", "https://elsewhere.example", false),
        ] {
            let (api, seen) = serve_counting_mint().await;
            let mut set = resolve_pinned(&[("t", "acme", pin_at(url))]).unwrap();
            let res = with_connect(&api, set.resolve_connect_credentials(FeedStage::Ext)).await;
            assert_eq!(res.is_ok(), ok, "{what}: {res:?}");
            if !ok {
                let msg = res.unwrap_err().to_string();
                assert!(msg.contains("repos.acme"), "{msg}");
                assert!(msg.contains("avocado update"), "{msg}");
                assert!(msg.contains("feed host changed"), "{msg}");
                assert!(
                    msg.contains("Run `avocado update`, then `avocado install`")
                        && msg.contains("every package of `t`"),
                    "{msg}"
                );
                assert!(
                    msg.contains("only a change of release or channel re-pins by itself"),
                    "{msg}"
                );
                assert!(!msg.contains("elsewhere"), "the message names a URL: {msg}");
            }
            assert_eq!(mints(&seen), 1, "{what}");
        }

        // A feed the stage does not read is not minted for, so nothing is compared.
        let (api, seen) = serve_counting_mint().await;
        let mut set = resolve_pinned_with(
            "    stages: [rootfs]\n",
            &[("t", "acme", pin_at("https://elsewhere.example"))],
        )
        .unwrap();
        with_connect(&api, set.resolve_connect_credentials(FeedStage::Ext))
            .await
            .expect("a feed outside the stage is not checked");
        assert_eq!(
            mints(&seen),
            0,
            "a login for a feed the stage does not read"
        );
    }

    /// The id is interpolated into a URL and into the generated .repo, where a
    /// newline would inject an option.
    #[test]
    fn a_recorded_snapshot_id_that_is_not_one_path_segment_is_refused() {
        for bad in ["../x", "a/b", "a b", "a\nb", ""] {
            let err = resolve_pinned(&[("t", "acme", org_pin(bad))])
                .expect_err(&format!("id {bad:?} must be refused"))
                .to_string();
            assert!(err.contains("repos.acme"), "{bad:?}: {err}");
        }
    }

    /// `<name>-ext` is the derived half of an org feed, so a `repos:` entry that
    /// takes it would be resolved twice under one repoid.
    #[test]
    fn a_repos_entry_cannot_take_the_name_of_an_org_feeds_extension_half() {
        let c = load(&format!(
            "{BASE}  feeds: [acme, acme-ext]\nrepos:\n  acme:\n    org: o\n  acme-ext:\n    url: https://repo.example.org/x\n"
        ));
        let res = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None);
        assert!(res.is_err(), "acme-ext collides with the derived feed");
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("extension half") && err.contains("repos.acme-ext"),
            "error names the refused entry and why: {err}"
        );
    }

    /// The refusal follows from the derivation, not from the suffix: a url feed
    /// named `vendor-ext` beside a url feed `vendor` is fine.
    #[test]
    fn the_extension_name_is_free_when_the_feed_is_not_an_org_feed() {
        let c = load(&format!(
            "{BASE}  feeds: [vendor, vendor-ext]\nrepos:\n  vendor:\n    url: https://repo.example.org/a\n  vendor-ext:\n    url: https://repo.example.org/b\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(set.feeds.iter().any(|f| f.name == "vendor-ext"));
    }

    /// The built-in re-scope disables `*-target-ext`, so an org feed whose name
    /// ends in `-target` derives a `<name>-ext` half that dnf would drop.
    #[test]
    fn an_org_feed_name_ending_in_target_is_refused() {
        let c = load(&format!(
            "{BASE}  feeds: [acme-target]\nrepos:\n  acme-target:\n    org: o\n"
        ));
        let res = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None);
        assert!(res.is_err(), "acme-target-ext matches *-target-ext");
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("acme-target-ext") && err.contains("*-target-ext"),
            "error names the derived repo and the glob: {err}"
        );
    }

    /// Only an `org:` feed derives a `-ext` half, so the suffix alone is fine.
    #[test]
    fn a_url_feed_ending_in_target_is_still_allowed() {
        let c = load(&format!(
            "{BASE}  feeds: [acme-target]\nrepos:\n  acme-target:\n    url: https://repo.example.org/a\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(set.feeds.iter().any(|f| f.name == "acme-target"));
    }

    /// Under `distro.org` the `<target>-*` names are the distro's; an org feed
    /// named exactly `<target>` slips past the prefix check but its `-ext` half
    /// lands inside that namespace.
    #[test]
    fn under_distro_org_an_org_feed_cannot_be_named_like_the_target() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let c = org_config("  feeds: [t]\nrepos:\n  t:\n    org: o\n");
        let res = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None);
        assert!(res.is_err(), "t-ext falls under the distro's t-* repos");
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("t-ext") && err.contains("distro.org"),
            "error names the derived repo and the cause: {err}"
        );
    }

    #[test]
    fn an_org_feed_named_like_the_target_is_allowed_without_distro_org() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let c = load(&format!("{BASE}  feeds: [t]\nrepos:\n  t:\n    org: o\n"));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(set.feeds.iter().any(|f| f.name == "t"));
    }

    /// An `org:` feed with its own credential would skip minting and keep the
    /// `connect://` stand-in as its baseurl, so dnf would fail to resolve a
    /// config that looks perfectly reasonable.
    #[test]
    fn an_org_feed_cannot_carry_its_own_credential() {
        for extra in ["username: u\n    password: p", "password: p", "username: u"] {
            let c = load(&format!(
                "{BASE}  feeds: [p]\nrepos:\n  p:\n    org: o\n    {extra}\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("credential from Connect"),
                "{extra:?} should be refused: {err}"
            );
        }
    }

    /// `channel` is the branch segment of a Connect feed path, so it needs the
    /// same rule as the org: a slash or a space makes a malformed path, and the
    /// server parses those segments.
    #[test]
    fn an_org_feeds_branch_must_be_a_single_segment() {
        for bad in ["a/b", "a b", "a\nb", ".."] {
            let c = load(&format!(
                "{BASE}  feeds: [p]\nrepos:\n  p:\n    org: o\n    channel: {:?}\n",
                bad
            ));
            assert!(
                ResolvedFeedSet::resolve(&c, "t", Path::new("."), None).is_err(),
                "channel {bad:?} should be rejected"
            );
        }
        let ok = load(&format!(
            "{BASE}  feeds: [p]\nrepos:\n  p:\n    org: o\n    channel: main\n"
        ));
        assert!(ResolvedFeedSet::resolve(&ok, "t", Path::new("."), None).is_ok());
    }

    /// `tier/1` is the authenticated floor. A mint returning 0 must not drop an
    /// authenticated client into the anonymous bucket.
    #[test]
    fn the_authenticated_tier_floor_holds() {
        assert!(user_agent_for(Some("k"), Some(0)).contains("tier/1"));
        assert!(user_agent_for(Some("k"), None).contains("tier/1"));
        assert!(user_agent_for(Some("k"), Some(4)).contains("tier/4"));
    }

    /// The lock records the source as configured, not the container's view of it.
    /// A loopback URL is rewritten to `host.docker.internal` for reachability and
    /// a `path:` feed becomes a `file://` path inside the mount — both are
    /// plumbing. Recording those would put an ephemeral port and an internal
    /// mount path into a file people commit and diff.
    #[test]
    fn the_lock_records_the_configured_source_not_the_container_view() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("feed/repodata")).unwrap();
        std::fs::write(dir.path().join("feed/repodata/repomd.xml"), b"x").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [ondisk, local]\nrepos:\n  ondisk:\n    path: ./feed\n  local:\n    url: http://localhost:8080\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        let locked = set.locked_feeds();
        let by = |n: &str| locked.iter().find(|f| f.name == n).unwrap();

        assert_eq!(by("ondisk").url, "./feed", "as written, not the mount path");
        assert!(
            by("ondisk").digest.is_some(),
            "an on-disk feed is the one case content can be pinned"
        );
        assert_eq!(
            by("local").url,
            "http://localhost:8080",
            "the user's URL, not the loopback rewrite"
        );
        // The container still sees the rewritten form — the two views differ, and
        // that is the point.
        let feed = set.feeds.iter().find(|f| f.name == "local").unwrap();
        assert!(feed.baseurl.contains("host.docker.internal"));

        // Order is recorded, because order is a strict priority override.
        assert!(by("ondisk").position < by("local").position);
        // Built-ins are not sources and are left out.
        assert!(!locked.iter().any(|f| f.name == BUILTIN_EXT_FEED));
    }

    /// `acme-ext` is derived from the `org:` feed `acme`, not a `repos:` entry, so
    /// the lock keeps one record per entry and the derived half takes no slot. A
    /// url feed that merely ends in `-ext` is a real entry and stays.
    #[test]
    fn the_lock_keeps_one_record_per_org_feed() {
        let dir = tempfile::TempDir::new().unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [acme, vendor, vendor-ext]\nrepos:\n  acme:\n    org: o\n  vendor:\n    url: https://repo.example.org/a\n  vendor-ext:\n    url: https://repo.example.org/b\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        let locked = set.locked_feeds();

        let names: Vec<&str> = locked.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [DEFAULT_DISTRO_FEED_NAME, "acme", "vendor", "vendor-ext"]
        );
        let acme = locked.iter().find(|f| f.name == "acme").unwrap();
        assert_eq!(acme.url, "connect://o/2026/orgs/o/main/target/t");
        let positions: Vec<u32> = locked.iter().map(|f| f.position).collect();
        assert_eq!(
            positions,
            [
                PRIORITY_STEP,
                2 * PRIORITY_STEP,
                3 * PRIORITY_STEP,
                4 * PRIORITY_STEP
            ]
        );
    }

    /// A private feed scoped away from a stage must not require a token there.
    /// Otherwise `stages:` means less for an `org:` feed than for any other kind:
    /// the command would demand a login and a network round trip for a feed it is
    /// never going to write.
    #[test]
    fn a_connect_feed_out_of_scope_needs_no_token() {
        let c = load(&format!(
            "{BASE}  feeds: [priv]\nrepos:\n  priv:\n    org: o\n    stages: [ext]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        // sdk is out of scope: materializes fine with no token at all.
        assert!(set.materialize(FeedStage::Sdk).is_ok());
        // ext is in scope, so a missing token there is still the internal error.
        let err = set.materialize(FeedStage::Ext).unwrap_err().to_string();
        assert!(err.contains("no feed token was issued"), "got: {err}");
    }

    /// Materializing a Connect feed that never got a token is an internal error,
    /// not a silently broken `.repo`: dnf would report "no more mirrors" and the
    /// cause would look like a broken feed rather than a CLI bug.
    #[test]
    fn materialize_refuses_a_connect_feed_without_a_token() {
        let c = load(&format!("{BASE}  feeds: [a]\nrepos:\n  a:\n    org: o\n"));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let err = set.materialize(FeedStage::Sdk).unwrap_err().to_string();
        assert!(
            err.contains("no feed token was issued"),
            "expected the internal-error message, got: {err}"
        );
    }

    /// A newline anywhere that reaches the generated .repo injects an INI option.
    /// The url and credential fields were checked; the release fields were not,
    /// and they reach the baseurl through `$releasever` substitution.
    #[test]
    fn a_newline_cannot_reach_the_repo_file_through_the_release_fields() {
        for (field, value) in [
            ("channel", "main\nenabled=0"),
            ("releasever", "2026/next\nenabled=0"),
            ("release", "2026\nenabled=0"),
        ] {
            let c = load(&format!(
                "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v/$releasever\n    {field}: {value:?}\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("newline"), "{field} should be refused: {err}");
        }
        // And the distro-wide releasever, which never appears under `repos:` but is
        // substituted into every distro-shaped baseurl.
        let c = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v\n"
        ));
        let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), Some("2026\nenabled=0"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("newline"),
            "distro releasever should be refused: {err}"
        );
    }

    /// Two processes resolving the same target must not be able to rename each
    /// other's half-written document into place.
    #[test]
    fn the_canonical_document_write_uses_a_unique_temp_name() {
        let dir = tempfile::TempDir::new().unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let path = set.write_canonical(dir.path()).unwrap();
        assert!(path.is_file());
        // Writing twice leaves exactly one file and no stray temp files.
        set.write_canonical(dir.path()).unwrap();
        let feeds_dir = dir.path().join(".avocado").join("feeds");
        let names: Vec<String> = fs::read_dir(&feeds_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec!["t.json".to_string()],
            "left temp files: {names:?}"
        );
    }

    /// The built-in feed's error message promised that only `stages` may be set;
    /// the check only looked at locators, so everything else was accepted and then
    /// silently ignored. Silently ignoring a field a user deliberately set is the
    /// failure mode worth preventing.
    #[test]
    fn builtin_feed_rejects_every_field_it_cannot_honour() {
        for field in [
            "username: u\n    password: p",
            "gpgkey: https://k",
            "targets: [x]",
            "tls_verify: false",
            "release: 2026",
        ] {
            let c = load(&format!(
                "{BASE}repos:\n  avocado-ext:\n    stages: [ext]\n    {field}\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("only `stages` may be set"),
                "field {field:?} should be refused, got: {err}"
            );
        }
        // stages alone is still the supported case
        let ok = load(&format!(
            "{BASE}repos:\n  avocado-ext:\n    stages: [ext]\n"
        ));
        assert!(ResolvedFeedSet::resolve(&ok, "t", Path::new("."), None).is_ok());
    }

    /// Review findings from #241, each as the behaviour rather than the mechanism.
    #[test]
    fn credentials_never_travel_in_a_url_whichever_path_the_url_came_from() {
        // Named feeds were already checked; the distro feed's URL arrives via the
        // inline block, an env override or the legacy sdk key, and was not.
        let c = load(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [v]\n  repo:\n    url: https://u:p@example/r\nrepos:\n  v:\n    url: https://v\n",
        );
        let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("credentials in the URL"), "got: {err}");
    }

    /// A username with no password key at all reaches the .repo as a bare
    /// `password=`, which is the same broken auth the empty-string check exists
    /// to prevent.
    #[test]
    fn username_without_a_password_is_rejected() {
        for tail in ["", "\n    password: \"\""] {
            let c = load(&format!(
                "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v\n    username: u{tail}\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("empty or missing"), "got: {err}");
        }
    }

    /// Scoping the built-in extension repositories away from a stage changes what
    /// dnf resolves there, so it must change that stage's hash. Dropping the
    /// builtin from the projection made it hash identically to a project that
    /// never re-scoped anything, and the sysroot would not rebuild.
    #[test]
    fn disabling_a_builtin_for_a_stage_moves_that_stages_projection() {
        let scoped = load(&format!(
            "{BASE}repos:\n  avocado-ext:\n    stages: [ext]\n"
        ));
        let plain = load(&format!("{BASE}  feeds: []\n"));
        let set = ResolvedFeedSet::resolve(&scoped, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let rootfs = set.stage_projection_json(FeedStage::Rootfs).unwrap();
        let ext = set.stage_projection_json(FeedStage::Ext).unwrap();
        assert_ne!(
            rootfs, ext,
            "rootfs disables the ext repos and ext does not; the projections must differ"
        );
        assert!(
            rootfs.contains("disabled_at_stage"),
            "the rootfs projection must record the disable: {rootfs}"
        );
        if let Ok(Some(plain_set)) = ResolvedFeedSet::resolve(&plain, "t", Path::new("."), None) {
            assert_ne!(
                rootfs,
                plain_set.stage_projection_json(FeedStage::Rootfs).unwrap(),
                "a re-scoped build must not hash like one that never re-scoped"
            );
        }
    }

    #[test]
    fn no_feeds_is_none() {
        let c = load(BASE);
        assert!(
            ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn order_is_priority_and_distro_is_implicitly_first() {
        let c = load(&format!(
            "{BASE}  feeds: [vendor]\nrepos:\n  vendor:\n    url: https://v.example/$releasever/$target\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
            .unwrap()
            .unwrap();
        let names: Vec<_> = set
            .feeds
            .iter()
            .map(|f| (f.name.as_str(), f.priority))
            .collect();
        assert_eq!(names, vec![("avocado", 10), ("vendor", 20)]);
        assert_eq!(
            set.feeds[1].baseurl,
            "https://v.example/2026/next/qemux86-64"
        );
        assert!(set.distro_priority_base.is_none());
    }

    /// A `path:` feed outside the VM workspace fails before docker runs.
    #[test]
    fn path_feed_outside_vm_workspace_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        // The recorded workspace is canonical (`share::resolve_workspace`).
        let ws = tmp.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inside = ws.join("feed");
        fs::create_dir(&inside).unwrap();
        let err = check_in_vm_share("f", outside.path(), Some(&ws)).unwrap_err();
        assert!(format!("{err:#}").contains("repos.f: the avocado-vm cannot see this feed"));
        assert!(format!("{err:#}").contains("AVOCADO_VM_WORKSPACE"));
        check_in_vm_share("f", &inside, Some(&ws)).unwrap();
        check_in_vm_share("f", outside.path(), None).unwrap();
    }

    #[test]
    fn feed_ahead_of_distro_renumbers_builtins() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("out/repodata")).unwrap();
        fs::write(dir.path().join("out/repodata/repomd.xml"), "<repomd/>").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [local, avocado]\nrepos:\n  local:\n    path: ./out\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", dir.path(), None)
            .unwrap()
            .unwrap();
        assert_eq!(set.feeds[0].kind, FeedKind::Path);
        assert_eq!(
            set.feeds[0].baseurl,
            "file:///run/avocado-feeds/paths/local"
        );
        assert_eq!(set.distro_priority_base, Some(20));
        assert!(set.any_project_local);
        let m = set.materialize(FeedStage::Rootfs).unwrap();
        assert!(m
            .env
            .contains(&("AVOCADO_DISTRO_PRIORITY_BASE".into(), "20".into())));
        assert_eq!(m.mounts.len(), 2);
    }

    #[test]
    fn stage_scoping_filters_files_and_disables_builtin() {
        let c = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v.example\n    stages: [ext]\n  avocado-ext:\n    stages: [ext, runtime]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let ext = set.materialize(FeedStage::Ext).unwrap();
        assert!(ext.dnf_args.is_empty());
        assert!(ext.mounts[0]
            .0
            .join("ext/target/avocado-feed-v.repo")
            .is_file());
        let rootfs = set.materialize(FeedStage::Rootfs).unwrap();
        assert_eq!(rootfs.dnf_args, vec!["--disablerepo=*-target-ext"]);
        assert!(!rootfs.mounts[0]
            .0
            .join("target/avocado-feed-v.repo")
            .exists());
        let sdk = set.materialize(FeedStage::Sdk).unwrap();
        assert!(!sdk.mounts[0]
            .0
            .join("sdk/host/avocado-feed-v.repo")
            .exists());
    }

    /// The target sysroot `sdk install` fills reads the target reposdir, so an
    /// sdk-scoped feed must land there too, in its own stage dir.
    #[test]
    fn sdk_target_stage_writes_sdk_feeds_to_the_target_reposdir() {
        let c = load(&format!(
            "{BASE}  feeds: [s, r]\nrepos:\n  s:\n    url: https://s\n    stages: [sdk]\n  r:\n    url: https://r\n    stages: [rootfs]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let m = set.materialize(FeedStage::SdkTarget).unwrap();
        let root = &m.mounts[0].0;
        assert!(root.join("sdk-target/target/avocado-feed-s.repo").is_file());
        assert!(!root.join("sdk-target/target/avocado-feed-r.repo").exists());
        assert!(m.env.contains(&(
            "AVOCADO_FEEDS_DIR".into(),
            format!("{CONTAINER_FEEDS_DIR}/sdk-target")
        )));
        assert_eq!(
            set.stage_projection_json(FeedStage::SdkTarget).unwrap(),
            set.stage_projection_json(FeedStage::Sdk).unwrap()
        );
    }

    #[test]
    fn canonical_document_excludes_secrets_and_is_stable() {
        let c = load(&format!(
            "{BASE}  feeds: [n]\nrepos:\n  n:\n    url: http://localhost:8080/r\n    username: bob\n    password: hunter2\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let json = set.canonical_json().unwrap();
        assert!(!json.contains("hunter2"));
        assert!(json.contains(&format!(
            "\"credential_identity\": \"basic:{}\"",
            short_sha256(b"bob")
        )));
        assert!(
            !json.contains("bob"),
            "raw username must not reach the canonical document"
        );
        assert!(json.contains("\"any_credentialed\": true"));
        assert!(json.contains("http://host.docker.internal:8080/r"));
        assert_eq!(json, set.canonical_json().unwrap());
        let m = set.materialize(FeedStage::Rootfs).unwrap();
        assert_eq!(m.add_hosts, vec!["host.docker.internal:host-gateway"]);
        let repo =
            fs::read_to_string(m.mounts[0].0.join("rootfs/target/avocado-feed-n.repo")).unwrap();
        assert!(repo.contains("password=hunter2"));
        assert!(repo.contains("priority=20"));
    }

    #[test]
    fn stage_projection_filters_and_drops_stages() {
        let c = load(&format!(
            "{BASE}  feeds: [a, b]\nrepos:\n  a:\n    url: https://a\n  b:\n    url: https://b\n    stages: [ext]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let ext = set.stage_projection_json(FeedStage::Ext).unwrap();
        let rootfs = set.stage_projection_json(FeedStage::Rootfs).unwrap();
        assert!(ext.contains("\"name\": \"b\"") && !rootfs.contains("\"name\": \"b\""));
        assert!(!ext.contains("\"stages\"") && !rootfs.contains("\"stages\""));
        assert!(rootfs.contains("\"version\": 1"));
        // Order is priority, so reordering must change the projection.
        let c2 = load(&format!(
            "{BASE}  feeds: [b, a]\nrepos:\n  a:\n    url: https://a\n  b:\n    url: https://b\n"
        ));
        let set2 = ResolvedFeedSet::resolve(&c2, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_ne!(
            set.stage_projection_json(FeedStage::Ext).unwrap(),
            set2.stage_projection_json(FeedStage::Ext).unwrap()
        );
    }

    /// A `distro.feeds` name with no `repos:` entry is an add-on published beside
    /// the distro feed: both halves, target and SDK, off the distro feed's base
    /// URL and releasever, in the listed position and in that order.
    #[test]
    #[serial_test::serial]
    fn undefined_feed_name_is_a_distro_addon_with_both_halves() {
        clear_release_env();
        let c = load(&format!(
            "{BASE}  repo:\n    url: https://feed.example/\n  feeds: [ros2-jazzy]\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "raspberrypi5", Path::new("."), None)
            .unwrap()
            .unwrap();
        let names: Vec<&str> = set.feeds.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["avocado", "ros2-jazzy", "ros2-jazzy-sdk"]);
        let url = |n: &str| {
            set.feeds
                .iter()
                .find(|f| f.name == n)
                .unwrap()
                .baseurl
                .clone()
        };
        assert_eq!(
            url("ros2-jazzy"),
            "https://feed.example/2026/next/target/raspberrypi5-ros2-jazzy"
        );
        assert_eq!(
            url("ros2-jazzy-sdk"),
            "https://feed.example/2026/next/sdk/raspberrypi5-ros2-jazzy"
        );
        // Both halves at every stage: the SDK half carries host tools, and the
        // target half's -dev packages fill the SDK's target sysroot.
        assert!(set.feeds.iter().all(|f| f.stages.is_empty()));

        let clash = load(&format!(
            "{BASE}  feeds: [x]\nrepos:\n  x-sdk:\n    url: https://a\n"
        ));
        assert!(ResolvedFeedSet::resolve(&clash, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("x-sdk"));
    }

    /// Review fixes: each half is placed on its own side of a stage's dnf, both
    /// carry the distro feed's TLS settings, and the index is the channel's even
    /// under a snapshot pin.
    #[test]
    #[serial_test::serial]
    fn addon_halves_are_placed_and_inherit_distro_tls() {
        clear_release_env();
        let c = load(&format!(
            "{BASE}  repo:\n    url: https://feed.example/\n    tls_verify: false\n  feeds: [ros2-jazzy]\n"
        ));
        let set = ResolvedFeedSet::resolve(
            &c,
            "raspberrypi5",
            Path::new("."),
            Some("2026/next/snapshots/42"),
        )
        .unwrap()
        .unwrap();
        let feed = |n: &str| set.feeds.iter().find(|f| f.name == n).unwrap();
        assert_eq!(feed("ros2-jazzy").placement, Placement::Target);
        assert_eq!(feed("ros2-jazzy-sdk").placement, Placement::Host);
        assert!(feed("ros2-jazzy").applies_to(FeedStage::Rootfs));
        assert!(feed("ros2-jazzy").applies_to(FeedStage::SdkTarget));
        assert!(!feed("ros2-jazzy").applies_to(FeedStage::Sdk));
        assert!(feed("ros2-jazzy-sdk").applies_to(FeedStage::Sdk));
        assert!(!feed("ros2-jazzy-sdk").applies_to(FeedStage::Ext));
        assert!(!feed("ros2-jazzy").tls_verify && !feed("ros2-jazzy-sdk").tls_verify);
        // Pinned feeds come from the snapshot; the index from the channel.
        assert_eq!(
            feed("ros2-jazzy").baseurl,
            "https://feed.example/2026/next/snapshots/42/target/raspberrypi5-ros2-jazzy"
        );
        assert_eq!(
            set.addon_index_url.as_deref(),
            Some("https://feed.example/2026/next/targets.json")
        );
        // ... and the pinned snapshot is what must hold the add-on.
        assert_eq!(
            set.addon_pinned_root.as_deref(),
            Some("https://feed.example/2026/next/snapshots/42")
        );
        let unpinned = ResolvedFeedSet::resolve(&c, "raspberrypi5", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_eq!(unpinned.addon_pinned_root, None);
        // The projection a stage hashes carries only that stage's half.
        let host = set.stage_projection_json(FeedStage::Sdk).unwrap();
        assert!(host.contains("ros2-jazzy-sdk") && !host.contains("\"ros2-jazzy\""));
        let target = set.stage_projection_json(FeedStage::Rootfs).unwrap();
        assert!(target.contains("\"ros2-jazzy\"") && !target.contains("ros2-jazzy-sdk"));
    }

    /// An undefined name close to one repos: defines is a typo, not an add-on; and
    /// `<name>-sdk`, `ext` and `<name>-ext` are never add-on names.
    #[test]
    fn addon_names_that_are_mistakes_are_refused() {
        let err = |yaml: String| {
            ResolvedFeedSet::resolve(&load(&yaml), "t", Path::new("."), None)
                .unwrap_err()
                .to_string()
        };
        let e = err(format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acem:\n    url: https://a\n"
        ));
        assert!(e.contains("did you mean 'acem'?"), "{e}");
        let e = err(format!("{BASE}  feeds: [ros2-jazzy-sdk]\n"));
        assert!(e.contains("list the add-on 'ros2-jazzy'"), "{e}");
        for bad in ["ext", "foo-ext"] {
            let e = err(format!("{BASE}  feeds: [{bad}]\n"));
            assert!(e.contains("built-in extension feed"), "{e}");
        }
    }

    /// The index must list both halves for an add-on to pass the check.
    #[test]
    fn an_addon_without_its_sdk_half_in_the_index_is_refused() {
        let idx = index(&[(
            "raspberrypi5",
            &["target/raspberrypi5", "target/raspberrypi5-ros2-jazzy"],
        )]);
        let e = check_addons_against(&idx, "raspberrypi5", &["ros2-jazzy".to_string()])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("not defined in repos: and is not an add-on feed"),
            "{e}"
        );
    }

    fn index(entries: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(t, r)| (t.to_string(), r.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    /// A misspelt or unpublished add-on is refused before dnf runs, with the
    /// nearest published name and where else the add-on exists.
    #[test]
    fn unpublished_addon_is_refused_with_a_suggestion() {
        let idx = index(&[
            (
                "raspberrypi5",
                &[
                    "target/raspberrypi5",
                    "target/raspberrypi5-ext",
                    "target/raspberrypi5-ros2-jazzy",
                    "sdk/raspberrypi5-ros2-jazzy",
                ],
            ),
            (
                "imx93-frdm",
                &["target/imx93-frdm", "target/imx93-frdm-ext"],
            ),
        ]);
        let ok = ["ros2-jazzy".to_string()];
        check_addons_against(&idx, "raspberrypi5", &ok).unwrap();

        let typo = ["ros2-jazy".to_string()];
        let e = check_addons_against(&idx, "raspberrypi5", &typo)
            .unwrap_err()
            .to_string();
        assert!(e.contains("did you mean 'ros2-jazzy'?"), "{e}");
        assert!(e.contains("published for raspberrypi5: ros2-jazzy"), "{e}");
        // `-ext` is the built-in extension repo, never an add-on.
        assert!(!e.contains("ext"), "{e}");

        let e = check_addons_against(&idx, "imx93-frdm", &ok)
            .unwrap_err()
            .to_string();
        assert!(e.contains("imx93-frdm has no add-on feeds"), "{e}");
        assert!(
            e.contains("'ros2-jazzy' is published for: raspberrypi5"),
            "{e}"
        );
    }

    #[test]
    fn validation_errors() {
        let two = load(&format!(
            "{BASE}repos:\n  x:\n    url: https://a\n    path: ./b\n"
        ));
        assert!(ResolvedFeedSet::resolve(&two, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("exactly one"));
        // An undefined name is an add-on feed, so only a name that cannot be a
        // repo id or a path segment is refused.
        let bad = load(&format!("{BASE}  feeds: [\"gh/ost\"]\n"));
        assert!(ResolvedFeedSet::resolve(&bad, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("gh/ost"));
        let dup = load(&format!(
            "{BASE}  feeds: [a, a]\nrepos:\n  a:\n    url: https://a\n"
        ));
        assert!(ResolvedFeedSet::resolve(&dup, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("more than once"));
        // `org:` is supported now, but it is still exactly one locator: naming a
        // url alongside it is ambiguous about who decides the host, and the mint
        // is the answer.
        let both = load(&format!(
            "{BASE}repos:\n  acme:\n    org: acme\n    url: https://elsewhere\n"
        ));
        assert!(ResolvedFeedSet::resolve(&both, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("exactly one of"));
        let named = load("distro:\n  repo: nope\n");
        assert!(ResolvedFeedSet::resolve(&named, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("nope"));
    }

    #[test]
    fn targets_filter_and_named_distro_ref() {
        let c = load(
            "distro:\n  release: 2026\n  channel: next\n  repo: mirror\n  feeds: [only-thor]\nrepos:\n  mirror:\n    url: http://127.0.0.1:9000\n  only-thor:\n    url: https://t.example\n    targets: [jetson-agx-thor]\n",
        );
        let set = ResolvedFeedSet::resolve(&c, "qemux86-64", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_eq!(set.feeds.len(), 1);
        assert_eq!(set.feeds[0].name, "mirror");
        assert_eq!(set.feeds[0].kind, FeedKind::Distro);
    }

    /// The stamp hash passes the pin-aware releasever explicitly; the projection
    /// must follow it, not the process env, or install-time and build-time hash
    /// different strings for the same config.
    #[test]
    #[serial_test::serial]
    fn explicit_releasever_drives_every_expansion() {
        clear_release_env();
        let c = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v.example/$releasever\n"
        ));
        let pin = Some("2026/next/snapshots/9");
        let pinned = ResolvedFeedSet::resolve(&c, "t", Path::new("."), pin)
            .unwrap()
            .unwrap();
        assert!(
            pinned.feeds[0].baseurl.ends_with("/2026/next/snapshots/9"),
            "{}",
            pinned.feeds[0].baseurl
        );
        assert_eq!(
            pinned.feeds[1].baseurl,
            "https://v.example/2026/next/snapshots/9"
        );
        let live = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(live.feeds[0].baseurl.ends_with("/2026/next"));
        assert_ne!(
            pinned.stage_projection_json(FeedStage::Rootfs).unwrap(),
            live.stage_projection_json(FeedStage::Rootfs).unwrap()
        );
        let again = ResolvedFeedSet::resolve(&c, "t", Path::new("."), pin)
            .unwrap()
            .unwrap();
        assert_eq!(
            pinned.stage_projection_json(FeedStage::Rootfs).unwrap(),
            again.stage_projection_json(FeedStage::Rootfs).unwrap()
        );
    }

    #[test]
    fn default_named_distro_feed_is_honoured_without_distro_repo() {
        // repos.avocado with no `distro.repo:` line is the distro feed, not ignored.
        let c = load("distro:\n  release: 2026\n  channel: next\nrepos:\n  avocado:\n    url: https://mirror.example\n");
        assert_eq!(c.get_repo_url().as_deref(), Some("https://mirror.example"));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(set.feeds[0].baseurl.starts_with("https://mirror.example/"));
        // …but an inline block plus repos.avocado is a conflict, not a silent winner.
        let both = load("distro:\n  release: 2026\n  channel: next\n  repo: {url: https://a}\nrepos:\n  avocado:\n    url: https://b\n");
        assert!(ResolvedFeedSet::resolve(&both, "t", Path::new("."), None)
            .unwrap_err()
            .to_string()
            .contains("conflicts"));
    }

    #[test]
    fn validation_rejects_injection_and_ambiguity() {
        let err = |yaml: &str| {
            ResolvedFeedSet::resolve(&load(yaml), "t", Path::new("."), None)
                .unwrap_err()
                .to_string()
        };
        assert!(
            err(&format!("{BASE}repos:\n  \"a b\":\n    url: https://a\n")).contains("feed names")
        );
        assert!(
            err(&format!("{BASE}repos:\n  \"../x\":\n    url: https://a\n")).contains("feed names")
        );
        assert!(err(&format!("{BASE}repos:\n  a:\n    url: https://a\n    username: u\n    password: \"x\\nsslverify=0\"\n")).contains("newline"));
        assert!(
            err(&format!("{BASE}repos:\n  a:\n    url: https://u:p@h/\n")).contains("username")
        );
        assert!(err(&format!(
            "{BASE}repos:\n  a:\n    url: https://a\n    stages: []\n"
        ))
        .contains("must not be empty"));
        assert!(err(&format!(
            "{BASE}repos:\n  a:\n    url: https://a\n    username: u\n    password: \"\"\n"
        ))
        .contains("empty"));
        assert!(err(&format!(
            "{BASE}repos:\n  avocado-ext:\n    url: https://a\n"
        ))
        .contains("built-in"));
        assert!(err(&format!(
            "{BASE}  feeds: [avocado-ext]\nrepos:\n  avocado-ext:\n    stages: [ext]\n"
        ))
        .contains("re-scope"));
    }

    /// A local feed's identity in the hash is where it points and what it holds:
    /// another directory, or new RPMs in the same one, must move the projection.
    #[test]
    fn path_feed_projection_tracks_directory_and_repodata() {
        let dir = tempfile::tempdir().unwrap();
        for d in ["a", "b"] {
            fs::create_dir_all(dir.path().join(d).join("repodata")).unwrap();
            fs::write(
                dir.path().join(d).join("repodata/repomd.xml"),
                format!("<repomd>{d}</repomd>"),
            )
            .unwrap();
        }
        let proj = |p: &str| {
            let c = load(&format!(
                "{BASE}  feeds: [local]\nrepos:\n  local:\n    path: ./{p}\n"
            ));
            ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
                .unwrap()
                .unwrap()
                .stage_projection_json(FeedStage::Rootfs)
                .unwrap()
        };
        let a1 = proj("a");
        assert_ne!(
            a1,
            proj("b"),
            "a different directory must change the projection"
        );
        fs::write(
            dir.path().join("a/repodata/repomd.xml"),
            "<repomd>a2</repomd>",
        )
        .unwrap();
        assert_ne!(
            a1,
            proj("a"),
            "new repodata in the same directory must change the projection"
        );
        assert!(a1.contains("\"source\": \"./a\"") && a1.contains("\"content_digest\""));
    }

    /// The layer key hashes the materialization fingerprint. A path feed's
    /// identity there is its repodata, not where it lives: changed RPMs must
    /// change the key, and the same content at another path must not.
    #[test]
    fn changed_path_feed_changes_layer_key() {
        let dir = tempfile::tempdir().unwrap();
        for (d, body) in [("a", "one"), ("b", "two"), ("c", "one")] {
            fs::create_dir_all(dir.path().join(d).join("repodata")).unwrap();
            fs::write(
                dir.path().join(d).join("repodata/repomd.xml"),
                format!("<repomd>{body}</repomd>"),
            )
            .unwrap();
        }
        let key = |p: &str| {
            let c = load(&format!(
                "{BASE}  feeds: [local]\nrepos:\n  local:\n    path: ./{p}\n"
            ));
            ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
                .unwrap()
                .unwrap()
                .materialize(FeedStage::Rootfs)
                .unwrap()
                .fingerprint
        };
        assert_ne!(
            key("a"),
            key("b"),
            "different repomd.xml digests must change the key"
        );
        assert_eq!(
            key("a"),
            key("c"),
            "the same repodata at another path must give the same key"
        );
    }

    /// Only a feed with a content digest is keyed by it. Any other feed keeps its URL in the
    /// layer key, and its projection is byte for byte the stamp hash's.
    #[test]
    fn a_feed_without_a_digest_keeps_its_url_in_the_layer_key() {
        let set = |url: &str| {
            let c = load(&format!(
                "{BASE}  feeds: [mirror]\nrepos:\n  mirror:\n    url: {url}\n"
            ));
            ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap()
                .unwrap()
        };
        let (a, b) = (
            set("http://example.invalid/a"),
            set("http://example.invalid/b"),
        );
        assert_ne!(
            a.materialize(FeedStage::Rootfs).unwrap().fingerprint,
            b.materialize(FeedStage::Rootfs).unwrap().fingerprint,
            "another URL is other packages"
        );
        assert_eq!(
            a.layer_key_projection_json(FeedStage::Rootfs).unwrap(),
            a.stage_projection_json(FeedStage::Rootfs).unwrap()
        );
    }

    /// The share decision rides on the materialization, so it comes from the set this
    /// invocation pinned, the one the layer key hashes. A feed indexed after that set was
    /// resolved must not make a key with no content identity in it look shareable.
    #[test]
    fn share_decision_follows_the_pinned_feed_set() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("feed")).unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    path: ./feed\n"
        ));
        let pinned = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        fs::create_dir_all(dir.path().join("feed/repodata")).unwrap();
        fs::write(dir.path().join("feed/repodata/repomd.xml"), "<repomd/>").unwrap();
        let fresh = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        assert_eq!(first_unpinned_feed(&fresh.feeds), None);
        assert_eq!(
            pinned
                .materialize(FeedStage::Sdk)
                .unwrap()
                .first_unpinned_feed
                .as_deref(),
            Some("local")
        );
    }

    /// The digest the pre-commit check compares against is the one the fingerprint hashed,
    /// and only a feed with one is checked.
    #[test]
    fn materialization_pins_each_content_addressed_feed() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("feed/repodata")).unwrap();
        fs::write(dir.path().join("feed/repodata/repomd.xml"), "<repomd/>").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [local, mirror]\nrepos:\n  local:\n    path: ./feed\n  mirror:\n    url: http://example.invalid/r\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        let pins = set.materialize(FeedStage::Sdk).unwrap().content_pins;
        assert_eq!(
            pins,
            vec![ContentPin {
                name: "local".into(),
                dir: set
                    .feeds
                    .iter()
                    .find(|f| f.name == "local")
                    .unwrap()
                    .mount
                    .clone()
                    .unwrap(),
                digest: full_sha256(b"<repomd/>"),
            }]
        );
        assert_eq!(first_moved_feed(&pins), None);
        fs::write(
            dir.path().join("feed/repodata/repomd.xml"),
            "<repomd>2</repomd>",
        )
        .unwrap();
        assert_eq!(first_moved_feed(&pins), Some("local"));
    }

    /// A path feed is rebuilt in place under one baseurl, so dnf must read its
    /// repodata on every run instead of trusting a cache up to 48 h old. A URL
    /// feed keeps the dnf default. The setting lives only in the .repo text, so
    /// the stage projection, and with it every stamp, stays the same.
    #[test]
    fn path_feed_repo_file_expires_metadata_every_run() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("out/repodata")).unwrap();
        fs::write(dir.path().join("out/repodata/repomd.xml"), "<repomd/>").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [local, remote]\nrepos:\n  local:\n    path: ./out\n  remote:\n    url: https://r\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        for &stage in FeedStage::ALL {
            let m = set.materialize(stage).unwrap();
            let read = |n: &str| {
                fs::read_to_string(m.mounts[0].0.join(format!(
                    "{}/{}/avocado-feed-{n}.repo",
                    stage.dir_name(),
                    if stage.is_host() { "host" } else { "target" }
                )))
                .unwrap()
            };
            assert!(
                read("local").contains("metadata_expire=0\n"),
                "{stage}: {}",
                read("local")
            );
            assert!(
                !read("remote").contains("metadata_expire"),
                "{stage}: {}",
                read("remote")
            );
        }
        let projection = set.stage_projection_json(FeedStage::Ext).unwrap();
        assert!(!projection.contains("metadata_expire"), "{projection}");
    }

    #[test]
    fn distro_feed_rejects_shapes_the_baked_repos_cannot_serve() {
        let err = |yaml: &str| {
            ResolvedFeedSet::resolve(&load(yaml), "t", Path::new("."), None)
                .unwrap_err()
                .to_string()
        };
        let e = err("distro:\n  release: 2026\n  channel: next\n  repo: m\nrepos:\n  m:\n    url: https://m\n    username: u\n    password: p\n    gpgkey: https://m/K\n");
        assert!(
            e.contains("distro feed") && e.contains("username") && e.contains("gpgkey"),
            "{e}"
        );
        let e =
            err("distro:\n  release: 2026\n  channel: next\nrepos:\n  avocado:\n    path: ./x\n");
        assert!(e.contains("path"), "{e}");
        // ca / tls_verify on the distro feed are fine — the getters honour them.
        let c = load("distro:\n  release: 2026\n  channel: next\n  repo: m\nrepos:\n  m:\n    url: https://m\n    tls_verify: false\n");
        assert!(c.get_repo_insecure());

        // The distro URL is a base: the releasever is appended and the baked
        // .repo files add the rest. A `$releasever` or `$target` copied from a
        // `repos:` example is never expanded here, so it would survive into the
        // baseurl and fail as a 404 rather than as a config error.
        for var in ["$releasever", "$target"] {
            let e = err(&format!(
                "distro:\n  release: 2026\n  channel: next\n  repo: m\nrepos:\n  m:\n    url: https://m/{var}\n"
            ));
            assert!(e.contains("base URL") && e.contains(var), "{e}");
        }
        // And a named feed still requires the stand-in, so the two rules do
        // not quietly contradict each other.
        let named = load(
            "distro:\n  release: 2026\n  channel: next\n  feeds: [v]\nrepos:\n  v:\n    url: https://v/$releasever\n",
        );
        let set = ResolvedFeedSet::resolve(&named, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert!(
            set.feeds.iter().any(|f| f.baseurl == "https://v/2026/next"),
            "a named feed still expands the placeholder"
        );
    }

    #[test]
    fn url_feed_with_release_needs_the_placeholder() {
        let err = |yaml: &str| {
            ResolvedFeedSet::resolve(&load(yaml), "t", Path::new("."), None)
                .unwrap_err()
                .to_string()
        };
        assert!(err(&format!(
            "{BASE}repos:\n  v:\n    url: https://v/repo\n    release: 2024\n    channel: edge\n"
        ))
        .contains("$releasever"));
        let ok = load(&format!("{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v/$releasever/target/$target\n    release: 2024\n    channel: edge\n"));
        let set = ResolvedFeedSet::resolve(&ok, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_eq!(set.feeds[1].baseurl, "https://v/2024/edge/target/t");
    }

    #[test]
    fn path_feed_repodata_is_checked_at_materialize_not_resolve() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("out")).unwrap(); // no repodata
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    path: ./out\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        assert!(set
            .materialize(FeedStage::Rootfs)
            .unwrap_err()
            .to_string()
            .contains("createrepo_c"));
    }

    #[test]
    fn repo_file_fields_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("c.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [signed, plain, off]\nrepos:\n  signed:\n    url: https://s/$target\n    gpgkey: https://s/KEY\n    ca: ./c.pem\n    tls_verify: false\n    targets: [t]\n  plain:\n    url: https://p\n  off:\n    url: https://o\n    gpgkey: https://o/KEY\n    gpgcheck: false\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        let m = set.materialize(FeedStage::Rootfs).unwrap();
        let read = |n: &str| {
            fs::read_to_string(
                m.mounts[0]
                    .0
                    .join(format!("rootfs/target/avocado-feed-{n}.repo")),
            )
            .unwrap()
        };
        let signed = read("signed");
        assert!(
            signed.contains("baseurl=https://s/t\n"),
            "$target expands: {signed}"
        );
        assert!(signed.contains("gpgcheck=1\n") && signed.contains("gpgkey=https://s/KEY\n"));
        assert!(signed
            .contains("sslcacert=/run/avocado-feeds/rootfs/target/avocado-feed-signed.ca.pem\n"));
        assert!(signed.contains("sslverify=0\n"));
        assert!(m.mounts[0]
            .0
            .join("rootfs/target/avocado-feed-signed.ca.pem")
            .is_file());
        assert!(read("plain").contains("gpgcheck=0\n"));
        assert!(
            read("off").contains("gpgcheck=0\n"),
            "explicit gpgcheck: false wins over gpgkey"
        );
        assert_eq!(
            m.fingerprint,
            set.materialize(FeedStage::Rootfs).unwrap().fingerprint
        );
        let scoped = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v\n    stages: [ext]\n"
        ));
        let s2 = ResolvedFeedSet::resolve(&scoped, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_ne!(
            s2.materialize(FeedStage::Ext).unwrap().fingerprint,
            s2.materialize(FeedStage::Rootfs).unwrap().fingerprint
        );
    }

    #[test]
    #[serial_test::serial]
    fn per_feed_release_overrides_distro_and_literal_stays_when_unresolvable() {
        clear_release_env();
        let c = load(&format!("{BASE}  feeds: [old]\nrepos:\n  old:\n    url: https://o/$releasever\n    release: 2024\n    channel: edge\n"));
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_eq!(set.feeds[1].baseurl, "https://o/2024/edge");
        let none = load("distro:\n  feeds: [v]\nrepos:\n  v:\n    url: https://v/$releasever\n");
        let set = ResolvedFeedSet::resolve(&none, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            set.feeds[1].baseurl, "https://v/$releasever",
            "left for dnf when nothing resolves it"
        );
    }

    #[test]
    #[serial_test::serial]
    fn connect_token_env_drives_the_key_id() {
        use sha2::{Digest, Sha256};
        std::env::set_var("AVOCADO_CONNECT_TOKEN", "tok");
        let ua = user_agent();
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        let want: String = Sha256::digest(b"tok")
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(ua.ends_with(&format!(";key/{want};tier/1")), "{ua}");
        assert!(!ua.contains(' '));
    }

    #[test]
    fn loopback_rewrite_cases() {
        assert_eq!(
            rewrite_loopback("http://localhost:8080/x").0,
            "http://host.docker.internal:8080/x"
        );
        assert_eq!(
            rewrite_loopback("https://u:p@127.0.0.1/x").0,
            "https://u:p@host.docker.internal/x"
        );
        assert_eq!(
            rewrite_loopback("http://[::1]:80/").0,
            "http://host.docker.internal:80/"
        );
        assert!(!rewrite_loopback("https://repo.avocadolinux.org/x").1);
        assert!(!rewrite_loopback("file:///opt/x").1);
        assert!(rewrite_loopback("http://LOCALHOST:1/").1);
        assert!(rewrite_loopback("http://127.0.0.2:1/").1);
        assert!(rewrite_loopback("http://[0:0:0:0:0:0:0:1]:1/").1);
        assert!(rewrite_loopback("http://localhost./").1);
        assert!(!rewrite_loopback("http://127.example.com/").1);
    }

    #[test]
    #[serial_test::serial]
    fn user_agent_is_space_free_and_versioned() {
        std::env::set_var("AVOCADO_CONNECT_TOKEN", "x");
        let ua = user_agent();
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        assert!(ua.starts_with(concat!("avocado-cli/", env!("CARGO_PKG_VERSION"))));
        assert!(
            !ua.contains(' '),
            "UA rides in a word-split shell var: {ua}"
        );
    }

    #[test]
    fn snippet_parses() {
        let out = std::process::Command::new("sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin
                    .take()
                    .unwrap()
                    .write_all(FEEDS_SETUP_SNIPPET.as_bytes())?;
                c.wait()
            })
            .expect("sh available");
        assert!(out.success(), "FEEDS_SETUP_SNIPPET failed sh -n");
    }

    fn local_feed_set(extra_key: &str, container_args: Option<&str>) -> ResolvedFeedSet {
        let sdk = container_args
            .map(|a| format!("sdk:\n  container_args: [{a}]\n"))
            .unwrap_or_default();
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    url: http://localhost:8080\n{extra_key}{sdk}"
        ));
        ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
            .unwrap()
            .unwrap()
    }

    fn local_baseurl(set: &ResolvedFeedSet) -> String {
        set.feeds
            .iter()
            .find(|f| f.name == "local")
            .unwrap()
            .baseurl
            .clone()
    }

    #[test]
    #[serial_test::serial]
    fn named_feed_loopback_follows_an_expanded_network_variable() {
        let prior = std::env::var_os("FEEDS_TEST_NET");
        std::env::set_var("FEEDS_TEST_NET", "host");
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    url: http://localhost:8080\nsdk:\n  container_args: [\"--network=${{FEEDS_TEST_NET}}\"]\n"
        ));
        let set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        match prior {
            Some(v) => std::env::set_var("FEEDS_TEST_NET", v),
            None => std::env::remove_var("FEEDS_TEST_NET"),
        }
        assert_eq!(local_baseurl(&set), "http://localhost:8080");
    }

    #[test]
    fn named_feed_loopback_follows_the_container_args_it_is_given() {
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    url: http://localhost:8080\n"
        ));
        let isolated = host_network_is_isolated_from_developer_loopback();
        let baseurl = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            local_baseurl(
                &ResolvedFeedSet::resolve_with_container_args(&c, "t", Path::new("."), None, &args)
                    .unwrap()
                    .unwrap(),
            )
        };
        assert_eq!(
            baseurl(&["--net=host"]) == "http://localhost:8080",
            !isolated
        );
        assert!(baseurl(&[]).contains("host.docker.internal"));
        assert!(baseurl(&["--network=bridge"]).contains("host.docker.internal"));
    }

    fn local_feed_set_probed(container_args: Option<&str>, isolated: bool) -> ResolvedFeedSet {
        let sdk = container_args
            .map(|a| format!("sdk:\n  container_args: [{a}]\n"))
            .unwrap_or_default();
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    url: http://localhost:8080\n{sdk}"
        ));
        ResolvedFeedSet::resolve_with_loopback_isolated(
            &c,
            "t",
            Path::new("."),
            Some("2026/next"),
            isolated,
        )
        .unwrap()
        .unwrap()
    }

    /// Install hashes the projection with its command-line container args in
    /// hand and build does not. The decision reads `sdk.container_args` from
    /// project configuration alone and its outcome reaches the stamp only as the
    /// baseurl, so neither the probe nor the decision flag is a stamp field.
    #[test]
    fn stage_projection_equal_with_and_without_cli_args() {
        for stage in [FeedStage::Ext, FeedStage::Rootfs] {
            // Where host networking is not in effect, the flag changes nothing.
            let with = local_feed_set_probed(Some("--network=host"), true);
            let without = local_feed_set_probed(None, true);
            assert_eq!(
                with.stage_projection_json(stage).unwrap(),
                without.stage_projection_json(stage).unwrap()
            );
            assert_eq!(
                with.canonical_json().unwrap(),
                without.canonical_json().unwrap()
            );
            // Container args other than host networking never reach the stamp.
            for isolated in [true, false] {
                assert_eq!(
                    local_feed_set_probed(Some("--privileged"), isolated)
                        .stage_projection_json(stage)
                        .unwrap(),
                    local_feed_set_probed(None, isolated)
                        .stage_projection_json(stage)
                        .unwrap()
                );
            }
            // Where it is in effect, the only difference is the baseurl: the
            // decision and the probe are not serialized.
            let shared = local_feed_set_probed(Some("--network=host"), false);
            let doc = shared.canonical_json().unwrap();
            assert!(
                !doc.contains("rewrite_loopback") && !doc.contains("isolated"),
                "{doc}"
            );
            assert_eq!(
                doc.replace("http://localhost:8080", HOST_GATEWAY_ALIAS_URL),
                without.canonical_json().unwrap()
            );
        }
    }

    const HOST_GATEWAY_ALIAS_URL: &str = "http://host.docker.internal:8080";

    #[test]
    fn host_network_only_shares_loopback_when_in_effect() {
        let hn = sv(&["--network=host"]);
        assert!(host_network_shares_loopback(&hn, false));
        assert!(!host_network_shares_loopback(&hn, true));
        assert!(!host_network_shares_loopback(&sv(&[]), false));
    }

    #[test]
    fn loopback_is_rewritten_when_host_network_is_not_in_effect() {
        let isolated = local_feed_set_probed(Some("--network=host"), true);
        assert!(local_baseurl(&isolated).contains(HOST_GATEWAY_ALIAS));
        let shared = local_feed_set_probed(Some("--network=host"), false);
        assert_eq!(local_baseurl(&shared), "http://localhost:8080");
    }

    #[test]
    fn loopback_rewritten_by_default_and_skipped_under_host_network() {
        assert!(local_baseurl(&local_feed_set("", None)).contains(HOST_GATEWAY_ALIAS));
        assert!(
            local_baseurl(&local_feed_set("", Some("--privileged"))).contains(HOST_GATEWAY_ALIAS)
        );
        assert_eq!(
            local_baseurl(&local_feed_set("", Some("--network=host"))),
            "http://localhost:8080"
        );
        assert_eq!(
            local_baseurl(&local_feed_set("", Some("--network, host"))),
            "http://localhost:8080"
        );
    }

    #[test]
    fn explicit_rewrite_loopback_key_wins_over_detection() {
        let on = local_feed_set("    rewrite_loopback: true\n", Some("--network=host"));
        assert!(local_baseurl(&on).contains(HOST_GATEWAY_ALIAS));
        assert!(
            on.feeds
                .iter()
                .find(|f| f.name == "local")
                .unwrap()
                .rewrite_loopback
        );
        let off = local_feed_set("    rewrite_loopback: false\n", None);
        assert_eq!(local_baseurl(&off), "http://localhost:8080");
        assert!(
            !off.feeds
                .iter()
                .find(|f| f.name == "local")
                .unwrap()
                .rewrite_loopback
        );
    }

    /// One canned feed-token response on an ephemeral loopback port.
    async fn serve_mint_once(feed_url: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(r#"{{"token":"t","tier":1,"feed_url":"{feed_url}"}}"#);
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn connect_feed_stores_the_rewrite_decision() {
        let mk = |extra: &str| {
            let c = load(&format!(
                "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: acme\n{extra}"
            ));
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap()
        };
        let flag = |s: &ResolvedFeedSet| {
            s.feeds
                .iter()
                .find(|f| f.name == "acme")
                .unwrap()
                .rewrite_loopback
        };
        assert!(flag(&mk("")));
        assert!(!flag(&mk("    rewrite_loopback: false\n")));
        assert!(!flag(&mk("sdk:\n  container_args: [--net=host]\n")));

        // The stored decision drives the minted base URL.
        for (extra, want_rewritten) in [("", true), ("    rewrite_loopback: false\n", false)] {
            let mut set = mk(extra);
            let api = serve_mint_once("http://localhost:9999/feeds").await;
            std::env::set_var("AVOCADO_CONNECT_TOKEN", "tok");
            std::env::set_var("AVOCADO_CONNECT_URL", &api);
            let res = set.resolve_connect_credentials(FeedStage::Ext).await;
            std::env::remove_var("AVOCADO_CONNECT_TOKEN");
            std::env::remove_var("AVOCADO_CONNECT_URL");
            res.unwrap();
            let feed = set.feeds.iter().find(|f| f.name == "acme").unwrap();
            assert_eq!(feed.loopback_rewritten, want_rewritten);
            assert_eq!(
                feed.baseurl.contains(HOST_GATEWAY_ALIAS),
                want_rewritten,
                "{}",
                feed.baseurl
            );
        }
    }

    /// A `path:` feed is pinned by its repodata digest and only while it has one; an `org:`
    /// (Connect) feed resolves to whatever the organization publishes, so it never is.
    #[test]
    fn only_a_path_feed_with_a_digest_is_pinned() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("indexed/repodata")).unwrap();
        fs::write(dir.path().join("indexed/repodata/repomd.xml"), "<repomd/>").unwrap();
        fs::create_dir_all(dir.path().join("bare")).unwrap();
        let unpinned = |repo: &str| {
            let c = load(&format!(
                "{BASE}  feeds: [mine]\nrepos:\n  mine:\n    {repo}\n"
            ));
            let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
                .unwrap()
                .unwrap();
            first_unpinned_feed(&set.feeds)
        };
        assert_eq!(unpinned("path: ./indexed"), None);
        assert_eq!(unpinned("path: ./bare").as_deref(), Some("mine"));
        assert_eq!(unpinned("org: acme").as_deref(), Some("mine"));
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn offline_refuses_to_mint_a_connect_token() {
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: acme\n"
        ));
        let mut set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        crate::utils::offline::set_offline(true);
        let res = set.resolve_connect_credentials(FeedStage::Ext).await;
        crate::utils::offline::set_offline(false);
        let err = res.unwrap_err().to_string();
        assert!(err.contains("--offline"), "{err}");
        assert!(err.contains("acme"), "{err}");
        // Nothing was minted, so the feed still has no credential.
        assert!(set.feeds.iter().all(|f| f.credential.is_none()));
    }

    #[test]
    fn rewrite_loopback_key_is_rejected_on_distro_and_builtin_feeds() {
        let c = load(&format!(
            "{BASE}repos:\n  avocado-ext:\n    rewrite_loopback: true\n"
        ));
        let e = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None).unwrap_err();
        assert!(e.to_string().contains("rewrite_loopback"), "{e}");
        let c = load(&format!(
            "{BASE}repos:\n  {DEFAULT_DISTRO_FEED_NAME}:\n    url: https://repo.example.org\n    rewrite_loopback: true\n"
        ));
        let e = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None).unwrap_err();
        assert!(e.to_string().contains("rewrite_loopback"), "{e}");
    }

    #[test]
    fn reported_rewrite_skips_distro_url_under_host_network() {
        assert_eq!(
            rewrite_loopback_reported("http://localhost:1/x", true),
            "http://localhost:1/x"
        );
        assert!(
            rewrite_loopback_reported("http://localhost:1/x", false).contains(HOST_GATEWAY_ALIAS)
        );
    }

    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    /// A loopback listener that answers every request with `status` and records
    /// each request's head, so a test can say what was asked of it.
    async fn serve_status(status: &'static str) -> (String, Seen) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Seen = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    /// An address nothing listens on.
    async fn closed_port_url() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        format!("http://{addr}")
    }

    fn url_feed_set(url: &str, extra: &str) -> (Config, ResolvedFeedSet) {
        let c = load(&format!(
            "{BASE}  feeds: [local]\nrepos:\n  local:\n    url: {url}/feed\n{extra}"
        ));
        let set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        (c, set)
    }

    /// A materialized feed carries the URL the host reaches it at, so a
    /// probe after a `--repo=` restricted run can ask that feed.
    #[test]
    fn materialization_records_each_feeds_host_url() {
        let (_, set) = url_feed_set("https://named.example", "");
        let m = set.materialize(FeedStage::Ext).unwrap();
        assert_eq!(
            m.host_feeds.get("local").map(|f| f.url.as_str()),
            Some("https://named.example/feed")
        );
    }

    #[tokio::test]
    async fn unreachable_feed_fails_naming_feed() {
        let (c, set) = url_feed_set(&closed_port_url().await, "");
        let e = preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'local'"), "{e}");
        assert!(e.contains("cannot connect"), "{e}");
    }

    #[tokio::test]
    async fn feed_without_metadata_fails_naming_feed_and_status() {
        let (base, _) = serve_status("404 Not Found").await;
        let (c, set) = url_feed_set(&base, "");
        let e = preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'local'"), "{e}");
        assert!(e.contains("not found"), "{e}");
        assert!(e.contains("/feed/repodata/repomd.xml"), "{e}");
    }

    #[tokio::test]
    async fn reachable_feed_passes_and_is_probed_at_the_configured_locator() {
        let (base, seen) = serve_status("200 OK").await;
        // Loopback is rewritten to the container's host alias in `baseurl`; the
        // probe runs on the host, so it must use the locator as configured.
        let (c, set) = url_feed_set(&base, "");
        assert!(set
            .feeds
            .iter()
            .any(|f| f.baseurl.contains(HOST_GATEWAY_ALIAS)));
        preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(
            seen[0].starts_with("GET /feed/repodata/repomd.xml "),
            "{}",
            seen[0]
        );
    }

    #[tokio::test]
    async fn feed_credential_reaches_the_probe() {
        let (base, seen) = serve_status("200 OK").await;
        let (c, set) = url_feed_set(&base, "    username: u\n    password: p\n");
        preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap();
        let head = seen.lock().unwrap()[0].to_ascii_lowercase();
        // base64("u:p")
        assert!(head.contains("authorization: basic dtpw"), "{head}");
    }

    #[tokio::test]
    async fn directory_feed_is_checked_on_disk_and_never_probed() {
        let dir = tempfile::tempdir().unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [here]\nrepos:\n  here:\n    path: feed\n"
        ));
        let resolve = || {
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", dir.path(), None, false)
                .unwrap()
                .unwrap()
        };
        std::fs::create_dir_all(dir.path().join("feed")).unwrap();
        let e = preflight_feeds(&c, Some(&resolve()), "t", FeedStage::ALL, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'here'") && e.contains("repomd.xml"), "{e}");

        std::fs::create_dir_all(dir.path().join("feed/repodata")).unwrap();
        std::fs::write(dir.path().join("feed/repodata/repomd.xml"), "<repomd/>").unwrap();
        preflight_feeds(&c, Some(&resolve()), "t", FeedStage::ALL, false)
            .await
            .unwrap();
    }

    fn config_with_repo(url: &str) -> Config {
        load(&format!("{BASE}  repo:\n    url: {url}\n"))
    }

    #[tokio::test]
    async fn missing_extension_repository_fails_naming_feed_and_repository() {
        let (base, seen) = serve_status("404 Not Found").await;
        let c = config_with_repo(&base);
        let e = preflight_feeds(&c, None, "t", FeedStage::ALL, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'avocado' extension repository"), "{e}");
        let seen = seen.lock().unwrap();
        assert!(
            seen[0].contains("/target/t-ext/repodata/repomd.xml "),
            "{}",
            seen[0]
        );
    }

    #[tokio::test]
    async fn extension_repository_probe_leaves_a_file_url_to_dnf() {
        // dnf reads `file://` inside the container; the host cannot probe it,
        // and a probe attempt would fail with a client-builder error.
        let c = config_with_repo("file:///opt/local-feed");
        preflight_feeds(&c, None, "t", FeedStage::ALL, true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn extension_repository_is_not_probed_when_no_extension_needs_it() {
        // Nothing listens: a probe would fail. A minimal project against a feed
        // with no extension repository must still succeed.
        let c = config_with_repo(&closed_port_url().await);
        preflight_feeds(&c, None, "t", FeedStage::ALL, false)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reachable_extension_repository_passes() {
        let (base, _) = serve_status("200 OK").await;
        let c = config_with_repo(&base);
        preflight_feeds(&c, None, "t", FeedStage::ALL, true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn gone_feed_fails_like_not_found() {
        let (base, _) = serve_status("410 Gone").await;
        let (c, set) = url_feed_set(&base, "");
        let e = preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("feed 'local'") && e.contains("not found"), "{e}");
    }

    #[tokio::test]
    async fn other_statuses_warn_and_let_dnf_proceed() {
        for status in [
            "503 Service Unavailable",
            "403 Forbidden",
            "401 Unauthorized",
            "429 Too Many Requests",
        ] {
            let (base, seen) = serve_status(status).await;
            let (c, set) = url_feed_set(&base, "");
            preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
                .await
                .unwrap_or_else(|e| panic!("{status} must not be fatal: {e}"));
            assert_eq!(seen.lock().unwrap().len(), 1, "{status} was not probed");
        }
    }

    fn probe_for(url: &str, tls_verify: bool) -> Probe<'static> {
        Probe {
            subject: "feed 'x'".to_string(),
            url: format!("{url}/repodata/repomd.xml"),
            ca: None,
            tls_verify,
            credential: None,
        }
    }

    #[tokio::test]
    async fn a_feed_with_tls_verification_disabled_is_not_probed() {
        // A 404 would fail a probe that connected.
        let (base, seen) = serve_status("404 Not Found").await;
        probe_for(&base, false).run().await.unwrap();
        assert!(seen.lock().unwrap().is_empty(), "the feed was contacted");
    }

    #[tokio::test]
    async fn a_verifying_probe_that_cannot_trust_the_server_fails_naming_the_feed() {
        // A plain-HTTP listener answering a TLS client: the handshake cannot
        // verify anything, and verification stays on.
        let (base, _seen) = serve_status("200 OK").await;
        let e = probe_for(&base.replace("http://", "https://"), true)
            .run()
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("feed 'x'") && e.contains("cannot connect"),
            "{e}"
        );
    }

    #[test]
    fn a_ca_file_without_pem_certificates_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for (name, bytes) in [
            ("empty.pem", &b""[..]),
            ("der.crt", &[0x30, 0x82, 0x01, 0x0a][..]),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, bytes).unwrap();
            let e = load_ca_certificates(&path, "feed 'x'")
                .unwrap_err()
                .to_string();
            assert!(e.contains("feed 'x': no PEM certificates in ca"), "{e}");
        }
    }

    #[test]
    fn a_ca_bundle_contributes_every_certificate() {
        let pem = |name: &str| {
            rcgen::generate_simple_self_signed(vec![name.to_string()])
                .unwrap()
                .cert
                .pem()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.pem");
        fs::write(&path, format!("{}{}", pem("one.test"), pem("two.test"))).unwrap();
        let certs = load_ca_certificates(&path, "feed 'x'").unwrap();
        assert_eq!(certs.len(), 2);
    }

    /// The release and channel env vars are process-wide; this module is
    /// `#[serial]`, so clearing them here cannot race another test.
    fn clear_release_env() {
        for var in [
            "AVOCADO_RELEASEVER",
            "AVOCADO_SDK_REPO_RELEASE",
            "AVOCADO_DISTRO_RELEASE",
            "AVOCADO_DISTRO_CHANNEL",
            "AVOCADO_REPO_URL",
            "AVOCADO_SDK_REPO_URL",
            "AVOCADO_REPO_INSECURE",
            "AVOCADO_REPO_CA",
        ] {
            std::env::remove_var(var);
        }
    }

    #[tokio::test]
    async fn extension_repository_is_skipped_without_a_releasever() {
        // Nothing listens and no release/channel is configured: the URL would be
        // a guess, so it is not probed.
        let url = closed_port_url().await;
        clear_release_env();
        let c = load(&format!("repo:\n  url: {url}\n"));
        assert_eq!(c.get_releasever(), None);
        preflight_feeds(&c, None, "t", FeedStage::ALL, true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_locator_dnf_still_has_to_expand_is_left_to_dnf() {
        // dnf substitutes `$releasever` and `$basearch` inside the container; the
        // literal URL would 404 here on a feed that serves dnf fine.
        clear_release_env();
        let (base, seen) = serve_status("404 Not Found").await;
        for url in [format!("{base}/$releasever"), format!("{base}/$basearch")] {
            let c = load(&format!(
                "distro:\n  feeds: [v]\nrepos:\n  v:\n    url: {url}\n"
            ));
            let set = ResolvedFeedSet::resolve_with_loopback_isolated(
                &c,
                "t",
                Path::new("."),
                None,
                false,
            )
            .unwrap()
            .unwrap();
            preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
                .await
                .unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        assert!(seen.lock().unwrap().is_empty(), "the feed was contacted");
    }

    #[tokio::test]
    async fn a_file_url_feed_is_left_to_dnf() {
        // reqwest cannot fetch `file://`; dnf reads it from inside the container.
        let (c, set) = url_feed_set("file:///nonexistent", "");
        preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_feed_scoped_to_another_stage_is_not_probed() {
        // Nothing listens: an SDK-only feed must not stop a rootfs install,
        // whose dnf never sees it, but must still stop an SDK install.
        let (c, set) = url_feed_set(&closed_port_url().await, "    stages: [sdk]\n");
        preflight_feeds(&c, Some(&set), "t", &[FeedStage::Rootfs], false)
            .await
            .unwrap();
        let e = preflight_feeds(&c, Some(&set), "t", &[FeedStage::Sdk], false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("feed 'local'") && e.contains("cannot connect"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn addon_feeds_are_left_to_check_addons_when_the_index_is_known() {
        // A misspelled add-on would otherwise surface here as a bare "not found at
        // .../repomd.xml", ahead of check_addons' did-you-mean text.
        let (base, seen) = serve_status("404 Not Found").await;
        let c = load(&format!(
            "{BASE}  repo:\n    url: {base}\n  feeds: [ros2-jazy]\n"
        ));
        let set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        assert!(set.feeds.iter().any(|f| f.name == "ros2-jazy"));
        preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap();
        assert!(seen.lock().unwrap().is_empty());
        let idx = index(&[("t", &["target/t-ros2-jazzy", "sdk/t-ros2-jazzy"])]);
        let e = check_addons_against(&idx, "t", &["ros2-jazy".to_string()])
            .unwrap_err()
            .to_string();
        assert!(e.contains("did you mean"), "{e}");
    }

    #[tokio::test]
    async fn addon_feeds_without_an_index_are_left_to_dnf() {
        // No index means no releasever, so the add-on's URL still carries the
        // literal `$releasever` that only dnf can expand.
        clear_release_env();
        let (base, seen) = serve_status("404 Not Found").await;
        let c = load(&format!(
            "distro:\n  repo:\n    url: {base}\n  feeds: [ros2-jazzy]\n"
        ));
        let set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        assert_eq!(set.addon_index_url, None);
        let addon: Vec<_> = set
            .feeds
            .iter()
            .filter(|f| f.name.starts_with("ros2-jazzy"))
            .collect();
        assert!(!addon.is_empty());
        assert!(addon
            .iter()
            .all(|f| f.configured_locator.contains("$releasever")));
        preflight_feeds(&c, Some(&set), "t", FeedStage::ALL, false)
            .await
            .unwrap();
        assert!(seen.lock().unwrap().is_empty(), "the feed was contacted");
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn offline_skips_addon_checks() {
        let (base, seen) = serve_status("404 Not Found").await;
        let c = load(&format!(
            "{BASE}  repo:\n    url: {base}\n  feeds: [ros2-jazzy]\n"
        ));
        let set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        assert!(set.addon_index_url.is_some());
        crate::utils::offline::set_offline(true);
        let res = set.check_addons(&reqwest::Client::new()).await;
        crate::utils::offline::set_offline(false);
        res.unwrap();
        assert!(
            seen.lock().unwrap().is_empty(),
            "offline sent requests: {:?}",
            seen.lock().unwrap()
        );
    }

    // --- distro.org: the whole distro from an org's private feed ---

    const ORG: &str = "0190a0b1-0000-7000-8000-00000000c0de";
    const MINTED_TOKEN: &str = "eyJhbGciOi.payload-x_y.sig";

    /// Answers every request with `200` and `body`, recording each request head.
    async fn serve_json(body: String) -> (String, Seen) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Seen = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    /// A mint that hands out [`MINTED_TOKEN`] on every request.
    async fn serve_counting_mint() -> (String, Seen) {
        serve_json(format!(
            r#"{{"token":"{MINTED_TOKEN}","tier":2,"feed_url":"https://repos.example/private"}}"#
        ))
        .await
    }

    /// Run `f` with the Connect credential pointed at `api`, and no ambient
    /// `AVOCADO_DISTRO_ORG`.
    async fn with_connect<T, F: std::future::Future<Output = T>>(api: &str, f: F) -> T {
        std::env::set_var("AVOCADO_CONNECT_TOKEN", "account-token");
        std::env::set_var("AVOCADO_CONNECT_URL", api);
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let out = f.await;
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        std::env::remove_var("AVOCADO_CONNECT_URL");
        out
    }

    fn org_config(extra: &str) -> Config {
        load(&format!(
            "distro:\n  release: 2026\n  channel: next\n  org: {ORG}\n{extra}"
        ))
    }

    fn mints(seen: &Seen) -> usize {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|r| r.starts_with(&format!("POST /api/orgs/{ORG}/feed-tokens ")))
            .count()
    }

    #[test]
    fn distro_org_parses_and_derives_the_private_feed() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let c = org_config("");
        assert_eq!(c.get_distro_org().as_deref(), Some(ORG));
        assert_eq!(c.get_distro_channel().as_deref(), Some("next"));
        assert_eq!(
            c.get_distro_feed_channel().unwrap(),
            format!("orgs/{ORG}/next")
        );
        assert_eq!(c.effective_repo_url(), Config::PRIVATE_REPO_URL);
        assert_eq!(c.get_releasever().unwrap(), format!("2026/orgs/{ORG}/next"));

        // Omitted: Avocado's public feed, exactly as before.
        let public = load("distro:\n  release: 2026\n  channel: next\n");
        assert_eq!(public.get_distro_org(), None);
        assert_eq!(public.effective_repo_url(), Config::DEFAULT_REPO_URL);
        assert_eq!(public.get_releasever().as_deref(), Some("2026/next"));

        // An explicit base (a mirror, a staging host) still wins.
        let mirrored = org_config("  repo:\n    url: https://mirror.example/private\n");
        assert_eq!(
            mirrored.effective_repo_url(),
            "https://mirror.example/private"
        );
        assert_eq!(
            mirrored.get_releasever().unwrap(),
            format!("2026/orgs/{ORG}/next")
        );
    }

    #[test]
    fn distro_org_env_overrides_and_an_empty_value_clears_it() {
        let c = org_config("");
        std::env::set_var("AVOCADO_DISTRO_ORG", "other");
        assert_eq!(c.get_distro_org().as_deref(), Some("other"));
        std::env::set_var("AVOCADO_DISTRO_ORG", "");
        assert_eq!(c.get_distro_org(), None);
        assert_eq!(c.get_releasever().as_deref(), Some("2026/next"));
        std::env::remove_var("AVOCADO_DISTRO_ORG");
    }

    /// Publish writes an organization UUID into the channel in lowercase, and feed
    /// paths are case-sensitive, so a feed that reads the same UUID in uppercase would
    /// look in a directory nothing was published to.
    #[test]
    fn an_uppercase_org_uuid_is_refused_for_distro_org_and_for_an_org_feed() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let upper = ORG.to_uppercase();
        let c = load(&format!(
            "distro:\n  release: 2026\n  channel: next\n  org: {upper}\n"
        ));
        let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("distro.org") && err.contains(ORG), "{err}");
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: {upper}\n"
        ));
        let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("repos.acme") && err.contains(ORG), "{err}");
        // A slug is not a UUID and stays as typed.
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: Acme\n"
        ));
        assert!(ResolvedFeedSet::resolve(&c, "t", Path::new("."), None).is_ok());
    }

    #[test]
    fn distro_org_must_be_one_url_safe_segment() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        for bad in ["a/b", "../x", "a b", "-a"] {
            let c = load(&format!(
                "distro:\n  release: 2026\n  channel: next\n  org: {bad:?}\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("distro.org"), "{bad}: {err}");
        }
    }

    #[test]
    fn distro_org_alone_yields_a_feed_set_that_records_the_org_not_a_token() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let set = ResolvedFeedSet::resolve(&org_config(""), "t", Path::new("."), None)
            .unwrap()
            .expect("distro.org needs the feed set to carry the token");
        let distro = &set.feeds[0];
        assert_eq!(distro.kind, FeedKind::Distro);
        assert_eq!(distro.org.as_deref(), Some(ORG));
        assert_eq!(distro.credential_identity, format!("connect:{ORG}"));
        assert_eq!(
            distro.baseurl,
            format!("{}/2026/orgs/{ORG}/next", Config::PRIVATE_REPO_URL)
        );
        // The lock records the org's feed path.
        let locked = set.locked_feeds();
        assert_eq!(locked[0].url, distro.baseurl);
    }

    /// A snapshot pin under `distro.org` composes with the org path, and the
    /// add-on index is the org channel's, not the public one's.
    #[test]
    fn distro_org_composes_with_a_snapshot_pin() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let c = org_config("  feeds: [ros2]\n");
        let pin = format!("2026/orgs/{ORG}/next/snapshots/93");
        let set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), Some(&pin))
            .unwrap()
            .unwrap();
        let base = Config::PRIVATE_REPO_URL;
        assert_eq!(set.feeds[0].baseurl, format!("{base}/{pin}"));
        let ros = set.feeds.iter().find(|f| f.name == "ros2").unwrap();
        assert_eq!(ros.baseurl, format!("{base}/{pin}/target/t-ros2"));
        assert_eq!(
            set.addon_index_url.as_deref(),
            Some(format!("{base}/2026/orgs/{ORG}/next/targets.json").as_str())
        );
        assert_eq!(
            set.addon_pinned_root.as_deref(),
            Some(format!("{base}/{pin}").as_str())
        );
    }

    /// One mint, and its token reaches every repo kind the CLI drives: the
    /// built-in repos (SDK host, SDK target repoconf, rootfs/runtime/initramfs/
    /// extension sysroots) through `distro.auth`, and the distro's add-ons
    /// through their generated `.repo`. A third-party feed gets nothing.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn distro_org_token_reaches_every_repo_kind_from_one_mint() {
        let (api, seen) = serve_counting_mint().await;
        let c = org_config(
            "  feeds: [ros2, vendor]\nrepos:\n  vendor:\n    url: https://vendor.example/rpm\n",
        );
        let root = Arc::new(tempfile::tempdir().unwrap());
        let mut set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        let canonical_before = set.canonical_json().unwrap();
        with_connect(&api, async {
            for &stage in FeedStage::ALL {
                set.resolve_connect_credentials(stage).await.unwrap();
                set.materialize_in(stage, &root).unwrap();
            }
        })
        .await;
        assert_eq!(mints(&seen), 1, "one mint per invocation");

        for &stage in FeedStage::ALL {
            let dir = root.path().join(stage.dir_name());
            let auth = fs::read_to_string(dir.join(DISTRO_AUTH_FILE))
                .unwrap_or_else(|e| panic!("{stage:?}: no {DISTRO_AUTH_FILE}: {e}"));
            let lines: Vec<&str> = auth.lines().collect();
            assert_eq!(lines.len(), 2, "{auth}");
            assert_eq!(lines[1], MINTED_TOKEN, "{stage:?}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(dir.join(DISTRO_AUTH_FILE))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{stage:?}");
            }
            // The add-on half this stage's dnf reads carries the token too.
            let (scope, addon) = if stage.is_host() {
                ("host", "ros2-sdk")
            } else {
                ("target", "ros2")
            };
            let repo = fs::read_to_string(
                dir.join(scope)
                    .join(format!("{GENERATED_PREFIX}{addon}.repo")),
            )
            .unwrap();
            assert!(
                repo.contains(&format!("password={MINTED_TOKEN}\n")),
                "{stage:?}: {repo}"
            );
            let vendor = fs::read_to_string(
                dir.join(scope)
                    .join(format!("{GENERATED_PREFIX}vendor.repo")),
            )
            .unwrap();
            assert!(!vendor.contains("password"), "{stage:?}: {vendor}");
        }
        // Nothing secret reaches the canonical document, before or after.
        for doc in [canonical_before, set.canonical_json().unwrap()] {
            assert!(!doc.contains(MINTED_TOKEN), "{doc}");
            assert!(doc.contains(&format!("connect:{ORG}")), "{doc}");
        }
    }

    /// An org that publishes only extensions has no target repository, so only
    /// that half may be skipped when absent. The extension half is written
    /// `skip_if_unavailable=0`, so it stays strict whatever the image default is.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn an_extension_only_org_feed_skips_a_missing_target_repository_and_nothing_else() {
        let (api, seen) = serve_counting_mint().await;
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n"
        ));
        let root = Arc::new(tempfile::tempdir().unwrap());
        let mut set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        let canonical_before = set.canonical_json().unwrap();
        with_connect(&api, async {
            set.resolve_connect_credentials(FeedStage::Ext)
                .await
                .unwrap();
            set.materialize_in(FeedStage::Ext, &root).unwrap();
        })
        .await;
        assert_eq!(mints(&seen), 1, "one mint serves both halves");

        let dir = root.path().join("ext").join("target");
        let target = fs::read_to_string(dir.join(format!("{GENERATED_PREFIX}acme.repo"))).unwrap();
        let ext = fs::read_to_string(dir.join(format!("{GENERATED_PREFIX}acme-ext.repo"))).unwrap();
        let line = |doc: &str, want: &str| doc.lines().any(|l| l == want);

        assert!(
            line(
                &target,
                &format!("baseurl=https://repos.example/private/2026/orgs/{ORG}/main/target/t")
            ),
            "{target}"
        );
        assert!(line(&target, "skip_if_unavailable=1"), "{target}");
        assert!(
            line(
                &ext,
                &format!("baseurl=https://repos.example/private/2026/orgs/{ORG}/main/target/t-ext")
            ),
            "{ext}"
        );
        assert!(line(&ext, "skip_if_unavailable=0"), "{ext}");
        for doc in [&target, &ext] {
            assert!(line(doc, &format!("password={MINTED_TOKEN}")), "{doc}");
        }
        for doc in [canonical_before, set.canonical_json().unwrap()] {
            assert!(!doc.contains(MINTED_TOKEN), "{doc}");
        }
    }

    /// The SDK image's dnf.conf defaults to `skip_if_unavailable=True`, so an
    /// org feed must write the flag on both halves or the extension half is
    /// optional too. No other feed kind carries the flag.
    #[test]
    fn only_the_org_halves_carry_skip_if_unavailable() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("feed/repodata")).unwrap();
        std::fs::write(dir.path().join("feed/repodata/repomd.xml"), b"x").unwrap();
        let c = load(&format!(
            "{BASE}  feeds: [acme, vendor, ondisk]\nrepos:\n  acme:\n    org: o\n  vendor:\n    url: https://repo.example.org/a\n  ondisk:\n    path: ./feed\n"
        ));
        let set = ResolvedFeedSet::resolve(&c, "t", dir.path(), None)
            .unwrap()
            .unwrap();
        let repo = |set: &ResolvedFeedSet, n: &str| {
            set.feeds
                .iter()
                .find(|f| f.name == n)
                .unwrap_or_else(|| panic!("no feed {n}"))
                .repo_file(None)
        };
        let line = |doc: &str, want: &str| doc.lines().any(|l| l == want);
        let any_flag = |doc: &str| doc.lines().any(|l| l.starts_with("skip_if_unavailable"));

        let target = repo(&set, "acme");
        assert!(line(&target, "skip_if_unavailable=1"), "{target}");
        assert!(!line(&target, "skip_if_unavailable=0"), "{target}");
        let ext = repo(&set, "acme-ext");
        assert!(line(&ext, "skip_if_unavailable=0"), "{ext}");
        assert!(!line(&ext, "skip_if_unavailable=1"), "{ext}");

        for name in ["vendor", "ondisk"] {
            let doc = repo(&set, name);
            assert!(!any_flag(&doc), "{name}: {doc}");
        }

        let addons =
            ResolvedFeedSet::resolve(&org_config("  feeds: [ros2]\n"), "t", dir.path(), None)
                .unwrap()
                .unwrap();
        for name in ["ros2", "ros2-sdk"] {
            let doc = repo(&addons, name);
            assert!(!any_flag(&doc), "{name}: {doc}");
        }
    }

    /// The derived half follows its entry's `stages` and `targets`; it has no
    /// scope of its own to drift from.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn the_extension_half_is_scoped_like_its_entry() {
        let (api, _seen) = serve_counting_mint().await;
        let c = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    stages: [ext]\n"
        ));
        let root = Arc::new(tempfile::tempdir().unwrap());
        let mut set =
            ResolvedFeedSet::resolve_with_loopback_isolated(&c, "t", Path::new("."), None, false)
                .unwrap()
                .unwrap();
        set.materialize_in(FeedStage::Rootfs, &root).unwrap();
        let rootfs = root.path().join("rootfs").join("target");
        for name in ["acme", "acme-ext"] {
            assert!(
                !rootfs
                    .join(format!("{GENERATED_PREFIX}{name}.repo"))
                    .exists(),
                "{name} written outside its stages"
            );
        }
        with_connect(&api, async {
            set.resolve_connect_credentials(FeedStage::Ext)
                .await
                .unwrap();
            set.materialize_in(FeedStage::Ext, &root).unwrap();
        })
        .await;
        let ext = root.path().join("ext").join("target");
        for name in ["acme", "acme-ext"] {
            assert!(
                ext.join(format!("{GENERATED_PREFIX}{name}.repo")).exists(),
                "{name} missing in its stage"
            );
        }

        let other = load(&format!(
            "{BASE}  feeds: [acme]\nrepos:\n  acme:\n    org: {ORG}\n    targets: [other]\n"
        ));
        let set = ResolvedFeedSet::resolve_with_loopback_isolated(
            &other,
            "t",
            Path::new("."),
            None,
            false,
        )
        .unwrap();
        let names: Vec<String> = set
            .map(|s| s.feeds.iter().map(|f| f.name.clone()).collect())
            .unwrap_or_default();
        assert!(
            !names.iter().any(|n| n == "acme" || n == "acme-ext"),
            "{names:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn a_public_distro_writes_no_distro_auth() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let c = load(&format!(
            "{BASE}  feeds: [v]\nrepos:\n  v:\n    url: https://v.example\n"
        ));
        let mut set = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        set.resolve_connect_credentials(FeedStage::Rootfs)
            .await
            .unwrap();
        let root = Arc::new(tempfile::tempdir().unwrap());
        set.materialize_in(FeedStage::Rootfs, &root).unwrap();
        assert!(!root.path().join("rootfs").join(DISTRO_AUTH_FILE).exists());
    }

    #[test]
    fn materialize_refuses_an_org_distro_without_a_token() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        let set = ResolvedFeedSet::resolve(&org_config(""), "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let err = set.materialize(FeedStage::Sdk).unwrap_err().to_string();
        assert!(err.contains("distro.org"), "{err}");
    }

    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn a_token_with_shell_or_ini_metacharacters_is_refused_and_not_printed() {
        let (api, _seen) = serve_json(
            r#"{"token":"abc\ndef; rm -rf /","feed_url":"https://r.example"}"#.to_string(),
        )
        .await;
        let mut set = ResolvedFeedSet::resolve(&org_config(""), "t", Path::new("."), None)
            .unwrap()
            .unwrap();
        let err = with_connect(&api, set.resolve_connect_credentials(FeedStage::Sdk))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unexpected characters"), "{err}");
        assert!(!err.contains("rm -rf"), "{err}");
    }

    /// Run the entrypoint snippet with `distro.auth` in place and a stand-in
    /// `dnf` first on PATH, then call `$DNF_SDK_HOST` with `args`. The stand-in
    /// records its argv and the repo files it was pointed at.
    fn run_dnf_through_snippet(tmp: &Path, with_auth: bool, args: &str) -> (String, String) {
        let bin = tmp.join("bin");
        let feeds = tmp.join("feeds");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&feeds).unwrap();
        let fake = bin.join("dnf");
        fs::write(
            &fake,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OUT/argv\"\numask > \"$OUT/umask\"\n\
             for a do case \"$a\" in --setopt=reposdir=*)\n\
               rest=\"${a#--setopt=reposdir=},\"\n\
               while [ -n \"$rest\" ]; do d=\"${rest%%,*}\"; rest=\"${rest#*,}\"\n\
                 for f in \"$d\"/*.repo; do [ -e \"$f\" ] && { echo \"== $f\"; cat \"$f\"; }; done\n\
               done;; esac; done > \"$OUT/repos\"\n",
        )
        .unwrap();
        // An awk that records its argv, which `ps` would show, before running
        // the real one.
        let awk_shim = bin.join("awk");
        fs::write(
            &awk_shim,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$OUT/awk_argv\"\nexec \"$REAL_AWK\" \"$@\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [&fake, &awk_shim] {
                fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        if with_auth {
            write_distro_auth(&feeds, &("key".into(), MINTED_TOKEN.into())).unwrap();
        }
        let script = format!(
            "umask 022; REAL_AWK=$(command -v awk); export REAL_AWK\n\
             PATH={bin}:$PATH; OUT={out}; export OUT\n\
             DNF_SDK_HOST=\"dnf --releasever=2026 --best \"\n\
             DNF_SDK_HOST_PREFIX={host}; DNF_SDK_TARGET_PREFIX={target}; AVOCADO_FEEDS_DIR={feeds}\n\
             {FEEDS_SETUP_SNIPPET}\n\
             printf '%s' \"$DNF_SDK_HOST\" > {out}/host_var\n\
             $DNF_SDK_HOST {args}",
            bin = bin.display(),
            out = tmp.display(),
            host = tmp.join("host").display(),
            target = tmp.join("target").display(),
            feeds = feeds.display(),
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("sh available");
        assert!(out.status.success(), "{out:?}");
        (
            fs::read_to_string(tmp.join("argv")).unwrap(),
            fs::read_to_string(tmp.join("repos")).unwrap(),
        )
    }

    /// The token reaches the distro's own repos through private copies of the
    /// built-in repo files, never through argv, which dnf logs. A repo some
    /// package dropped into the same directory, a generated feed, and the
    /// original files all stay without it.
    #[test]
    #[cfg(unix)]
    fn the_entrypoint_gives_the_token_to_distro_repos_through_private_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host/etc/yum.repos.d");
        let target = tmp.path().join("target/etc/yum.repos.d");
        let generated = tmp.path().join("gen");
        for d in [&host, &target, &generated] {
            fs::create_dir_all(d).unwrap();
        }
        let sdk_repo =
            "[avocado-sdk]\nname=Avocado SDK\nbaseurl=${repo_url}/$releasever/sdk/all\nenabled=1\n";
        fs::write(host.join("avocado-sdk.repo"), sdk_repo).unwrap();
        let target_repo = "[t-sdk]\nbaseurl=${repo_url}/$releasever/sdk/t\n\n\
                           [t-target]\nbaseurl=$repo_url/$releasever/target/t\npriority=2\n";
        fs::write(target.join("avocado-sdk-t.repo"), target_repo).unwrap();
        fs::write(
            target.join("vendor.repo"),
            "[vendor]\nbaseurl=https://vendor.example/rpm\n",
        )
        .unwrap();
        fs::write(
            generated.join("avocado-feed-x.repo"),
            "[x]\nbaseurl=https://x.example\n",
        )
        .unwrap();

        let args = format!(
            "--setopt=reposdir={},{},{} install foo",
            host.display(),
            target.display(),
            generated.display()
        );
        let (argv, repos) = run_dnf_through_snippet(tmp.path(), true, &args);
        let host_var = fs::read_to_string(tmp.path().join("host_var")).unwrap();

        // Nothing secret on any command line (dnf's, or awk's while it writes
        // the copies) or in the exported variable.
        assert!(!argv.contains(MINTED_TOKEN), "{argv}");
        let awk_argv = fs::read_to_string(tmp.path().join("awk_argv")).unwrap();
        assert!(!awk_argv.is_empty(), "the awk shim ran");
        assert!(!awk_argv.contains(MINTED_TOKEN), "{awk_argv}");
        // dnf runs with the caller's umask, so the sysroot directories it
        // creates stay 0755; only the credential copies are private.
        assert_eq!(
            fs::read_to_string(tmp.path().join("umask")).unwrap().trim(),
            "0022"
        );
        assert!(!host_var.contains(MINTED_TOKEN), "{host_var}");
        assert!(argv.contains("--releasever=2026\n"), "{argv}");
        assert!(argv.ends_with("install\nfoo\n"), "{argv}");

        // The built-in directories were swapped for private copies; the
        // generated feed directory was not.
        let reposdir = argv
            .lines()
            .find_map(|l| l.strip_prefix("--setopt=reposdir="))
            .unwrap();
        let dirs: Vec<&str> = reposdir.split(',').collect();
        assert_eq!(dirs.len(), 3, "{reposdir}");
        assert!(
            !dirs[0].starts_with(tmp.path().to_str().unwrap()),
            "{reposdir}"
        );
        assert!(
            !dirs[1].starts_with(tmp.path().to_str().unwrap()),
            "{reposdir}"
        );
        assert_eq!(dirs[2], generated.to_str().unwrap());
        for d in &dirs[..2] {
            let mode = fs::metadata(d).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode.mode() & 0o077, 0, "{d} is private");
        }

        // Each distro section carries the credential exactly once.
        let section = |id: &str| -> String {
            let start = repos.find(&format!("[{id}]")).unwrap();
            let rest = &repos[start + 1..];
            let end = rest
                .find("\n[")
                .or_else(|| rest.find("\n=="))
                .unwrap_or(rest.len());
            rest[..end].to_string()
        };
        for id in ["avocado-sdk", "t-sdk", "t-target"] {
            let sec = section(id);
            assert_eq!(
                sec.matches(&format!("password={MINTED_TOKEN}")).count(),
                1,
                "{id}: {sec}"
            );
            assert!(sec.contains("username=key"), "{id}: {sec}");
        }
        assert!(section("t-target").contains("priority=2"));
        for id in ["vendor", "x"] {
            assert!(!section(id).contains("password"), "{id}: {repos}");
        }

        // The originals are untouched.
        assert_eq!(
            fs::read_to_string(host.join("avocado-sdk.repo")).unwrap(),
            sdk_repo
        );
        assert_eq!(
            fs::read_to_string(target.join("avocado-sdk-t.repo")).unwrap(),
            target_repo
        );

        // A repo file that appears after the entrypoint ran (as the target
        // repos do during `sdk install`) is picked up by the next call.
        fs::write(
            target.join("late.repo"),
            "[t-target-ext]\nbaseurl=${repo_url}/$releasever/target/t-ext\n",
        )
        .unwrap();
        let (_, repos) = run_dnf_through_snippet(tmp.path(), true, &args);
        assert!(repos.contains("[t-target-ext]"), "{repos}");
        let late = &repos[repos.find("[t-target-ext]").unwrap()..];
        assert!(late.contains(&format!("password={MINTED_TOKEN}")), "{late}");
    }

    #[test]
    fn without_distro_auth_the_entrypoint_leaves_dnf_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (argv, _) = run_dnf_through_snippet(tmp.path(), false, "repolist");
        let host_var = fs::read_to_string(tmp.path().join("host_var")).unwrap();
        assert_eq!(host_var, "dnf --releasever=2026 --best ");
        assert_eq!(argv, "--releasever=2026\n--best\nrepolist\n");
    }

    #[test]
    fn under_distro_org_a_named_feed_cannot_take_a_distro_repo_id() {
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        for name in ["avocado-sdk", "t-target", "t-target-ext", "t-anything"] {
            let c = org_config(&format!(
                "  feeds: [{name}]\nrepos:\n  {name}:\n    url: https://v.example\n"
            ));
            let err = ResolvedFeedSet::resolve(&c, "t", Path::new("."), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains(&format!("repos.{name}")), "{err}");
            assert!(err.contains("distro.org"), "{err}");
        }
        // The public feed keeps accepting them, as before.
        let public = load(&format!(
            "{BASE}  feeds: [t-target]\nrepos:\n  t-target:\n    url: https://v.example\n"
        ));
        assert!(ResolvedFeedSet::resolve(&public, "t", Path::new("."), None).is_ok());
        // Another target's prefix is fine.
        let other = org_config("  feeds: [u-x]\nrepos:\n  u-x:\n    url: https://v.example\n");
        assert!(ResolvedFeedSet::resolve(&other, "t", Path::new("."), None).is_ok());
    }

    /// The CLI's own requests to the private feed (here the snapshot pointer)
    /// carry the same minted token dnf gets, on the org path, and the pin it
    /// records names the org.
    #[tokio::test]
    #[serial_test::serial(offline)]
    async fn snapshot_lookup_authenticates_and_the_pin_records_the_org() {
        let (api, mint_seen) = serve_counting_mint().await;
        let (repo, repo_seen) =
            serve_json(r#"{"id":"93","created":"2026-12-05T00:00:00Z"}"#.to_string()).await;
        let c = org_config(&format!("  repo:\n    url: {repo}\n"));
        let pin = with_connect(&api, crate::utils::snapshot::resolve_latest(&c, "t"))
            .await
            .unwrap()
            .expect("the pointer resolves");
        assert_eq!(pin.org.as_deref(), Some(ORG));
        assert_eq!(pin.channel, "next");
        assert_eq!(pin.snapshot, "93");
        assert_eq!(pin.feed_channel(), format!("orgs/{ORG}/next"));
        let requests = repo_seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let req = &requests[0];
        assert!(
            req.starts_with(&format!(
                "GET /2026/orgs/{ORG}/next/target/t/snapshots-latest.json "
            )),
            "{req}"
        );
        use base64::Engine as _;
        let want = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{MINTED_TOKEN}", short_sha256(b"account-token")));
        assert!(
            req.to_ascii_lowercase().contains(&format!(
                "authorization: basic {}",
                want.to_ascii_lowercase()
            )),
            "{req}"
        );
        assert_eq!(mints(&mint_seen), 1);

        // The recorded pin round-trips through the lock and names the org.
        let lock = serde_json::to_string(&pin).unwrap();
        assert!(lock.contains(&format!("\"org\":\"{ORG}\"")), "{lock}");
    }

    /// Rebuilding from the lock is deterministic: the recorded pin yields the
    /// org's snapshot path, and a pin from another org (or the public feed) is
    /// not reused.
    #[test]
    fn a_locked_org_pin_reproduces_the_org_snapshot_path() {
        use crate::utils::lockfile::{LockFile, RepoSnapshot};
        use crate::utils::snapshot::{pin_status, pinned_releasever, PinStatus};
        std::env::remove_var("AVOCADO_DISTRO_ORG");
        std::env::remove_var("AVOCADO_RELEASEVER");
        let c = org_config("");
        let snap = |org: Option<&str>| RepoSnapshot {
            release: "2026".into(),
            channel: "next".into(),
            snapshot: "93".into(),
            repo_url: Some(Config::PRIVATE_REPO_URL.into()),
            created: None,
            org: org.map(str::to_string),
        };
        let mut lock = LockFile::new();
        lock.set_repo_snapshot("t", snap(Some(ORG)));
        assert_eq!(
            pinned_releasever(&c, &lock, "t").as_deref(),
            Some(format!("2026/orgs/{ORG}/next/snapshots/93").as_str())
        );
        for other in [None, Some("other-org")] {
            assert_eq!(
                pin_status(
                    Some(&snap(other)),
                    "2026",
                    "next",
                    Some(ORG),
                    Config::PRIVATE_REPO_URL
                ),
                PinStatus::Mismatch,
                "{other:?}"
            );
        }
    }
}
