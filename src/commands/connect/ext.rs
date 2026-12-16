//! `avocado connect ext` — publish a packaged extension to the feed via avocado-connect.
//!
//! Flow (see avocado-connect docs/ext-publish.md): reserve a version + get a presigned
//! staging URL, PUT the RPM straight to storage, confirm (connect verifies + enqueues the
//! cluster ingest). Additive + safe: a taken version is rejected, never overwritten.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

use crate::commands::connect::client;
use crate::utils::output::{print_info, print_success, OutputLevel};

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .build()
        .context("Failed to build HTTP client")
}

/// Map connect API errors to plain, actionable messages.
fn api_error(status: u16, body: &str) -> anyhow::Error {
    let msg = match status {
        409 => {
            "that extension version is already taken — bump the version and republish".to_string()
        }
        422 => format!("the request was rejected as invalid: {body}"),
        401 => "not authenticated — run 'avocado connect auth login'".to_string(),
        403 => "not authorized — extension publish is super-admin only for now".to_string(),
        404 => "not found".to_string(),
        _ => format!("HTTP {status}: {body}"),
    };
    anyhow::anyhow!(msg)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse name/version/release/arch from an RPM filename
/// (`<name>-<version>-<release>.<arch>.rpm`). version/release must be dash-free.
fn parse_nevra(path: &Path) -> Result<(String, String, String, String)> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid RPM path")?;
    let stem = fname.strip_suffix(".rpm").context("not an .rpm file")?;
    let (nvr, arch) = stem
        .rsplit_once('.')
        .context("RPM filename missing .<arch>")?;
    let (nv, release) = nvr
        .rsplit_once('-')
        .context("RPM filename missing -<release>")?;
    let (name, version) = nv
        .rsplit_once('-')
        .context("RPM filename missing -<version>")?;
    Ok((
        name.to_string(),
        version.to_string(),
        release.to_string(),
        arch.to_string(),
    ))
}

/// Status a `--wait` publish stops on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum WaitTarget {
    Published,
    Ingested,
}

impl WaitTarget {
    fn as_str(self) -> &'static str {
        match self {
            WaitTarget::Published => "published",
            WaitTarget::Ingested => "ingested",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WaitDecision {
    Continue,
    Done,
    Failed,
}

const WAIT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Decide what a polled version status means for the chosen wait target.
/// `ingested` is reached before `published`, so a published version also
/// satisfies an ingested target; the reverse does not hold.
fn wait_decision(status: &str, target: WaitTarget) -> WaitDecision {
    match (status, target) {
        ("failed", _) => WaitDecision::Failed,
        ("evicting", _) => WaitDecision::Failed,
        ("published", _) => WaitDecision::Done,
        ("ingested", WaitTarget::Ingested) => WaitDecision::Done,
        _ => WaitDecision::Continue,
    }
}

/// Per-request cap on a status poll. Set on the poll GET only: the shared
/// client also streams the upload, so a client-wide timeout would cut that off.
const POLL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A failed status poll. Transient failures (timeouts, connection errors, 5xx,
/// 429) are retried until the wait deadline since the publish itself already
/// succeeded; fatal ones (401, 403, 404, unparsable response) stop the wait.
#[derive(Debug)]
enum PollErr {
    Transient(anyhow::Error),
    Fatal(anyhow::Error),
}

/// Extra text for a timeout message. A version becomes `published` only after
/// every target machine's feed has re-rendered since ingest, and a failed
/// render does not fail the version, so a wait for `published` that ends on
/// `ingested` has no other explanation in the status alone.
fn timeout_hint(last_status: &str, target: WaitTarget) -> &'static str {
    match (last_status, target) {
        ("ingested", WaitTarget::Published) => {
            "; the package is ingested but its feed render has not finished \
             (a failing board render keeps it from `published`); \
             use `--wait-for ingested` on servers that do not report `published`"
        }
        _ => "",
    }
}

/// Poll `fetch` (status plus the stored error, if any) until the target
/// status, a failure, or the timeout. `on_change` sees each new status.
async fn wait_for_status<F, Fut>(
    mut fetch: F,
    target: WaitTarget,
    interval: Duration,
    timeout: Duration,
    mut on_change: impl FnMut(&str),
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(String, Option<String>), PollErr>>,
{
    let start = tokio::time::Instant::now();
    let mut last: Option<String> = None;
    let mut last_err: Option<String> = None;
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            let seen = last.as_deref().unwrap_or("none");
            let hint = timeout_hint(seen, target);
            match last_err {
                Some(e) => anyhow::bail!(
                    "timed out after {}s waiting for {}; last status: {seen}; last poll error: {e}{hint}",
                    timeout.as_secs(),
                    target.as_str()
                ),
                None => anyhow::bail!(
                    "timed out after {}s waiting for {}; last status: {seen}{hint}",
                    timeout.as_secs(),
                    target.as_str()
                ),
            }
        }
        match tokio::time::timeout(remaining, fetch()).await {
            Ok(Ok((status, error))) => {
                last_err = None;
                if last.as_deref() != Some(status.as_str()) {
                    on_change(&status);
                    last = Some(status.clone());
                }
                match wait_decision(&status, target) {
                    WaitDecision::Done => return Ok(()),
                    WaitDecision::Failed => {
                        if status == "evicting" {
                            anyhow::bail!("extension version failed: version is being evicted");
                        }
                        anyhow::bail!(
                            "extension version failed: {}",
                            error.unwrap_or_else(|| "no error recorded".to_string())
                        );
                    }
                    WaitDecision::Continue => {}
                }
            }
            Ok(Err(PollErr::Fatal(e))) => return Err(e),
            Ok(Err(PollErr::Transient(e))) => {
                eprintln!("warning: status poll failed, will retry: {e:#}");
                last_err = Some(format!("{e:#}"));
            }
            Err(_) => {
                last_err = Some("status request did not complete in time".to_string());
            }
        }
        tokio::time::sleep(interval.min(timeout.saturating_sub(start.elapsed()))).await;
    }
}

async fn fetch_version_status(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    id: &str,
) -> Result<(String, Option<String>), PollErr> {
    let res = client
        .get(url)
        .bearer_auth(token)
        .timeout(POLL_REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|e| {
            // Request-kind errors cover a connection reset or closed
            // mid-request; builder, redirect and decode errors stay fatal.
            let transient = e.is_timeout() || e.is_connect() || e.is_request() || e.is_body();
            let err = anyhow::Error::new(e).context("status request failed");
            if transient {
                PollErr::Transient(err)
            } else {
                PollErr::Fatal(err)
            }
        })?;
    let code = res.status().as_u16();
    let in_2xx = (200..300).contains(&code);
    let body = match res.text().await {
        Ok(b) => b,
        // A cut-off success body is a network fault, not a bad response.
        Err(e) if in_2xx => {
            return Err(PollErr::Transient(
                anyhow::Error::new(e).context("failed to read status response"),
            ));
        }
        Err(_) => String::new(),
    };
    if !in_2xx {
        return Err(classify_http_error(code, &body, id));
    }
    let data: serde_json::Value = serde_json::from_str(&body)
        .context("failed to parse status response")
        .map_err(PollErr::Fatal)?;
    let status = data["data"]["status"]
        .as_str()
        .context("status response missing status")
        .map_err(PollErr::Fatal)?
        .to_string();
    let error = data["data"]["error"].as_str().map(|e| e.to_string());
    Ok((status, error))
}

/// 5xx and 429 are worth retrying; everything else (401, 403, 404, ...) is not.
fn classify_http_error(code: u16, body: &str, id: &str) -> PollErr {
    match code {
        404 => PollErr::Fatal(anyhow::anyhow!(
            "extension version {id} no longer exists (evicted?)"
        )),
        429 | 500..=599 => PollErr::Transient(api_error(code, body)),
        _ => PollErr::Fatal(api_error(code, body)),
    }
}

/// Where a publish lands, decided from flags, environment and config before
/// any request is made.
#[derive(Debug, PartialEq, Eq)]
struct PublishTarget {
    /// Sent as `organization_id`.
    organization_id: Option<String>,
    /// Sent as `target_channel`.
    channel: String,
    /// `private channel <release>/<channel>` or `public channel ...`, the one
    /// description both output lines use.
    label: String,
}

/// One channel segment as the server accepts it for a branch:
/// `[a-z0-9][a-z0-9._-]{0,62}`, without `..` and without a `-target`, `-sdk` or `-snap`
/// token.
fn is_channel_segment(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 63
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && !s.contains("..")
        && !s
            .split('-')
            .skip(1)
            .any(|token| matches!(token, "target" | "sdk" | "snap"))
}

/// A plain channel value starting with `orgs/` is the hand-written private form, not the
/// public feed; the server checks that the organization is the publisher's own.
fn names_private_channel(plain_channel: Option<&str>) -> bool {
    plain_channel.is_some_and(|c| c.starts_with("orgs/"))
}

/// Install builds its feed path as `orgs/<distro.org>/<channel>`, so with `distro.org`
/// set only `orgs/<distro.org>/<one branch segment>` is the project's own private channel.
fn names_own_private_channel(distro_org: &str, plain_channel: Option<&str>) -> bool {
    plain_channel
        .and_then(|c| c.strip_prefix("orgs/"))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(org, branch)| {
            org.eq_ignore_ascii_case(distro_org) && is_channel_segment(branch)
        })
}

/// The server reads a channel without an `orgs/<org>/` prefix as the public feed, so a
/// publish for a project with `distro.org` must name a private target or stop here.
fn distro_org_guard(
    org: Option<&str>,
    distro_org: Option<&str>,
    flag_given: bool,
    plain_channel: Option<&str>,
) -> Result<()> {
    let Some(distro_org) = distro_org else {
        return Ok(());
    };
    if let Some(org) = org {
        if !org.eq_ignore_ascii_case(distro_org) {
            anyhow::bail!(
                "publish organization {org} differs from distro.org {distro_org}: pass --org {distro_org}, or clear distro.org / AVOCADO_DISTRO_ORG if this publish is not for that feed"
            );
        }
    }
    if flag_given || names_own_private_channel(distro_org, plain_channel) {
        return Ok(());
    }
    let problem = match plain_channel {
        Some(c) if names_private_channel(plain_channel) => {
            format!("channel '{c}' is not a private channel of that organization")
        }
        Some(c) => format!("channel '{c}' would be the public feed"),
        None => "the plain channel would be the public feed".to_string(),
    };
    let org_arg = if org.is_none() {
        format!("--org {distro_org} ")
    } else {
        String::new()
    };
    anyhow::bail!(
        "distro.org (or AVOCADO_DISTRO_ORG) is {distro_org} but no private target was named: {problem}. Pass {org_arg}--private-channel <branch> to publish into orgs/{distro_org}/<branch>, or clear distro.org / AVOCADO_DISTRO_ORG if this publish is not for that feed"
    )
}

/// The distro organization that governs a publish covering `machines`, each paired with the
/// organization its config resolves to (`distro.target-<machine>` blocks included).
///
/// All machines of one publish go into one channel, so one organization has to govern it: two
/// machines that resolve different ones (ASCII case-insensitive, as the guard compares) are
/// refused with both named, before the guard runs. A machine that resolves none takes no part
/// in the comparison, since publishing it into the organization's private channel cannot leak
/// it. The guard then runs on the one organization and its refusal names the machines that
/// carry it. Pure, so every refusal is decided with no credentials and no network.
fn machines_distro_org(
    machines: &[(String, Option<String>)],
    org: Option<&str>,
    flag_given: bool,
    plain_channel: Option<&str>,
) -> Result<Option<String>> {
    let with_org: Vec<(&str, &str)> = machines
        .iter()
        .filter_map(|(machine, distro_org)| Some((machine.as_str(), distro_org.as_deref()?)))
        .collect();
    let Some(&(first_machine, first_org)) = with_org.first() else {
        return Ok(None);
    };
    if let Some(&(other_machine, other_org)) = with_org
        .iter()
        .find(|(_, distro_org)| !distro_org.eq_ignore_ascii_case(first_org))
    {
        anyhow::bail!(
            "machines {first_machine} and {other_machine} resolve different distro.org values ({first_org} and {other_org}): all machines of one publish go into one channel, so publish them in separate runs with --targets"
        );
    }
    let names = with_org
        .iter()
        .map(|(machine, _)| *machine)
        .collect::<Vec<_>>()
        .join(", ");
    distro_org_guard(org, Some(first_org), flag_given, plain_channel)
        .map_err(|e| anyhow::anyhow!("{e} (distro.org resolved for machines: {names})"))?;
    Ok(Some(first_org.to_string()))
}

/// The organizations of a config as written: the base `distro.org` (what a machine with no
/// block of its own inherits), and for each machine whose `distro.target-<machine>` block
/// has an `org` key, that block's organization, `None` when it clears it (`''` or `~`).
/// A publish that names no machine covers all of them, and the loader folds the blocks away
/// for any one target, so this is the only view that sees a block of a machine other than
/// the default. Pure.
type RawDistroOrgs = (Option<String>, Vec<(String, Option<String>)>);

fn raw_distro_orgs(config_yaml: &str) -> Result<RawDistroOrgs> {
    let root: serde_yaml::Value = serde_yaml::from_str(config_yaml)?;
    let Some(serde_yaml::Value::Mapping(distro)) = root.get("distro") else {
        return Ok((None, Vec::new()));
    };
    let non_empty =
        |org: &serde_yaml::Value| org.as_str().filter(|o| !o.is_empty()).map(str::to_string);
    let base = distro.get("org").and_then(non_empty);
    let blocks = distro
        .iter()
        .filter_map(|(key, block)| {
            let machine = key.as_str()?.strip_prefix("target-")?;
            let org = match block.get("org")? {
                serde_yaml::Value::Null => None,
                serde_yaml::Value::String(o) => Some(o.clone()).filter(|o| !o.is_empty()),
                _ => return None,
            };
            Some((machine.to_string(), org))
        })
        .collect();
    Ok((base, blocks))
}

/// Pure so every refusal is decided with no credentials and no network.
fn resolve_publish_target(
    org: Option<&str>,
    distro_org: Option<&str>,
    private_branch: Option<&str>,
    release: &str,
    plain_channel: Option<&str>,
) -> Result<PublishTarget> {
    distro_org_guard(org, distro_org, private_branch.is_some(), plain_channel)?;
    if let Some(branch) = private_branch {
        let org = org.context(
            "--private-channel needs an organization: pass --org <org-id> or set connect.org in avocado.yaml",
        )?;
        anyhow::ensure!(
            is_channel_segment(branch),
            "--private-channel takes one branch name such as main: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit, at most 63 characters, without '..' or a -target, -sdk or -snap token; the organization comes from --org or connect.org"
        );
        // parse_str also takes other spellings; the server wants lowercase hyphenated only.
        let uuid = uuid::Uuid::parse_str(org)
            .ok()
            .filter(|_| org.len() == 36)
            .with_context(|| {
                format!(
                    "--private-channel needs the organization's UUID in hyphenated 8-4-4-4-12 form, got '{org}': pass --org <org-uuid> or set connect.org to it"
                )
            })?;
        let org = uuid.hyphenated().to_string();
        let channel = format!("orgs/{org}/{branch}");
        return Ok(PublishTarget {
            organization_id: Some(org),
            label: format!("private channel {release}/{channel}"),
            channel,
        });
    }
    let channel = plain_channel.context(
        "no target feed channel - set distro.channel in avocado.yaml (or AVOCADO_DISTRO_CHANNEL)",
    )?;
    let kind = if names_private_channel(plain_channel) {
        "private"
    } else {
        "public"
    };
    Ok(PublishTarget {
        organization_id: org.map(str::to_string),
        channel: channel.to_string(),
        label: format!("{kind} channel {release}/{channel}"),
    })
}

/// `AVOCADO_DISTRO_ORG` as `Config::get_distro_org` reads it: `None` when the variable is
/// unset, `Some(None)` when it is empty (it clears the organization, a block's included),
/// `Some(Some(org))` otherwise.
fn env_distro_org_override() -> Option<Option<String>> {
    std::env::var("AVOCADO_DISTRO_ORG")
        .ok()
        .map(|o| Some(o).filter(|o| !o.is_empty()))
}

/// The config is read again after it was loaded, so it has to be readable more than once:
/// a pipe is empty the second time.
fn ensure_regular_config(path: &str, reason: &str) -> Result<()> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read config file {path}"))?;
    anyhow::ensure!(
        meta.is_file(),
        "config file {path} is not a regular file: {reason}"
    );
    Ok(())
}

pub struct ExtPublishCommand {
    pub config: String,
    /// `-C`/`--config` was typed on the command line, not filled in by the default.
    pub config_explicit: bool,
    pub org: Option<String>,
    pub private_channel: Option<String>,
    pub profile: Option<String>,
    pub rpm: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub release: Option<String>,
    pub arch: Option<String>,
    pub targets: Option<String>,
    pub wait: bool,
    pub wait_for: WaitTarget,
    pub wait_timeout: u64,
}

impl ExtPublishCommand {
    pub async fn execute(&self) -> Result<()> {
        // --org is optional for publish: omit it (and connect.org) to target the
        // platform (Peridio) org, which connect fills in server-side for super-admins.
        // When given (flag or connect.org), it publishes into that tenant org and
        // selects a matching auth profile.
        // A config that exists but fails to load is an error, since it may hold distro.org;
        // an absent file is fine, since CI publishes with environment variables alone.
        let (project_cfg, config_error) = match crate::utils::config::load_config(&self.config) {
            Ok(cfg) => (Some(cfg), None),
            // `try_exists`, not `exists`: a permission error reads as "absent" there.
            Err(e) => match Path::new(&self.config).try_exists() {
                // The default path may be absent (CI publishes with environment variables
                // alone), but a path typed with -C names a file the user expects to hold
                // distro.org, so a typo or a dangling symlink must not read as no config.
                Ok(false) if self.config_explicit => anyhow::bail!(
                    "config file {} not found: a path given with -C/--config must exist",
                    self.config
                ),
                Ok(false) => (None, None),
                Ok(true) => (None, Some(e)),
                Err(io) => (
                    None,
                    Some(
                        anyhow::Error::new(io)
                            .context(format!("cannot read config file {}", self.config)),
                    ),
                ),
            },
        };
        let org = self.org.clone().or_else(|| {
            project_cfg
                .as_ref()
                .and_then(|c| c.connect.as_ref())
                .and_then(|c| c.org.clone())
        });
        if let Some(config_error) = config_error {
            return Err(config_error);
        }

        // Target machines: an explicit --targets overrides; otherwise derive from the
        // project's avocado.yaml `supported_targets` (never a hardcoded list). A wildcard or
        // unset `supported_targets` ("all targets") yields an empty list here - the RPM still
        // carries an `avocado-target(*)` provide, and the feed server expands it to every
        // known target feed on ingest.
        let machines: Vec<String> = match &self.targets {
            Some(t) => {
                let listed: Vec<String> = t
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                // An empty override (an unset CI variable in `--targets "$TARGETS"`) would
                // discard supported_targets and publish for all targets, past the
                // per-machine guard below.
                anyhow::ensure!(
                    !listed.is_empty(),
                    "--targets names no machine: omit it to publish for supported_targets"
                );
                // `*` is the wildcard of supported_targets; here it would be one machine
                // named `*` that matches no per-machine block.
                anyhow::ensure!(
                    !listed.iter().any(|m| m.contains('*')),
                    "--targets takes machine names, not a wildcard: omit it to publish for supported_targets"
                );
                listed
            }
            None => match project_cfg.as_ref().and_then(|c| c.get_supported_targets()) {
                // An empty list, or a string other than `*`, names no machine. It is not
                // "all targets" (that is `*` or no key) and would skip the per-machine guard.
                Some(listed) => {
                    anyhow::ensure!(
                        !listed.is_empty(),
                        "supported_targets names no machine: list the machines, or use '*' for all targets"
                    );
                    // An entry of exactly `*` makes the list all targets (`package` records
                    // it as `avocado-target(*)`), not a machine named `*` that matches no
                    // per-machine block. Any other entry is a machine name, matched literally
                    // as `Config::is_target_supported` does, so `imx*` is not a glob.
                    if listed.iter().any(|m| m == "*") {
                        Vec::new()
                    } else {
                        listed
                    }
                }
                None => Vec::new(),
            },
        };

        // Target feed release/channel: AVOCADO_DISTRO_RELEASE/CHANNEL env > distro.release/channel
        // in avocado.yaml. The target is resolved before login so every refusal needs no
        // credentials. A publish for an organization whose build config names a private feed
        // (distro.org) must name a private target; see `resolve_publish_target`.
        let target_release = project_cfg
            .as_ref()
            .and_then(|c| c.get_distro_release())
            .or_else(|| std::env::var("AVOCADO_DISTRO_RELEASE").ok())
            .context(
                "no target feed release - set distro.release in avocado.yaml (or AVOCADO_DISTRO_RELEASE)",
            )?;
        let plain_channel = project_cfg
            .as_ref()
            .and_then(|c| c.get_distro_channel())
            .or_else(|| std::env::var("AVOCADO_DISTRO_CHANNEL").ok());
        // The distro organization is resolved for each machine this publish covers: a
        // `distro.target-<machine>` block can set it for one machine only, and the single load
        // above sees just the default target. With no config, or no machines to resolve (a
        // publish for all targets), the single resolution stands. Loading a machine can fail
        // where the default target loads, and that is an error, never a skipped machine.
        let distro_org = if project_cfg.is_some() && !machines.is_empty() {
            // A pipe would give every machine after the first read an empty config.
            ensure_regular_config(
                &self.config,
                "publishing for several machines reads it once per machine",
            )?;
            let machine_orgs = machines
                .iter()
                .map(|machine| -> Result<(String, Option<String>)> {
                    let cfg =
                        crate::utils::config::Config::load_for_target(&self.config, Some(machine))
                            .with_context(|| {
                                format!("cannot load {} for machine {machine}", self.config)
                            })?;
                    Ok((machine.clone(), cfg.get_distro_org()))
                })
                .collect::<Result<Vec<_>>>()?;
            machines_distro_org(
                &machine_orgs,
                org.as_deref(),
                self.private_channel.is_some(),
                plain_channel.as_deref(),
            )?
        } else if let Some(cfg) = project_cfg.as_ref() {
            // No machine is named, so the publish covers every target: the default target's
            // organization, the base organization that each machine without a block inherits,
            // and that of each machine with its own block all govern it. AVOCADO_DISTRO_ORG
            // wins for every machine, as in the per-machine load, an empty value clearing it.
            ensure_regular_config(
                &self.config,
                "publishing for all targets reads it again to check every target's block",
            )?;
            let content = std::fs::read_to_string(&self.config)
                .with_context(|| format!("cannot read config file {}", self.config))?;
            let (base_org, blocks) = raw_distro_orgs(&content)
                .with_context(|| format!("cannot parse {}", self.config))?;
            if blocks.is_empty() {
                cfg.get_distro_org()
            } else {
                let env_org = env_distro_org_override();
                let resolved = |org: Option<String>| env_org.clone().unwrap_or(org);
                let mut machine_orgs = vec![
                    ("the default target".to_string(), cfg.get_distro_org()),
                    ("machines without a block".to_string(), resolved(base_org)),
                ];
                machine_orgs.extend(
                    blocks
                        .into_iter()
                        .map(|(machine, block_org)| (machine, resolved(block_org))),
                );
                machines_distro_org(
                    &machine_orgs,
                    org.as_deref(),
                    self.private_channel.is_some(),
                    plain_channel.as_deref(),
                )?
            }
        } else {
            env_distro_org_override().flatten()
        };
        let PublishTarget {
            organization_id,
            channel: target_channel,
            label: target_label,
        } = resolve_publish_target(
            org.as_deref(),
            distro_org.as_deref(),
            self.private_channel.as_deref(),
            &target_release,
            plain_channel.as_deref(),
        )?;

        let cfg = client::load_config()?
            .context("Not logged in. Run 'avocado connect auth login' first.")?;
        // The resolved organization, not the raw one: stored profiles carry the lowercase id
        // and the lookup is an exact match, so another spelling of the same UUID would pick
        // the default profile's token and server. Unchanged for a publish without the flag.
        let (_name, profile) =
            cfg.resolve_profile(self.profile.as_deref(), organization_id.as_deref())?;
        let api = profile.api_url.trim_end_matches('/').to_string();
        let token = profile.token.clone();

        let path = Path::new(&self.rpm);
        let bytes = std::fs::read(path).with_context(|| format!("Failed to read {}", self.rpm))?;
        let size = bytes.len() as u64;
        let sha = sha256_hex(&bytes);

        let (pn, pv, pr, pa) = parse_nevra(path).unwrap_or_default();
        let name = self.name.clone().unwrap_or(pn);
        // The version comes off the RPM's filename, so it is in RPM form. Invert
        // it back to semver before recording it: clients compare the platform's
        // version against the `avocado.yaml` baked into the payload, which is
        // deliberately kept as semver. An explicit `--version` is taken as given.
        let version = self
            .version
            .clone()
            .unwrap_or_else(|| crate::utils::version::from_rpm_version(&pv));
        let release = self
            .release
            .clone()
            .unwrap_or(if pr.is_empty() { "r0".into() } else { pr });
        let arch = self
            .arch
            .clone()
            .unwrap_or(if pa.is_empty() { "noarch".into() } else { pa });
        if name.is_empty() || version.is_empty() {
            anyhow::bail!("could not determine extension name/version — pass --name and --version");
        }

        let client = http_client()?;

        // 1. reserve version + get presigned staging URL (409 if taken)
        let org_label = organization_id.as_deref().unwrap_or("platform");
        print_info(
            &format!(
                "Publishing {name}-{version}-{release}.{arch} to {target_label} via {api} (org {org_label})..."
            ),
            OutputLevel::Normal,
        );
        let res = client
            .post(format!("{api}/api/admin/extensions/publish"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "organization_id": organization_id,
                "name": name,
                "version": version,
                "release": release,
                "arch": arch,
                "sha256": sha,
                "size_bytes": size,
                "target_release": target_release,
                "target_channel": target_channel,
                "target_machines": machines,
            }))
            .send()
            .await
            .context("publish request failed")?;
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(api_error(status, &body));
        }
        let data: serde_json::Value =
            serde_json::from_str(&body).context("failed to parse publish response")?;
        let id = data["data"]["id"]
            .as_str()
            .context("publish response missing version id")?
            .to_string();
        let upload_url = data["data"]["upload_url"]
            .as_str()
            .context("publish response missing upload_url")?
            .to_string();

        // 2. PUT the RPM straight to staging (bytes never pass through connect)
        print_info("Uploading package to staging...", OutputLevel::Normal);
        let put = client
            .put(&upload_url)
            .body(bytes)
            .send()
            .await
            .context("staging upload failed")?;
        if !put.status().is_success() {
            let s = put.status().as_u16();
            let b = put.text().await.unwrap_or_default();
            anyhow::bail!("staging upload failed (HTTP {s}): {b}");
        }

        // 3. confirm -> connect verifies bytes and enqueues the cluster ingest
        let conf = client
            .post(format!("{api}/api/admin/extensions/{id}/confirm"))
            .bearer_auth(&token)
            .send()
            .await
            .context("confirm request failed")?;
        let cs = conf.status().as_u16();
        let cb = conf.text().await.unwrap_or_default();
        if !(200..300).contains(&cs) {
            return Err(api_error(cs, &cb));
        }

        print_success(
            &format!("Published {name}-{version} to {target_label}; ingest queued."),
            OutputLevel::Normal,
        );
        print_info(
            &format!("Track it:  avocado connect ext status {id}"),
            OutputLevel::Normal,
        );

        if self.wait {
            let url = format!("{api}/api/admin/extensions/{id}");
            wait_for_status(
                || fetch_version_status(&client, &url, &token, &id),
                self.wait_for,
                WAIT_POLL_INTERVAL,
                Duration::from_secs(self.wait_timeout),
                |st| {
                    print_info(&format!("Status: {st}"), OutputLevel::Normal);
                },
            )
            .await?;
            print_success(
                &format!("{name}-{version} reached {}.", self.wait_for.as_str()),
                OutputLevel::Normal,
            );
        }
        Ok(())
    }
}

pub struct ExtStatusCommand {
    pub config: String,
    pub org: Option<String>,
    pub profile: Option<String>,
    pub id: String,
}

impl ExtStatusCommand {
    pub async fn execute(&self) -> Result<()> {
        let (api, token) = api_and_token(self.org.clone(), &self.config, self.profile.as_deref())?;
        let client = http_client()?;
        let res = client
            .get(format!("{api}/api/admin/extensions/{}", self.id))
            .bearer_auth(&token)
            .send()
            .await
            .context("status request failed")?;
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(api_error(status, &body));
        }
        let data: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        println!(
            "{}",
            serde_json::to_string_pretty(&data["data"]).unwrap_or(body)
        );
        Ok(())
    }
}

pub struct ExtListCommand {
    pub config: String,
    pub org: Option<String>,
    pub profile: Option<String>,
    pub name: Option<String>,
}

impl ExtListCommand {
    pub async fn execute(&self) -> Result<()> {
        let (api, token) = api_and_token(self.org.clone(), &self.config, self.profile.as_deref())?;
        let mut url = format!("{api}/api/admin/extensions");
        if let Some(n) = &self.name {
            url.push_str(&format!("?name={n}"));
        }
        let client = http_client()?;
        let res = client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .context("list request failed")?;
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(api_error(status, &body));
        }
        let data: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        if let Some(items) = data["data"].as_array() {
            for v in items {
                println!(
                    "{:<28} {:<12} {:<10} {}",
                    v["package"].as_str().unwrap_or("?"),
                    v["version"].as_str().unwrap_or("?"),
                    v["status"].as_str().unwrap_or("?"),
                    v["nevra"].as_str().unwrap_or("")
                );
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&data).unwrap_or(body));
        }
        Ok(())
    }
}

fn api_and_token(
    org: Option<String>,
    config_path: &str,
    profile: Option<&str>,
) -> Result<(String, String)> {
    // --org is optional here too: fall back to connect.org, then to the
    // default/--profile auth, rather than hard-requiring an org.
    let org = org.or_else(|| {
        std::path::Path::new(config_path)
            .exists()
            .then(|| crate::utils::config::load_config(config_path).ok())
            .flatten()
            .and_then(|c| c.connect)
            .and_then(|c| c.org)
    });
    let cfg =
        client::load_config()?.context("Not logged in. Run 'avocado connect auth login' first.")?;
    let (_name, p) = cfg.resolve_profile(profile, org.as_deref())?;
    Ok((p.api_url.trim_end_matches('/').to_string(), p.token.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const TICK: Duration = Duration::from_millis(5);

    type Polled = std::future::Ready<Result<(String, Option<String>), PollErr>>;

    /// Yields the scripted statuses in order, then repeats the last one.
    fn scripted(seq: Vec<(&'static str, Option<&'static str>)>) -> impl FnMut() -> Polled {
        let seq = RefCell::new(seq.into_iter());
        let mut last = ("", None);
        move || {
            if let Some(n) = seq.borrow_mut().next() {
                last = n;
            }
            std::future::ready(Ok((last.0.to_string(), last.1.map(String::from))))
        }
    }

    /// Yields the scripted results in order, then repeats the last status.
    fn scripted_results(seq: Vec<Result<&'static str, PollErr>>) -> impl FnMut() -> Polled {
        let seq = RefCell::new(seq.into_iter());
        move || {
            let r = seq.borrow_mut().next().expect("script exhausted");
            std::future::ready(r.map(|s| (s.to_string(), None)))
        }
    }

    #[test]
    fn ext_wait_published_target_done_on_published_continues_on_ingested() {
        assert_eq!(
            wait_decision("published", WaitTarget::Published),
            WaitDecision::Done
        );
        assert_eq!(
            wait_decision("ingested", WaitTarget::Published),
            WaitDecision::Continue
        );
    }

    #[test]
    fn ext_wait_ingested_target_done_on_ingested_and_on_published() {
        assert_eq!(
            wait_decision("ingested", WaitTarget::Ingested),
            WaitDecision::Done
        );
        assert_eq!(
            wait_decision("published", WaitTarget::Ingested),
            WaitDecision::Done
        );
        assert_eq!(
            wait_decision("uploaded", WaitTarget::Ingested),
            WaitDecision::Continue
        );
    }

    #[tokio::test]
    async fn ext_wait_failed_returns_stored_error() {
        let f = scripted(vec![
            ("uploaded", None),
            ("failed", Some("pulp rejected rpm")),
        ]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_secs(5),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("pulp rejected rpm"), "{err}");
    }

    #[tokio::test]
    async fn ext_wait_progresses_to_target_and_reports_each_change() {
        let f = scripted(vec![
            ("uploaded", None),
            ("ingesting", None),
            ("ingested", None),
            ("published", None),
        ]);
        let mut seen = Vec::new();
        wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_secs(5),
            |s| seen.push(s.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(seen, vec!["uploaded", "ingesting", "ingested", "published"]);
    }

    #[tokio::test]
    async fn ext_wait_times_out_naming_last_status() {
        let f = scripted(vec![("uploaded", None), ("ingested", None)]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_millis(30),
            |_| {},
        )
        .await
        .unwrap_err();
        let m = err.to_string();
        assert!(m.contains("timed out") && m.contains("ingested"), "{m}");
    }

    #[tokio::test]
    async fn ext_wait_published_timeout_at_ingested_explains_render_and_names_escape() {
        let f = scripted(vec![("ingested", None)]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_millis(30),
            |_| {},
        )
        .await
        .unwrap_err();
        let m = err.to_string();
        assert!(m.contains("last status: ingested"), "{m}");
        assert!(m.contains("feed render has not finished"), "{m}");
        assert!(m.contains("--wait-for ingested"), "{m}");
    }

    #[tokio::test]
    async fn ext_wait_timeout_other_cases_carry_no_render_hint() {
        for (target, status) in [
            (WaitTarget::Published, "uploaded"),
            (WaitTarget::Published, "ingesting"),
            (WaitTarget::Ingested, "uploaded"),
        ] {
            let f = scripted(vec![(status, None)]);
            let err = wait_for_status(f, target, TICK, Duration::from_millis(30), |_| {})
                .await
                .unwrap_err();
            let m = err.to_string();
            assert!(!m.contains("render"), "{m}");
            assert!(!m.contains("--wait-for"), "{m}");
        }
    }

    #[test]
    fn ext_wait_evicting_fails_for_every_target() {
        assert_eq!(
            wait_decision("evicting", WaitTarget::Published),
            WaitDecision::Failed
        );
        assert_eq!(
            wait_decision("evicting", WaitTarget::Ingested),
            WaitDecision::Failed
        );
        assert_eq!(
            wait_decision("ingesting", WaitTarget::Published),
            WaitDecision::Continue
        );
    }

    #[tokio::test]
    async fn ext_wait_survives_transient_poll_error() {
        let f = scripted_results(vec![
            Err(PollErr::Transient(anyhow::anyhow!("connection reset"))),
            Ok("published"),
        ]);
        wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_secs(5),
            |_| {},
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ext_wait_fatal_poll_error_bails_at_once() {
        let calls = std::cell::Cell::new(0);
        let mut f = scripted_results(vec![
            Err(PollErr::Fatal(anyhow::anyhow!("not authorized"))),
            Ok("published"),
        ]);
        let err = wait_for_status(
            || {
                calls.set(calls.get() + 1);
                f()
            },
            WaitTarget::Published,
            TICK,
            Duration::from_secs(5),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(calls.get(), 1);
        assert!(err.to_string().contains("not authorized"), "{err}");
    }

    #[tokio::test]
    async fn ext_wait_evicting_bails() {
        let f = scripted(vec![("ingesting", None), ("evicting", None)]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            TICK,
            Duration::from_secs(5),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("being evicted"), "{err}");
    }

    #[tokio::test]
    async fn ext_wait_timeout_reports_last_transient_error() {
        let f = scripted_results(vec![
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
            Err(PollErr::Transient(anyhow::anyhow!("HTTP 503: down"))),
        ]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            Duration::from_millis(10),
            Duration::from_millis(30),
            |_| {},
        )
        .await
        .unwrap_err();
        let m = err.to_string();
        assert!(m.contains("timed out") && m.contains("503"), "{m}");
    }

    #[tokio::test]
    async fn ext_wait_hung_poll_is_cut_off_at_the_deadline() {
        let started = std::time::Instant::now();
        let err = wait_for_status(
            std::future::pending::<Result<(String, Option<String>), PollErr>>,
            WaitTarget::Published,
            TICK,
            Duration::from_millis(50),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Like `scripted_results` but every poll takes a moment to complete, as a
    /// real request does, and the last result repeats once the script runs out.
    fn slow_polls(seq: Vec<Result<&'static str, &'static str>>) -> impl FnMut() -> Slow {
        let seq = RefCell::new(seq.into_iter());
        let mut last: Result<&'static str, &'static str> = Ok("");
        move || {
            if let Some(n) = seq.borrow_mut().next() {
                last = n;
            }
            let r = last;
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                match r {
                    Ok(s) => Ok((s.to_string(), None)),
                    Err(m) => Err(PollErr::Transient(anyhow::anyhow!(m))),
                }
            })
        }
    }

    type Slow = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(String, Option<String>), PollErr>>>,
    >;

    #[tokio::test]
    async fn ext_wait_timeout_after_healthy_polls_reports_no_poll_error() {
        let f = slow_polls(vec![Ok("uploaded")]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            Duration::from_millis(10),
            Duration::from_millis(60),
            |_| {},
        )
        .await
        .unwrap_err();
        let m = err.to_string();
        assert!(
            m.contains("timed out") && m.contains("last status: uploaded"),
            "{m}"
        );
        assert!(!m.contains("poll error"), "{m}");
    }

    #[tokio::test]
    async fn ext_wait_successful_poll_clears_an_earlier_transient_error() {
        let f = slow_polls(vec![Err("HTTP 503: down"), Ok("uploaded")]);
        let err = wait_for_status(
            f,
            WaitTarget::Published,
            Duration::from_millis(10),
            Duration::from_millis(60),
            |_| {},
        )
        .await
        .unwrap_err();
        let m = err.to_string();
        assert!(m.contains("timed out"), "{m}");
        assert!(!m.contains("503") && !m.contains("poll error"), "{m}");
    }

    /// Serve one connection on localhost with `respond`, returning the URL.
    fn one_shot_server(respond: fn(std::net::TcpStream)) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/status", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((s, _)) = listener.accept() {
                respond(s);
            }
        });
        url
    }

    fn read_request(s: &mut std::net::TcpStream) {
        use std::io::Read;
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
    }

    async fn poll_once(url: &str) -> Result<(String, Option<String>), PollErr> {
        let client = http_client().unwrap();
        fetch_version_status(&client, url, "tok", "id-1").await
    }

    #[tokio::test]
    async fn ext_wait_connection_closed_mid_request_is_transient() {
        let url = one_shot_server(|mut s| {
            read_request(&mut s);
            // Drop without sending a response.
        });
        let r = poll_once(&url).await;
        assert!(matches!(r, Err(PollErr::Transient(_))), "{r:?}");
    }

    #[tokio::test]
    async fn ext_wait_body_cut_short_on_2xx_is_transient() {
        let url = one_shot_server(|mut s| {
            use std::io::Write;
            read_request(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"data\":");
        });
        let r = poll_once(&url).await;
        assert!(matches!(r, Err(PollErr::Transient(_))), "{r:?}");
    }

    #[tokio::test]
    async fn ext_wait_complete_unparsable_2xx_body_stays_fatal() {
        let url = one_shot_server(|mut s| {
            use std::io::Write;
            read_request(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope");
        });
        let r = poll_once(&url).await;
        assert!(matches!(r, Err(PollErr::Fatal(_))), "{r:?}");
    }

    #[tokio::test]
    async fn ext_wait_sleep_is_capped_to_remaining_time() {
        let started = std::time::Instant::now();
        let f = scripted(vec![("uploaded", None)]);
        let _ = wait_for_status(
            f,
            WaitTarget::Published,
            Duration::from_secs(30),
            Duration::from_millis(50),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    const ORG: &str = "11111111-1111-1111-1111-111111111111";
    const OTHER_ORG: &str = "22222222-2222-2222-2222-222222222222";

    fn target(
        org: Option<&str>,
        distro_org: Option<&str>,
        channel: Option<&str>,
    ) -> Result<PublishTarget> {
        resolve_publish_target(org, distro_org, None, "2026", channel)
    }

    /// A publish that names `--private-channel <branch>`; no distro.org.
    fn flagged(org: Option<&str>, branch: &str, channel: Option<&str>) -> Result<PublishTarget> {
        resolve_publish_target(org, None, Some(branch), "2026", channel)
    }

    fn refusal(r: Result<PublishTarget>) -> String {
        r.expect_err("expected a refusal").to_string()
    }

    #[test]
    fn publish_target_without_org_or_distro_org_is_a_public_publish() {
        assert_eq!(
            target(None, None, Some("edge")).unwrap(),
            PublishTarget {
                organization_id: None,
                channel: "edge".into(),
                label: "public channel 2026/edge".into(),
            }
        );
    }

    #[test]
    fn publish_target_with_org_and_plain_channel_is_left_to_the_server() {
        assert_eq!(
            target(Some(ORG), None, Some("edge")).unwrap(),
            PublishTarget {
                organization_id: Some(ORG.into()),
                channel: "edge".into(),
                label: "public channel 2026/edge".into(),
            }
        );
    }

    #[test]
    fn publish_target_labels_an_orgs_channel_value_private() {
        let channel = format!("orgs/{ORG}/main");
        let t = target(Some(ORG), None, Some(&channel)).unwrap();
        assert_eq!(t.channel, channel);
        assert_eq!(t.label, format!("private channel 2026/{channel}"));
    }

    #[test]
    fn publish_target_distro_org_with_an_orgs_channel_value_is_not_the_leak() {
        // The refusal says the channel would be public; an orgs/ value is not.
        let channel = format!("orgs/{ORG}/main");
        let t = target(Some(ORG), Some(ORG), Some(&channel)).unwrap();
        assert_eq!(t.channel, channel);
        assert_eq!(t.label, format!("private channel 2026/{channel}"));
    }

    #[test]
    fn publish_target_without_a_channel_says_what_to_set() {
        let msg = refusal(target(None, None, None));
        assert!(msg.contains("no target feed channel"), "{msg}");
        assert!(msg.contains("AVOCADO_DISTRO_CHANNEL"), "{msg}");
    }

    #[test]
    fn publish_target_refuses_an_org_that_differs_from_distro_org() {
        assert_eq!(
            refusal(target(Some(OTHER_ORG), Some(ORG), Some("next"))),
            format!(
                "publish organization {OTHER_ORG} differs from distro.org {ORG}: pass --org {ORG}, or clear distro.org / AVOCADO_DISTRO_ORG if this publish is not for that feed"
            )
        );
    }

    #[test]
    fn publish_target_refuses_distro_org_without_a_private_target() {
        assert_eq!(
            refusal(target(Some(ORG), Some(ORG), Some("next"))),
            format!(
                "distro.org (or AVOCADO_DISTRO_ORG) is {ORG} but no private target was named: channel 'next' would be the public feed. Pass --private-channel <branch> to publish into orgs/{ORG}/<branch>, or clear distro.org / AVOCADO_DISTRO_ORG if this publish is not for that feed"
            )
        );
    }

    #[test]
    fn publish_target_distro_org_refuses_an_orgs_channel_of_another_organization() {
        // Install reads orgs/<distro.org>/<channel>, so a channel naming another
        // organization (or nesting a path) can never be the feed this project builds from.
        for bad in [
            format!("orgs/{OTHER_ORG}/main"),
            format!("orgs/{ORG}/a/b"),
            format!("orgs/{ORG}/"),
            format!("orgs/{ORG}/Main"),
            "orgs/".to_string(),
        ] {
            let msg = refusal(target(Some(ORG), Some(ORG), Some(&bad)));
            assert!(msg.contains("no private target was named"), "{bad}: {msg}");
            assert!(msg.contains(&format!("channel '{bad}'")), "{bad}: {msg}");
            assert!(!msg.contains("public feed"), "{bad}: {msg}");
            assert!(msg.contains("--private-channel <branch>"), "{bad}: {msg}");
        }
    }

    #[test]
    fn publish_target_distro_org_accepts_its_own_orgs_channel_in_any_case() {
        let lower = "abcdefab-abcd-abcd-abcd-abcdefabcdef";
        let channel = format!("orgs/{}/main", lower.to_uppercase());
        let t = target(Some(lower), Some(lower), Some(&channel)).unwrap();
        assert_eq!(t.channel, channel);
    }

    #[test]
    fn publish_target_distro_org_refusal_asks_for_org_when_none_is_set() {
        let msg = refusal(target(None, Some(ORG), Some("next")));
        assert!(
            msg.contains(&format!("Pass --org {ORG} --private-channel <branch>")),
            "{msg}"
        );
    }

    #[test]
    fn publish_target_distro_org_refusal_does_not_need_a_channel() {
        let msg = refusal(target(Some(ORG), Some(ORG), None));
        assert!(
            msg.contains("the plain channel would be the public feed"),
            "{msg}"
        );
    }

    #[test]
    fn publish_target_org_match_ignores_ascii_case_before_refusing_for_no_target() {
        // Same organization in another case is not a mismatch; the refusal
        // that fires is the missing private target.
        let lower = "abcdefab-abcd-abcd-abcd-abcdefabcdef";
        let msg = refusal(target(
            Some(&lower.to_uppercase()),
            Some(lower),
            Some("next"),
        ));
        assert!(msg.contains("no private target was named"), "{msg}");
        assert!(!msg.contains("differs"), "{msg}");
    }

    #[test]
    fn publish_target_flag_builds_the_org_channel_and_ignores_the_plain_one() {
        let channel = format!("orgs/{ORG}/main");
        let expected = PublishTarget {
            organization_id: Some(ORG.into()),
            label: format!("private channel 2026/{channel}"),
            channel,
        };
        assert_eq!(flagged(Some(ORG), "main", Some("edge")).unwrap(), expected);
        assert_eq!(flagged(Some(ORG), "main", None).unwrap(), expected);
    }

    #[test]
    fn publish_target_flag_lowercases_the_org_in_channel_and_organization_id() {
        let lower = "abcdefab-abcd-abcd-abcd-abcdefabcdef";
        let t = flagged(Some(&lower.to_uppercase()), "dev", None).unwrap();
        assert_eq!(t.organization_id.as_deref(), Some(lower));
        assert_eq!(t.channel, format!("orgs/{lower}/dev"));
    }

    #[test]
    fn publish_target_flag_with_the_distro_org_is_allowed() {
        let t = resolve_publish_target(Some(ORG), Some(ORG), Some("main"), "2026", Some("next"))
            .unwrap();
        assert_eq!(t.channel, format!("orgs/{ORG}/main"));
    }

    #[test]
    fn publish_target_flag_still_refuses_an_org_that_differs_from_distro_org() {
        let msg = refusal(resolve_publish_target(
            Some(OTHER_ORG),
            Some(ORG),
            Some("main"),
            "2026",
            None,
        ));
        assert!(msg.contains("differs from distro.org"), "{msg}");
        assert!(msg.contains(ORG) && msg.contains(OTHER_ORG), "{msg}");
    }

    #[test]
    fn publish_target_flag_without_an_org_names_where_to_set_one() {
        assert_eq!(
            refusal(flagged(None, "main", Some("edge"))),
            "--private-channel needs an organization: pass --org <org-id> or set connect.org in avocado.yaml"
        );
    }

    #[test]
    fn publish_target_flag_takes_one_branch_segment() {
        let branch_refusal = "--private-channel takes one branch name such as main: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit, at most 63 characters, without '..' or a -target, -sdk or -snap token; the organization comes from --org or connect.org";
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "a/b",
            "Main",
            "..",
            ".x",
            "-x",
            "a b",
            "ä",
            "a..b",
            "x-sdk",
            "x-target",
            "edge-snap-1",
            too_long.as_str(),
        ] {
            assert_eq!(
                refusal(flagged(Some(ORG), bad, None)),
                branch_refusal,
                "{bad:?}"
            );
        }
        let longest = "a".repeat(63);
        for good in [
            "main",
            "dev",
            "a",
            "0x",
            "release-1.2_x",
            "sdkish",
            "snapshot",
            longest.as_str(),
        ] {
            assert!(flagged(Some(ORG), good, None).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn publish_target_flag_refuses_an_org_that_is_not_a_hyphenated_uuid() {
        for bad in [
            "acme",
            "11111111111111111111111111111111",
            "{11111111-1111-1111-1111-111111111111}",
            "11111111-1111-1111-1111-11111111111g",
        ] {
            let msg = refusal(flagged(Some(bad), "main", None));
            assert!(msg.contains(bad) && msg.contains("UUID"), "{msg}");
        }
    }

    #[test]
    fn publish_target_uuid_refusal_names_the_required_form() {
        let msg = refusal(flagged(
            Some("11111111111111111111111111111111"),
            "main",
            None,
        ));
        assert!(msg.contains("hyphenated 8-4-4-4-12"), "{msg}");
    }

    #[test]
    fn distro_org_guard_without_an_org_only_asks_for_one_when_no_flag_is_given() {
        // With no --org, the flag has no organization to check yet: it must not be
        // refused here.
        assert!(distro_org_guard(None, Some(ORG), true, None).is_ok());
        let msg = distro_org_guard(None, Some(ORG), false, None)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains(&format!("Pass --org {ORG} --private-channel")),
            "{msg}"
        );
    }

    #[test]
    fn distro_org_guard_still_refuses_a_different_org_when_the_flag_is_given() {
        let msg = distro_org_guard(Some(OTHER_ORG), Some(ORG), true, None)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("differs from distro.org"), "{msg}");
    }

    #[test]
    fn publish_target_flag_checks_the_branch_before_the_org_uuid() {
        let msg = refusal(flagged(Some("acme"), "a/b", None));
        assert!(msg.contains("takes one branch name"), "{msg}");
    }

    const HEX_ORG: &str = "abcdefab-abcd-abcd-abcd-abcdefabcdef";

    /// `(machine, resolved distro.org)` pairs as the command builds them.
    fn machines(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        pairs
            .iter()
            .map(|(m, o)| (m.to_string(), o.map(str::to_string)))
            .collect()
    }

    fn machines_refusal(
        pairs: &[(&str, Option<&str>)],
        org: Option<&str>,
        flag_given: bool,
    ) -> String {
        machines_distro_org(&machines(pairs), org, flag_given, Some("next"))
            .expect_err("expected a refusal")
            .to_string()
    }

    #[test]
    fn machines_distro_org_is_none_when_no_machine_sets_one() {
        let none = machines(&[("a", None), ("b", None)]);
        assert_eq!(
            machines_distro_org(&none, Some(ORG), false, Some("next")).unwrap(),
            None
        );
        assert_eq!(machines_distro_org(&[], None, false, None).unwrap(), None);
    }

    #[test]
    fn machines_distro_org_refuses_an_org_on_the_second_machine_naming_only_it() {
        // The guard's own sentence, then the machine that carries the organization.
        let guard = distro_org_guard(Some(ORG), Some(ORG), false, Some("next"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            machines_refusal(&[("qemu", None), ("imx93", Some(ORG))], Some(ORG), false),
            format!("{guard} (distro.org resolved for machines: imx93)")
        );
    }

    #[test]
    fn machines_distro_org_names_every_machine_that_carries_the_org() {
        let msg = machines_refusal(
            &[("a", Some(ORG)), ("b", None), ("c", Some(ORG))],
            Some(ORG),
            false,
        );
        assert!(
            msg.ends_with("(distro.org resolved for machines: a, c)"),
            "{msg}"
        );
    }

    #[test]
    fn raw_distro_orgs_lists_the_base_and_each_block_that_has_an_org_key() {
        let yaml = "distro:\n  org: base\n  target-imx93:\n    org: aaa\n  target-rpi5:\n    channel: edge\n  target-empty:\n    org: ''\n  target-null:\n    org: ~\n  repo: x\ntarget-other:\n  org: ignored\n";
        assert_eq!(
            raw_distro_orgs(yaml).unwrap(),
            (
                Some("base".to_string()),
                vec![
                    ("imx93".to_string(), Some("aaa".to_string())),
                    ("empty".to_string(), None),
                    ("null".to_string(), None),
                ]
            )
        );
        assert_eq!(raw_distro_orgs("name: x\n").unwrap(), (None, Vec::new()));
        assert_eq!(
            raw_distro_orgs("distro:\n  org: ''\n").unwrap(),
            (None, Vec::new())
        );
    }

    #[test]
    fn machines_distro_org_returns_the_org_when_a_private_target_is_named() {
        let pairs = machines(&[("qemu", None), ("imx93", Some(ORG))]);
        assert_eq!(
            machines_distro_org(&pairs, Some(ORG), true, Some("next")).unwrap(),
            Some(ORG.to_string())
        );
    }

    #[test]
    fn machines_distro_org_refuses_machines_that_disagree_naming_both() {
        // The disagreement wins over the guard, with the flag or without it.
        let pairs = [("imx93", Some(ORG)), ("rpi4", Some(OTHER_ORG))];
        let expected = format!(
            "machines imx93 and rpi4 resolve different distro.org values ({ORG} and {OTHER_ORG}): all machines of one publish go into one channel, so publish them in separate runs with --targets"
        );
        assert_eq!(machines_refusal(&pairs, Some(ORG), true), expected);
        assert_eq!(machines_refusal(&pairs, Some(ORG), false), expected);
        assert_eq!(machines_refusal(&pairs, None, false), expected);
    }

    #[test]
    fn machines_distro_org_compares_orgs_ignoring_ascii_case() {
        let upper = HEX_ORG.to_uppercase();
        let pairs = machines(&[("a", Some(HEX_ORG)), ("b", Some(upper.as_str()))]);
        assert_eq!(
            machines_distro_org(&pairs, Some(HEX_ORG), true, Some("next")).unwrap(),
            Some(HEX_ORG.to_string())
        );
    }

    #[test]
    fn machines_distro_org_ignores_a_machine_with_no_org_in_the_comparison() {
        let pairs = machines(&[("a", Some(ORG)), ("b", None), ("c", Some(ORG))]);
        assert_eq!(
            machines_distro_org(&pairs, Some(ORG), true, Some("next")).unwrap(),
            Some(ORG.to_string())
        );
    }

    #[test]
    fn machines_distro_org_refuses_a_publish_org_that_differs_naming_the_machine() {
        assert_eq!(
            machines_refusal(&[("imx93", Some(ORG))], Some(OTHER_ORG), true),
            format!(
                "publish organization {OTHER_ORG} differs from distro.org {ORG}: pass --org {ORG}, or clear distro.org / AVOCADO_DISTRO_ORG if this publish is not for that feed (distro.org resolved for machines: imx93)"
            )
        );
    }
}
