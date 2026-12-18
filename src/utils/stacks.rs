//! Stacks client. Once stacks are turned on (opt-in: `enabled: true` or a `root:` under
//! `stacks:` in `~/.avocado/config.yaml`, or `AVOCADO_STACKS`; `avocado stack config` reports the settings and checks
//! the host again), a project's `/opt/_avocado/<target>` is a stack view (an EROFS layer + a private upper) mounted inside
//! its `avo-<uuid>` volume, and `sdk install` produces layers other projects with the same
//! inputs share.
//!
//! Every stacks operation runs in the privileged helper container (`crates/avocado-stacks`) on
//! the same docker daemon as the SDK containers, so native hosts and avocado-vm take the same
//! path. A host that cannot run it (kernel older than 6.5, no privileged containers, a root on
//! a filesystem that cannot hold an overlay upper) uses plain volumes.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::utils::output::print_warning_above;

/// Where stacks live on the docker host when the config names no root.
pub const DEFAULT_ROOT: &str = "/var/lib/avocado/stacks";

/// With no `gc:` limit configured, keep this much free on the stacks filesystem.
pub const DEFAULT_MIN_FREE: &str = "20G";

/// The helper image this CLI build uses unless configured: its release's tag (release
/// candidates included), or `edge` (built from main) for `-dev` builds.
pub fn default_helper_image() -> String {
    let v = env!("CARGO_PKG_VERSION");
    let tag = if v.ends_with("-dev") { "edge" } else { v };
    format!("ghcr.io/avocado-linux/avocado-stacks:{tag}")
}

/// Paths under `/opt/_avocado/<target>` that are project-private: never in a layer, and kept
/// across layer switches. Extension/runtime outputs (where confext claim tokens and signed
/// images live) are here, so secrets cannot reach a shared layer. The stamps here describe
/// this project's builds, not the layer: the SDK and sysroot install stamps stay in layers,
/// because they describe the tree they sit in. `dir/*` = every directory directly under
/// `dir` (the per-runtime image stamps). `kernel/<kver>` is not here: `rootfs install` stages
/// the packaged kernel there and pins it in the lock, so a layer hit must carry it.
pub const PRIVATE: &[&str] = &[
    "includes",
    "extensions",
    "runtimes",
    "output",
    "var-staging",
    // `sdk compile` outputs and their stamps, kept together: a stamp without its build (or
    // the reverse) would claim a compile a layer switch discarded. Per SDK arch, as `Private`
    // has no wildcard for a middle segment and `sdk/*` would make the whole SDK private.
    "sdk/x86_64/build",
    ".stamps/sdk/x86_64/compile",
    "sdk/aarch64/build",
    ".stamps/sdk/aarch64/compile",
    ".stamps/ext",
    ".stamps/runtime",
    ".stamps/rootfs/*",
    ".stamps/initramfs/*",
];

/// Per-machine stacks settings: the `stacks:` section of `~/.avocado/config.yaml`, then the
/// environment (`AVOCADO_STACKS`, `AVOCADO_STACKS_HELPER`, `AVOCADO_STACKS_COMMIT`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// `true` turns stacks on at the default root. Off by default: stacks are opt-in while they
    /// roll out (a `root:` or `AVOCADO_STACKS` also turns them on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Stacks directory on the docker host (absolute); `DEFAULT_ROOT` when unset. `None` after
    /// resolving means stacks are off.
    #[serde(default)]
    pub root: Option<String>,
    /// `false`: reuse layers but never commit new ones; what a step builds stays private to the
    /// project's view. It only stops the CLI from committing: a job that runs the CLI also
    /// runs the privileged helper on the shared root, so untrusted jobs need their own root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<bool>,
    /// Whether `root` came from the file or the environment (warn on fallback) rather than the
    /// default (note it quietly).
    #[serde(skip)]
    pub explicit: bool,
    /// Helper image (pin by digest in production).
    #[serde(default)]
    pub helper_image: Option<String>,
    #[serde(default)]
    pub gc: GcSettings,
}

/// Automatic cleanup after each `sdk install`. Sizes take K/M/G/T suffixes (powers of 1024).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcSettings {
    /// Keep stacks at or under this size: evict unused layers (leaves first, least
    /// recently used first) down to 80 % of it.
    #[serde(default)]
    pub max_size: Option<String>,
    /// Keep at least this much free on the stacks filesystem.
    #[serde(default)]
    pub min_free: Option<String>,
}

impl Settings {
    pub fn helper_image(&self) -> String {
        self.helper_image
            .clone()
            .unwrap_or_else(default_helper_image)
    }

    pub fn commits(&self) -> bool {
        self.commit != Some(false)
    }

    /// `(--high, --low, --min-free)` for the helper's `gc`, or `None` when no limit is set.
    pub fn gc_args(&self) -> Result<Option<Vec<String>>> {
        let max = self.gc.max_size.as_deref().map(parse_size).transpose()?;
        let min_free = self.gc.min_free.as_deref().map(parse_size).transpose()?;
        if max.is_none() && min_free.is_none() {
            return Ok(None);
        }
        let mut a = Vec::new();
        if let Some(m) = max {
            a.extend([
                "--high".to_string(),
                m.to_string(),
                "--low".into(),
                (m / 10 * 8).to_string(),
            ]);
        }
        if let Some(f) = min_free {
            a.extend(["--min-free".to_string(), f.to_string()]);
        }
        Ok(Some(a))
    }
}

pub fn config_path() -> Result<PathBuf> {
    crate::utils::user_config::UserConfig::default_path()
        .ok_or_else(|| anyhow::anyhow!("could not determine the home directory"))
}

/// The host check's cache, beside the user config in `~/.avocado/`.
pub fn preflight_cache_path() -> Option<PathBuf> {
    Some(config_path().ok()?.with_file_name("stacks-preflight.json"))
}

/// The `stacks:` section of the user config file's text, as YAML text. A file that does not
/// parse is passed on whole, so `resolve_settings` reports it (and `AVOCADO_STACKS=off` still
/// gets past it). A `stacks:` key with nothing under it (every child commented out) is an
/// empty section: the defaults, not an invalid one.
fn stacks_section(file: &str) -> String {
    match serde_yaml::from_str::<serde_yaml::Value>(file) {
        Ok(v) => v
            .get("stacks")
            .filter(|s| !s.is_null())
            .map(|s| serde_yaml::to_string(s).unwrap_or_default())
            .unwrap_or_default(),
        Err(_) => file.to_string(),
    }
}

/// The environment's overrides (`AVOCADO_STACKS`, `AVOCADO_STACKS_HELPER`,
/// `AVOCADO_STACKS_COMMIT`).
#[derive(Default)]
pub struct EnvSettings<'a> {
    pub root: Option<&'a str>,
    pub helper: Option<&'a str>,
    pub commit: Option<&'a str>,
}

fn off(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "off" | "false" | "no"
    )
}

fn on(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Settings from a config file's text and the environment, validated. Stacks are opt-in: on
/// with `enabled: true`, a `root:`, or `AVOCADO_STACKS=on` (or a path); `enabled: false` or
/// `AVOCADO_STACKS=off` (or `0`, or empty) keeps them off.
pub fn resolve_settings(file: Option<&str>, env: &EnvSettings) -> Result<Settings> {
    let parsed = match file {
        Some(t) if !t.trim().is_empty() => serde_yaml::from_str(t).context("invalid stacks config"),
        _ => Ok(Settings::default()),
    };
    let mut s: Settings = match parsed {
        // `AVOCADO_STACKS=off` is the way out of a broken config, so it must not need it.
        Err(_) if env.root.map(str::trim).is_some_and(off) => Settings::default(),
        r => r?,
    };
    s.explicit = s.root.is_some() || s.enabled == Some(true);
    let file_root = s.root.take().unwrap_or_else(|| DEFAULT_ROOT.to_string());
    s.root = match env.root.map(str::trim) {
        // `AVOCADO_STACKS=1` (or `on`): on, at the file's root or the default.
        Some(r) if on(r) => Some(file_root),
        Some(r) if off(r) => None,
        Some(r) => Some(r.to_string()),
        None => s.enabled.unwrap_or(s.explicit).then_some(file_root),
    };
    s.explicit |= env.root.is_some();
    if let Some(h) = env.helper.filter(|h| !h.is_empty()) {
        s.helper_image = Some(h.to_string());
    }
    // Fails closed: only a clear yes commits, so a typo in an untrusted job cannot turn
    // committing back on.
    if let Some(c) = env.commit {
        s.commit = Some(on(c));
    }
    if s.gc.max_size.is_none() && s.gc.min_free.is_none() {
        s.gc.min_free = Some(DEFAULT_MIN_FREE.to_string());
    }
    if let Some(r) = &s.root {
        // A path on the docker host (Linux, or the avocado-vm), whatever OS runs the CLI.
        if !r.starts_with('/') {
            bail!("stacks root '{r}' must be an absolute path");
        }
        if r.contains(':') || r.contains(char::is_whitespace) {
            bail!("stacks root '{r}' must not contain ':' or whitespace (it is a bind mount)");
        }
    }
    s.gc_args()?;
    Ok(s)
}

/// The machine's settings, read once per process.
pub fn settings() -> Result<Settings> {
    static S: std::sync::OnceLock<std::result::Result<Settings, String>> =
        std::sync::OnceLock::new();
    S.get_or_init(|| {
        let file = config_path()
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| stacks_section(&t));
        let (root, helper, commit) = (
            std::env::var("AVOCADO_STACKS").ok(),
            std::env::var("AVOCADO_STACKS_HELPER").ok(),
            std::env::var("AVOCADO_STACKS_COMMIT").ok(),
        );
        resolve_settings(
            file.as_deref(),
            &EnvSettings {
                root: root.as_deref(),
                helper: helper.as_deref(),
                commit: commit.as_deref(),
            },
        )
        .map_err(|e| format!("{e:#}"))
    })
    .clone()
    .map_err(|e| anyhow::anyhow!(e))
}

/// `200G`, `512M`, `1.5T`, `4096`: bytes, suffixes in powers of 1024.
pub fn parse_size(s: &str) -> Result<u64> {
    let t = s.trim();
    let (num, mult) = match t.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => {
            let m: u64 = match c.to_ascii_uppercase() {
                'K' => 1 << 10,
                'M' => 1 << 20,
                'G' => 1 << 30,
                'T' => 1 << 40,
                _ => bail!("size '{s}': unknown unit '{c}' (use K, M, G or T)"),
            };
            (&t[..i], m)
        }
        _ => (t, 1),
    };
    let n: f64 = num
        .trim()
        .parse()
        .with_context(|| format!("size '{s}' is not a number"))?;
    if !n.is_finite() || n < 0.0 {
        bail!("size '{s}' must be a positive number");
    }
    Ok((n * mult as f64) as u64)
}

pub fn human_bytes(b: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

/// The stacks root to use for builds in this process: configured, and the helper's preflight
/// passed on this docker host. A failed preflight warns once and falls back to plain volumes.
pub async fn active_root(tool: &str) -> Option<String> {
    #[cfg(test)]
    if let Some(h) = test_host(tool) {
        return h.active;
    }
    static ACTIVE: tokio::sync::OnceCell<Option<String>> = tokio::sync::OnceCell::const_new();
    ACTIVE
        .get_or_init(|| async {
            let s = match settings() {
                Ok(s) => s,
                Err(e) => {
                    print_warning_above(&format!("Stacks disabled: {e:#}. Using plain volumes."));
                    return None;
                }
            };
            let root = s.root.clone()?;
            match preflight(tool, &root, &s).await {
                (Ok(()), _) => Some(root),
                (Err(e), _) => {
                    let msg = format!(
                        "Stacks at {root} cannot run on this host ({e}). Using plain volumes \
                         (`avocado stack config` checks again)."
                    );
                    // Stacks are opt-in, so this host asked for them: say it every time.
                    print_warning_above(&msg);
                    None
                }
            }
        })
        .await
        .clone()
}

/// What stacks look like on a stand-in container tool (tests run a script in docker's place,
/// several side by side, while the real settings are read once per process).
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct TestHost {
    /// What `active_root` answers.
    pub active: Option<String>,
    /// The configured root (`settings().root`), whether or not stacks can run.
    pub configured: Option<String>,
    /// Whether this process sees the mounts made where docker runs.
    pub mounts_visible: bool,
}

#[cfg(test)]
static TEST_HOSTS: Mutex<Vec<(String, TestHost)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn set_test_host(tool: &str, h: TestHost) {
    let mut hosts = TEST_HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    hosts.retain(|(t, _)| t != tool);
    hosts.push((tool.to_string(), h));
}

#[cfg(test)]
fn test_host(tool: &str) -> Option<TestHost> {
    TEST_HOSTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(t, _)| t == tool)
        .map(|(_, h)| h.clone())
}

/// Whether removing `volume` may first have to drop stack views mounted inside it: a project
/// volume on a machine with stacks configured. Dropping a view unmounts it and deletes its
/// upper, so the caller must know nothing holds the volume before it does.
pub fn views_may_be_mounted(tool: &str, volume: &str) -> bool {
    #[cfg(test)]
    if let Some(h) = test_host(tool) {
        return volume.starts_with("avo-") && (h.active.is_some() || h.configured.is_some());
    }
    let _ = tool;
    volume.starts_with("avo-") && settings().map_or(true, |s| s.root.is_some())
}

/// The helper's preflight (a real view mounted and dropped), remembered per docker host,
/// kernel, CLI build, image and root in `~/.avocado/stacks-preflight.json`: a day when it worked, an hour
/// when the host answered no, so hosts that cannot run stacks do not pay for it on every
/// command. Transient failures (a pull, a daemon hiccup, no answer) are not remembered. The
/// second value says whether the check ran now (false: from the cache). The whole check,
/// docker probes included, has one deadline: a stalled daemon means plain volumes, not a hang.
async fn preflight(
    tool: &str,
    root: &str,
    s: &Settings,
) -> (std::result::Result<(), String>, bool) {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(300);
    match tokio::time::timeout(LIMIT, preflight_within(tool, root, s)).await {
        Ok(r) => r,
        // Not remembered: nothing answered.
        Err(_) => (
            Err("the stacks preflight did not finish within 5 minutes".to_string()),
            true,
        ),
    }
}

/// Docker refused to start the helper for a reason of this host's setup, which stays true
/// until someone changes it, rather than a passing condition (a full disk, a restarting
/// daemon) that may be gone on the next command.
fn host_rejection(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    [
        "privileged",
        "rshared",
        "shared mount",
        "mount propagation",
        "rootless",
        "userns",
    ]
    .iter()
    .any(|m| e.contains(m))
}

// Development builds share the edge tag but can require different helper commands.
fn preflight_key(info: &str, image: &str, root: &str, force_loop: &str, build: &str) -> String {
    format!("{info}|{image}|{root}|{force_loop}|{build}")
}

async fn preflight_within(
    tool: &str,
    root: &str,
    s: &Settings,
) -> (std::result::Result<(), String>, bool) {
    let info = crate::utils::engine::command(tool)
        .args(["info", "-f", "{{.ID}} {{.KernelVersion}}"])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let image = s.helper_image();
    let key = preflight_key(
        &info,
        &image,
        root,
        &std::env::var("AVOCADO_STACKS_FORCE_LOOP").unwrap_or_default(),
        env!("AVOCADO_CLI_VERSION"),
    );
    let path = preflight_cache_path();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut cache: serde_json::Map<String, Value> = path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    if let Some(c) = cache.get(&key) {
        let ok = c["ok"].as_bool() == Some(true);
        let ttl = if ok { 86_400 } else { 3_600 };
        if now.saturating_sub(c["at"].as_u64().unwrap_or(0)) < ttl {
            let r = if ok {
                Ok(())
            } else {
                Err(c["error"]
                    .as_str()
                    .unwrap_or("preflight failed")
                    .to_string())
            };
            return (r, false);
        }
    }
    // The caller's deadline drops these futures, and the processes with them.
    let bounded = |c: &mut Command| c.kill_on_drop(true).output();
    // A tag can move (`:edge`, a re-pushed release): refresh it with each real check, so a
    // newer CLI never drives an engine pulled long ago. An image with no registry (a local
    // build) is used as it is.
    if image.contains('/') && !image.contains("@sha256:") {
        // Its own short bound: a hung registry must not spend the preflight's deadline when
        // the image at hand would do.
        let pull = bounded(crate::utils::engine::command(tool).args(["pull", "-q", &image]));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(60), pull).await;
    }
    let image_present = || async {
        crate::utils::engine::command(tool)
            .args(["image", "inspect", &image])
            .output()
            .await
            .is_ok_and(|o| o.status.success())
    };
    // `args` asks docker for its data root synchronously: off the async threads, so the
    // deadline still fires if that call stalls.
    let h = Helper::new(tool, root, s);
    let mut a = match tokio::task::spawn_blocking(move || h.args()).await {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => return (Err(format!("{e:#}")), true),
        Err(e) => return (Err(format!("stacks preflight: {e}")), true),
    };
    a.push("preflight".into());
    let (r, remember) = match bounded(
        crate::utils::engine::command(&a[0])
            .args(&a[1..])
            .stdin(Stdio::null()),
    )
    .await
    {
        Ok(o) if o.status.success() => (Ok(()), true),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            // This host's answer: the helper refused (exit 3: its kernel, or a view that will
            // not mount; any other helper error exits 1 and may pass, a full root included),
            // or docker refused to run it,
            // with the image at hand, for a reason of its setup (privileged containers or the
            // bind mounts not allowed). Anything else, a missing image or a container docker
            // could not create just now, may pass and is not remembered.
            let answer =
                o.status.code() == Some(3) || (host_rejection(&err) && image_present().await);
            (Err(err), answer)
        }
        Err(e) => (Err(format!("run the stacks helper: {e}")), false),
    };
    // Only what a known docker host answered: without `info`, nothing is known about it.
    if remember && !info.is_empty() {
        if let Some(p) = path {
            cache.retain(|_, c| now.saturating_sub(c["at"].as_u64().unwrap_or(0)) < 86_400);
            cache.insert(
                key,
                json!({"ok": r.is_ok(), "error": r.as_ref().err(), "at": now}),
            );
            let tmp = p.with_extension(format!("json.{}", std::process::id()));
            let _ = p
                .parent()
                .map(std::fs::create_dir_all)
                .unwrap_or(Ok(()))
                .and_then(|_| {
                    std::fs::write(
                        &tmp,
                        serde_json::to_string_pretty(&cache).unwrap_or_default(),
                    )
                })
                .and_then(|_| std::fs::rename(&tmp, &p));
        }
    }
    (r, true)
}

/// One helper invocation context: the container tool, the stacks root and the helper image.
pub struct Helper {
    tool: String,
    root: String,
    image: String,
}

impl Helper {
    pub fn new(tool: &str, root: &str, s: &Settings) -> Helper {
        Helper {
            tool: tool.to_string(),
            root: root.to_string(),
            image: s.helper_image().to_string(),
        }
    }

    /// The helper for configured stacks, or `None` when none is configured.
    pub fn configured(tool: &str) -> Result<Option<Helper>> {
        let s = settings()?;
        Ok(s.root.as_deref().map(|r| Helper::new(tool, r, &s)))
    }

    fn args(&self) -> Result<Vec<String>> {
        let mut a = vec![
            self.tool.clone(),
            "run".into(),
            "--rm".into(),
            "--privileged".into(),
            "--network=none".into(),
            // The host's /dev: on kernels without file-backed EROFS layers mount through loop
            // devices, and nodes the kernel creates after the container started are not in a
            // container's own /dev.
            "-v".into(),
            "/dev:/dev".into(),
            "-v".into(),
            format!("{}:{}:rshared", self.root, self.root),
        ];
        // Testing the loop path on a kernel that would not need it.
        if std::env::var("AVOCADO_STACKS_FORCE_LOOP").is_ok_and(|v| v == "1") {
            a.extend(["-e".into(), "AVOCADO_STACKS_FORCE_LOOP=1".into()]);
        }
        // Views are mounted inside the project's docker volume, so the helper needs the volumes
        // directory with shared propagation for its mounts to reach the daemon's namespace.
        let v = volumes_dir(&self.tool)?;
        a.extend(["-v".into(), format!("{v}:{v}:rshared")]);
        a.extend([self.image.clone(), "--root".into(), self.root.clone()]);
        Ok(a)
    }

    pub async fn output(&self, args: &[&str]) -> Result<std::process::Output> {
        let mut a = self.args()?;
        a.extend(args.iter().map(|s| s.to_string()));
        crate::utils::engine::command(&a[0])
            .args(&a[1..])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .context("run the stacks helper")
    }

    pub async fn json(&self, args: &[&str]) -> Result<Value> {
        let o = self.output(args).await?;
        if !o.status.success() {
            bail!(
                "stacks {}: {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(serde_json::from_slice(&o.stdout).unwrap_or(Value::Null))
    }

    /// Take the build lock `name`; waits while another builder holds it. The holder keeps it
    /// until its stdin closes, so the lock dies with this process.
    pub async fn lock(&self, name: &str) -> Result<BuildLock> {
        let mut a = self.args()?;
        let stdin_only = crate::utils::interactivity::ContainerStdio::StdinOnly.flags();
        for (i, f) in stdin_only.iter().enumerate() {
            a.insert(2 + i, f.to_string());
        }
        a.extend(["hold".into(), name.into()]);
        let mut child = crate::utils::engine::command(&a[0])
            .args(&a[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("start the build-lock holder")?;
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        match lines.next_line().await? {
            Some(l) if l.starts_with("held") => {
                let waited: f64 = l
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                if waited > 1.0 {
                    crate::utils::output::print_info_stderr(&format!(
                        "Stacks: waited {waited:.1}s for {name}."
                    ));
                }
                Ok(BuildLock { _child: child })
            }
            _ => bail!("stacks: could not take the lock {name}"),
        }
    }
}

/// Cached per container tool, not once per process: production has one tool, but tests run
/// stand-ins for it side by side, and the first one asked must not answer for the rest.
fn volumes_dir(tool: &str) -> Result<String> {
    static DIRS: Mutex<Vec<(String, std::result::Result<String, String>)>> = Mutex::new(Vec::new());
    let mut dirs = DIRS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, r)) = dirs.iter().find(|(t, _)| t == tool) {
        return r.clone().map_err(|e| anyhow::anyhow!(e));
    }
    let r = (|| {
        let o = crate::utils::engine::std_command(tool)
            .args(["info", "-f", "{{.DockerRootDir}}"])
            .output()
            .map_err(|e| format!("{tool} info: {e}"))?;
        let dir = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !o.status.success() || dir.is_empty() {
            return Err(format!(
                "{tool} did not report its data root (stacks need docker): {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Ok(format!("{dir}/volumes"))
    })();
    dirs.push((tool.to_string(), r.clone()));
    r.map_err(|e| anyhow::anyhow!(e))
}

/// Volumes whose views this process has already remounted.
static REMOUNTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A clean is about to delete layer content from this project's view (`sdk clean`, `rootfs
/// clean`, `initramfs clean`): mark the view dirty first, so the next install does not read it
/// as still on its layer and skip work whose files are gone.
pub async fn taint_before_clean(tool: &str, project_dir: &Path, target: &str) -> Result<()> {
    let Some(state) = crate::utils::volume::VolumeState::load_from_dir(project_dir)? else {
        return Ok(());
    };
    if !state.stacks {
        return Ok(());
    }
    let Some(root) = active_root(tool).await else {
        // The view is not mounted, so the clean would delete nothing from it and report
        // success; once stacks run again it comes back with its stamps and the next install
        // skips everything. Refuse, as a plain install does in the same state.
        bail!(
            "this project's SDK lives in stacks, which cannot run on this host right now (or \
             are turned off), so its SDK cannot be cleaned. Fix that and retry (`avocado stack \
             config` checks again), or run `avocado clean` to start the project over."
        );
    };
    let view = view_name(&state.volume_name, target)?;
    Helper::new(tool, &root, &settings()?)
        .json(&["taint", &view, "--forget"])
        .await
        .with_context(|| format!("mark stack view {view} dirty before the clean"))?;
    Ok(())
}

/// Called whenever a project's volume is resolved: remount any of its views that are recorded
/// but not mounted (a reboot drops mounts). Without this, a command would silently see the
/// volume's own (empty) directory where the view belongs.
///
/// `on_stacks`: the project's `.avocado-state` says its SDK lives in a stack view. When stacks
/// cannot run now, say so loudly: commands would see an empty SDK, and `sdk install` refuses to
/// put a plain install where the view belongs (`refuse_plain_install`).
pub async fn remount_volume_views(tool: &str, volume: &str, on_stacks: bool) -> Result<()> {
    let Some(root) = active_root(tool).await else {
        if on_stacks && configured_root(tool).is_some() {
            print_warning_above(
                "This project's SDK lives in stacks, which cannot run on this host right now \
                 (see above), so its SDK is not mounted. Fix that (`avocado stack config` checks \
                 again), or run `avocado clean` to start the project over on plain volumes.",
            );
        }
        return Ok(());
    };
    if REMOUNTED.lock().unwrap().iter().any(|v| v == volume) {
        return Ok(());
    }
    let h = Helper::new(tool, &root, &settings()?);
    let r = h
        .json(&["remount", &format!("{volume}-")])
        .await
        .with_context(|| format!("remount the stack views of {volume}"))?;
    if r["needs_adopt"].as_array().is_some_and(|a| !a.is_empty()) {
        print_warning_above(
            "This project's stack view is not mounted: its volume holds a plain install made \
             while stacks could not run. The next `avocado sdk install` takes it over.",
        );
    }
    REMOUNTED.lock().unwrap().push(volume.to_string());
    Ok(())
}

/// Before a command reads a project's volume directly (`save`, `profiles`), not through
/// `get_or_create_volume`: put its stack views back (a reboot or an avocado-vm restart drops
/// the mounts), or fail when they cannot be, since the volume's own directory would read as an
/// empty SDK. A remount that found nothing to mount is not enough (the stacks root moved since,
/// say): the helper must report `target`'s view mounted.
pub async fn mount_views_for_read(
    tool: &str,
    state: &crate::utils::volume::VolumeState,
    target: &str,
) -> Result<()> {
    if !state.stacks {
        return Ok(());
    }
    if active_root(tool).await.is_none() {
        bail!(
            "this project's SDK lives in stacks, which cannot run on this host right now (or are \
             turned off), so its SDK is not mounted and would read as empty. Fix that and retry \
             (`avocado stack config` checks again)."
        );
    }
    remount_volume_views(tool, &state.volume_name, true).await?;
    let root = active_root(tool).await.unwrap_or_default();
    let view = view_name(&state.volume_name, target)?;
    let c = Helper::new(tool, &root, &settings().unwrap_or_default())
        .json(&["check", &view, "empty"])
        .await
        .with_context(|| format!("check that stack view {view} is mounted"))?;
    if c["mounted"].as_bool() != Some(true) {
        bail!(
            "this project's SDK lives in stack view {view}, which the stacks at {root} {}, so \
             its SDK would read as empty. Point stacks back at the root that holds it, or run \
             `avocado clean` and install again.",
            if c["current"].is_null() {
                "do not hold"
            } else {
                "could not mount"
            }
        );
    }
    Ok(())
}

/// Before a plain install into a project whose SDK lives in a stack view: refuse when stacks
/// are on but cannot run (the install would land where the view belongs and be taken over, or
/// hide nothing useful, once stacks work again). Turned off on purpose (`enabled: false`,
/// `AVOCADO_STACKS=off`), the plain install is the user's choice.
pub fn refuse_plain_install(on_stacks: bool) -> Result<()> {
    // An unreadable config counts as on: the project is on stacks until told otherwise.
    if on_stacks && settings().map_or(true, |s| s.root.is_some()) {
        bail!(
            "this project's SDK lives in stacks, which cannot run on this host right now (see \
             above). Fix that and retry (`avocado stack config` checks again), run `avocado \
             clean` to start the project over on plain volumes, or set AVOCADO_STACKS=off to \
             install plain anyway."
        );
    }
    Ok(())
}

/// Before a project volume is removed: drop its stack views (their uppers and leases), so
/// `volume rm` never walks into a mounted view: docker deletes a local volume recursively,
/// through a mounted overlay, and only then fails on the busy mount point.
///
/// Stacks that can run here drop them. Where they cannot (the preflight failed, or they are
/// turned off), a project whose `.avocado-state` says it is on stacks still gets the helper's
/// `drop`, which mounts no layer; failing that, the removal is refused unless this process can
/// see that nothing is mounted (a local daemon on Linux: avocado-vm's mounts are not visible
/// from macOS or Windows). With stacks never used, only mounts this host sees refuse it, so
/// `clean` keeps working on hosts that cannot run stacks.
pub async fn drop_volume_views(tool: &str, volume: &str) -> Result<Vec<String>> {
    if !volume.starts_with("avo-") {
        return Ok(Vec::new());
    }
    let dropped = |r: Value| -> Vec<String> {
        REMOUNTED.lock().unwrap().retain(|v| v != volume);
        r["dropped"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let drop_args = ["drop", "--prefix", &format!("{volume}-")];
    let mut views = Vec::new();
    let mut helper_error = None;
    let mut on_stacks = None;
    if let Some(root) = active_root(tool).await {
        let h = Helper::new(tool, &root, &settings()?);
        let r = h
            .json(&drop_args)
            .await
            .with_context(|| format!("drop the stack views of {volume}"))?;
        views = dropped(r);
    } else {
        let p = volume_project_on_stacks(tool, volume).await;
        on_stacks = Some(p);
        if p == Some(true) {
            if let Some(root) = configured_root(tool) {
                let h = Helper::new(tool, &root, &settings().unwrap_or_default());
                match h.json(&drop_args).await {
                    Ok(r) => views = dropped(r),
                    Err(e) => helper_error = Some(format!("{e:#}")),
                }
            }
        }
    }
    // Whatever was dropped, nothing may still be mounted inside the volume where docker runs:
    // a view mounted from another stacks root, or one whose project the volume's label no
    // longer finds (the checkout moved), would be deleted through.
    let remaining = if daemon_mounts_visible(tool) {
        Some(mounts_inside_volume(volume))
    } else {
        mounts_on_daemon(tool, volume).await
    };
    match remaining {
        Some(m) if !m.is_empty() => bail!(
            "volume {volume} still has stack views mounted inside it where docker runs ({}){}. \
             Removing it would delete through them. Fix stacks so they can be dropped \
             (`avocado stack config` checks again; turn them back on, at the root that mounted \
             them) and retry, or restart avocado-vm (or the docker host), which unmounts them.",
            m.join(", "),
            helper_error
                .map(|e| format!("; stacks could not drop them: {e}"))
                .unwrap_or_default()
        ),
        Some(_) => Ok(views),
        None => {
            let on_stacks = match on_stacks {
                Some(p) => p,
                None => volume_project_on_stacks(tool, volume).await,
            };
            if on_stacks == Some(true) {
                bail!(
                    "volume {volume} holds this project's stack view, which may still be mounted \
                     where docker runs, and stacks cannot drop it now{}. Removing the volume \
                     would delete through the view. Fix stacks (`avocado stack config` checks \
                     again; turn them back on if they are off) and retry. If nothing can have \
                     mounted the view since (avocado-vm or the docker host restarted), remove \
                     the volume by hand with `{tool} volume rm {volume}` and delete the \
                     project's .avocado-state.",
                    helper_error.map(|e| format!(" ({e})")).unwrap_or_default()
                );
            }
            Ok(views)
        }
    }
}

/// Mount points inside `volume` as the docker host sees them, read from a container that
/// mounts it (volume mounts carry the mounts below them). `None` when no stacks helper image
/// is on the daemon to read with: then no stacks helper can have mounted views there either,
/// unless its image was removed since.
async fn mounts_on_daemon(tool: &str, volume: &str) -> Option<Vec<String>> {
    let image = probe_image(tool).await?;
    let name = format!("avocado-mountcheck-{}", uuid::Uuid::new_v4());
    let o = crate::utils::engine::command(tool)
        .args([
            "run",
            "--name",
            &name,
            "--rm",
            "--pull=never",
            "--network=none",
            "-v",
            &format!("{volume}:/avocado-volume:ro"),
            "--entrypoint",
            "cat",
            &image,
            "/proc/self/mountinfo",
        ])
        .stdin(Stdio::null())
        .output()
        .await;
    // Auto-remove also covers an interrupted CLI. Request synchronous removal on the
    // normal path so the next volume operation need not wait for daemon cleanup.
    let _ = crate::utils::engine::command(tool)
        .args(["rm", "-f", &name])
        .output()
        .await;
    let o = o.ok().filter(|o| o.status.success())?;
    Some(
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| l.split(' ').nth(4))
            .filter(|m| m.starts_with("/avocado-volume/"))
            .map(String::from)
            .collect(),
    )
}

/// A stacks helper image already on the daemon: the configured one, else any tag of the
/// published one (an older CLI's). Never pulled: this only reads what is there.
async fn probe_image(tool: &str) -> Option<String> {
    let configured = settings().unwrap_or_default().helper_image();
    let present = crate::utils::engine::command(tool)
        .args(["image", "inspect", &configured])
        .output()
        .await
        .is_ok_and(|o| o.status.success());
    if present {
        return Some(configured);
    }
    let o = crate::utils::engine::command(tool)
        .args([
            "image",
            "ls",
            "--format",
            "{{.Repository}}:{{.Tag}}",
            "ghcr.io/avocado-linux/avocado-stacks",
        ])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.ends_with(":<none>"))
        .map(String::from)
}

/// The helper for the configured stacks, whether or not they can run here (`avocado stack`
/// works on them either way), or `None` when none are configured.
pub fn configured_helper(tool: &str) -> Result<Option<Helper>> {
    #[cfg(test)]
    if let Some(h) = test_host(tool) {
        return Ok(h
            .configured
            .map(|r| Helper::new(tool, &r, &Settings::default())));
    }
    Helper::configured(tool)
}

/// The configured stacks root, whether or not stacks can run here.
fn configured_root(tool: &str) -> Option<String> {
    #[cfg(test)]
    if let Some(h) = test_host(tool) {
        return h.configured;
    }
    let _ = tool;
    settings().ok()?.root
}

/// Whether this process sees the mounts made where docker runs: a local daemon on Linux.
/// avocado-vm (macOS, Windows, or routed on Linux) and a remote `DOCKER_HOST` mount elsewhere.
fn daemon_mounts_visible(tool: &str) -> bool {
    #[cfg(test)]
    if let Some(h) = test_host(tool) {
        return h.mounts_visible;
    }
    let _ = tool;
    mounts_visible_for(
        cfg!(target_os = "linux"),
        crate::utils::container::is_vm_routing_active(),
        crate::utils::engine::daemon_host().as_deref(),
    )
}

/// Only the default rootful daemon on this Linux host mounts in a namespace this process
/// sees. Any other endpoint, a unix socket included, may be a VM's (Docker Desktop's
/// `desktop-linux` context) or another namespace's (rootless): then the check reads the
/// daemon's own view instead.
fn mounts_visible_for(linux: bool, vm_routing: bool, host: Option<&str>) -> bool {
    linux
        && !vm_routing
        && host
            .is_none_or(|h| matches!(h, "unix:///var/run/docker.sock" | "unix:///run/docker.sock"))
}

/// Whether the project `volume` was made for (its `avocado.source_path` label) is on stacks,
/// per its `.avocado-state`; `None` when that cannot be told (no label, the project is gone,
/// or it now uses another volume).
async fn volume_project_on_stacks(tool: &str, volume: &str) -> Option<bool> {
    let o = crate::utils::engine::command(tool)
        .args(["volume", "inspect", volume])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    let info: Value = serde_json::from_slice(&o.stdout).ok()?;
    let project = info[0]["Labels"]["avocado.source_path"].as_str()?;
    let state = crate::utils::volume::VolumeState::load_from_dir(Path::new(project))
        .ok()
        .flatten()?;
    (state.volume_name == volume).then_some(state.stacks)
}

/// Mount points inside `volume`'s data directory, as this host sees them (empty when docker
/// runs elsewhere, e.g. in avocado-vm).
fn mounts_inside_volume(volume: &str) -> Vec<String> {
    let needle = format!("/volumes/{volume}/_data/");
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .filter(|m| m.contains(&needle))
        .map(String::from)
        .collect()
}

pub fn view_name(volume: &str, target: &str) -> Result<String> {
    // It becomes a directory under views/, part of an overlay `-o` string in the root
    // helper, and the directory the view mounts at inside the volume; a project's
    // default_target is untrusted input. A leading letter or digit: `.` would mount the view
    // over the volume root (and an adopt would empty it, other targets' SDKs included).
    if !target.starts_with(|c: char| c.is_ascii_alphanumeric())
        || target.contains("..")
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!(
            "target '{target}' cannot name a stack view: start with a letter or digit, then \
             use only letters, digits, '.', '_' and '-'"
        );
    }
    Ok(format!("{volume}-{target}"))
}

pub fn key_of(inputs: &Value) -> String {
    // serde_json maps are sorted, so this is canonical.
    crate::utils::signing_keys::hex::encode(&Sha256::digest(inputs.to_string().as_bytes()))
}

/// The distro feed is pinned to a snapshot and the releasever in force is exactly that
/// snapshot (not a user override naming a moving channel).
pub fn snapshot_pin_holds(
    snapshot: Option<&crate::utils::lockfile::RepoSnapshot>,
    releasever: Option<&str>,
) -> bool {
    let Some(s) = snapshot else { return false };
    releasever
        == Some(
            crate::utils::snapshot::effective_releasever(
                &s.release,
                &s.feed_channel(),
                &s.snapshot,
            )
            .as_str(),
        )
}

/// Why this project's layers may not be shared with other projects, or `None` when they may
/// be. Sharing needs every package source to be immutable: the snapshot pin holds for the
/// distro feed, and no enabled custom feed lacks a recorded content identity (`first_unpinned`,
/// from [`crate::utils::feeds::first_unpinned_feed`]); a URL can change under the same name.
pub fn private_layers_notice(
    snapshot: Option<&crate::utils::lockfile::RepoSnapshot>,
    releasever: Option<&str>,
    first_unpinned: Option<&str>,
) -> Option<String> {
    let unpinned = |name: &str| {
        format!("the feed '{name}' has no recorded content identity (only a path: feed has one)")
    };
    let why = match (snapshot_pin_holds(snapshot, releasever), first_unpinned) {
        (true, None) => return None,
        (true, Some(name)) => unpinned(name),
        (false, None) => "the distro feed is not pinned to a snapshot".to_string(),
        (false, Some(name)) => format!(
            "the distro feed is not pinned to a snapshot and {}",
            unpinned(name)
        ),
    };
    Some(format!(
        "Stacks: {why}, so this project's layers are not shared."
    ))
}

/// Whether the view already holds `key`'s tree: it is on that layer, or on one built on top
/// of it (a re-run whose earlier steps are unchanged must not switch the view down and back).
pub fn already_in_view(check: &Value, key: &str) -> bool {
    // A dirty view (a step ran without committing) is on no layer until it switches.
    if check["dirty"].as_bool() == Some(true) {
        return false;
    }
    let canon = check["canonical"].as_str().unwrap_or(key);
    let current = check["current"].as_str();
    current == Some(canon)
        || current == Some(key)
        || check["ancestors"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(canon)))
}

/// Whether the view's upper holds `key`'s tree from a step that ran here without committing
/// (`commit: false`): the helper records those keys on the dirty view.
pub fn built_in_view(check: &Value, key: &str) -> bool {
    check["dirty"].as_bool() == Some(true)
        && check["built"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(key)))
}

/// A lock section narrowed to the packages whose names start with `prefix`: per host arch
/// (`sdk: {x86_64: {pkg: ver}}`) or flat. A layer that installs only some of a shared
/// section's packages keys (and records) only their pins.
pub fn narrow_section(section: &Value, prefix: &str) -> Value {
    let keep = |m: &serde_json::Map<String, Value>| -> Value {
        Value::Object(
            m.iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    };
    match section.as_object() {
        Some(m) if m.values().all(Value::is_object) => Value::Object(
            m.iter()
                .map(|(arch, pkgs)| (arch.clone(), keep(pkgs.as_object().unwrap())))
                .collect(),
        ),
        Some(m) => keep(m),
        None => section.clone(),
    }
}

/// The keys the next run will compute for this run's steps, once the lock pins what this run
/// resolved: `(next, key)` for each step whose key changes. Each step keys on its own sections
/// of the lock only, so exactly those are refreshed; a step's parent is the previous step's
/// next key; a fresh-build nonce is not carried over.
pub fn next_keys(steps: &[(String, Value, String)], lock: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut prev: Option<(String, String)> = None; // (key, next key) of the previous step
    for (parent, inputs, key) in steps {
        let mut v = inputs.clone();
        if let Some(o) = v.as_object_mut() {
            o.remove("fresh");
        }
        if let Some(sections) = v["lock"].as_object().cloned() {
            for k in sections.keys() {
                v["lock"][k] = match v["lock_narrow"][k].as_str() {
                    Some(prefix) => narrow_section(&lock[k], prefix),
                    None => lock[k].clone(),
                };
            }
        }
        if let (Some(names), Some(arch)) = (
            v["pins_of"].as_array().cloned(),
            v["host_arch"].as_str().map(String::from),
        ) {
            v["pins"] = names
                .iter()
                .map(|n| lock["sdk"][&arch][n.as_str().unwrap_or("")].clone())
                .collect();
        }
        let parent = match &prev {
            Some((old, new)) if old == parent => new.clone(),
            _ => parent.clone(),
        };
        let next = key_of(&json!({"parent": parent, "inputs": v}));
        if next != *key {
            out.push((next.clone(), key.clone()));
        }
        prev = Some((key.clone(), next));
    }
    out
}

/// Whether anything a step installs is unpinned: a lock section it writes (`writes`) is
/// empty, or one of its own package pins (`pins`) is missing. Then the same inputs do not
/// name the same packages (an `unlock`, or `update` on a moving channel).
pub fn pins_missing(inputs: &Value) -> bool {
    let empty = |v: &Value| {
        v.is_null()
            || v.as_object().is_some_and(|m| m.is_empty())
            || v.as_array().is_some_and(|a| a.is_empty())
    };
    let section_missing = inputs["writes"].as_array().is_some_and(|w| {
        w.iter()
            .any(|s| s.as_str().is_some_and(|s| empty(&inputs["lock"][s])))
    });
    let pin_missing = inputs["pins"]
        .as_array()
        .is_some_and(|a| a.iter().any(|p| p.is_null()));
    section_missing || pin_missing
}

/// Fill in what `lock` (a target's lock section) lacks from `from` (the section a layer was
/// built with), recursively, never overwriting: on a layer hit, the project gets the pins of
/// what it now has, and anything it had already pinned (which the key matched) stays.
pub fn fill_missing(lock: &mut Value, from: &Value) {
    // A missing target serializes as null. Merge its sections just like an empty target.
    if lock.is_null() && from.is_object() {
        *lock = serde_json::json!({});
    }
    match (lock, from) {
        (Value::Object(l), Value::Object(f)) => {
            for (k, fv) in f {
                // A section the layer was built without says nothing: never write a null
                // into the lock (its sections are typed maps).
                if fv.is_null() {
                    continue;
                }
                match l.get_mut(k) {
                    Some(lv) if !lv.is_null() => fill_missing(lv, fv),
                    _ => {
                        l.insert(k.clone(), fv.clone());
                    }
                }
            }
        }
        (l, f) if l.is_null() => *l = f.clone(),
        _ => {}
    }
}

/// Why a view no longer belongs to a project, or `None` when it still does. `meta` is what the
/// CLI recorded on the view; `volume_exists` and `state_volume` (the project's
/// `.avocado-state` volume, when the project dir still has one) are looked up by the caller.
pub fn orphan_reason(
    name: &str,
    meta: &Value,
    volume_exists: bool,
    project_exists: bool,
    state_volume: Option<&str>,
) -> Option<String> {
    let volume = meta["volume"]
        .as_str()
        .map(String::from)
        .or_else(|| (name.starts_with("avo-") && name.len() > 40).then(|| name[..40].to_string()));
    let Some(volume) = volume else {
        return Some("not a project view".to_string());
    };
    if !volume_exists {
        return Some(format!("volume {volume} is gone"));
    }
    // Only an absolute project path says anything about which project this is.
    if meta["project"]
        .as_str()
        .is_some_and(|p| Path::new(p).is_absolute())
    {
        if !project_exists {
            return Some(format!(
                "project {} is gone",
                meta["project"].as_str().unwrap_or("")
            ));
        }
        if state_volume.is_some_and(|s| s != volume) {
            return Some(format!(
                "project {} now uses another volume",
                meta["project"].as_str().unwrap_or("")
            ));
        }
    }
    None
}

/// The SDK container image's id: part of every key (same tag, different image = different
/// key). The id is the image config's digest, so it is the same on every host that has the
/// same image.
pub async fn image_id(tool: &str, image: &str) -> Result<String> {
    let inspect = || async {
        crate::utils::engine::command(tool)
            .args(["image", "inspect", "--format", "{{.Id}}", image])
            .output()
            .await
    };
    let mut o = inspect().await?;
    if !o.status.success() {
        let p = crate::utils::engine::command(tool)
            .args(["pull", "-q", image])
            .output()
            .await?;
        if !p.status.success() {
            bail!(
                "cannot pull {image}: {}",
                String::from_utf8_lossy(&p.stderr).trim()
            );
        }
        o = inspect().await?;
    }
    let id = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if !o.status.success() || id.is_empty() {
        bail!("cannot read the image id of {image}");
    }
    Ok(id)
}

/// Inputs every key carries: the layout and the CLI build. The CLI build is the full
/// `--version` identity (sha and date), not the crate version: the step scripts live in the
/// CLI, so two builds of the same version can install different trees.
pub fn base_inputs(releasever: Option<&str>) -> Value {
    json!({
        "layout": "stacks/1",
        "cli": env!("AVOCADO_CLI_VERSION"),
        "releasever": releasever,
    })
}

/// How a step's layer came to be in the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The view already held it (or a layer built on it): nothing ran, nothing switched.
    InView,
    /// Another project (or an earlier run) built it: the view switched to it.
    Hit,
    /// This run built and committed it.
    Built,
}

pub struct StepResult {
    pub key: String,
    pub outcome: Outcome,
    /// On a hit, the lock section the layer was built with (fill the project's lock from it).
    pub lock: Value,
}

pub struct Stacks {
    pub view: String,
    helper: Helper,
    volume: String,
    target: String,
    project: PathBuf,
    shareable: bool,
    /// (parent, inputs, key) of each step this session ran or hit, in order.
    steps: Mutex<Vec<(String, Value, String)>>,
    /// `commit: false`: misses build in the view and stay there, uncommitted.
    commit: bool,
    /// A step ran without committing: the view's tree is no longer any layer's, so every later
    /// step builds on it as it is (no hits, no switches).
    uncommitted: std::sync::atomic::AtomicBool,
    /// The view holds trees built here without committing (this run's, or an earlier run's
    /// that this run found in it): what the next run's keys must be recorded against.
    built_here: std::sync::atomic::AtomicBool,
    /// The content-addressed feeds the layer keys hashed, re-checked before a shareable commit.
    content_pins: Vec<crate::utils::feeds::ContentPin>,
    /// Test record of each release of parked sessions, after which helper call it came.
    #[cfg(test)]
    released: Mutex<Vec<usize>>,
}

/// Holds a build lock (a helper container blocked on our stdin); dropping it releases.
pub struct BuildLock {
    _child: Child,
}

impl Stacks {
    pub fn new(
        root: &str,
        tool: &str,
        volume: &str,
        target: &str,
        project: &Path,
        shareable: bool,
    ) -> Result<Self> {
        let s = settings()?;
        Ok(Self {
            view: view_name(volume, target)?,
            helper: Helper::new(tool, root, &s),
            commit: s.commits(),
            uncommitted: false.into(),
            built_here: false.into(),
            content_pins: Vec::new(),
            #[cfg(test)]
            released: Mutex::new(Vec::new()),
            volume: volume.to_string(),
            target: target.to_string(),
            project: project.to_path_buf(),
            shareable,
            steps: Mutex::new(Vec::new()),
        })
    }

    /// The content-addressed feeds the layer keys were computed from (see `content_pins`).
    pub fn guard_content(&mut self, pins: Vec<crate::utils::feeds::ContentPin>) {
        self.content_pins = pins;
    }

    /// Mount (creating if new) this project's view at `<volume>/_data/<target>`.
    pub async fn ensure_view(&self) -> Result<()> {
        let o = crate::utils::engine::command(&self.helper.tool)
            .args(["volume", "inspect", "-f", "{{.Mountpoint}}", &self.volume])
            .output()
            .await?;
        if !o.status.success() {
            bail!("stacks: no volume {}", self.volume);
        }
        let at = format!(
            "{}/{}",
            String::from_utf8_lossy(&o.stdout).trim(),
            self.target
        );
        let meta = json!({
            "project": self.project, "target": self.target, "volume": self.volume,
        })
        .to_string();
        let mut a = vec![
            "mount",
            self.view.as_str(),
            "--at",
            at.as_str(),
            "--meta",
            meta.as_str(),
        ];
        for p in PRIVATE {
            a.extend(["--private", p]);
        }
        match self.helper.json(&a).await {
            Err(e) if format!("{e:#}").contains("NEEDS_ADOPT") => {
                // A plain install is where the view goes (a project from before stacks, or one
                // installed while stacks could not run). Taking it over deletes its SDK tree,
                // so nothing may be using it.
                self.assert_idle().await?;
                a.push("--adopt");
                self.helper.json(&a).await?;
                crate::utils::output::print_info_stderr(
                    "Stacks: took over this project's plain install (its outputs kept, its SDK \
                     tree replaced by layers).",
                );
                Ok(())
            }
            r => r.map(|_| ()),
        }
    }

    /// Serialize installs into this view (two `sdk install`s in one project).
    pub async fn lock_install(&self) -> Result<BuildLock> {
        self.helper.lock(&format!("install.{}", self.view)).await
    }

    /// Remove this process's parked session containers after the view moved to another
    /// layer: they hold their own copy of the old overlay.
    fn release_parked(&self) {
        crate::utils::container::SessionContainers::release_sessions(&self.helper.tool);
        #[cfg(test)]
        {
            let n = std::fs::read_to_string(Path::new(&self.helper.root).join("calls"))
                .map(|c| c.lines().count())
                .unwrap_or(0);
            self.released.lock().unwrap().push(n);
        }
    }

    /// Refuse to switch the view while another container has the project's volume: a running
    /// `build` or `sdk run` would see its tree replaced under it.
    async fn assert_idle(&self) -> Result<()> {
        // This process's own parked session containers would keep the old tree: drop them
        // (they restart on demand). Anyone else's means another command is working here.
        crate::utils::container::SessionContainers::release_sessions(&self.helper.tool);
        let o = crate::utils::engine::command(&self.helper.tool)
            .args([
                "ps",
                "--filter",
                &format!("volume={}", self.volume),
                "--format",
                "{{.ID}} {{.Names}}",
            ])
            .output()
            .await?;
        // "Could not tell" is not "nobody": what follows deletes or replaces the tree a
        // running build would be using.
        if !o.status.success() {
            bail!(
                "stacks: could not list the containers using this project's volume, so it \
                 cannot be switched safely: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        let own = format!("avocado-sess-{}-", std::process::id());
        let ids: Vec<String> = String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| {
                !l.split_whitespace()
                    .nth(1)
                    .is_some_and(|n| n.starts_with(&own))
            })
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect();
        if !ids.is_empty() {
            bail!(
                "stacks: {} container(s) are using this project's volume ({}): another \
                 avocado command is running in this project. Wait for it to finish (or stop \
                 those containers) and retry.",
                ids.len(),
                ids.join(", ")
            );
        }
        Ok(())
    }

    /// Scope a key: unshareable inputs get the view's name (only this project can hit them),
    /// and while anything the step installs is unpinned a fresh nonce, because then the same
    /// inputs do not name the same packages (after `avocado update` or `unlock` cleared pins,
    /// the old layer is stale).
    pub fn scope(&self, inputs: &mut Value) {
        if !self.shareable {
            inputs["unshared"] = self.view.clone().into();
            if pins_missing(inputs) {
                inputs["fresh"] = uuid::Uuid::new_v4().to_string().into();
            }
        }
    }

    /// After the install saved the lock file, alias the keys the next run will compute (with
    /// this run's pins) to this run's layers, so the re-run hits instead of rebuilding.
    ///
    /// `commit: false` has no layers to alias: the view records the next keys as built in it
    /// instead, beside this run's, so the re-run finds its steps done.
    pub async fn alias_for_lock(&self, lock: &Value) -> Result<()> {
        let steps = self.steps.lock().unwrap().clone();
        if !self.commit {
            if !self.built_here.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }
            let next = next_keys(&steps, lock);
            if next.is_empty() {
                return Ok(());
            }
            let pairs: Vec<String> = next.iter().map(|(n, k)| format!("{n}={k}")).collect();
            let mut a = vec!["taint", self.view.as_str()];
            for p in &pairs {
                a.extend(["--alias", p.as_str()]);
            }
            self.helper.json(&a).await?;
            return Ok(());
        }
        for (next, key) in next_keys(&steps, lock) {
            self.helper.json(&["alias", &next, &key]).await?;
        }
        Ok(())
    }

    /// Run one step against the view. The step's layer is a function of `parent` (the layer it
    /// runs on) and `inputs`. Already in the view: nothing happens. A hit switches the view to
    /// it. A miss puts the view on `parent`, runs `step` under the key's build lock, and commits
    /// the result with the lock section `step` returns.
    pub async fn step<F, Fut>(
        &self,
        label: &str,
        parent: &str,
        inputs: &Value,
        step: F,
    ) -> Result<StepResult>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Value>>,
    {
        let t = std::time::Instant::now();
        let key = key_of(&json!({"parent": parent, "inputs": inputs}));
        self.steps
            .lock()
            .unwrap()
            .push((parent.to_string(), inputs.clone(), key.clone()));
        if self.uncommitted.load(std::sync::atomic::Ordering::Relaxed) {
            return self.build_uncommitted(label, parent, key, step).await;
        }
        let c = self.helper.json(&["check", &self.view, &key]).await?;
        // `commit: false`: a step an earlier run built here (and did not commit) is done, as
        // its stamps would say on a plain volume.
        let built = !self.commit && built_in_view(&c, &key);
        if built {
            self.built_here
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if built || already_in_view(&c, &key) {
            // Not `print_info`, for the same reason as the hit and committed lines below.
            crate::utils::output::print_info_stderr(&format!(
                "Stacks: {label} already in the view {}.",
                &key[..12]
            ));
            // The project's lock may have lost pins the view's tree still has (an `unlock`
            // whose re-run lands on the same layer): give them back.
            let lock = match self.helper.json(&["record", &key]).await {
                Ok(rec) => rec["inputs"]["lock"].clone(),
                Err(_) => Value::Null,
            };
            return Ok(StepResult {
                key,
                outcome: Outcome::InView,
                lock,
            });
        }
        self.assert_idle().await?;
        let _lock = self.helper.lock(&key).await?;
        // `use` re-checks under the stacks GC lock: if GC evicted the layer since `check`, it
        // fails and this is a miss like any other.
        if self.helper.output(&["has", &key]).await?.status.success()
            && self.helper.json(&["use", &self.view, &key]).await.is_ok()
        {
            let rec = self.helper.json(&["record", &key]).await?;
            // Not `print_info`: under `avocado install` the TUI renderer makes that a
            // no-op, and whether a layer was reused is the point of the line.
            crate::utils::output::print_info_stderr(&format!(
                "Stacks: {label} hit {} ({:.1}s).",
                &key[..12],
                t.elapsed().as_secs_f64()
            ));
            return Ok(StepResult {
                key,
                outcome: Outcome::Hit,
                lock: rec["inputs"]["lock"].clone(),
            });
        }
        if !self.commit && built_in_view(&c, parent) {
            // The parent is this view's own uncommitted build, not a layer to switch to: build
            // on the view as it is.
            return self.build_uncommitted(label, parent, key, step).await;
        }
        self.helper.json(&["use", &self.view, parent]).await?;
        if !self.commit {
            return self.build_uncommitted(label, parent, key, step).await;
        }
        // Dirty until the commit clears it: a step that changes the upper and then fails must
        // not leave the view recorded as clean on `parent`.
        self.helper.json(&["taint", &self.view]).await?;
        let lock = step().await?;
        // The key carries each path feed's digest as resolved at the start of the invocation.
        // A feed re-indexed since then put other RPMs in this tree: committed under this key,
        // projects still on the old digest would reuse them.
        if self.shareable {
            if let Some(name) = crate::utils::feeds::first_moved_feed(&self.content_pins) {
                // The view stays dirty: it was tainted before the step and no commit clears it.
                self.uncommitted
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                crate::utils::output::print_info_stderr(&format!(
                    "Stacks: {label} built in the view, not committed: the feed '{name}' \
                     changed after this install computed its layer keys. Run the install \
                     again to share its layers."
                ));
                return Ok(StepResult {
                    key,
                    outcome: Outcome::Built,
                    lock: Value::Null,
                });
            }
        }
        let rec = self
            .helper
            .json(&[
                "commit",
                &self.view,
                &key,
                "--inputs",
                &json!({"label": label, "parent": parent, "inputs": inputs, "lock": lock})
                    .to_string(),
            ])
            .await?;
        // The step's own container runs may have parked session containers, each with its
        // own copy of the pre-commit overlay: a later run in this install reusing one would
        // write where the view no longer looks.
        self.release_parked();
        crate::utils::output::print_info_stderr(&format!(
            "Stacks: {label} committed {} ({} files, {} new objects, {} new; commit {:.1}s, step total {:.1}s).",
            &key[..12],
            rec["files"],
            rec["new_objects"],
            human_bytes(rec["new_bytes"].as_u64().unwrap_or(0)),
            rec["secs"].as_f64().unwrap_or(0.0),
            t.elapsed().as_secs_f64()
        ));
        Ok(StepResult {
            key,
            outcome: Outcome::Built,
            lock: Value::Null,
        })
    }

    /// `commit: false`: run the step in the view as it is and leave the result there, private
    /// to this project.
    async fn build_uncommitted<F, Fut>(
        &self,
        label: &str,
        parent: &str,
        key: String,
        step: F,
    ) -> Result<StepResult>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Value>>,
    {
        self.uncommitted
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // The step overwrites whatever later steps left on top of `parent`'s tree: those no
        // longer name what the upper holds (config A, then B, then A again must not skip).
        self.helper
            .json(&["taint", &self.view, "--rebuild-on", parent])
            .await?;
        step().await?;
        if !self.commit {
            // Recorded only once the step succeeded: a failed one left a partial tree.
            self.helper
                .json(&["taint", &self.view, "--built", &key])
                .await?;
            self.built_here
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        crate::utils::output::print_info_stderr(&format!(
            "Stacks: {label} built in the view, not committed{}.",
            if self.commit { "" } else { " (commit: false)" }
        ));
        Ok(StepResult {
            key,
            outcome: Outcome::Built,
            lock: Value::Null,
        })
    }

    /// Put the view on exactly `key` (not a layer built on it): for a project whose last
    /// part fell away.
    pub async fn settle_on(&self, key: &str) -> Result<()> {
        if self.uncommitted.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let c = self.helper.json(&["check", &self.view, key]).await?;
        if c["current"] == c["canonical"] && c["dirty"].as_bool() != Some(true) {
            return Ok(());
        }
        // `commit: false`: `key` is this view's own build, not a layer to switch to. What the
        // dropped part added stays, as it would on a plain volume.
        if !self.commit && built_in_view(&c, key) {
            return Ok(());
        }
        self.assert_idle().await?;
        self.helper.json(&["use", &self.view, key]).await?;
        crate::utils::output::print_info_stderr(&format!(
            "Stacks: view back on {}.",
            &key[..key.len().min(12)]
        ));
        Ok(())
    }

    /// Apply the configured automatic cleanup (no-op without `gc:` limits).
    pub async fn auto_gc(&self) -> Result<()> {
        let Some(args) = settings()?.gc_args()? else {
            return Ok(());
        };
        let mut a = vec!["gc"];
        a.extend(args.iter().map(String::as_str));
        let r = self.helper.json(&a).await?;
        let freed = r["freed_bytes"].as_u64().unwrap_or(0);
        if freed > 0 {
            crate::utils::output::print_info_stderr(&format!(
                "Stacks: freed {} ({} layers evicted).",
                human_bytes(freed),
                r["evicted_layers"].as_array().map(|a| a.len()).unwrap_or(0)
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::lockfile::RepoSnapshot;

    fn snap() -> RepoSnapshot {
        RepoSnapshot {
            release: "2026".into(),
            channel: "edge".into(),
            snapshot: "20261027-1".into(),
            repo_url: None,
            created: None,
            org: None,
        }
    }

    const NOT_PINNED: &str =
        "Stacks: the distro feed is not pinned to a snapshot, so this project's layers are not shared.";

    #[test]
    fn only_snapshot_pinned_feeds_are_shareable() {
        let s = snap();
        let pinned = crate::utils::snapshot::effective_releasever("2026", "edge", "20261027-1");
        assert_eq!(private_layers_notice(Some(&s), Some(&pinned), None), None);
        // A moving channel exported by hand, or no pin at all.
        for (snapshot, releasever) in [
            (Some(&s), Some("2026/edge")),
            (None, Some(pinned.as_str())),
            (Some(&s), None),
        ] {
            assert_eq!(
                private_layers_notice(snapshot, releasever, None).as_deref(),
                Some(NOT_PINNED)
            );
        }
    }

    /// An org's private feed (`distro.org`) pins snapshots under `orgs/<org>/<channel>`. Its
    /// projects share layers with each other (the releasever every key carries names the
    /// org), never with the public feed's or another org's.
    #[test]
    fn an_org_snapshot_pin_holds_for_its_own_feed_only() {
        let mut s = snap();
        s.org = Some("acme".into());
        let org_rv =
            crate::utils::snapshot::effective_releasever("2026", "orgs/acme/edge", "20261027-1");
        let public_rv = crate::utils::snapshot::effective_releasever("2026", "edge", "20261027-1");
        assert!(snapshot_pin_holds(Some(&s), Some(&org_rv)));
        assert!(!snapshot_pin_holds(Some(&s), Some(&public_rv)));
        let other =
            crate::utils::snapshot::effective_releasever("2026", "orgs/globex/edge", "20261027-1");
        assert!(!snapshot_pin_holds(Some(&s), Some(&other)));
        assert_ne!(
            base_inputs(Some(&org_rv)),
            base_inputs(Some(&public_rv)),
            "the org reaches every key"
        );
    }

    #[test]
    fn notice_names_the_first_unpinned_feed() {
        let s = snap();
        let pinned = crate::utils::snapshot::effective_releasever("2026", "edge", "20261027-1");
        assert_eq!(
            private_layers_notice(Some(&s), Some(&pinned), Some("mirror")).as_deref(),
            Some(
                "Stacks: the feed 'mirror' has no recorded content identity (only a path: feed \
                 has one), so this project's layers are not shared."
            )
        );
        // No snapshot pin either: both reasons, the feed still named.
        assert_eq!(
            private_layers_notice(None, Some(&pinned), Some("mirror")).as_deref(),
            Some(
                "Stacks: the distro feed is not pinned to a snapshot and the feed 'mirror' has \
                 no recorded content identity (only a path: feed has one), so this project's \
                 layers are not shared."
            )
        );
    }

    /// A `Stacks` whose helper is a `/bin/sh` script standing in for docker: it logs each helper
    /// subcommand to `<dir>/calls` and answers `check` with a miss, or with the asked key
    /// in the view when `in_view` is set.
    #[cfg(unix)]
    fn fake_stacks(
        dir: &Path,
        in_view: bool,
        pins: Vec<crate::utils::feeds::ContentPin>,
    ) -> Stacks {
        let check = if in_view {
            r#"echo "{\"current\":\"$3\",\"canonical\":\"$3\",\"ancestors\":[]}""#
        } else {
            r#"echo '{"current":null,"canonical":"x","ancestors":[]}'"#
        };
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = info ]; then echo /fake; exit 0; fi
if [ "$1" = ps ] && [ -e '{ps_fails}' ]; then echo "daemon timed out" >&2; exit 1; fi
if [ "$1" != run ]; then exit 0; fi
while [ "$1" != --root ]; do shift; done
shift 2
echo "$*" >> '{calls}'
case "$1" in
  check) if [ -e '{answer}' ]; then cat '{answer}'; else {check}; fi ;;
  has) exit 1 ;;
  hold) echo "held 0"; cat >/dev/null ;;
  commit) echo '{{"files":1,"new_objects":1,"new_bytes":1,"secs":0.1}}' ;;
  record) echo '{{"inputs":{{"lock":{{"a":"1"}}}}}}' ;;
  *) echo '{{}}' ;;
esac
"#,
            calls = dir.join("calls").display(),
            answer = dir.join("check.json").display(),
            ps_fails = dir.join("ps_fails").display()
        );
        let tool = dir.join("docker");
        std::fs::write(&tool, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Another test thread that forked while the script was open for writing holds it
        // until that child execs; running it meanwhile fails with ETXTBSY.
        const ETXTBSY: i32 = 26;
        for _ in 0..100 {
            match std::process::Command::new(&tool).arg("info").output() {
                Err(e) if e.raw_os_error() == Some(ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                r => {
                    r.unwrap();
                    break;
                }
            }
        }
        Stacks {
            view: "v".into(),
            helper: Helper {
                tool: tool.to_string_lossy().into(),
                root: dir.to_string_lossy().into(),
                image: "img".into(),
            },
            volume: "vol".into(),
            target: "t".into(),
            project: dir.to_path_buf(),
            shareable: true,
            steps: Mutex::new(Vec::new()),
            commit: true,
            uncommitted: false.into(),
            built_here: false.into(),
            content_pins: pins,
            released: Mutex::new(Vec::new()),
        }
    }

    /// The helper calls, whole (subcommand and arguments).
    #[cfg(unix)]
    fn helper_call_lines(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect()
    }

    /// `commit: false` (the PR CI case): a re-run with unchanged inputs must find what the
    /// previous run built in the view, as plain-volume stamps would, rather than reset the
    /// upper and build it all again.
    #[cfg(unix)]
    #[tokio::test]
    async fn commit_false_reruns_keep_what_they_built() {
        let l0 = json!({"step": "L0"});
        let l1 = json!({"step": "L1"});
        let k0 = key_of(&json!({"parent": "empty", "inputs": l0}));
        let k1 = key_of(&json!({"parent": k0, "inputs": l1}));

        // The first run builds both, uncommitted, and records each key once its step is done.
        let dir = tempfile::tempdir().unwrap();
        let mut s = fake_stacks(dir.path(), false, Vec::new());
        s.commit = false;
        s.step("L0", "empty", &l0, || async { Ok(json!({})) })
            .await
            .unwrap();
        s.step("L1", &k0, &l1, || async { Ok(json!({})) })
            .await
            .unwrap();
        let calls = helper_call_lines(dir.path());
        for k in [&k0, &k1] {
            assert!(calls.contains(&format!("taint v --built {k}")), "{calls:?}");
        }

        // The re-run: the view is dirty with both keys built in it. Nothing runs or switches.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("check.json"),
            json!({"current": "base", "canonical": "x", "ancestors": [], "dirty": true,
                   "built": [k0, k1]})
            .to_string(),
        )
        .unwrap();
        let mut s = fake_stacks(dir.path(), false, Vec::new());
        s.commit = false;
        for (label, parent, inputs, key) in [("L0", "empty", &l0, &k0), ("L1", &k0, &l1, &k1)] {
            let r = s
                .step(label, parent, inputs, || async {
                    bail!("a step built in the view must not run again")
                })
                .await
                .unwrap();
            assert_eq!((r.outcome, &r.key), (Outcome::InView, key));
        }
        // A changed L1 builds on L0's uncommitted tree; there is no layer to switch to.
        let l1b = json!({"step": "L1", "changed": true});
        let r = s
            .step("L1", &k0, &l1b, || async { Ok(json!({})) })
            .await
            .unwrap();
        assert_eq!(r.outcome, Outcome::Built);
        let calls = helper_call_lines(dir.path());
        assert!(!calls.iter().any(|c| c.starts_with("use ")), "{calls:?}");
        // It overwrites the old L1's tree: the view forgets every step above L0 first, so a
        // later return to the old L1 inputs builds again rather than skipping over this tree.
        let forget = calls
            .iter()
            .position(|c| *c == format!("taint v --rebuild-on {k0}"));
        let built = calls
            .iter()
            .position(|c| *c == format!("taint v --built {}", r.key));
        assert!(forget.is_some() && forget < built, "{calls:?}");
    }

    /// The first `commit: false` run computes its keys before the lock has pins; the next run
    /// computes them with the pins. The view records those next keys too.
    #[cfg(unix)]
    #[tokio::test]
    async fn commit_false_records_the_keys_the_next_run_computes() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = fake_stacks(dir.path(), false, Vec::new());
        s.commit = false;
        let l0 = json!({"step": "L0", "host_arch": "x86_64", "pins_of": ["boot"], "pins": [null]});
        s.step("L0", "empty", &l0, || async { Ok(json!({})) })
            .await
            .unwrap();
        let lock = json!({"sdk": {"x86_64": {"boot": "1.0-r0"}}});
        let steps = s.steps.lock().unwrap().clone();
        let next = next_keys(&steps, &lock);
        assert_eq!(next.len(), 1);
        s.alias_for_lock(&lock).await.unwrap();
        let calls = helper_call_lines(dir.path());
        assert!(
            calls.contains(&format!("taint v --alias {}={}", next[0].0, next[0].1)),
            "{calls:?}"
        );
        assert!(!calls.iter().any(|c| c.starts_with("alias ")), "{calls:?}");
    }

    #[cfg(unix)]
    fn helper_calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.split_whitespace().next().unwrap_or("").to_string())
            .collect()
    }

    /// A path feed re-indexed after the layer key was derived (here: while the step runs)
    /// would commit the new RPMs under the old digest's key, which projects still on the old
    /// digest would then reuse. The step must stay uncommitted instead.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_feed_that_moved_since_the_key_was_derived_commits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("feed");
        std::fs::create_dir_all(feed.join("repodata")).unwrap();
        std::fs::write(feed.join("repodata/repomd.xml"), "<repomd>one</repomd>").unwrap();
        let pin = crate::utils::feeds::ContentPin {
            name: "local".into(),
            dir: feed.clone(),
            digest: crate::utils::signing_keys::hex::encode(&Sha256::digest(
                b"<repomd>one</repomd>",
            )),
        };
        let s = fake_stacks(dir.path(), false, vec![pin.clone()]);
        let r = s
            .step("L0 sdk bootstrap", "empty", &json!({"a": 1}), || async {
                std::fs::write(feed.join("repodata/repomd.xml"), "<repomd>two</repomd>")?;
                Ok(json!({}))
            })
            .await
            .unwrap();
        assert_eq!(r.outcome, Outcome::Built);
        let calls = helper_calls(dir.path());
        assert_eq!(
            calls.iter().filter(|c| *c == "taint").count(),
            1,
            "{calls:?}"
        );
        assert!(!calls.contains(&"commit".to_string()), "{calls:?}");

        // The control: an unchanged feed commits.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(feed.join("repodata/repomd.xml"), "<repomd>one</repomd>").unwrap();
        let s = fake_stacks(dir.path(), false, vec![pin]);
        s.step("L0 sdk bootstrap", "empty", &json!({"a": 1}), || async {
            Ok(json!({}))
        })
        .await
        .unwrap();
        let calls = helper_calls(dir.path());
        assert_eq!(
            calls.last().map(String::as_str),
            Some("commit"),
            "{calls:?}"
        );
    }

    /// `avocado install` runs `sdk install` under its task renderer, which swallows
    /// `print_info`. A re-run whose layers are all in the view must still say so, like the
    /// hit and committed lines do.
    #[cfg(unix)]
    #[test]
    fn the_in_view_line_shows_under_the_install_renderer() {
        use crate::utils::tui::{self, TaskRenderer};
        let g = tui::TEST_RENDERER_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let s = fake_stacks(dir.path(), true, Vec::new());
        let r = std::sync::Arc::new(TaskRenderer::new_test());
        tui::set_active_renderer(&r);
        let res = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(s.step("L1 target base", "p", &json!({"a": 1}), || async {
                bail!("a step already in the view must not run")
            }));
        tui::clear_active_renderer();
        // Released before asserting: a failure here must not poison the lock for tui's tests.
        drop(g);
        let res = res.unwrap();
        assert_eq!(res.outcome, Outcome::InView);
        let line = format!(
            "\x1b[94m[INFO]\x1b[0m Stacks: L1 target base already in the view {}.",
            &res.key[..12]
        );
        let out = r.get_test_output();
        assert!(out.contains(&line), "{out:?}");
    }

    /// `avocado install` runs under the task renderer and `--json` runs silence `print_*`:
    /// a host that asked for stacks and silently gets plain volumes, or a build that is not
    /// shared, must still be told.
    #[cfg(unix)]
    #[test]
    fn fallback_and_uncommitted_lines_show_under_the_install_renderer() {
        use crate::utils::tui::{self, TaskRenderer};
        let g = tui::TEST_RENDERER_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut s = fake_stacks(dir.path(), false, Vec::new());
        s.commit = false;
        set_test_host(
            &s.helper.tool,
            TestHost {
                active: None,
                configured: Some("/stacks".into()),
                mounts_visible: true,
            },
        );
        let r = std::sync::Arc::new(TaskRenderer::new_test());
        tui::set_active_renderer(&r);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let built = rt.block_on(s.step("L1 target base", "p", &json!({"a": 1}), || async {
            Ok(json!({}))
        }));
        let remount = rt.block_on(remount_volume_views(&s.helper.tool, "avo-x", true));
        tui::clear_active_renderer();
        drop(g);
        built.unwrap();
        remount.unwrap();
        let out = r.get_test_output().join("\n");
        assert!(
            out.contains(
                "Stacks: L1 target base built in the view, not committed (commit: false)."
            ),
            "{out:?}"
        );
        assert!(
            out.contains("This project's SDK lives in stacks, which cannot run on this host"),
            "{out:?}"
        );
    }

    /// `save` reads the volume without resolving it the usual way, and a reboot or avocado-vm
    /// restart drops the view mounts: the views go back first.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_direct_read_remounts_the_views_first() {
        let dir = tempfile::tempdir().unwrap();
        let s = fake_stacks(dir.path(), false, Vec::new());
        set_test_host(
            &s.helper.tool,
            TestHost {
                active: Some("/stacks".into()),
                ..Default::default()
            },
        );
        let mut state =
            crate::utils::volume::VolumeState::new(dir.path().to_path_buf(), s.helper.tool.clone());
        state.stacks = true;
        std::fs::write(
            dir.path().join("check.json"),
            r#"{"current":"l1","canonical":"x","ancestors":[],"mounted":true}"#,
        )
        .unwrap();
        mount_views_for_read(&s.helper.tool, &state, "qemux86-64")
            .await
            .unwrap();
        let calls = helper_call_lines(dir.path());
        let remount = calls
            .iter()
            .position(|c| *c == format!("remount {}-", state.volume_name));
        let check = calls
            .iter()
            .position(|c| *c == format!("check {}-qemux86-64 empty", state.volume_name));
        assert!(remount.is_some() && remount < check, "{calls:?}");
    }

    /// After a restart with stacks at another root, the remount succeeds with nothing to
    /// mount. `save` must not take that as the view being there and archive an empty SDK.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_direct_read_needs_the_targets_view_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let s = fake_stacks(dir.path(), false, Vec::new());
        set_test_host(
            &s.helper.tool,
            TestHost {
                active: Some("/other-stacks".into()),
                ..Default::default()
            },
        );
        let mut state =
            crate::utils::volume::VolumeState::new(dir.path().to_path_buf(), s.helper.tool.clone());
        state.stacks = true;
        // The other root holds no record of the view.
        std::fs::write(
            dir.path().join("check.json"),
            r#"{"current":null,"canonical":"x","ancestors":[],"mounted":false}"#,
        )
        .unwrap();
        let err = mount_views_for_read(&s.helper.tool, &state, "qemux86-64")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("do not hold"), "{err:#}");
    }

    /// A step's own container runs can park session containers, each holding the overlay as
    /// it was before the commit. They must go once the view moves to the new layer, or a
    /// later run in the same install writes where the view no longer looks.
    #[cfg(unix)]
    #[tokio::test]
    async fn parked_sessions_are_released_after_a_commit() {
        let dir = tempfile::tempdir().unwrap();
        let s = fake_stacks(dir.path(), false, Vec::new());
        s.step("L0 sdk bootstrap", "empty", &json!({"a": 1}), || async {
            Ok(json!({}))
        })
        .await
        .unwrap();
        let calls = helper_calls(dir.path());
        let commit = calls.iter().position(|c| c == "commit").unwrap() + 1;
        let released = s.released.lock().unwrap().clone();
        assert!(
            released.iter().any(|&n| n >= commit),
            "no release after the commit (line {commit}): {released:?} {calls:?}"
        );
    }

    /// Switching the view's layer resets its upper under any container using the volume. A
    /// `ps` that failed (a slow daemon) is not "no containers": the switch must not go ahead.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_container_listing_stops_the_switch() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ps_fails"), "").unwrap();
        let s = fake_stacks(dir.path(), false, Vec::new());
        let err = s
            .step("L1 target base", "p", &json!({"a": 1}), || async {
                bail!("the step must not run")
            })
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("daemon timed out"), "{err:#}");
        let calls = helper_calls(dir.path());
        assert!(
            !calls.iter().any(|c| c == "use" || c == "hold"),
            "{calls:?}"
        );
    }

    /// A docker context (Docker Desktop's `desktop-linux`) or a socket other than the default
    /// rootful one puts the daemon's mounts where this host cannot see them; its empty
    /// mountinfo must not pass for "nothing mounted".
    #[test]
    fn only_the_default_local_daemon_shares_this_hosts_mounts() {
        assert!(mounts_visible_for(true, false, None));
        assert!(mounts_visible_for(
            true,
            false,
            Some("unix:///var/run/docker.sock")
        ));
        for host in [
            "unix:///home/u/.docker/desktop/docker.sock",
            "unix:///run/user/1000/docker.sock",
            "tcp://10.0.0.2:2375",
        ] {
            assert!(!mounts_visible_for(true, false, Some(host)), "{host}");
        }
        assert!(!mounts_visible_for(true, true, None));
        assert!(!mounts_visible_for(false, false, None));
    }

    #[test]
    fn a_view_holds_its_layer_and_every_layer_it_was_built_on() {
        let c = json!({"current": "l2", "ancestors": ["l1", "l0", "empty"], "has": true, "canonical": "l1"});
        assert!(already_in_view(&c, "l1-alias"));
        assert!(already_in_view(
            &json!({"current": "l2", "ancestors": [], "canonical": "l2"}),
            "l2"
        ));
        // A step ran here without committing: the view is on no layer until it switches.
        let mut dirty = c.clone();
        dirty["dirty"] = true.into();
        assert!(!already_in_view(&dirty, "l1-alias"));
        // Not on the chain: switch.
        let other = json!({"current": "l2", "ancestors": ["l1", "l0", "empty"], "has": true, "canonical": "other"});
        assert!(!already_in_view(&other, "other"));
        // A new view (no current layer).
        assert!(!already_in_view(
            &json!({"current": null, "ancestors": [], "has": true, "canonical": "k"}),
            "k"
        ));
    }

    /// The next run's keys are computed from this run's inputs with the saved lock's pins, so
    /// the re-run hits the layers this run built; parents chain through the new keys.
    #[test]
    fn next_keys_chain_parents_and_drop_the_fresh_nonce() {
        let l0 = json!({"step": "L0", "host_arch": "x86_64", "pins_of": ["avocado-sdk-bootstrap"], "pins": [null]});
        let l1 = json!({"step": "L1", "lock": {"rootfs": null, "sdk": null}, "fresh": "abc"});
        let k0 = key_of(&json!({"parent": "empty", "inputs": l0}));
        let k1 = key_of(&json!({"parent": k0, "inputs": l1}));
        let steps = vec![
            ("empty".to_string(), l0.clone(), k0.clone()),
            (k0.clone(), l1.clone(), k1.clone()),
        ];
        let lock =
            json!({"sdk": {"x86_64": {"avocado-sdk-bootstrap": "1.0-r0"}}, "rootfs": {"a": "1"}});
        let next = next_keys(&steps, &lock);
        let mut l0n = l0.clone();
        l0n["pins"] = json!(["1.0-r0"]);
        let n0 = key_of(&json!({"parent": "empty", "inputs": l0n}));
        let l1n = json!({"step": "L1", "lock": {"rootfs": {"a": "1"}, "sdk": lock["sdk"]}});
        let n1 = key_of(&json!({"parent": n0, "inputs": l1n}));
        assert_eq!(next, vec![(n0, k0), (n1, k1)]);
        // Nothing changed: no aliases.
        let same = vec![(
            "empty".to_string(),
            l0n.clone(),
            key_of(&json!({"parent": "empty", "inputs": l0n})),
        )];
        assert!(next_keys(&same, &lock).is_empty());
    }

    #[test]
    fn pins_are_missing_when_any_written_section_or_pin_is_empty() {
        let l1 = |rootfs: Value, initramfs: Value| {
            json!({"writes": ["rootfs", "initramfs"],
                   "lock": {"sdk": {"x86_64": {"a": "1"}}, "rootfs": rootfs, "initramfs": initramfs}})
        };
        assert!(!pins_missing(&l1(json!({"r": "1"}), json!({"i": "1"}))));
        // `avocado unlock --rootfs`: one written section empty is enough.
        assert!(pins_missing(&l1(json!({}), json!({"i": "1"}))));
        assert!(pins_missing(&l1(Value::Null, json!({"i": "1"}))));
        // A section the step only reads (sdk) does not count.
        let mut v = l1(json!({"r": "1"}), json!({"i": "1"}));
        v["lock"]["sdk"] = Value::Null;
        assert!(!pins_missing(&v));
        // L0: its own package pins.
        assert!(pins_missing(&json!({"pins": ["1.0", null]})));
        assert!(!pins_missing(&json!({"pins": ["1.0", "2.0"]})));
        // A Project layer with no target-dev writes nothing of its own.
        assert!(!pins_missing(&json!({"writes": [], "lock": {}})));
    }

    #[test]
    fn fill_missing_adds_pins_and_never_overwrites() {
        let mut lock = json!({"sdk": {"x86_64": {"a": "1"}}, "rootfs": {}});
        let from = json!({"sdk": {"x86_64": {"a": "9", "b": "2"}}, "rootfs": {"r": "3"}, "initramfs": {"i": "4"},
                          "kernels": null, "target-sysroot": null});
        fill_missing(&mut lock, &from);
        assert_eq!(
            lock,
            json!({"sdk": {"x86_64": {"a": "1", "b": "2"}}, "rootfs": {"r": "3"}, "initramfs": {"i": "4"}})
        );
    }

    fn env<'a>(
        root: Option<&'a str>,
        helper: Option<&'a str>,
        commit: Option<&'a str>,
    ) -> EnvSettings<'a> {
        EnvSettings {
            root,
            helper,
            commit,
        }
    }

    /// The settings are the `stacks:` section of the user config, beside its other sections;
    /// a file without one leaves stacks off, and a file that does not parse is still reported.
    #[test]
    fn settings_are_the_stacks_section_of_the_user_config() {
        let file = "vm:\n  channel: beta\nstacks:\n  root: /srv/stacks\n";
        let s = resolve_settings(Some(&stacks_section(file)), &EnvSettings::default()).unwrap();
        assert_eq!(s.root.as_deref(), Some("/srv/stacks"));
        let none = stacks_section("vm:\n  channel: beta\n");
        assert!(resolve_settings(Some(&none), &EnvSettings::default())
            .unwrap()
            .root
            .is_none());
        assert!(resolve_settings(Some(&stacks_section("[")), &EnvSettings::default()).is_err());
    }

    /// Commenting out every child of `stacks:` leaves a key with nothing under it (YAML null).
    /// That is the defaults, as with no `stacks:` key at all; an invalid config would warn on
    /// every command and stop `sdk install` for projects on stacks.
    #[test]
    fn an_empty_stacks_section_is_the_defaults() {
        for file in [
            "vm:\n  channel: beta\nstacks:\n  # root: /srv/stacks\n",
            "stacks:\n",
            "stacks: ~\n",
        ] {
            let s = resolve_settings(Some(&stacks_section(file)), &EnvSettings::default())
                .unwrap_or_else(|e| panic!("{file:?}: {e:#}"));
            assert_eq!(s.root, None, "{file:?}");
        }
        // Still opt-in from the environment.
        let s = resolve_settings(
            Some(&stacks_section("stacks:\n")),
            &env(Some("on"), None, None),
        )
        .unwrap();
        assert_eq!(s.root.as_deref(), Some(DEFAULT_ROOT));
    }

    #[test]
    fn settings_come_from_the_file_then_the_environment() {
        let file = "root: /srv/stacks\nhelper_image: reg/avocado-stacks@sha256:abc\ngc:\n  max_size: 200G\n  min_free: 20G\n";
        let s = resolve_settings(Some(file), &EnvSettings::default()).unwrap();
        assert_eq!(s.root.as_deref(), Some("/srv/stacks"));
        assert!(s.explicit && s.commits());
        assert_eq!(s.helper_image(), "reg/avocado-stacks@sha256:abc");
        let gc = s.gc_args().unwrap().unwrap();
        assert_eq!(gc[1], (200u64 << 30).to_string());
        assert_eq!(gc[3], ((200u64 << 30) / 10 * 8).to_string());
        assert_eq!(gc[5], (20u64 << 30).to_string());
        // The environment overrides.
        let e = resolve_settings(Some(file), &env(Some("/x"), Some("img:2"), Some("0"))).unwrap();
        assert_eq!(
            (e.root.as_deref(), e.helper_image().as_str()),
            (Some("/x"), "img:2")
        );
        assert!(!e.commits());
        // `on` keeps the file's root; `off` (or 0, or empty) turns stacks off.
        let on = resolve_settings(Some(file), &env(Some("on"), None, None)).unwrap();
        assert_eq!(on.root.as_deref(), Some("/srv/stacks"));
        for v in ["off", "0", "", "false"] {
            let r = resolve_settings(Some(file), &env(Some(v), None, None)).unwrap();
            assert_eq!(r.root, None, "AVOCADO_STACKS={v:?}");
        }
    }

    /// `AVOCADO_STACKS_COMMIT` fails closed: only a clear yes commits, so a typo in an
    /// untrusted job cannot turn committing back on; values are case-insensitive.
    #[test]
    fn commit_setting_fails_closed() {
        let commits = |v| {
            resolve_settings(None, &env(None, None, Some(v)))
                .unwrap()
                .commits()
        };
        for v in ["1", "on", "TRUE", "Yes"] {
            assert!(commits(v), "{v}");
        }
        for v in ["0", "off", "False", "NO", "never", "disabled", ""] {
            assert!(!commits(v), "{v}");
        }
        assert_eq!(
            resolve_settings(None, &env(Some("OFF"), None, None))
                .unwrap()
                .root,
            None
        );
    }

    #[test]
    fn a_new_cli_build_rechecks_the_edge_helper() {
        let key = |build| preflight_key("daemon kernel", "helper:edge", "/stacks", "", build);
        assert_ne!(key("1.4.0-dev (abc1234)"), key("1.4.0-dev (def1234)"));
    }

    /// Stacks are opt-in: no file and no environment means off. `enabled: true`, a `root:` or
    /// `AVOCADO_STACKS=on` turns them on, at the default root with the release's helper image
    /// and a free-space floor; `enabled: false` keeps a configured root off, and
    /// `AVOCADO_STACKS=on` overrides the file.
    /// Only a refusal that names this host's setup is remembered; a full disk is not.
    #[test]
    fn only_setup_refusals_are_cached() {
        assert!(host_rejection(
            "docker: Error response from daemon: privileged mode is incompatible with user namespaces."
        ));
        assert!(host_rejection(
            "path /srv/stacks is mounted on / but it is not a shared mount"
        ));
        assert!(!host_rejection(
            "docker: Error response from daemon: mkdir /var/lib/docker/overlay2/x: no space left on device."
        ));
        assert!(!host_rejection("Cannot connect to the Docker daemon"));
    }

    /// `AVOCADO_STACKS=off` gets a host out of a stacks config it cannot read; anything else
    /// still reports the bad file.
    #[test]
    fn off_overrides_an_unreadable_config() {
        let bad = Some("root: [\n");
        let s = resolve_settings(bad, &env(Some("off"), None, None)).unwrap();
        assert_eq!(s.root, None);
        assert!(resolve_settings(bad, &EnvSettings::default()).is_err());
        assert!(resolve_settings(bad, &env(Some("on"), None, None)).is_err());
    }

    /// A target becomes a path under views/ and part of the root helper's overlay options.
    #[test]
    fn a_view_name_takes_only_a_plain_target() {
        assert_eq!(
            view_name("avo-1", "raspberrypi4-64").unwrap(),
            "avo-1-raspberrypi4-64"
        );
        assert_eq!(
            view_name("avo-1", "qemux86_64.v2").unwrap(),
            "avo-1-qemux86_64.v2"
        );
        for bad in [
            "",
            ".",
            ".x",
            "-x",
            "_",
            "a,lowerdir=/",
            "../x",
            "a/b",
            "a..b",
            "a b",
            "a\n",
        ] {
            assert!(view_name("avo-1", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stacks_are_opt_in() {
        assert_eq!(
            resolve_settings(None, &EnvSettings::default())
                .unwrap()
                .root,
            None
        );
        let d = resolve_settings(Some("enabled: true\n"), &EnvSettings::default()).unwrap();
        assert_eq!(d.root.as_deref(), Some(DEFAULT_ROOT));
        assert!(d.explicit, "opted in: a failed check warns every time");
        assert!(d.commits());
        assert!(d
            .helper_image()
            .starts_with("ghcr.io/avocado-linux/avocado-stacks:"));
        assert_eq!(d.gc.min_free.as_deref(), Some(DEFAULT_MIN_FREE));
        assert!(d.gc_args().unwrap().is_some());
        assert_eq!(
            resolve_settings(Some("root: /srv/stacks\n"), &EnvSettings::default())
                .unwrap()
                .root
                .as_deref(),
            Some("/srv/stacks")
        );
        assert_eq!(
            resolve_settings(None, &env(Some("on"), None, None))
                .unwrap()
                .root
                .as_deref(),
            Some(DEFAULT_ROOT)
        );
        assert!(!resolve_settings(
            Some("enabled: true\ncommit: false\n"),
            &EnvSettings::default()
        )
        .unwrap()
        .commits());
        let disabled = "enabled: false\nroot: /srv/stacks\n";
        assert_eq!(
            resolve_settings(Some(disabled), &EnvSettings::default())
                .unwrap()
                .root,
            None
        );
        assert_eq!(
            resolve_settings(Some(disabled), &env(Some("on"), None, None))
                .unwrap()
                .root
                .as_deref(),
            Some("/srv/stacks")
        );
        // A configured limit replaces the default floor rather than adding to it.
        let max = resolve_settings(
            Some("enabled: true\ngc:\n  max_size: 100G\n"),
            &EnvSettings::default(),
        )
        .unwrap();
        assert_eq!(max.gc.min_free, None);
    }

    #[test]
    fn helper_image_tag_follows_the_release() {
        let tag = default_helper_image()
            .rsplit(':')
            .next()
            .unwrap()
            .to_string();
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(tag, if v.ends_with("-dev") { "edge" } else { v });
    }

    #[test]
    fn settings_are_validated() {
        for bad in [
            "root: relative/dir\n",
            "root: /a:b\n",
            "gc:\n  max_size: 10X\n",
            "rot: /x\n",
        ] {
            assert!(
                resolve_settings(Some(bad), &EnvSettings::default()).is_err(),
                "{bad}"
            );
        }
        assert!(resolve_settings(None, &env(Some("relative"), None, None)).is_err());
    }

    #[test]
    fn sizes_parse_with_binary_units() {
        assert_eq!(parse_size("4096").unwrap(), 4096);
        assert_eq!(parse_size("512M").unwrap(), 512 << 20);
        assert_eq!(
            parse_size("1.5T").unwrap(),
            (1.5 * (1u64 << 40) as f64) as u64
        );
        assert_eq!(parse_size(" 2g ").unwrap(), 2 << 30);
        assert!(parse_size("ten").is_err() && parse_size("-1G").is_err());
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(3 << 30), "3.0 GiB");
    }

    #[test]
    fn orphan_views_are_the_ones_whose_project_or_volume_is_gone() {
        let vol = "avo-11111111-2222-3333-4444-555555555555";
        let meta = json!({"project": "/p", "target": "qemux86-64", "volume": vol});
        let name = format!("{vol}-qemux86-64");
        assert_eq!(orphan_reason(&name, &meta, true, true, Some(vol)), None);
        assert!(orphan_reason(&name, &meta, false, true, Some(vol))
            .unwrap()
            .contains("volume"));
        assert!(orphan_reason(&name, &meta, true, false, None)
            .unwrap()
            .contains("gone"));
        assert!(orphan_reason(&name, &meta, true, true, Some("avo-other"))
            .unwrap()
            .contains("another volume"));
        // A view recorded before views carried metadata: judged by its volume.
        assert_eq!(orphan_reason(&name, &Value::Null, true, false, None), None);
        // A relative project path names whatever the current directory is: never judge by it.
        let rel = json!({"project": ".", "target": "qemux86-64", "volume": vol});
        assert_eq!(
            orphan_reason(&name, &rel, true, true, Some("avo-other")),
            None
        );
        assert!(orphan_reason(&name, &Value::Null, false, false, None).is_some());
        assert!(orphan_reason("verify-x", &Value::Null, true, true, None).is_some());
    }
}
