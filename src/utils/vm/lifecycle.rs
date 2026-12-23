//! High-level `start` / `stop` / `status` orchestration.
//!
//! Glue layer above `manifest`, [`qemu`], `qmp`, `qga`, `boot_sync`,
//! `ssh` and [`state`]. Knows nothing about clap; the `commands/vm/`
//! subcommands call into these functions.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::manifest::Manifest;
use super::qemu::{self, QemuConfig};
use super::qmp::QmpClient;
use super::ssh::SshTarget;
use super::state::{self, VmPaths};

// POSIX signal numbers, declared here so call sites compile on Windows
// where `libc::SIGTERM` / `libc::SIGKILL` are not defined. `send_signal`
// itself is `#[cfg(unix)]` and is a no-op elsewhere.
const SIGTERM: libc::c_int = 15;
const SIGKILL: libc::c_int = 9;

/// Best-effort one-way notification to Avocado.app (macOS only). All call
/// sites are fire-and-forget: never blocks the CLI on the desktop's
/// responsiveness, silently no-ops when the desktop isn't running or
/// installed. The desktop has a pidfile reconciler as a backstop, so a
/// dropped notification self-heals within ~2 s.
fn notify_desktop(method: &str, params: serde_json::Value) {
    #[cfg(target_os = "macos")]
    super::client::notify(method, params);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (method, params);
    }
}

/// Knobs the `avocado vm start` command resolves from args + env.
#[derive(Debug, Clone)]
pub struct StartOptions {
    /// Directory containing the `direct` profile output (manifest.json + artifacts).
    pub vm_source: PathBuf,
    /// Memory in MiB. `None` → read from `runtime.memory_mib` in
    /// ~/.avocado/vm/config.yaml, else fall back to [`DEFAULT_MEMORY_MIB`].
    /// When `Some(_)`, the value is also persisted back to the config so
    /// the next flag-less `vm start` (and Avocado.app) sees it.
    pub memory_mib: Option<u32>,
    /// vCPU count. Same resolution / persistence rules as `memory_mib`.
    pub cpus: Option<u32>,
    /// Host port for ssh-into-VM. `None` → pick a free port.
    pub ssh_port: Option<u16>,
    /// Extra kernel cmdline.
    pub cmdline_extra: Option<String>,
    /// Host path exposed to the guest as a 9p workspace share. `None` =>
    /// pick via `share::resolve_workspace` (env / $HOME).
    pub workspace: Option<PathBuf>,
    /// Target size of the persistent var.btrfs (e.g. "50G"). The file is
    /// truncated up to this size on every start (sparse — no disk use
    /// until written), then btrfs is resized to fill it inside the VM.
    /// Shrinking is refused. `None` → the persisted `runtime.var_size`
    /// in `~/.avocado/vm/config.yaml`, then [`DEFAULT_VAR_SIZE`].
    pub var_size: Option<String>,
    /// One-shot DNS override for this start only. Wins over the persisted
    /// `network.dns` in `~/.avocado/vm/config.yaml`; the persisted value
    /// is unchanged. `None` → fall through to the persisted config (or
    /// SLIRP's DHCP-supplied 10.0.2.3 if neither is set).
    pub dns_override: Option<Vec<String>>,
}

/// Default target size for the persistent var.btrfs. 50 GiB sparse — large
/// enough for an SDK image + a comfortable working set of containers without
/// being wasteful on disk-pressure-sensitive hosts (the file only consumes
/// what's actually written).
pub const DEFAULT_VAR_SIZE: &str = "50G";

/// Fallback CPU count when neither the `--cpus` flag nor `runtime.cpus` in
/// `~/.avocado/vm/config.yaml` is set.
pub const DEFAULT_CPUS: u32 = 4;

/// Fallback memory size (MiB) when neither the `--memory-mib` flag nor
/// `runtime.memory_mib` in `~/.avocado/vm/config.yaml` is set.
pub const DEFAULT_MEMORY_MIB: u32 = 4096;

/// What the `status` command needs to render.
#[derive(Debug, Clone)]
pub struct VmStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub ssh_port: Option<u16>,
    pub manifest_platform: Option<String>,
    pub manifest_arch: Option<String>,
    pub paths: VmPaths,
    /// `Some(true)` when QEMU has been paused by the hibernation
    /// supervisor (vCPUs halted, host CPU ~0%, RAM resident — wakes
    /// on next inbound SSH/docker connection). `Some(false)` when
    /// confirmed running. `None` when liveness couldn't be probed (no
    /// QMP socket, supervisor down, non-unix host, etc.).
    pub paused: Option<bool>,
}

/// Start the VM. Errors if one is already running. Performs manifest sha256
/// verification, ensures QEMU is on $PATH, ensures the state dir, picks a
/// port, spawns qemu, and waits for the qga handshake.
pub async fn start(opts: StartOptions) -> Result<VmStatus> {
    let paths = VmPaths::resolve()?;
    paths.ensure()?;

    // Reject if already running.
    if let Some(pid) = state::read_pid(&paths)? {
        if state::pid_alive(pid) {
            bail!("avocado-vm already running (pid {pid}); use `avocado vm stop` first");
        }
        // Stale pidfile — clean it up.
        state::cleanup_transient(&paths);
    }

    // Announce intent so the desktop dashboard can flip to "Starting…"
    // before the qemu pid even exists. Backstopped by the pidfile poller
    // in case the notification doesn't get through.
    notify_desktop("vm.notify.starting", serde_json::json!({}));

    // Resolve manifest + verify artifacts
    let artifact_dir = opts.vm_source;
    if !artifact_dir.is_dir() {
        bail!(
            "vm-source path {} is not a directory",
            artifact_dir.display()
        );
    }
    let manifest_path = artifact_dir.join("manifest.json");
    let manifest = Manifest::load(&manifest_path)
        .with_context(|| format!("loading manifest at {}", manifest_path.display()))?;
    manifest
        .verify_all(&artifact_dir)
        .context("artifact sha256 verification failed")?;

    // Record the manifest under ~/.avocado/vm/ for staleness checks later.
    std::fs::copy(&manifest_path, paths.manifest())
        .with_context(|| format!("copying manifest into {}", paths.root.display()))?;

    // Record the artifact dir so Avocado.app (which inherits a sanitized
    // env from LaunchServices on macOS) can find it without AVOCADO_VM_DIR.
    paths.record_source(&artifact_dir);

    qemu::ensure_qemu_available(&manifest)?;
    ensure_ssh_key(&paths)?;

    // Seed the persistent var disk from the artifact's var.btrfs if we don't
    // already have one. The artifact dir stays read-only (sha256s remain
    // valid across reboots); the state-dir copy is the writable disk QEMU
    // attaches. `avocado vm rebuild --reset-data` wipes it back to the seed.
    seed_var_disk(&paths, &manifest, &artifact_dir)?;

    // Grow the var.btrfs file (sparse) to the requested size, if larger
    // than current. Flag > persisted `runtime.var_size` > default. The
    // matching `btrfs filesystem resize max` runs inside the VM after
    // boot.
    let persisted_var_size = super::config::VmConfig::load(&paths)
        .ok()
        .and_then(|c| c.runtime.and_then(|r| r.var_size));
    let var_size_request = opts
        .var_size
        .as_deref()
        .or(persisted_var_size.as_deref())
        .unwrap_or(DEFAULT_VAR_SIZE);
    let var_target_bytes = parse_size(var_size_request)
        .with_context(|| format!("invalid var size {var_size_request:?}"))?;
    grow_var_file(&paths, var_target_bytes)?;

    let workspace = super::share::resolve_workspace(opts.workspace.as_deref())?;
    super::share::record_workspace(&paths, &workspace)?;

    let ssh_port = match opts.ssh_port {
        Some(p) => p,
        None => qemu::pick_free_port()?,
    };
    state::write_ssh_port(&paths, ssh_port)?;

    // Loopback-only port QEMU's hostfwd binds to. The supervisor
    // listens on the user-facing `ssh_port` and proxies through to
    // this one; downstream callers (vm shell, forward.rs, Avocado.app)
    // only ever see `ssh_port`.
    let qemu_hostfwd_port = {
        let internal = qemu::pick_free_port()?;
        std::fs::write(paths.internal_ssh_port_file(), internal.to_string())
            .with_context(|| format!("writing {}", paths.internal_ssh_port_file().display()))?;
        internal
    };

    // Infrastructure SSH port — second user-facing port that the
    // supervisor proxies identically to `ssh_port`, but connections to
    // it do NOT count toward the idle-hibernation timer. Long-lived
    // telemetry channels (Avocado.app's agent SSH tunnel, docker
    // /events subscriptions) connect here so they wake the VM on
    // attach but don't pin it awake forever.
    let infra_ssh_port = {
        let port = qemu::pick_free_port()?;
        std::fs::write(paths.infra_ssh_port_file(), port.to_string())
            .with_context(|| format!("writing {}", paths.infra_ssh_port_file().display()))?;
        port
    };

    // Now that the port is known, write the ssh-config + wire it into
    // ~/.ssh/config. This is required for `DOCKER_HOST=ssh://avocado-vm`
    // to resolve in any subprocess we spawn — Docker's ssh transport reads
    // ~/.ssh/config but has no env hook for our key/known_hosts.
    write_ssh_config(&paths, ssh_port)?;

    // Resolve cpu/memory: explicit flag wins, else persisted config, else
    // the built-in defaults. When the user passed a flag, also persist it
    // back to ~/.avocado/vm/config.yaml so the next flag-less `vm start`
    // and Avocado.app's settings UI both see the same value.
    let (cpus, memory_mib) = resolve_and_persist_runtime(&paths, opts.cpus, opts.memory_mib)?;

    // A seed the guest still has to sync its Avocado state out of, if
    // `vm update` left one pending. Resolved before launch so the drive
    // is present from the first instruction — the guest does the sync
    // in early boot, before extensions merge.
    // The sha for the applied-check below is derived from the seed that was
    // actually ATTACHED, not from the pending marker. A seed whose fsid cannot
    // be read never reaches the guest, so asking the guest whether it applied
    // that sha is a question with only one answer — deriving the sha before the
    // fsid filter did exactly that, silently re-asking on every start.
    let var_seed =
        resolve_pending_var_seed(&paths, &manifest, &artifact_dir).and_then(|(sha256, path)| {
            match btrfs_fsid(&path) {
                Some(fsid) => Some(super::qemu::VarSeed { sha256, fsid, path }),
                None => {
                    // No fsid, no way for the guest to find the disk — so skip
                    // attaching rather than hand it one it cannot identify. Loudly:
                    // the pending marker stays set, and without this line the only
                    // symptom would be an update that never lands.
                    crate::utils::output::print_warning_stderr(&format!(
                        "var seed {} has no readable btrfs UUID (truncated or corrupt?); \
                     not attaching it. Re-run `avocado vm update` to re-fetch the seed.",
                        path.display()
                    ));
                    None
                }
            }
        });
    let pending_seed_sha = var_seed.as_ref().map(|vs| vs.sha256.clone());

    // Reserve the QMP / qga / control-plane addresses. A no-op where they
    // are Unix sockets; on Windows this picks the loopback TCP ports and
    // records them for every later client (this CLI, Avocado Desktop).
    for endpoint in [
        paths.qmp_endpoint(),
        paths.qga_endpoint(),
        paths.control_endpoint(),
    ] {
        endpoint.allocate()?;
    }

    let cfg = QemuConfig {
        memory_mib,
        cpus,
        ssh_port: qemu_hostfwd_port,
        cmdline_extra: opts.cmdline_extra,
        artifact_dir: artifact_dir.clone(),
        workspace: workspace.clone(),
        var_seed,
        uuid: super::state::instance_id(&paths)?,
    };

    // A stale readiness signal must not match a reused child PID.
    match std::fs::remove_file(paths.supervisor_pid()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("clearing stale supervisor pidfile"),
    }

    // The CLI is authoritative for the qemu lifecycle on every platform.
    // Avocado.app (when installed) observes via pidfile adoption rather
    // than owning the process — that decoupling keeps the CLI usable on
    // its own and avoids the IPC stall we used to hit when `vm stop` had
    // to round-trip through the app.
    // Provide a software TPM before qemu when swtpm is available; the
    // avocado-vm image's tpm2 feature makes systemd wait for /dev/tpm0. When
    // swtpm is absent the guest cmdline gets systemd.tpm2_wait=false instead
    // (see qemu::build_qemu_args), so this is a soft enhancement, not a gate.
    if super::tpm::swtpm_available() {
        if let Err(e) = super::tpm::spawn_swtpm(&paths) {
            eprintln!("warning: swtpm setup failed ({e}); booting the VM without a TPM");
        }
    }

    let pid = {
        let p = qemu::spawn_detached(&manifest, &paths, &cfg).await?;
        // qemu's -pidfile flag will (re)write the pid; give it a moment, then
        // also write our spawn-time pid as a fallback if the file doesn't appear.
        tokio::time::sleep(Duration::from_millis(200)).await;
        if !paths.pid_file().exists() {
            let _ = std::fs::write(paths.pid_file(), p.to_string());
        }
        p
    };

    // Spawn the hibernation supervisor. Owns the user-facing SSH port
    // and proxies through to QEMU's internal hostfwd. After
    // `idle_after_secs` of no proxied activity, sends QMP `stop` to
    // halt the vCPUs; wakes on the next incoming TCP. boot_sync below
    // goes through the proxy, which is why we spawn before waiting.
    // On Windows its docker endpoints are loopback TCP ports rather than
    // Unix sockets (see supervisor.rs).
    let idle_after_secs = resolve_idle_after_secs(&paths);
    let ssh_port = match start_supervisor(
        &paths,
        (ssh_port, infra_ssh_port),
        opts.ssh_port.is_none(),
        |user, infra| spawn_supervisor(&paths, user, qemu_hostfwd_port, infra, idle_after_secs),
    )
    .await
    {
        Ok(port) => port,
        Err(err) => {
            // Without the supervisor the guest is unreachable. Check that
            // the pidfile still identifies the VM we just launched.
            if matches!(state::read_pid(&paths), Ok(Some(current)) if current == pid) {
                if let Err(cleanup) = stop(false).await {
                    return Err(err).context(format!(
                        "VM cleanup failed ({cleanup:#}), run `avocado vm stop`"
                    ));
                }
            }
            return Err(err);
        }
    };

    // Wait for the guest to become ready — first signal wins (qga vs SSH).
    let signal = super::boot_sync::wait_for_guest_ready(&paths.qga_endpoint(), ssh_port, None)
        .await
        .context("guest never became ready (check `avocado vm logs`)")?;
    let _ = signal; // currently informational; callers may want to log which path won

    // Mount the 9p workspace share inside the guest. Best-effort during
    // start — if it fails, we surface the error so the user can debug,
    // but the VM stays up.
    let target = super::ssh::SshTarget::local(&paths, ssh_port);
    if let Err(e) = super::share::ensure_mounted_in_guest(&target).await {
        // Don't tear down the VM — user can `avocado vm shell` and inspect.
        return Err(e).context("workspace mount in guest");
    }

    // Grow /var inside the VM to fill the resized block device. Idempotent
    // — no-op if /var is already at the device's max size. Non-fatal so a
    // btrfs hiccup doesn't tear down the VM.
    if let Err(e) = target.exec("btrfs filesystem resize max /var").await {
        crate::utils::output::print_warning_stderr(
            &format!(
                "btrfs resize on /var failed: {e:#}. /var size = {} bytes on host but the FS inside may not reflect that yet.",
                var_target_bytes
            ),
        );
    }

    // Clear the pending-sync marker only once the guest confirms it
    // applied this exact seed. Every other outcome — sync failed, unit
    // absent from an older rootfs, SSH unreachable — leaves the marker
    // set, so the next `vm start` re-attaches and retries. That retry is
    // the entire recovery story; there is no repair path to get wrong.
    if let Some(sha) = pending_seed_sha.as_deref() {
        clear_pending_var_seed_if_applied(&paths, &target, sha).await;
    }

    // Apply persisted network config (+ any one-shot --dns override). The
    // most common reason this matters: macOS host on a VPN that pushes DNS
    // via scoped resolvers, which QEMU's slirp DNS proxy (10.0.2.3) can't
    // see. Pointing the guest at public resolvers via SLIRP's NAT works.
    if let Err(e) = apply_network_config(&target, opts.dns_override.as_deref()).await {
        crate::utils::output::print_warning_stderr(
            &format!("applying network config in guest failed: {e:#}. Falling back to slirp's default DNS (10.0.2.3)."),
        );
    }

    // Docker socket. With hibernation enabled (supervisor running), the
    // supervisor owns `docker.sock` directly and manages an SSH `-L`
    // tunnel internally with VM wake/pause lifecycle. Without
    // hibernation (idle_after_secs == 0), keep the legacy long-lived
    // forwarder behavior so existing setups don't regress.
    //
    // Non-fatal on error: a working VM with just SSH access is still
    // useful for debugging.
    if idle_after_secs == 0 {
        if let Err(e) = super::forward::start(&paths, ssh_port).await {
            crate::utils::output::print_warning_stderr(
                &format!(
                    "docker socket forward failed: {e:#}. Local DOCKER_HOST routing won't work until you start it. \
                     (`avocado vm stop && avocado vm start` retries.)"
                ),
            );
        }
    }

    // Hub: hand the agent the host facts + Rubicon list (config.yaml is the
    // source of truth). Silent when nothing is configured and the image's
    // agent predates the hub.
    if let Err(e) = super::hub::push_configure(&paths, &target).await {
        let has_rubicons = super::config::VmConfig::load(&paths)
            .ok()
            .and_then(|c| super::hub::rubicons(&c).ok())
            .is_some_and(|r| !r.is_empty());
        if has_rubicons {
            crate::utils::output::print_warning_stderr(&format!(
                "could not configure Rubicons in the VM agent: {e:#}"
            ));
        }
    }

    notify_desktop(
        "vm.notify.running",
        serde_json::json!({ "pid": pid, "ssh_port": ssh_port }),
    );

    Ok(VmStatus {
        running: true,
        pid: Some(pid),
        ssh_port: Some(ssh_port),
        manifest_platform: Some(manifest.platform),
        manifest_arch: Some(manifest.architecture),
        paths,
        // We just finished boot — definitely not paused.
        paused: Some(false),
    })
}

/// Stop the VM gracefully. Sends QMP `quit`; falls back to SIGTERM/SIGKILL.
pub async fn stop(force: bool) -> Result<()> {
    let result = stop_inner(force).await;
    // Announce regardless of how stop_inner exited (graceful, signal, or
    // already-dead) — the desktop's pidfile reconciler reaches the same
    // conclusion eventually, this just shortens the latency.
    notify_desktop("vm.notify.stopped", serde_json::json!({}));
    result
}

async fn stop_inner(force: bool) -> Result<()> {
    let paths = VmPaths::resolve()?;

    // Tear down auxiliary host-side processes BEFORE QEMU. The supervisor
    // owns the user-facing SSH port; if we left it running after QEMU
    // exited, the next `vm start` would race against a still-bound port.
    // The docker socket forwarder is an SSH child that can outlive QEMU
    // if we shut down by signal, leaving a stale `docker.sock`.
    stop_supervisor(&paths);
    let _ = super::forward::stop(&paths).await;
    super::tpm::stop_swtpm(&paths);

    let pid = match state::read_pid(&paths)? {
        Some(pid) if state::pid_alive(pid) => pid,
        _ => {
            // Already stopped — clean up any stragglers.
            state::cleanup_transient(&paths);
            return Ok(());
        }
    };

    // Now that we know there's actually a live VM to take down, flip the
    // dashboard to "Stopping…" right away rather than wait for the
    // reconciler to notice the pid is gone.
    notify_desktop("vm.notify.stopping", serde_json::json!({ "pid": pid }));

    // QMP quit is a power cut: flush the guest first. btrfs commits every
    // 30 s, so without this the last writes (a fresh claim, a config edit)
    // come back as empty files. Best-effort and bounded: a hibernated or
    // wedged guest can't answer, and stopping must still work then.
    let qga = paths.qga_endpoint();
    if !force && qga.exists() {
        let _ = tokio::time::timeout(Duration::from_secs(15), async {
            let mut g = super::qga::QgaClient::connect(&qga).await?;
            g.ping().await?;
            g.execute_with_timeout("guest-fsfreeze-freeze", None, Duration::from_secs(10))
                .await
        })
        .await;
    }

    // Try QMP quit first if the socket is around.
    let qmp = paths.qmp_endpoint();
    if qmp.exists() {
        if let Ok(mut q) = QmpClient::connect_endpoint(&qmp).await {
            let _ = q.quit().await;
        }
    }
    // Wait briefly for graceful shutdown.
    for _ in 0..20 {
        if !state::pid_alive(pid) {
            state::cleanup_transient(&paths);
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if force {
        send_signal(pid, SIGKILL);
    } else {
        send_signal(pid, SIGTERM);
        for _ in 0..20 {
            if !state::pid_alive(pid) {
                state::cleanup_transient(&paths);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        send_signal(pid, SIGKILL);
    }

    // Final cleanup
    state::cleanup_transient(&paths);
    Ok(())
}

/// Read current status without launching anything.
pub async fn status() -> Result<VmStatus> {
    let paths = VmPaths::resolve()?;
    let pid = state::read_pid(&paths)?;
    let running = pid.map(state::pid_alive).unwrap_or(false);
    let ssh_port = state::read_ssh_port(&paths)?;

    let (platform, arch) = if paths.manifest().exists() {
        match Manifest::load(&paths.manifest()) {
            Ok(m) => (Some(m.platform), Some(m.architecture)),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    // Probe QMP for paused state — the hibernation supervisor halts
    // vCPUs via QMP `stop` when idle, so a running pid does not
    // necessarily mean the guest is actively executing. `query-status`
    // returns `{ status: "running" | "paused", ... }`. Failures here
    // (no socket, QMP unreachable on non-unix, etc.) leave the field
    // as `None` so callers can distinguish "couldn't tell" from
    // "definitely paused".
    let paused = if running {
        probe_paused(&paths).await
    } else {
        None
    };

    Ok(VmStatus {
        running,
        pid: if running { pid } else { None },
        ssh_port: if running { ssh_port } else { None },
        manifest_platform: platform,
        manifest_arch: arch,
        paths,
        paused,
    })
}

/// Resolve the SSH target for a running VM. Errors if not running.
pub fn ssh_target_for_running() -> Result<SshTarget> {
    let paths = VmPaths::resolve()?;
    let pid = state::read_pid(&paths)?
        .ok_or_else(|| anyhow::anyhow!("avocado-vm is not running (no pidfile)"))?;
    if !state::pid_alive(pid) {
        bail!("avocado-vm pidfile is stale; run `avocado vm stop` to clean up");
    }
    let port = state::read_ssh_port(&paths)?
        .ok_or_else(|| anyhow::anyhow!("avocado-vm ssh-port file missing"))?;
    Ok(SshTarget::local(&paths, port))
}

/// Resolve effective cpu/memory and, if either was explicitly passed via
/// CLI flags, persist them back to ~/.avocado/vm/config.yaml so subsequent
/// flag-less starts (and Avocado.app's settings UI) converge.
///
/// Returns `(cpus, memory_mib)` actually used for the launch.
fn resolve_and_persist_runtime(
    paths: &VmPaths,
    flag_cpus: Option<u32>,
    flag_memory_mib: Option<u32>,
) -> Result<(u32, u32)> {
    use super::config::{RuntimeConfig, VmConfig};

    let mut cfg = VmConfig::load(paths).unwrap_or_default();
    let persisted_cpus = cfg.runtime.as_ref().and_then(|r| r.cpus);
    let persisted_memory = cfg.runtime.as_ref().and_then(|r| r.memory_mib);

    let cpus = flag_cpus.or(persisted_cpus).unwrap_or(DEFAULT_CPUS);
    let memory_mib = flag_memory_mib
        .or(persisted_memory)
        .unwrap_or(DEFAULT_MEMORY_MIB);

    // Only write back when the user actually passed a flag AND it
    // differs from what's already on disk. Avoids touching the file
    // (and growing its mtime) on every routine `vm start`.
    let cpus_changed = flag_cpus.is_some() && persisted_cpus != Some(cpus);
    let memory_changed = flag_memory_mib.is_some() && persisted_memory != Some(memory_mib);
    if cpus_changed || memory_changed {
        let runtime = cfg.runtime.get_or_insert_with(RuntimeConfig::default);
        if cpus_changed {
            runtime.cpus = Some(cpus);
        }
        if memory_changed {
            runtime.memory_mib = Some(memory_mib);
        }
        cfg.save(paths)
            .context("persisting runtime overrides to vm config")?;
    }

    Ok((cpus, memory_mib))
}

/// Apply the persisted [`config::VmConfig`] (+ optional `--dns` one-shot
/// override) inside the running guest. Currently only DNS is implemented;
/// future knobs (MTU, http_proxy, …) hang off the same entry point.
///
/// Resolution order for DNS: `dns_override` if `Some(non-empty)`, else
/// the persisted `network.dns`, else no-op (leave SLIRP's 10.0.2.3).
async fn apply_network_config(
    target: &super::ssh::SshTarget,
    dns_override: Option<&[String]>,
) -> Result<()> {
    use super::config::VmConfig;

    let paths = VmPaths::resolve()?;
    let persisted = VmConfig::load(&paths).unwrap_or_default();
    let persisted_dns = persisted
        .network
        .as_ref()
        .and_then(|n| n.dns.as_ref())
        .map(|v| v.as_slice());
    let persisted_search = persisted
        .network
        .as_ref()
        .and_then(|n| n.dns_search.as_ref())
        .map(|v| v.as_slice());

    let effective_dns: Option<&[String]> = match dns_override {
        Some(v) if !v.is_empty() => Some(v),
        _ => persisted_dns,
    };

    let Some(dns_list) = effective_dns else {
        return Ok(()); // nothing to apply
    };

    for s in dns_list {
        if !looks_like_ip(s) {
            bail!("network.dns entry {s:?} is not an IPv4/IPv6 literal");
        }
    }
    let dns_args = dns_list.join(" ");
    target
        .exec(&format!("resolvectl dns eth0 {dns_args}"))
        .await
        .with_context(|| format!("resolvectl dns eth0 {dns_args}"))?;

    // If the user set explicit search domains, honor them verbatim; else
    // install `~.` so the user-supplied resolvers handle every suffix
    // (otherwise systemd-resolved still routes some queries to 10.0.2.3
    // via per-link defaults).
    let domains = match persisted_search {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|d| shell_quote(d))
            .collect::<Vec<_>>()
            .join(" "),
        _ => "'~.'".to_string(),
    };
    target
        .exec(&format!("resolvectl domain eth0 {domains}"))
        .await
        .with_context(|| format!("resolvectl domain eth0 {domains}"))?;

    crate::utils::output::print_info_stderr(&format!("applied guest DNS: {}", dns_list.join(", ")));
    Ok(())
}

/// Very lax IP literal check — we just want to refuse obvious shell-injection
/// attempts before passing user input into a remote command. Anything that
/// isn't [0-9a-fA-F.:%/_] gets rejected; the kernel will catch malformed
/// IPs later.
fn looks_like_ip(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '%' | '/' | '_'))
}

/// Single-quote a search-domain string for shell. Search domains are
/// constrained (RFC 1035 label charset), but be defensive anyway.
fn shell_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Parse a human-readable size string ("50G", "10M", "1024K", "12345" bytes).
/// Suffixes are powers of 1024 (KiB/MiB/GiB), matching what `truncate(1)`
/// and `btrfs filesystem resize` accept on Linux.
pub(crate) fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("size must not be empty");
    }
    // Split at the first non-digit char.
    let split = s
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit())
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    let (num_s, suffix) = s.split_at(split);
    let n: u64 = num_s
        .parse()
        .with_context(|| format!("can't parse number in size {s:?}"))?;
    let mult: u64 = match suffix.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        "T" | "TB" | "TIB" => 1u64 << 40,
        other => bail!("unknown size suffix {other:?} in {s:?}"),
    };
    n.checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("size {s} overflows u64"))
}

/// Grow `var.btrfs` (sparse) up to `target_bytes` if it's smaller. Shrinking
/// is refused — btrfs shrink is risky with live data and we'd rather force
/// the user to `vm rebuild --reset-data` if they really want a smaller VM.
fn grow_var_file(paths: &VmPaths, target_bytes: u64) -> Result<()> {
    let var = paths.var_disk();
    if !var.exists() {
        return Ok(());
    }
    let current = std::fs::metadata(&var)
        .with_context(|| format!("stat {}", var.display()))?
        .len();
    if target_bytes <= current {
        return Ok(());
    }
    use std::fs::OpenOptions;
    let f = OpenOptions::new()
        .write(true)
        .open(&var)
        .with_context(|| format!("open {} to grow", var.display()))?;
    // The "sparse" this relies on is implicit on macOS and Linux. NTFS
    // allocates every byte `set_len` adds unless the file is first marked
    // sparse, so a 50 GiB var disk would cost 50 GiB of real disk.
    #[cfg(windows)]
    mark_sparse(&f).with_context(|| format!("marking {} sparse", var.display()))?;
    f.set_len(target_bytes)
        .with_context(|| format!("set_len {} -> {target_bytes}", var.display()))?;
    Ok(())
}

/// Mark an open file as sparse on NTFS, so space is only allocated where
/// data is written. Idempotent.
#[cfg(windows)]
fn mark_sparse(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut returned = 0u32;
    // SAFETY: a plain ioctl on a handle this function borrows for the call;
    // FSCTL_SET_SPARSE with no input buffer sets the flag.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Copy the artifact's var.btrfs into the VM state dir as `var.btrfs` if it
/// isn't already there. This is the persistent /var disk for the VM; once
/// seeded, the file is owned by the VM and the artifact dir is never
/// written back to.
fn seed_var_disk(paths: &VmPaths, manifest: &Manifest, artifact_dir: &Path) -> Result<()> {
    let dest = paths.var_disk();
    if dest.exists() {
        return Ok(());
    }
    let Some(src) = manifest.artifact_path("var", artifact_dir) else {
        // No var artifact in this manifest — fine; the VM boots without /var.
        return Ok(());
    };
    if !src.exists() {
        return Ok(());
    }
    paths.ensure()?;
    std::fs::copy(&src, &dest)
        .with_context(|| format!("seed var.btrfs: {} → {}", src.display(), dest.display()))?;
    Ok(())
}

/// Read a btrfs filesystem UUID straight out of an image.
///
/// The superblock sits at a fixed 64 KiB offset with the fsid 32 bytes
/// into it, so this is a 16-byte read. Done by hand rather than shelling
/// out to `blkid` because the hosts that run this VM are macOS and
/// Windows, where there is no blkid and no btrfs at all.
fn btrfs_fsid(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const SUPERBLOCK_FSID_OFFSET: u64 = 0x1_0020;

    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(SUPERBLOCK_FSID_OFFSET)).ok()?;
    let mut b = [0u8; 16];
    f.read_exact(&mut b).ok()?;
    let hex = |r: &[u8]| r.iter().map(|x| format!("{x:02x}")).collect::<String>();
    Some(format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    ))
}

/// Path inside the guest where the sync unit records the seed it applied.
/// Deliberately outside `/var/lib/avocado`, so replacing that tree can't
/// take the record with it.
const GUEST_SEED_STAMP: &str = "/var/.avocado-seed-applied";

/// Resolve a var seed the guest still owes a state sync for, as
/// `(sha, path)`.
///
/// Returns `None` — leaving the live disk untouched — unless all of:
///
/// - `runtime.pending_var_seed_sha` is set (only `vm update` sets it, and
///   only when the seed actually changed),
/// - it still matches the installed manifest's seed sha. A mismatch means
///   the config outlived the install it referred to; attaching that seed
///   would sync state from a release the VM isn't running.
/// - the live var disk exists. A first boot copies the new seed wholesale
///   via `seed_var_disk`, so it is already current — and attaching the
///   source of that copy would present two devices with one btrfs fsid.
/// - the seed file is actually on disk.
fn resolve_pending_var_seed(
    paths: &VmPaths,
    manifest: &Manifest,
    artifact_dir: &Path,
) -> Option<(String, PathBuf)> {
    let pending = super::config::VmConfig::load(paths)
        .ok()?
        .runtime?
        .pending_var_seed_sha?;

    if !paths.var_disk().exists() {
        return None;
    }
    let art = manifest.artifact("var")?;
    if !art.sha256.eq_ignore_ascii_case(&pending) {
        return None;
    }
    let path = artifact_dir.join(&art.file);
    path.exists().then_some((pending, path))
}

/// Drop `runtime.pending_var_seed_sha` once the guest reports it applied
/// this seed. Silent and best-effort in every failure direction: an
/// unreported sync just retries on the next start, which is cheap
/// (content-addressed images make a redundant sync close to a no-op) and
/// strictly safer than clearing a marker for work that didn't happen.
async fn clear_pending_var_seed_if_applied(
    paths: &VmPaths,
    target: &super::ssh::SshTarget,
    expected_sha: &str,
) {
    let Ok((applied, _)) = target
        .exec(&format!("cat {GUEST_SEED_STAMP} 2>/dev/null || true"))
        .await
    else {
        return;
    };
    if !applied.trim().eq_ignore_ascii_case(expected_sha) {
        // stderr, not stdout: this runs on the vm start path, before the
        // command that may own stdout — the no_stdout_on_the_vm_path guard
        // test enforces it.
        crate::utils::output::print_warning_stderr(
            "the VM did not apply the new Avocado state this boot; \
             it will retry on the next `avocado vm start`.",
        );
        return;
    }
    let Ok(mut cfg) = super::config::VmConfig::load(paths) else {
        return;
    };
    if let Some(rt) = cfg.runtime.as_mut() {
        rt.pending_var_seed_sha = None;
    }
    let _ = cfg.save(paths);
}

fn send_signal(pid: u32, sig: libc::c_int) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, sig);
    }
    // No signals on Windows: both TERM and KILL end the process outright.
    // QEMU has already been asked to quit over QMP by the time we get here.
    #[cfg(windows)]
    {
        let _ = sig;
        state::terminate_pid(pid);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, sig);
    }
}

/// Generate the CLI's ed25519 keypair if it isn't already on disk. The
/// public key is later baked into the VM's overlay; for the MVP we
/// authorize it via cloud-init style /root/.ssh/authorized_keys in the VM.
fn ensure_ssh_key(paths: &VmPaths) -> Result<()> {
    let priv_path = paths.ssh_key();
    let pub_path = paths.ssh_pubkey();
    if priv_path.exists() && pub_path.exists() {
        return Ok(());
    }
    use ed25519_compact::KeyPair;
    let kp = KeyPair::generate();

    // OpenSSH-format files. ed25519-compact gives raw bytes; we serialize
    // the keys in OpenSSH text form (the openssh-key-v1 wrapper). Simplest
    // path: emit the PEM block ssh-keygen would produce.
    let priv_pem = openssh_private_pem(&kp);
    let pub_line = openssh_public_line(&kp);

    write_secret(&priv_path, &priv_pem)?;
    std::fs::write(&pub_path, &pub_line)
        .with_context(|| format!("writing {}", pub_path.display()))?;
    Ok(())
}

fn write_secret(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("ssh key parent")?)
        .context("temp file for ssh key")?;
    tmp.write_all(content.as_bytes())
        .context("write ssh key tmp")?;
    tmp.flush().context("flush ssh key tmp")?;
    let f = tmp.persist(path).context("persist ssh key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = f.metadata()?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    let _ = f;
    Ok(())
}

fn openssh_public_line(kp: &ed25519_compact::KeyPair) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    // OpenSSH ssh-ed25519 public format:
    //   string  "ssh-ed25519"
    //   string  <32-byte raw pubkey>
    let mut wire: Vec<u8> = Vec::new();
    write_ssh_string(&mut wire, b"ssh-ed25519");
    write_ssh_string(&mut wire, kp.pk.as_ref());
    let b64 = STANDARD.encode(&wire);
    format!("ssh-ed25519 {b64} avocado-vm\n")
}

fn openssh_private_pem(kp: &ed25519_compact::KeyPair) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    // openssh-key-v1 unencrypted format. See PROTOCOL.key in OpenSSH source.
    // Structure (all "string" types are uint32 length + bytes):
    //   "openssh-key-v1\0"        (literal)
    //   string  ciphername  ("none")
    //   string  kdfname     ("none")
    //   string  kdfoptions  ("")
    //   uint32  number_of_keys = 1
    //   string  publickey1 = (ssh-ed25519 + raw pk)
    //   string  privatekeyblock1 = (
    //       uint32 checkint
    //       uint32 checkint     (must equal previous)
    //       string keytype      "ssh-ed25519"
    //       string pubkey-raw   (32 bytes)
    //       string privkey-raw  (64 bytes = priv32 || pub32)
    //       string comment      "avocado-vm"
    //       padding (1..n to round to cipher block size; "none" uses 8)
    //   )
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(b"openssh-key-v1\0");
    write_ssh_string(&mut body, b"none"); // ciphername
    write_ssh_string(&mut body, b"none"); // kdfname
    write_ssh_string(&mut body, b""); // kdfoptions
    write_u32(&mut body, 1); // number_of_keys

    // public key block
    let mut pubblock: Vec<u8> = Vec::new();
    write_ssh_string(&mut pubblock, b"ssh-ed25519");
    write_ssh_string(&mut pubblock, kp.pk.as_ref());
    write_ssh_string(&mut body, &pubblock);

    // private key block
    let mut privblock: Vec<u8> = Vec::new();
    let checkint: u32 = rand::random();
    write_u32(&mut privblock, checkint);
    write_u32(&mut privblock, checkint);
    write_ssh_string(&mut privblock, b"ssh-ed25519");
    write_ssh_string(&mut privblock, kp.pk.as_ref());
    // OpenSSH stores priv as a 64-byte concatenation (seed||pub).
    let mut full_priv = Vec::with_capacity(64);
    full_priv.extend_from_slice(kp.sk.as_ref());
    write_ssh_string(&mut privblock, &full_priv);
    write_ssh_string(&mut privblock, b"avocado-vm");
    // Padding to multiple of 8 (cipher block size for "none")
    let mut pad_byte: u8 = 1;
    while !privblock.len().is_multiple_of(8) {
        privblock.push(pad_byte);
        pad_byte += 1;
    }
    write_ssh_string(&mut body, &privblock);

    let b64 = STANDARD.encode(&body);
    // Wrap at 70 cols like ssh-keygen does
    let wrapped: String = b64
        .as_bytes()
        .chunks(70)
        .map(std::str::from_utf8)
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{wrapped}\n-----END OPENSSH PRIVATE KEY-----\n")
}

fn write_ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}
fn write_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

/// Write `~/.avocado/vm/ssh-config` with a `Host avocado-vm` stanza pinned
/// to the current port + CLI-managed key + known_hosts. Lives in our own
/// state dir only; we never touch `~/.ssh/config`. Power users can opt in
/// with `ssh -F ~/.avocado/vm/ssh-config avocado-vm`.
fn write_ssh_config(paths: &VmPaths, ssh_port: u16) -> Result<()> {
    let content = format!(
        "Host avocado-vm\n  HostName 127.0.0.1\n  Port {ssh_port}\n  User root\n  IdentityFile {}\n  UserKnownHostsFile {}\n  StrictHostKeyChecking no\n  PasswordAuthentication no\n  BatchMode yes\n  LogLevel ERROR\n",
        paths.ssh_key().display(),
        paths.known_hosts().display(),
    );
    std::fs::write(paths.ssh_config(), content)
        .with_context(|| format!("writing {}", paths.ssh_config().display()))?;
    Ok(())
}

/// Ask QEMU via QMP whether the VM is currently paused. Returns
/// `Some(true)` for paused, `Some(false)` for any non-paused running
/// state, and `None` if the QMP socket is unreachable. Short timeout
/// (~500ms) so a wedged QEMU doesn't make `vm status` hang.
async fn probe_paused(paths: &VmPaths) -> Option<bool> {
    let qmp = paths.qmp_endpoint();
    if !qmp.exists() {
        return None;
    }
    let probe = async {
        let mut client = QmpClient::connect_endpoint(&qmp).await.ok()?;
        let v = client.execute("query-status", None).await.ok()?;
        v.get("status")
            .and_then(|s| s.as_str())
            .map(|s| s == "paused")
    };
    tokio::time::timeout(Duration::from_millis(500), probe)
        .await
        .ok()
        .flatten()
}

/// Default idle timeout in seconds when neither config nor env var sets
/// one. One minute strikes a balance between freeing host CPU promptly
/// when the user steps away from active work and not pausing mid-pause
/// during normal SSH/docker bursts. Users with snappier wake budgets
/// can lower via `avocado vm config set idle.hibernate_after_secs N`.
const DEFAULT_IDLE_AFTER_SECS: u64 = 60;

/// Resolve the hibernate timeout. Env var wins (one-shot override for
/// experimentation), else the persisted `idle.hibernate_after_secs`,
/// else the default. `0` disables hibernation while keeping the proxy
/// up — useful for isolating proxy issues from QMP issues.
fn resolve_idle_after_secs(paths: &VmPaths) -> u64 {
    if let Ok(raw) = std::env::var("AVOCADO_VM_IDLE_HIBERNATE_SECS") {
        if let Ok(parsed) = raw.parse::<u64>() {
            return parsed;
        }
    }
    if let Ok(cfg) = super::config::VmConfig::load(paths) {
        if let Some(idle) = &cfg.idle {
            if let Some(v) = idle.hibernate_after_secs {
                return v;
            }
        }
    }
    DEFAULT_IDLE_AFTER_SECS
}

/// Spawn `avocado vm supervise` as a detached child. Same daemonization
/// pattern as QEMU (setsid + null stdio), pid recorded so `stop_inner`
/// can take it down before QEMU. We re-exec the running binary
/// (`std::env::current_exe`) rather than expecting an installed
/// `avocado` on PATH — that way a `cargo run` or out-of-tree binary
/// supervises itself instead of pulling in a stale system copy.
/// Best-effort SIGTERM → SIGKILL on the supervisor pid, then remove
/// its pidfile + internal-ssh-port marker. Idempotent — missing
/// pidfile / dead pid is a no-op.
///
/// On Windows there is no SIGTERM for the supervisor to catch, so it cannot
/// resume a paused VM or stop its ssh tunnel on the way out. The tunnel is
/// its child, so the supervisor is ended as a process tree; a paused VM is
/// fine because the caller then stops QEMU over QMP, which answers while
/// the vCPUs are halted.
fn stop_supervisor(paths: &VmPaths) {
    let pidfile = paths.supervisor_pid();
    if let Ok(raw) = std::fs::read_to_string(&pidfile) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if state::pid_alive(pid) {
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    let _ = std::process::Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }
                send_signal(pid, SIGTERM);
                for _ in 0..20 {
                    if !state::pid_alive(pid) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if state::pid_alive(pid) {
                    send_signal(pid, SIGKILL);
                }
            }
        }
    }
    let _ = std::fs::remove_file(pidfile);
    let _ = std::fs::remove_file(paths.internal_ssh_port_file());
    let _ = std::fs::remove_file(paths.infra_ssh_port_file());
}

const SUPERVISOR_ATTEMPTS: u32 = 3;

/// Runs `spawn` with the supervisor's two listening ports until it reports
/// the supervisor listening. The ports were probed free and released some
/// time ago, so another process can take one before the supervisor binds it;
/// the supervisor then exits at once and no wait helps. Each retry draws a
/// fresh infra port, and a fresh user port too unless `--ssh-port` fixed it,
/// and records them where `vm start` recorded the first pair. Returns the
/// user port that ended up serving.
async fn start_supervisor<F, Fut>(
    paths: &VmPaths,
    (mut user_port, mut infra_port): (u16, u16),
    redraw_user_port: bool,
    spawn: F,
) -> Result<u16>
where
    F: Fn(u16, u16) -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    for attempt in 1..=SUPERVISOR_ATTEMPTS {
        if spawn(user_port, infra_port).await? {
            return Ok(user_port);
        }
        if attempt == SUPERVISOR_ATTEMPTS {
            break;
        }
        infra_port = qemu::pick_free_port()?;
        std::fs::write(paths.infra_ssh_port_file(), infra_port.to_string())
            .with_context(|| format!("writing {}", paths.infra_ssh_port_file().display()))?;
        if redraw_user_port {
            user_port = qemu::pick_free_port()?;
            state::write_ssh_port(paths, user_port)?;
            write_ssh_config(paths, user_port)?;
        }
    }
    bail!(
        "hibernation supervisor exited before it listened, {SUPERVISOR_ATTEMPTS} times \
         (see {})",
        paths.supervisor_log().display()
    )
}

/// Spawns the supervisor and waits for it to bind all listeners. Returns
/// `false` when it exited first, and `true` otherwise, including when it is
/// merely slow (warned about, since `vm start` carries on).
async fn spawn_supervisor(
    paths: &VmPaths,
    user_port: u16,
    internal_port: u16,
    infra_port: u16,
    idle_after_secs: u64,
) -> Result<bool> {
    let exe = std::env::current_exe().context("locating current avocado binary")?;
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args([
        "vm",
        "supervise",
        "--user-port",
        &user_port.to_string(),
        "--internal-port",
        &internal_port.to_string(),
        "--infra-port",
        &infra_port.to_string(),
        "--qmp-socket",
        &paths.qmp_socket().to_string_lossy(),
        "--idle-after-secs",
        &idle_after_secs.to_string(),
        "--pid-file",
        &paths.supervisor_pid().to_string_lossy(),
        "--docker-socket",
        &paths.docker_socket().to_string_lossy(),
        "--docker-socket-internal",
        &paths.docker_socket_internal().to_string_lossy(),
        "--docker-socket-stream",
        &paths.docker_socket_stream().to_string_lossy(),
        "--ssh-key",
        &paths.ssh_key().to_string_lossy(),
        "--known-hosts",
        &paths.known_hosts().to_string_lossy(),
    ]);
    // Append the supervisor's stderr to ~/.avocado/vm/supervisor.log so
    // pause/resume events are recoverable post-mortem. `tail -F` is
    // robust to the file appearing only after first launch.
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.supervisor_log())
        .with_context(|| format!("opening {}", paths.supervisor_log().display()))?;
    let log_dup = log.try_clone().context("cloning supervisor log handle")?;
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(log);
    cmd.stderr(log_dup);
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    // Detached on Windows the same way QEMU is (see qemu::spawn_detached).
    #[cfg(windows)]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        state::stop_std_handle_inheritance();
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn supervisor: {}", exe.display()))?;
    let spawn_pid = child.id().unwrap_or(0);

    // A TCP probe can reach an unrelated listener that won the bind
    // race. The supervisor writes its PID only after every bind succeeds.
    let pid_file = paths.supervisor_pid();
    let expected = spawn_pid.to_string();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let ready = std::fs::read_to_string(&pid_file).is_ok_and(|pid| pid == expected);
        if child.try_wait()?.is_some() {
            return Ok(false);
        }
        if ready {
            return Ok(true);
        }
        if std::time::Instant::now() >= deadline {
            // Don't fail the whole boot — log + carry on with whatever
            // the supervisor managed to do. Worst case the user-facing
            // port refuses connections and the user sees a normal SSH
            // connection error.
            crate::utils::output::print_warning_stderr(
                &format!(
                    "hibernation supervisor (pid {spawn_pid}) didn't signal readiness within 5s; \
                     proxy may be down. SSH may not work until you restart with `vm stop && vm start`."
                ),
            );
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest_with_var(var_file: &str, var_sha: &str) -> Manifest {
        serde_json::from_value(json!({
            "format": "avocado-direct",
            "format_version": 1,
            "platform": "avocado-qemuarm64",
            "architecture": "arm64",
            "artifacts": {
                "kernel": { "file": "Image", "sha256": "00", "type": "kernel" },
                "var": {
                    "file": var_file,
                    "sha256": var_sha,
                    "type": "btrfs",
                    "update_policy": "seed_only"
                }
            },
            "cmdline_default": "console=ttyAMA0"
        }))
        .unwrap()
    }

    /// Builds a VM state dir + artifact dir. `pending` seeds
    /// `runtime.pending_var_seed_sha`; `live_disk` controls whether the
    /// VM has ever started.
    fn fixture(
        pending: Option<&str>,
        live_disk: bool,
        seed_on_disk: bool,
    ) -> (tempfile::TempDir, VmPaths, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = VmPaths::at(tmp.path().join("state"));
        paths.ensure().unwrap();

        if live_disk {
            std::fs::write(paths.var_disk(), b"live").unwrap();
        }
        if let Some(sha) = pending {
            let mut cfg = super::super::config::VmConfig::default();
            cfg.runtime
                .get_or_insert_with(Default::default)
                .pending_var_seed_sha = Some(sha.to_string());
            cfg.save(&paths).unwrap();
        }

        let artifact_dir = tmp.path().join("artifacts");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        if seed_on_disk {
            std::fs::write(artifact_dir.join("var-new.btrfs"), b"seed").unwrap();
        }
        (tmp, paths, artifact_dir)
    }

    #[test]
    fn pending_seed_resolves_when_everything_lines_up() {
        let (_t, paths, art) = fixture(Some("newsha"), true, true);
        let got =
            resolve_pending_var_seed(&paths, &manifest_with_var("var-new.btrfs", "newsha"), &art);
        assert_eq!(got, Some(("newsha".to_string(), art.join("var-new.btrfs"))));
    }

    #[test]
    fn no_marker_means_no_seed_drive() {
        let (_t, paths, art) = fixture(None, true, true);
        assert!(resolve_pending_var_seed(
            &paths,
            &manifest_with_var("var-new.btrfs", "newsha"),
            &art
        )
        .is_none());
    }

    /// The fsid-collision guard. Without a live disk, `seed_var_disk`
    /// byte-copies this very seed into place; attaching the source
    /// alongside the copy shows the kernel two devices with one btrfs
    /// fsid, which it reads as a single multi-device filesystem.
    #[test]
    fn a_never_started_vm_never_attaches_the_seed_it_was_copied_from() {
        let (_t, paths, art) = fixture(Some("newsha"), false, true);
        assert!(resolve_pending_var_seed(
            &paths,
            &manifest_with_var("var-new.btrfs", "newsha"),
            &art
        )
        .is_none());
    }

    /// A marker left over from an install that has since been replaced
    /// would sync state from a release the VM isn't running.
    #[test]
    fn a_marker_that_outlived_its_install_is_ignored() {
        let (_t, paths, art) = fixture(Some("oldsha"), true, true);
        assert!(resolve_pending_var_seed(
            &paths,
            &manifest_with_var("var-new.btrfs", "newsha"),
            &art
        )
        .is_none());
    }

    #[test]
    fn a_missing_seed_file_is_not_attached() {
        let (_t, paths, art) = fixture(Some("newsha"), true, false);
        assert!(resolve_pending_var_seed(
            &paths,
            &manifest_with_var("var-new.btrfs", "newsha"),
            &art
        )
        .is_none());
    }

    /// Runs `start_supervisor` against a spawner that reports the supervisor
    /// exited for the first `exits` calls, and returns the result, the
    /// (user, infra) pair of every call, and the state dir.
    async fn start_after(
        exits: usize,
        redraw_user_port: bool,
    ) -> (Result<u16>, Vec<(u16, u16)>, VmPaths, tempfile::TempDir) {
        let (tmp, paths, _) = fixture(None, false, false);
        let calls = std::sync::Mutex::new(Vec::new());
        let res = start_supervisor(&paths, (1111, 2222), redraw_user_port, |u, i| {
            let n = {
                let mut c = calls.lock().unwrap();
                c.push((u, i));
                c.len()
            };
            async move { Ok(n > exits) }
        })
        .await;
        (res, calls.into_inner().unwrap(), paths, tmp)
    }

    #[tokio::test]
    async fn a_supervisor_that_exits_is_retried_on_the_ports_recorded_for_it() {
        let (res, calls, paths, _t) = start_after(2, true).await;
        let (user, infra) = *calls.last().unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], (1111, 2222));
        assert_eq!(res.unwrap(), user);
        assert_eq!(state::read_ssh_port(&paths).unwrap(), Some(user));
        assert_eq!(
            std::fs::read_to_string(paths.infra_ssh_port_file()).unwrap(),
            infra.to_string()
        );
        assert!(std::fs::read_to_string(paths.ssh_config())
            .unwrap()
            .contains(&format!("Port {user}\n")));
    }

    #[tokio::test]
    async fn a_user_port_fixed_by_the_caller_is_not_redrawn() {
        let (res, calls, _paths, _t) = start_after(1, false).await;
        assert_eq!(res.unwrap(), 1111);
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|(user, _)| *user == 1111));
    }

    #[tokio::test]
    async fn a_supervisor_that_always_exits_fails_after_the_attempt_limit() {
        let (res, calls, paths, _t) = start_after(usize::MAX, true).await;
        assert_eq!(calls.len() as u32, SUPERVISOR_ATTEMPTS);
        let err = format!("{:#}", res.unwrap_err());
        assert!(
            err.contains("hibernation supervisor exited before it listened"),
            "{err}"
        );
        assert!(err.contains(&paths.supervisor_log().display().to_string()));
    }
}
