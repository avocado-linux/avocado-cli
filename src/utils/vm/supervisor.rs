//! Host-side hibernation supervisor for the helper VM.
//!
//! Architecturally a small proxy server with QMP-driven lifecycle.
//! QEMU is launched with its SSH hostfwd bound to a loopback-only
//! "internal" port; the supervisor listens on the user-facing port
//! (the one in `~/.avocado/vm/ssh-port`) and pipes accepted
//! connections through to the internal port. Doing it this way means
//! *we* see every incoming connection, which gives us:
//!
//! 1. **Idle detection** — when no proxied connection has been active
//!    for `idle_after_secs`, we send QMP `stop` to halt all vCPU
//!    threads. Host CPU drops to ~0%; guest RAM stays resident.
//! 2. **Wake-on-connect** — on the next incoming TCP, we send QMP
//!    `cont` *before* opening the inner connection. The guest resumes
//!    in-place and the SSH handshake completes ~100ms later than it
//!    would on a live VM.
//!
//! The supervisor also owns the user-facing **docker socket**
//! (`~/.avocado/vm/docker.sock`). On any incoming docker client
//! connection it ensures (a) the VM is awake and (b) a single
//! supervisor-managed `ssh -L` tunnel is running between an internal
//! sock (`docker.sock.internal`) and `/run/docker.sock` in the guest,
//! then pipes the client through. The tunnel comes up on wake and is
//! torn down on pause so QEMU can sleep cleanly.
//!
//! Lifecycle: spawned by `lifecycle::start` after QEMU is reachable,
//! killed by `lifecycle::stop` before QEMU. The subcommand entry point
//! lives in `commands::vm::supervise` — this module is the loop it
//! runs.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use super::endpoint::Endpoint;
use super::qmp::QmpClient;
use super::state;

// ─── Local docker endpoints ──────────────────────────────────────────
//
// The docker-facing sockets are Unix sockets on Unix hosts. Windows has no
// usable equivalent here (`docker.exe` does not speak `unix://`, `ssh -L`
// cannot bind one), so there each becomes a loopback TCP port recorded in
// the file of the same stem: `docker.sock` -> `docker.port`,
// `docker-stream.sock` -> `docker-stream.port`. The tunnel's own local end
// is a port held in memory.

/// A connected byte stream, whichever transport it came from.
trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
type BoxDuplex = Box<dyn Duplex>;

/// The port file that stands for `socket` on Windows.
#[cfg(not(unix))]
fn port_file_for(socket: &Path) -> PathBuf {
    socket.with_extension("port")
}

/// Listener for a user-facing docker endpoint named by its socket path.
struct LocalListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(not(unix))]
    inner: TcpListener,
}

impl LocalListener {
    async fn bind(socket: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            // Stale Unix socket would refuse bind; ours is owned by us
            // across restarts.
            let _ = std::fs::remove_file(socket);
            let inner = tokio::net::UnixListener::bind(socket)
                .with_context(|| format!("binding {}", socket.display()))?;
            Ok(Self { inner })
        }
        #[cfg(not(unix))]
        {
            let inner = TcpListener::bind(("127.0.0.1", 0))
                .await
                .context("binding a loopback port for docker")?;
            let port = inner.local_addr()?.port();
            let file = port_file_for(socket);
            std::fs::write(&file, port.to_string())
                .with_context(|| format!("writing {}", file.display()))?;
            Ok(Self { inner })
        }
    }

    async fn accept(&self) -> std::io::Result<BoxDuplex> {
        let (stream, _) = self.inner.accept().await?;
        Ok(Box::new(stream))
    }

    /// Where this listener is reachable, for the log.
    fn describe(&self, socket: &Path) -> String {
        #[cfg(unix)]
        {
            socket.display().to_string()
        }
        #[cfg(not(unix))]
        {
            let port = self.inner.local_addr().map(|a| a.port()).unwrap_or(0);
            format!("127.0.0.1:{port} ({})", port_file_for(socket).display())
        }
    }
}

/// Log a supervisor event with a UTC timestamp prefix. Timestamps make
/// pause/wake cycles in `~/.avocado/vm/supervisor.log` legible without
/// having to correlate against shell history.
macro_rules! slog {
    ($($arg:tt)*) => {{
        eprintln!("[{}] supervisor: {}", chrono::Utc::now().to_rfc3339(), format_args!($($arg)*))
    }};
}

/// Arguments passed from the `avocado vm supervise` subcommand into the
/// supervisor loop. Plain owned data so the caller can construct it from
/// clap-parsed flags without leaking lifetimes.
#[derive(Debug, Clone)]
pub struct RunArgs {
    /// External TCP port the supervisor listens on. Today this is the
    /// SSH port that everything else (`vm shell`, Avocado.app)
    /// connects to.
    pub user_port: u16,
    /// Loopback port QEMU's `hostfwd` binds to. Only the supervisor
    /// connects here.
    pub internal_port: u16,
    /// QMP control socket.
    pub qmp_socket: PathBuf,
    /// How long with no active connections before we halt the vCPUs.
    pub idle_after_secs: u64,
    /// Path to write our pid so the lifecycle layer can kill us later.
    pub pid_file: PathBuf,
    /// Host path for the user-facing docker socket. Supervisor owns it.
    pub docker_socket: PathBuf,
    /// Host path the supervisor's SSH `-L` tunnel binds to; only the
    /// docker proxy connects here.
    pub docker_socket_internal: PathBuf,
    /// "Infrastructure" TCP lane — second user-facing port that
    /// wakes the VM on connect but does NOT count toward idle.
    /// Used by long-lived telemetry channels (Avocado.app's agent SSH
    /// tunnel) so they don't pin the VM awake.
    pub infra_port: u16,
    /// "Infrastructure" docker socket. Same SSH `-L` tunnel as
    /// `docker_socket`, but accepted connections here don't count
    /// toward idle — meant for `GET /events` style streaming
    /// subscriptions.
    pub docker_socket_stream: PathBuf,
    /// SSH private key for tunneling to the guest.
    pub ssh_key: PathBuf,
    /// known_hosts file the SSH tunnel uses.
    pub known_hosts: PathBuf,
}

struct State {
    paused: AtomicBool,
    active_conns: AtomicUsize,
    last_activity_ms: AtomicI64,
    qmp_socket: PathBuf,
    idle_threshold_ms: i64,
    args: RunArgs,
    /// SSH `-L` tunnel child pid, if running. Mutex serializes
    /// spawn/kill so a pause/wake race doesn't leak a child.
    tunnel: Mutex<Option<u32>>,
    /// Windows: loopback port the tunnel's local end listens on, 0 while
    /// the tunnel is down. (On Unix that end is `docker_socket_internal`.)
    #[cfg(not(unix))]
    tunnel_port: std::sync::atomic::AtomicU16,
    /// Serializes QMP stop/cont so racing wake-and-pause attempts
    /// can't leave the supervisor's `paused` flag out of sync with
    /// QEMU's actual state.
    qmp_lock: Mutex<()>,
}

impl State {
    fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// QMP `cont` only — bring vCPUs back to running. Idempotent and
    /// fast (single QMP round-trip). Does NOT touch the SSH tunnel:
    /// TCP-proxy callers don't need it, and bundling it would make
    /// every SSH probe wait 8s on tunnel spawn during boot.
    ///
    /// On macOS, fires `vm.notify.woke` to Avocado.app after the
    /// successful `cont` so the desktop can re-attach USB devices that
    /// the host-side USB/IP helper may have dropped while the VM was
    /// paused (the helper times out reading from a frozen guest, drops
    /// the IOUSBHost claim, and leaves vhci_hcd holding a dead FD).
    /// The notification is best-effort; if the desktop isn't running,
    /// it's a silent no-op.
    async fn wake(self: &Arc<Self>) -> Result<()> {
        let _guard = self.qmp_lock.lock().await;
        if self.paused.load(Ordering::Relaxed) {
            qmp_send(&self.qmp_socket, "cont", None)
                .await
                .context("QMP cont")?;
            self.paused.store(false, Ordering::Relaxed);
            slog!("resumed VM on incoming connection");
            notify_woke().await;
        }
        Ok(())
    }

    /// Halt the VM and tear down the tunnel so QEMU isn't holding any
    /// kernel-side state that the guest can't service while paused.
    /// `false` when it turned out not to be idle any more: the idle check
    /// ran before the lock, and a connection or an outside wake can have
    /// come in since.
    async fn pause(self: &Arc<Self>) -> Result<bool> {
        let _guard = self.qmp_lock.lock().await;
        if self.paused.load(Ordering::Relaxed) || !self.idle() {
            return Ok(false);
        }
        // Tear down tunnel first; its SSH keepalives would otherwise
        // timeout while QEMU is stopped and the child would die in
        // a way we can't tell apart from a real failure.
        self.kill_tunnel().await;
        qmp_send(&self.qmp_socket, "stop", None)
            .await
            .context("QMP stop")?;
        self.paused.store(true, Ordering::Relaxed);
        // An infra-lane `ensure_tunnel` that started before the flag was set
        // can have brought one back up; it holds the tunnel lock until done.
        self.kill_tunnel().await;
        Ok(true)
    }

    /// No connection open and none for the idle threshold.
    fn idle(&self) -> bool {
        self.active_conns.load(Ordering::Relaxed) == 0
            && now_ms() - self.last_activity_ms.load(Ordering::Relaxed) >= self.idle_threshold_ms
    }

    /// Clear a stale `paused`: something other than this supervisor (the
    /// desktop waking a hibernated VM with its own QMP `cont`) can resume a
    /// VM it paused. Restarts the idle clock so that VM gets its full
    /// window before the next pause.
    async fn sync_paused(self: &Arc<Self>) {
        if !self.paused.load(Ordering::Relaxed) {
            return;
        }
        let _guard = self.qmp_lock.lock().await;
        let running = async {
            let mut client = QmpClient::connect(&self.qmp_socket).await.ok()?;
            let status = client.execute("query-status", None).await.ok()?;
            status["running"].as_bool()
        };
        if running.await == Some(true) {
            // Fresh clock first, so the idle watcher never sees the VM awake
            // with its pre-pause timestamp.
            self.touch();
            self.paused.store(false, Ordering::Relaxed);
            slog!("VM was resumed outside the supervisor");
        }
    }

    /// Spawn the SSH `-L` tunnel if it's not already running. Polls
    /// briefly for the local socket to appear so callers can proceed
    /// to `connect()` immediately on return.
    /// Whether the tunnel's local end is there to connect to.
    fn tunnel_is_up(&self) -> bool {
        #[cfg(unix)]
        {
            self.args.docker_socket_internal.exists()
        }
        #[cfg(not(unix))]
        {
            self.tunnel_port.load(Ordering::Relaxed) != 0
        }
    }

    /// Forget the tunnel's local end (after the ssh child is gone).
    fn clear_tunnel_end(&self) {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.args.docker_socket_internal);
        }
        #[cfg(not(unix))]
        {
            self.tunnel_port.store(0, Ordering::Relaxed);
        }
    }

    /// Connect to the tunnel's local end.
    async fn connect_tunnel(&self) -> Result<BoxDuplex> {
        #[cfg(unix)]
        {
            let s = tokio::net::UnixStream::connect(&self.args.docker_socket_internal)
                .await
                .with_context(|| {
                    format!(
                        "connecting to docker tunnel sock {}",
                        self.args.docker_socket_internal.display()
                    )
                })?;
            Ok(Box::new(s))
        }
        #[cfg(not(unix))]
        {
            let port = self.tunnel_port.load(Ordering::Relaxed);
            let s = TcpStream::connect(("127.0.0.1", port))
                .await
                .with_context(|| format!("connecting to docker tunnel port {port}"))?;
            Ok(Box::new(s))
        }
    }

    async fn ensure_tunnel(self: &Arc<Self>) -> Result<()> {
        let mut lock = self.tunnel.lock().await;
        if self.paused.load(Ordering::Relaxed) {
            return Err(anyhow::anyhow!("VM is paused"));
        }
        if let Some(pid) = *lock {
            if state::pid_alive(pid) && self.tunnel_is_up() {
                return Ok(());
            }
            // stale handle; clean up before respawning
            send_signal(pid, SIGTERM);
            self.clear_tunnel_end();
        }
        // The tunnel's local end: the internal Unix socket, or on Windows a
        // free loopback port.
        #[cfg(unix)]
        let local_spec = {
            let _ = std::fs::remove_file(&self.args.docker_socket_internal);
            self.args.docker_socket_internal.display().to_string()
        };
        #[cfg(not(unix))]
        let candidate_port = super::qemu::pick_free_port()?;
        #[cfg(not(unix))]
        let local_spec = format!("127.0.0.1:{candidate_port}");

        let pid = spawn_ssh_tunnel(&self.args, &local_spec)?;
        // Wait for the local end to materialize — ssh -L creates it
        // only after authentication completes.
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            #[cfg(unix)]
            let ready = self.args.docker_socket_internal.exists();
            #[cfg(not(unix))]
            let ready = TcpStream::connect(("127.0.0.1", candidate_port))
                .await
                .is_ok();
            if ready {
                #[cfg(not(unix))]
                self.tunnel_port.store(candidate_port, Ordering::Relaxed);
                *lock = Some(pid);
                slog!("docker tunnel up (pid {pid})");
                return Ok(());
            }
            if !state::pid_alive(pid) {
                return Err(anyhow::anyhow!(
                    "ssh tunnel exited before docker socket appeared"
                ));
            }
            if std::time::Instant::now() >= deadline {
                send_signal(pid, SIGTERM);
                return Err(anyhow::anyhow!(
                    "timed out waiting for docker tunnel to come up"
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn kill_tunnel(self: &Arc<Self>) {
        let mut lock = self.tunnel.lock().await;
        if let Some(pid) = lock.take() {
            send_signal(pid, SIGTERM);
            // Don't block long; ssh dies quickly on SIGTERM.
            for _ in 0..20 {
                if !state::pid_alive(pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if state::pid_alive(pid) {
                send_signal(pid, SIGKILL);
            }
        }
        self.clear_tunnel_end();
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

const SIGTERM: libc::c_int = 15;
const SIGKILL: libc::c_int = 9;

fn send_signal(pid: u32, sig: libc::c_int) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, sig);
    }
    // No signals on Windows: either request ends the process.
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

/// Run the supervisor loop until killed.
pub async fn run(args: RunArgs) -> Result<()> {
    let state = Arc::new(State {
        paused: AtomicBool::new(false),
        active_conns: AtomicUsize::new(0),
        last_activity_ms: AtomicI64::new(now_ms()),
        qmp_socket: args.qmp_socket.clone(),
        idle_threshold_ms: (args.idle_after_secs.saturating_mul(1000)) as i64,
        tunnel: Mutex::new(None),
        #[cfg(not(unix))]
        tunnel_port: std::sync::atomic::AtomicU16::new(0),
        qmp_lock: Mutex::new(()),
        args: args.clone(),
    });

    // Tunnel comes up lazily on first docker conn (handle_docker calls
    // ensure_tunnel). Spawning eagerly here would race against guest
    // sshd boot: the SSH handshake fails for ~30s after QEMU starts,
    // and during that time the supervisor's TCP listener wouldn't bind
    // (this function blocks on tunnel polling), making the whole boot
    // cascade fail.

    let tcp_listener = TcpListener::bind(("127.0.0.1", args.user_port))
        .await
        .with_context(|| format!("binding 127.0.0.1:{}", args.user_port))?;
    eprintln!(
        "supervisor: TCP listening on 127.0.0.1:{} → 127.0.0.1:{} (idle {} s)",
        args.user_port, args.internal_port, args.idle_after_secs
    );

    let unix_listener = LocalListener::bind(&args.docker_socket).await?;
    eprintln!(
        "supervisor: docker listening on {} → SSH→/run/docker.sock",
        unix_listener.describe(&args.docker_socket)
    );

    // Infrastructure TCP lane — wakes the VM on connect, proxies to the
    // same internal hostfwd, but does NOT count toward idle. Long-lived
    // telemetry channels (desktop's agent SSH tunnel, future event-stream
    // consumers) connect here so they don't pin the VM awake.
    let infra_tcp_listener = TcpListener::bind(("127.0.0.1", args.infra_port))
        .await
        .with_context(|| format!("binding 127.0.0.1:{}", args.infra_port))?;
    eprintln!(
        "supervisor: infra TCP listening on 127.0.0.1:{} → 127.0.0.1:{} (idle-exempt)",
        args.infra_port, args.internal_port
    );

    // Infrastructure docker socket — same SSH tunnel, doesn't count toward
    // idle. Meant for `GET /events` streaming subscriptions.
    let infra_unix_listener = LocalListener::bind(&args.docker_socket_stream).await?;
    eprintln!(
        "supervisor: infra docker listening on {} → SSH→/run/docker.sock (idle-exempt)",
        infra_unix_listener.describe(&args.docker_socket_stream)
    );

    // vm start treats our PID as the readiness signal. Publish it only
    // once we own all four listeners, including the infra Docker socket.
    std::fs::write(&args.pid_file, std::process::id().to_string())
        .with_context(|| format!("writing {}", args.pid_file.display()))?;

    if args.idle_after_secs > 0 {
        let state_t = state.clone();
        tokio::spawn(async move {
            idle_watcher(state_t).await;
        });
    }

    // Signal handler: on SIGTERM/SIGINT, restore the VM to a usable
    // state (resumed + tunnel down) so the next start doesn't trip
    // over a paused VM with no supervisor to wake it.
    let state_sig = state.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_term().await {
            slog!("signal handler error: {e:#}");
            return;
        }
        let _ = state_sig.wake().await; // ensure VM is resumed before we exit
        state_sig.kill_tunnel().await;
        std::process::exit(0);
    });

    // Main accept loop: select between TCP/Unix user-facing listeners
    // (counted) and the two infra listeners (idle-exempt). Spawned
    // tasks own their connection through close.
    loop {
        tokio::select! {
            res = tcp_listener.accept() => {
                let (sock, peer) = match res {
                    Ok(v) => v,
                    Err(e) => { slog!("TCP accept error: {e:#}"); continue; }
                };
                let s = state.clone();
                let internal_port = args.internal_port;
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(sock, internal_port, s, /* count */ true).await {
                        slog!("TCP conn {peer} error: {e:#}");
                    }
                });
            }
            res = infra_tcp_listener.accept() => {
                let (sock, peer) = match res {
                    Ok(v) => v,
                    Err(e) => { slog!("infra TCP accept error: {e:#}"); continue; }
                };
                let s = state.clone();
                let internal_port = args.internal_port;
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(sock, internal_port, s, /* count */ false).await {
                        slog!("infra TCP conn {peer} error: {e:#}");
                    }
                });
            }
            res = unix_listener.accept() => {
                let sock = match res {
                    Ok(v) => v,
                    Err(e) => { slog!("Unix accept error: {e:#}"); continue; }
                };
                let s = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_docker(sock, s, /* count */ true).await {
                        slog!("docker conn error: {e:#}");
                    }
                });
            }
            res = infra_unix_listener.accept() => {
                let sock = match res {
                    Ok(v) => v,
                    Err(e) => { slog!("infra Unix accept error: {e:#}"); continue; }
                };
                let s = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_docker(sock, s, /* count */ false).await {
                        slog!("infra docker conn error: {e:#}");
                    }
                });
            }
        }
    }
}

/// Proxy a TCP connection from a user-facing or infra listener to QEMU's
/// internal hostfwd.
///
/// `count`-true: user-facing traffic (a real SSH session, etc.) —
/// bumps `active_conns` + activity time, and calls `wake()` to bring
/// the VM out of hibernation. Drives the VM lifecycle.
///
/// `count`-false: infrastructure (long-lived telemetry like the
/// desktop's agent SSH tunnel) — does NOT touch activity counters and
/// does NOT wake the VM. Just opportunistically uses the VM if it's
/// already running. Otherwise the inner connect to `internal_port`
/// succeeds (QEMU slirp accepts) but bytes queue without delivery; the
/// caller times out and retries with backoff. Keeps hibernation
/// intact: only real user activity can wake the VM.
async fn handle_tcp(
    mut incoming: TcpStream,
    internal_port: u16,
    state: Arc<State>,
    count: bool,
) -> Result<()> {
    if count {
        state.active_conns.fetch_add(1, Ordering::Relaxed);
        state.touch();
        if let Err(e) = state.wake().await {
            slog!("wake failed: {e}");
        }
    }

    let mut inner = TcpStream::connect(("127.0.0.1", internal_port))
        .await
        .with_context(|| format!("connecting to internal port {internal_port}"))?;
    let res = tokio::io::copy_bidirectional(&mut incoming, &mut inner).await;
    let _ = incoming.shutdown().await;
    let _ = inner.shutdown().await;

    if count {
        state.active_conns.fetch_sub(1, Ordering::Relaxed);
        state.touch();
    }
    classify_close(res)
}

/// Proxy a docker client to the supervisor-managed SSH tunnel.
///
/// `count`-true: user-facing docker call (avocado build, docker ps from
/// the user shell, etc.) — wakes VM + brings tunnel up if needed,
/// counts toward idle. The VM stays awake until the call finishes.
///
/// `count`-false: infrastructure (containers watcher's `/events` stream,
/// snapshot refreshes) — does NOT wake the VM. With the tunnel up it
/// connects to it; with it down it returns a fast error, and if the VM is
/// awake it also brings the tunnel up in the background for the caller's
/// retry. A paused VM stays paused: this is what lets hibernation actually
/// stick when the desktop is open, since the watcher's reconnect attempts
/// can't pin the VM awake by themselves, only user activity can.
async fn handle_docker(mut client: BoxDuplex, state: Arc<State>, count: bool) -> Result<()> {
    if count {
        state.active_conns.fetch_add(1, Ordering::Relaxed);
        state.touch();
        state.wake().await.context("waking VM for docker conn")?;
        state
            .ensure_tunnel()
            .await
            .context("bringing docker tunnel up")?;
    } else if !state.tunnel_is_up() {
        // Infra: tunnel not currently up. Fail fast — caller (likely
        // ContainersWatcher) backs off and retries. The VM can be awake
        // without a tunnel (resumed by the TCP lane or by the desktop, or
        // never asked for one since boot), so bring it up in the background
        // for that retry. Never wake the VM for it.
        state.sync_paused().await;
        if !state.paused.load(Ordering::Relaxed) {
            let s = state.clone();
            tokio::spawn(async move {
                if let Err(e) = s.ensure_tunnel().await {
                    slog!("infra lane could not bring the docker tunnel up: {e:#}");
                }
            });
        }
        return Err(anyhow::anyhow!(
            "docker tunnel not up (VM paused or still booting)"
        ));
    }

    let mut backend = state.connect_tunnel().await?;
    let res = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    let _ = client.shutdown().await;
    let _ = backend.shutdown().await;

    if count {
        state.active_conns.fetch_sub(1, Ordering::Relaxed);
        state.touch();
    }
    classify_close(res)
}

/// Filter expected close patterns. SSH probe (boot_sync), `vm shell`
/// exit, docker client disconnect, any client that closes without
/// TCP-FIN — all show up as ECONNRESET / BrokenPipe / UnexpectedEof
/// here. Real I/O faults still propagate.
fn classify_close(res: std::io::Result<(u64, u64)>) -> Result<()> {
    match res {
        Ok(_) => Ok(()),
        Err(e) => match e.kind() {
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected => Ok(()),
            _ => Err(e).context("bidirectional copy failed"),
        },
    }
}

async fn idle_watcher(state: Arc<State>) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if state.paused.load(Ordering::Relaxed) {
            continue;
        }
        if state.idle() {
            let since = now_ms() - state.last_activity_ms.load(Ordering::Relaxed);
            match state.pause().await {
                Ok(true) => slog!("paused VM after {since} ms idle"),
                Ok(false) => {}
                Err(e) => {
                    slog!("pause failed: {e}");
                    state.touch(); // back off
                }
            }
        }
    }
}

/// Spawn an `ssh -N -L <local-sock>:/run/docker.sock` to the guest.
/// Same flag set as the original `forward.rs`; managed by the
/// supervisor instead of `lifecycle::start`.
///
/// `local_spec` is the forward's local end: the internal Unix socket path,
/// or on Windows `127.0.0.1:<port>`.
fn spawn_ssh_tunnel(args: &RunArgs, local_spec: &str) -> Result<u32> {
    let mut cmd = std::process::Command::new("ssh");
    cmd.args([
        "-N",
        "-T",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        &format!("UserKnownHostsFile={}", args.known_hosts.display()),
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "BatchMode=yes",
        "-o",
        "LogLevel=ERROR",
        // stdio-flags-ok: ssh identity file, not stdin
        "-i",
        args.ssh_key.to_str().context("ssh key path utf-8")?,
        "-p",
        &args.internal_port.to_string(),
        "-L",
        &format!("{local_spec}:/run/docker.sock"),
        "root@127.0.0.1",
    ]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    // No console window for the tunnel on Windows. It stays a child of the
    // supervisor so a process-tree kill of the supervisor takes it down too.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd.spawn().context("spawning ssh -L tunnel")?;
    Ok(child.id())
}

/// Thin one-shot QMP command runner. Open + close per call because
/// stop/cont happen at most a few times per minute and the QmpClient
/// holds its own connection state.
async fn qmp_send(socket: &Path, cmd: &str, args: Option<serde_json::Value>) -> Result<()> {
    // `socket` names the endpoint; on Windows it resolves to the loopback
    // port recorded beside it.
    let mut client = QmpClient::connect_endpoint(&Endpoint::for_socket(socket)).await?;
    let _ = client.execute(cmd, args).await?;
    Ok(())
}

/// Fire `vm.notify.woke` to Avocado.app via the shared CLI/desktop
/// notify channel. Dispatched via `spawn_blocking` because the underlying
/// `client::notify` uses sync std-net I/O with a 100ms timeout; running
/// it directly on the runtime thread would briefly block the supervisor's
/// accept loop on a slow/missing desktop.
#[cfg(target_os = "macos")]
async fn notify_woke() {
    tokio::task::spawn_blocking(|| {
        super::client::notify("vm.notify.woke", serde_json::json!({}));
    })
    .await
    .ok();
}

#[cfg(not(target_os = "macos"))]
async fn notify_woke() {}

#[cfg(unix)]
async fn wait_for_term() -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    let mut intr = signal(SignalKind::interrupt()).context("install SIGINT handler")?;
    tokio::select! {
        _ = term.recv() => {}
        _ = intr.recv() => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_term() -> Result<()> {
    tokio::signal::ctrl_c()
        .await
        .context("install ctrl-c handler")
}

// The fake QMP server below is a Unix socket.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;
    use tokio::net::UnixListener;

    /// A QMP socket that answers `query-status` with `running`.
    fn fake_qmp(dir: &Path, running: bool) -> PathBuf {
        let socket = dir.join("qmp.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = stream.into_split();
            let mut lines = tokio::io::BufReader::new(rh).lines();
            wh.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
                .await
                .unwrap();
            lines.next_line().await.unwrap(); // qmp_capabilities
            wh.write_all(b"{\"return\":{}}\n").await.unwrap();
            lines.next_line().await.unwrap(); // query-status
            let reply = format!("{{\"return\":{{\"running\":{running}}}}}\n");
            wh.write_all(reply.as_bytes()).await.unwrap();
        });
        socket
    }

    fn paused_state(dir: &Path, qmp_socket: PathBuf) -> Arc<State> {
        let path = |name: &str| dir.join(name);
        Arc::new(State {
            paused: AtomicBool::new(true),
            active_conns: AtomicUsize::new(0),
            last_activity_ms: AtomicI64::new(0),
            qmp_socket: qmp_socket.clone(),
            idle_threshold_ms: 60_000,
            tunnel: Mutex::new(None),
            qmp_lock: Mutex::new(()),
            args: RunArgs {
                user_port: 0,
                internal_port: 0,
                qmp_socket,
                idle_after_secs: 60,
                pid_file: path("pid"),
                docker_socket: path("docker.sock"),
                docker_socket_internal: path("docker-internal.sock"),
                infra_port: 0,
                docker_socket_stream: path("docker-stream.sock"),
                ssh_key: path("key"),
                known_hosts: path("known_hosts"),
            },
        })
    }

    #[tokio::test]
    async fn a_vm_resumed_by_someone_else_is_seen_as_awake() {
        let dir = tempfile::tempdir().unwrap();
        let state = paused_state(dir.path(), fake_qmp(dir.path(), true));
        state.sync_paused().await;
        assert!(!state.paused.load(Ordering::Relaxed));
        // Its idle window starts now, not at the last activity before the pause.
        assert!(now_ms() - state.last_activity_ms.load(Ordering::Relaxed) < 5_000);
    }

    #[tokio::test]
    async fn a_paused_vm_stays_paused_and_gets_no_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let state = paused_state(dir.path(), fake_qmp(dir.path(), false));
        state.sync_paused().await;
        assert!(state.paused.load(Ordering::Relaxed));
        assert!(state.ensure_tunnel().await.is_err());
        assert!(state.tunnel.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_pause_queued_before_new_activity_does_not_stop_the_vm() {
        let dir = tempfile::tempdir().unwrap();
        // No QMP server: reaching `stop` would be an error, not `Ok(false)`.
        let state = paused_state(dir.path(), dir.path().join("no-qmp.sock"));
        state.paused.store(false, Ordering::Relaxed);
        assert!(state.idle());
        state.touch();
        assert!(!state.pause().await.unwrap());
    }
}
