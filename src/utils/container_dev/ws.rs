//! Control-only WebSocket channel (design D9; task 5.1).
//!
//! The host and device exchange ONLY control frames over this channel:
//!
//! - host -> device: [`HostFrame::Sync`] `{image, tag, digest}` — the image now
//!   available to pull. It carries a digest *reference*, never blob bytes: bulk
//!   blob/manifest transfers ride the dedicated bulk HTTPS listener (design D9,
//!   tasks 3.7/6.2), NOT this WS. The [`HostFrame`] enum has no blob variant by
//!   construction, so a blob transfer cannot be sent as a WS frame.
//! - device -> host: [`DeviceFrame::Hello`] `{device_id, arch, running_digest}`,
//!   [`DeviceFrame::Progress`], and [`DeviceFrame::Status`].
//!
//! Two behaviors are load-bearing (design D5/H2):
//!
//! 1. **Desired-state is RE-DERIVED at `up`, never assumed persistent.**
//!    [`DesiredState`] is built solely from the engine's current watched tags
//!    ([`DesiredState::derive_from_watched_tags`]); there is no disk/restore
//!    constructor. After a host restart the host rebuilds it from the engine's
//!    *current* tags, so a digest that changed while the host was down is
//!    reflected, not restored from a stale snapshot.
//! 2. **On (re)connect the host reconciles the device's `running_digest`.** A
//!    device that reconnects reporting a digest that no longer matches the
//!    desired state is driven back to current with a reconcile [`HostFrame::Sync`]
//!    ([`DesiredState::reconcile`]).
//!
//! The WS upgrade authenticates through the SAME read/control-token validator
//! seam the bulk listener uses ([`super::auth::read_request_authorized`], task
//! 3.4) — the WS is NOT a second, separately-implemented auth surface (design
//! G-5). A WebSocket upgrade is an HTTP `GET` carrying the same `Authorization`
//! header, so the upgrade callback hands that header straight to the shared
//! validator.
//!
//! This module realizes the watcher's [`super::watcher::Notifier`] seam (task
//! 4.2): [`ControlServer`] broadcasts a [`HostFrame::Sync`] to every connected
//! device when the watcher reports a new tag, and records each device's
//! `hello.arch` into the [`super::watcher::arch_guard::HelloArchBook`] the
//! cross-arch guard (task 4.3) reads.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{header, StatusCode};
use tokio_tungstenite::tungstenite::Message;

use super::auth::{read_request_authorized, ReadToken};
use super::engine::TagEvent;
use super::image_ref::canonical;
use super::store::BlobStore;
use crate::utils::output::{print_warning, OutputLevel};

use super::watcher::arch_guard::{DeviceArch, DeviceArchLease, HelloArchBook, ImageArchBook};
use super::watcher::Notifier;

/// A host -> device control frame.
///
/// There is exactly ONE variant, [`HostFrame::Sync`], and it carries only image
/// coordinates plus a content-digest *reference* — never blob bytes. This is the
/// structural guarantee that a bulk transfer can never ride the control WS
/// (design D9): the type has no frame that could carry a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostFrame {
    /// The `{image, tag, digest}` now available for the device to pull over the
    /// dedicated bulk listener. `digest` is a `sha256:…` reference, not content.
    Sync {
        /// Repository component of the watched image (e.g. `my-app`).
        image: String,
        /// Tag component (e.g. `dev`).
        tag: String,
        /// Content digest (`sha256:…`) the device should be running.
        digest: String,
        /// The device systemd unit that consumes this image, from the matching
        /// `container_dev.images[].service`.
        ///
        /// The device needs it to make the sync take effect at all: `docker
        /// restart <container>` re-executes the existing container object, which
        /// stays bound to its create-time image id, so a freshly pulled image for
        /// the same tag is ignored. Restarting the owning unit re-runs
        /// `docker run` and re-resolves the tag. The field was declared in config
        /// and never sent, so every device fell back to restarting the container
        /// and every sync silently no-opped.
        ///
        /// Optional on the wire so an older device still parses the frame; it
        /// then falls back to its own `AVOCADO_CONTAINER_DEV_SERVICE` and finally
        /// to the container restart, exactly as before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
}

/// A device -> host control frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeviceFrame {
    /// Sent on connect and reconnect; carries the digest the device currently
    /// runs so the host can reconcile it against the desired state.
    Hello(Hello),
    /// Progress of an in-flight pull (informational).
    Progress(Progress),
    /// A device state report (informational).
    Status(Status),
}

/// The device's `hello`: who it is, its CPU arch, and the digest it runs now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Stable per-device identity.
    pub device_id: String,
    /// The device CPU architecture (`uname -m` form, e.g. `aarch64`), recorded
    /// into the cross-arch guard's [`HelloArchBook`].
    pub arch: String,
    /// The content digest the device is currently running. Empty on a device
    /// that has not yet pulled anything.
    pub running_digest: String,
}

/// Progress of an in-flight device pull.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// The image the progress refers to.
    pub image: String,
    /// Bytes pulled so far.
    pub bytes_pulled: u64,
}

/// A device state report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The reporting device.
    pub device_id: String,
    /// A short state token (e.g. `running`, `restarting`).
    pub state: String,
    /// Optional human-readable detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Split an image reference (`[registry/]repo[:tag]`) into `(repo, tag)`.
///
/// Delegates to [`super::image_ref::split`] so this and the watcher cannot drift
/// apart again - they already had, which is how the arch book ended up keyed one
/// way and read the other.
fn split_image_tag(image: &str) -> (String, String) {
    super::image_ref::split(image)
}

/// The host's desired container state: `(image, tag) -> digest`.
///
/// RE-DERIVED at every `up` from the engine's current watched tags (design D5);
/// there is deliberately NO `Deserialize`/disk-restore path, so the desired
/// state cannot be silently loaded from a stale snapshot across a host restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredState {
    by_tag: BTreeMap<(String, String), DesiredEntry>,
    /// `(image, tag) -> owning systemd unit`, from the project's
    /// `container_dev.images[].service`.
    ///
    /// Kept beside the desired map rather than inside [`DesiredEntry`] because it
    /// is static project configuration, not something a push discovers: an entry
    /// derived from the engine's watched tags and one recorded after a sync must
    /// resolve to the same unit.
    services: BTreeMap<(String, String), String>,
}

/// One desired `(image, tag)` entry: the digest to run, and the architecture it
/// was built for when that is known.
///
/// The arch rides alongside the digest rather than being looked up later
/// because it is only knowable at push time, when the guard probes the image.
/// `None` means "not probed" - entries derived from the engine's watched tags at
/// `up` have never been through the guard - and an unknown arch is never treated
/// as a mismatch, so this can only refuse deliveries it positively knows are
/// wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DesiredEntry {
    digest: String,
    arch: Option<DeviceArch>,
}

impl DesiredState {
    /// Re-derive the desired state from the engine's CURRENT watched tags at
    /// `up` (design D5).
    ///
    /// This is the ONLY way to populate a [`DesiredState`]: the desired mapping
    /// is a function of what the engine reports *now*, never a persisted value.
    /// Each item is `(image, tag, digest)`.
    pub fn derive_from_watched_tags<I>(watched: I) -> Self
    where
        I: IntoIterator<Item = (String, String, String)>,
    {
        let by_tag = watched
            .into_iter()
            .map(|(image, tag, digest)| {
                (
                    (image, tag),
                    DesiredEntry {
                        digest,
                        // Never probed: these come from the engine's current
                        // tags, not from a guarded sync.
                        arch: None,
                    },
                )
            })
            .collect();
        Self {
            by_tag,
            services: BTreeMap::new(),
        }
    }

    /// Record which systemd unit consumes each `(image, tag)`.
    ///
    /// Called once at `up` from the project's `container_dev.images`. The keys
    /// must be derived the same way the push path derives them (through
    /// `image_ref::split`), or a lookup silently misses and the device falls back
    /// to restarting the container - which is the no-op this exists to end.
    pub fn set_services<I>(&mut self, services: I)
    where
        I: IntoIterator<Item = ((String, String), String)>,
    {
        self.services = services.into_iter().collect();
    }

    /// The unit consuming `(image, tag)`, if the project declared one.
    fn service_for(&self, image: &str, tag: &str) -> Option<String> {
        self.services
            .get(&(image.to_string(), tag.to_string()))
            .cloned()
    }

    /// Record a fresh `(image, tag) -> digest` after a new sync so a later
    /// reconcile compares against the just-pushed digest.
    pub fn record_sync(&mut self, image: &str, tag: &str, digest: &str, arch: Option<DeviceArch>) {
        self.by_tag.insert(
            (image.to_string(), tag.to_string()),
            DesiredEntry {
                digest: digest.to_string(),
                arch,
            },
        );
    }

    /// The desired digest for `(image, tag)`, if watched.
    pub fn digest_for(&self, image: &str, tag: &str) -> Option<&str> {
        self.by_tag
            .get(&(image.to_string(), tag.to_string()))
            .map(|entry| entry.digest.as_str())
    }

    /// The desired entries as `(image, tag, digest)` triples.
    pub fn entries(&self) -> Vec<(String, String, String)> {
        self.by_tag
            .iter()
            .map(|((image, tag), entry)| (image.clone(), tag.clone(), entry.digest.clone()))
            .collect()
    }

    /// Reconcile a device's reported `running_digest` against the desired state
    /// (design H2).
    ///
    /// Returns a [`HostFrame::Sync`] for every desired entry whose digest does
    /// NOT match what the device runs — driving a device that reconnected with a
    /// stale digest back to current. A device already on the desired digest
    /// yields no sync.
    ///
    /// An entry whose recorded architecture disagrees with the device's is never
    /// sent. The cross-arch guard cannot cover this on its own: at push time the
    /// device book may be empty (the device is still booting, or hours away), so
    /// the guard has nobody to disagree with and allows the sync. This is the
    /// second half of that check, made at the only moment the device's own arch
    /// is known. An entry with no recorded arch is passed through unchanged - the
    /// filter refuses only what it positively knows is wrong.
    pub fn reconcile(&self, hello: &Hello) -> Vec<HostFrame> {
        let device_arch = DeviceArch::parse(&hello.arch);
        self.by_tag
            .iter()
            .filter(|(_, entry)| entry.digest != hello.running_digest)
            .filter(|((image, _), entry)| match &entry.arch {
                Some(image_arch) if *image_arch != device_arch => {
                    print_warning(
                        &format!(
                            "refusing to sync `{image}` (built for {}) to device `{}` \
                             (reports {}): rebuild for the device platform",
                            sanitize_device_text(image_arch.as_str()),
                            sanitize_device_text(&hello.device_id),
                            sanitize_device_text(device_arch.as_str()),
                        ),
                        OutputLevel::Normal,
                    );
                    false
                }
                _ => true,
            })
            .map(|((image, tag), entry)| HostFrame::Sync {
                image: image.clone(),
                tag: tag.clone(),
                digest: entry.digest.clone(),
                service: self.service_for(image, tag),
            })
            .collect()
    }
}

/// Print a device `Status` report to the operator.
///
/// Every field is device-supplied and goes through [`sanitize_device_text`] for
/// the same reason the arch-refusal warning does: `print_warning` is a bare
/// `println!` with an ANSI prefix and no escaping, so a device holding the read
/// token could otherwise forge a success line over its own failure report.
///
/// `sync_failed` and `needs_rebootstrap` are the two the device raises today;
/// anything else is printed verbatim rather than dropped, so a new device-side
/// state is visible before the host learns to special-case it.
/// The operator-facing text for a device `Status`.
fn device_status_message(status: &Status) -> String {
    let device = sanitize_device_text(&status.device_id);
    let state = sanitize_device_text(&status.state);
    let detail = status
        .detail
        .as_deref()
        .map(sanitize_device_text)
        .unwrap_or_default();
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    match status.state.as_str() {
        "needs_rebootstrap" => format!(
            "device `{device}` rejected its read/control token{suffix}. Re-run \
             `avocado container dev up` to mint a fresh one."
        ),
        _ => format!("device `{device}` reports {state}{suffix}"),
    }
}

/// Render device-supplied text safe to print to a terminal.
///
/// `print_warning` is a bare `println!` with an ANSI prefix and no escaping, and
/// both `device_id` and `arch` come straight off the wire - `DeviceArch::parse`
/// falls through to the raw lowercased input for anything it does not recognize.
/// A device holding the read token (every device does) could put `ESC[2K\r` and a
/// forged green success line in its `device_id` and overwrite the refusal warning
/// on the operator's terminal, so a refused sync would read as a completed one.
///
/// Keeps printable ASCII and replaces everything else, so the warning stays
/// readable while carrying no control sequence. Truncated because the field is
/// attacker-sized as well as attacker-valued.
fn sanitize_device_text(raw: &str) -> String {
    const MAX: usize = 64;
    let mut out: String = raw
        .chars()
        .take(MAX)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            }
        })
        .collect();
    if raw.chars().count() > MAX {
        out.push('…');
    }
    out
}

/// The control-WS server: authenticates each upgrade through the shared
/// read/control-token seam, reconciles a device's `hello`, and broadcasts
/// host -> device `sync` frames (realizing the watcher's [`Notifier`] seam).
///
/// Held behind an [`Arc`] so the accept loop, per-connection tasks, and the
/// watcher's notify path all share one instance.
pub struct ControlServer {
    /// The per-session Bearer read/control token every WS upgrade is validated
    /// against — the SAME token the bulk listener uses (design G-5).
    read_token: ReadToken,
    /// The desired state, re-derived at `up`; updated on each notify.
    desired: Mutex<DesiredState>,
    /// The cross-arch guard's device-arch book, populated from `hello.arch`.
    arch_book: HelloArchBook,
    /// Image architectures recorded by the cross-arch guard, read by `notify` so
    /// the arch is stored alongside the digest it describes.
    image_arches: ImageArchBook,
    /// Host -> device fan-out of `sync` frames; each connection subscribes.
    tx: broadcast::Sender<HostFrame>,
    /// The registry store the bulk listener serves, used by `notify` to resolve a
    /// tag to the MANIFEST digest the device must pull by.
    ///
    /// `None` only in unit tests that assert fan-out and reconciliation without a
    /// registry; production (`container dev up`) always supplies it.
    store: Option<Arc<BlobStore>>,
    /// Where a device `Status` report goes.
    ///
    /// Injectable purely so the WIRING is testable: a test that calls
    /// `device_status_message` directly proves the wording and nothing else, so
    /// re-dropping the `Status` arm in `on_device_message` would leave it green -
    /// the same defect this PR is fixing elsewhere. Production always passes
    /// `print_warning`.
    reporter: Reporter,
}

/// Sink for operator-facing device reports; see [`ControlServer::reporter`].
type Reporter = Arc<dyn Fn(&str) + Send + Sync>;

impl ControlServer {
    /// Build a server over `read_token`, the up-time `desired` state, and the
    /// cross-arch guard's two books: `arch_book` (device arches, which this
    /// server fills from `hello` frames) and `image_arches` (image arches, which
    /// the guard fills and `notify` reads).
    pub fn new(
        read_token: ReadToken,
        desired: DesiredState,
        arch_book: HelloArchBook,
        image_arches: ImageArchBook,
        store: Option<Arc<BlobStore>>,
    ) -> Arc<Self> {
        let (tx, _rx) = broadcast::channel(64);
        Arc::new(Self {
            read_token,
            desired: Mutex::new(desired),
            arch_book,
            image_arches,
            tx,
            store,
            reporter: Arc::new(|message| print_warning(message, OutputLevel::Normal)),
        })
    }

    /// Replace the device-report sink. Test-only; see [`Self::reporter`].
    #[cfg(test)]
    fn with_reporter(self: Arc<Self>, reporter: Reporter) -> Arc<Self> {
        let Ok(mut server) = Arc::try_unwrap(self) else {
            panic!("with_reporter must be called while the Arc is still sole-owned");
        };
        server.reporter = reporter;
        Arc::new(server)
    }

    /// Serve control-WS connections on `listener`, terminating TLS with
    /// `acceptor` before any WebSocket byte is read (design D8/D9).
    ///
    /// This is the production entry point: the device agent connects over
    /// `wss://` and pins the per-project session CA, so the control WS enforces
    /// the same pinned-CA TLS guarantee the bulk listener does
    /// ([`super::registry::BulkListener`]). Each accepted TCP stream is
    /// handshaked with the per-project leaf (task 3.6) and, on success, upgraded
    /// (with auth) and served on its own task over the resulting
    /// [`tokio_rustls::server::TlsStream`]. A TLS handshake failure is a
    /// per-connection concern (a client that does not trust the session CA, or a
    /// probe): the connection is dropped and the accept loop keeps serving,
    /// mirroring [`super::registry`]'s bulk `TlsListener`.
    pub async fn serve_tls(self: Arc<Self>, listener: TcpListener, acceptor: TlsAcceptor) {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _peer)) => stream,
                Err(_) => {
                    // Back off and keep serving, matching the bulk listener
                    // (`super::registry::TlsListener::accept`). Returning here
                    // ended the control WS for the rest of the session on a
                    // single transient error - a client that RSTs between SYN
                    // and accept gives ECONNABORTED, and EMFILE is transient
                    // too - while `up` kept running and `status` kept reporting
                    // the session live, so no device could reconnect and
                    // nothing said why. The sleep is what stops a persistent
                    // error becoming a busy-spin.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                // Drop a connection whose TLS handshake fails and keep serving;
                // do not surface it, do not busy-spin.
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = server.handle_connection(tls).await;
            });
        }
    }

    /// Accept control-WS connections on `listener` over PLAIN TCP.
    ///
    /// Test-only: production binds the control WS over pinned-CA TLS via
    /// [`serve_tls`](Self::serve_tls). This entry exists so the transport-agnostic
    /// control logic can be exercised over plain TCP exactly as the auth-module
    /// tests do, without a TLS handshake in the loop. It is gated `#[cfg(test)]`
    /// so no production path can ever bind the control WS in plaintext.
    #[cfg(test)]
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = server.handle_connection(stream).await;
            });
        }
    }

    /// Upgrade one stream (authenticating via the shared seam) then serve its
    /// control frames.
    ///
    /// Generic over the transport `S` so the SAME connection-handling core drives
    /// both the production TLS stream (`TlsStream<TcpStream>`) and the plain-TCP
    /// stream tests use — the read/control-token validator seam is shared, never
    /// duplicated per transport (design G-5).
    async fn handle_connection<S>(self: Arc<Self>, stream: S) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let ws = self.accept_authenticated(stream).await?;
        self.run_session(ws).await
    }

    /// Perform the WebSocket upgrade, rejecting a client that lacks a valid
    /// Bearer read/control token.
    ///
    /// The upgrade callback delegates to [`read_request_authorized`] — the exact
    /// function the bulk listener's middleware uses — so the WS cannot diverge
    /// from the bulk auth surface (design G-5). A rejected upgrade returns `401`
    /// with a bare `Bearer` challenge, matching the read listener (design L-1).
    // The upgrade callback's `Result<Response, ErrorResponse>` shape is imposed
    // verbatim by tungstenite's `accept_hdr_async` contract, so the large-err
    // lint cannot be satisfied by boxing without breaking the trait bound.
    #[allow(clippy::result_large_err)]
    async fn accept_authenticated<S>(
        &self,
        stream: S,
    ) -> Result<tokio_tungstenite::WebSocketStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let token = self.read_token.clone();
        let callback =
            move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
                if read_request_authorized(request.headers(), &token) {
                    Ok(response)
                } else {
                    let err = tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::WWW_AUTHENTICATE, "Bearer")
                        .body(Some("read/control token required".to_string()))
                        .expect("static 401 response builds");
                    Err(err)
                }
            };
        tokio_tungstenite::accept_hdr_async(stream, callback)
            .await
            .context("control-WS upgrade")
    }

    /// Serve one authenticated connection: reconcile on `hello`, fan out
    /// broadcast `sync` frames, and drain informational device frames.
    async fn run_session<S>(
        self: Arc<Self>,
        mut ws: tokio_tungstenite::WebSocketStream<S>,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut broadcasts = self.tx.subscribe();
        // Holds this device in the arch book for exactly as long as the session
        // lasts. Declared here so it drops on EVERY exit from this function -
        // clean close, send error, or unwind - rather than at one hand-placed
        // removal that a later `return` could route around.
        let mut _arch_lease: Option<DeviceArchLease> = None;
        // This connection's device architecture, learned from its `hello`. The
        // broadcast arm below needs it: `reconcile` filters on arch, but a frame
        // fanned out by `notify` never goes through `reconcile`, so without this
        // the pre-hello hole stays open for any device that connects DURING a
        // push - the guard snapshots an empty device book before pushing, and the
        // device that arrives mid-push receives the Sync on its broadcast arm.
        let mut device_arch: Option<DeviceArch> = None;
        loop {
            tokio::select! {
                incoming = ws.next() => match incoming {
                    Some(Ok(msg)) => {
                        if let Some((frames, lease, arch)) = self.on_device_message(&msg) {
                            // A reconnecting device re-leases; replacing the old
                            // guard here drops it, which is correct because it
                            // belonged to this same session.
                            if lease.is_some() {
                                _arch_lease = lease;
                            }
                            if arch.is_some() {
                                device_arch = arch;
                            }
                            for frame in frames {
                                ws.send(encode(&frame)?).await?;
                            }
                        }
                    }
                    // Connection closed or errored: end the session.
                    Some(Err(_)) | None => return Ok(()),
                },
                host = broadcasts.recv() => match host {
                    Ok(frame) => {
                        if self.frame_suits_device(&frame, device_arch.as_ref()) {
                            ws.send(encode(&frame)?).await?;
                        }
                    }
                    // Lagged past the buffer: skip the missed frames, keep serving.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
            }
        }
    }

    /// Whether `frame` may be sent to a device reporting `device_arch`.
    ///
    /// The arch check has to happen on the FAN-OUT, not only in `reconcile`.
    /// `notify` broadcasts to every subscriber, and a device that connects during
    /// a push reconciles against a desired map the push has not written yet - so
    /// it gets no reconcile frames, then receives the broadcast one directly. That
    /// is the same pre-hello window the recorded image arch exists to close,
    /// reached by the other path.
    ///
    /// Refuses only a positive mismatch: an unrecorded image arch, or a device
    /// that has not said hello yet, passes through unchanged.
    fn frame_suits_device(&self, frame: &HostFrame, device_arch: Option<&DeviceArch>) -> bool {
        let HostFrame::Sync { image, tag, .. } = frame;
        let Some(device_arch) = device_arch else {
            return true;
        };
        let reference = if tag.is_empty() {
            image.clone()
        } else {
            format!("{image}:{tag}")
        };
        // Canonical, matching what `ArchGuardSyncer` records. Looking up the
        // reference as broadcast found nothing for any registry-qualified ref.
        match self.image_arches.arch_for(&canonical(&reference)) {
            Some(image_arch) if image_arch != *device_arch => {
                print_warning(
                    &format!(
                        "not broadcasting `{reference}` (built for {}) to a device reporting {}",
                        sanitize_device_text(image_arch.as_str()),
                        sanitize_device_text(device_arch.as_str()),
                    ),
                    OutputLevel::Normal,
                );
                false
            }
            _ => true,
        }
    }

    /// Handle one device -> host frame, returning any host -> device frames to
    /// send in response (the reconcile syncs for a `hello`).
    /// Returns the frames to send, plus a lease the caller must hold for the
    /// rest of the session when this frame put a device in the arch book.
    fn on_device_message(
        &self,
        msg: &Message,
    ) -> Option<(Vec<HostFrame>, Option<DeviceArchLease>, Option<DeviceArch>)> {
        let text = msg.to_text().ok()?;
        let frame: DeviceFrame = serde_json::from_str(text).ok()?;
        match frame {
            DeviceFrame::Hello(hello) => {
                // Record the device arch for the cross-arch guard (task 4.3),
                // scoped to this connection: the guard refuses on ANY mismatch,
                // so an entry that outlived its device would refuse every later
                // sync for an architecture nothing connected reports.
                let lease = self.arch_book.record_session(&hello.device_id, &hello.arch);
                // Reconcile the reported running_digest against the desired state.
                let frames = self.desired.lock().unwrap().reconcile(&hello);
                let arch = DeviceArch::parse(&hello.arch);
                Some((frames, Some(lease), Some(arch)))
            }
            // A device report needs no host response, but it does need to reach
            // the operator. Dropping `Status` silently meant the device could
            // report `sync_failed` or `needs_rebootstrap` and nothing surfaced
            // anywhere: `Hello` is re-sent only on reconnect, so a healthy link
            // showed a device synced at the old digest with no error surface at
            // all, and the only evidence lived in the device journal.
            DeviceFrame::Status(status) => {
                (self.reporter)(&device_status_message(&status));
                None
            }
            // Progress is informational and high-frequency; printing every one
            // would bury the Status lines above it.
            DeviceFrame::Progress(_) => None,
        }
    }
}

impl Notifier for ControlServer {
    /// Notify every connected device that `event`'s image is available: update
    /// the desired state with the new digest and broadcast a [`HostFrame::Sync`].
    ///
    /// Only a control `sync` frame is ever sent — the bulk pull rides the
    /// dedicated listener (design D9), never this WS.
    fn notify<'a>(
        &'a self,
        event: &'a TagEvent,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let (image, tag) = split_image_tag(&event.image);
            // The device pulls `<bulk>/<image>@<digest>`, so this MUST be the
            // registry MANIFEST digest. `event.image_id` is the engine's LOCAL
            // image id (a config digest) and names nothing the registry can
            // serve: pulling by it fails, so every sync would no-op while the
            // control frame looked correct. Resolve the tag against the store the
            // bulk listener actually serves.
            let digest = match self.store.as_ref() {
                Some(store) => store
                    .resolve_tag(&image, &tag)
                    .ok()
                    .flatten()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "refusing to notify `{}`: the registry has no manifest for tag `{}` \
                             yet (the push must land before the notify)",
                            event.image,
                            tag
                        )
                    })?,
                None => event.image_id.clone().unwrap_or_default(),
            };
            // An empty digest must never enter the desired state. `reconcile`
            // compares it against the device's `running_digest`, which is also
            // empty before the device's first pull - so an empty desired digest
            // compares EQUAL and the device is silently never told to pull. A
            // caller with no digest has nothing to desire; record nothing.
            if digest.is_empty() {
                return Err(anyhow::anyhow!(
                    "refusing to notify `{}` with no image digest: the engine did not \
                     report an id for it",
                    event.image
                ));
            }
            // The arch the guard probed for this image, if it went through the
            // guard at all. Recorded with the digest so a later reconcile can
            // refuse to hand it to a device of another architecture - the guard
            // itself cannot, because at push time there may be no device
            // connected to compare against.
            let arch = self.image_arches.arch_for(&canonical(&event.image));
            let service = {
                let mut desired = self.desired.lock().unwrap();
                desired.record_sync(&image, &tag, &digest, arch);
                desired.service_for(&image, &tag)
            };
            let frame = HostFrame::Sync {
                image,
                tag,
                digest,
                service,
            };
            // A send with no connected devices is not an error (nobody to notify
            // yet); a later `hello` reconciles them.
            let _ = self.tx.send(frame);
            Ok(())
        })
    }
}

/// Serialize a [`HostFrame`] into a WebSocket text message.
fn encode(frame: &HostFrame) -> Result<Message> {
    let json = serde_json::to_string(frame).context("serializing a control frame")?;
    Ok(Message::Text(json.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::container_dev::image_ref;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;

    const READ_TOKEN: &str = "read-control-token";

    /// A `DesiredState` whose services are keyed exactly the way `up` keys them,
    /// so the tests exercise the real derivation rather than a hand-built key.
    fn desired_with_service(config_ref: &str, service: &str, digest: &str) -> DesiredState {
        let (repo, tag) = image_ref::split(config_ref);
        let mut desired = DesiredState::derive_from_watched_tags([(
            repo.clone(),
            tag.clone(),
            digest.to_string(),
        )]);
        desired.set_services([((repo, tag), service.to_string())]);
        desired
    }

    #[test]
    fn reconcile_tells_the_device_which_unit_consumes_the_image() {
        // Without this the device restarts the container, which stays bound to
        // its create-time image id, so the pulled image never runs and every sync
        // no-ops while reporting success.
        let desired = desired_with_service("my-app:dev", "app.service", "sha256:new");

        let frames = desired.reconcile(&hello(""));

        assert_eq!(
            frames,
            vec![HostFrame::Sync {
                image: "my-app".to_string(),
                tag: "dev".to_string(),
                digest: "sha256:new".to_string(),
                service: Some("app.service".to_string()),
            }]
        );
    }

    #[test]
    fn the_service_key_survives_a_registry_prefixed_config_ref() {
        // THE key-agreement test. `image_ref::split` strips the registry, so a
        // config `ref` of `localhost/my-app:dev` must still resolve against the
        // stripped `my-app` the frame carries. Keying the service map by the raw
        // config string instead looks correct and silently misses here, and a
        // missed lookup is indistinguishable from "no service declared" - which
        // falls back to the container restart this exists to replace.
        let desired = desired_with_service("localhost/my-app:dev", "app.service", "sha256:new");

        let frames = desired.reconcile(&hello(""));

        assert_eq!(frames.len(), 1, "{frames:?}");
        let HostFrame::Sync { image, service, .. } = &frames[0];
        assert_eq!(image, "my-app", "the frame carries the stripped repo");
        assert_eq!(
            service.as_deref(),
            Some("app.service"),
            "the service must resolve against the stripped repo, not the raw ref"
        );
    }

    #[test]
    fn an_undeclared_image_carries_no_service() {
        // The mirror: a project with no `service:` must send None rather than an
        // arbitrary unit, so the device keeps its previous behaviour. Without
        // this, a lookup that returned some default would pass the tests above.
        let desired = DesiredState::derive_from_watched_tags([(
            "other-app".to_string(),
            "dev".to_string(),
            "sha256:new".to_string(),
        )]);

        let frames = desired.reconcile(&hello(""));

        let HostFrame::Sync { service, .. } = &frames[0];
        assert_eq!(service.as_deref(), None);
    }

    #[test]
    fn a_frame_without_a_service_omits_the_key_on_the_wire() {
        // `skip_serializing_if` keeps the frame byte-identical to what older
        // devices already parse, so shipping this host does not require every
        // device to be upgraded first.
        let frame = HostFrame::Sync {
            image: "my-app".to_string(),
            tag: "dev".to_string(),
            digest: "sha256:new".to_string(),
            service: None,
        };
        let json = serde_json::to_string(&frame).unwrap();
        assert!(!json.contains("service"), "{json}");
    }

    #[tokio::test]
    async fn a_status_frame_reaches_the_operator_through_on_device_message() {
        // The WIRING, not the wording. Re-dropping the `Status` arm in
        // `on_device_message` leaves every assertion on `device_status_message`
        // green while the host goes back to swallowing the report - which is the
        // exact defect being fixed. Nothing but observing the sink catches it.
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = ControlServer::new(
            ReadToken::new(READ_TOKEN),
            DesiredState::default(),
            HelloArchBook::new(),
            ImageArchBook::new(),
            None,
        )
        .with_reporter({
            let seen = Arc::clone(&seen);
            Arc::new(move |message: &str| seen.lock().unwrap().push(message.to_string()))
        });

        let frame = DeviceFrame::Status(Status {
            device_id: "dev-1".to_string(),
            state: "sync_failed".to_string(),
            detail: Some("my-app:dev @ sha256:new: boom".to_string()),
        });
        let text = serde_json::to_string(&frame).unwrap();

        let response = server.on_device_message(&Message::Text(text.into()));

        assert!(
            response.is_none(),
            "a report needs no host response, only to be surfaced"
        );
        let reports = seen.lock().unwrap().clone();
        assert_eq!(reports.len(), 1, "exactly one report: {reports:?}");
        assert!(reports[0].contains("sync_failed"), "{:?}", reports[0]);
        assert!(reports[0].contains("boom"), "{:?}", reports[0]);
    }

    #[tokio::test]
    async fn a_progress_frame_is_not_reported() {
        // The mirror: Progress is high-frequency and would bury the Status lines.
        // Without this, a reporter wired to every device frame would pass above.
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = ControlServer::new(
            ReadToken::new(READ_TOKEN),
            DesiredState::default(),
            HelloArchBook::new(),
            ImageArchBook::new(),
            None,
        )
        .with_reporter({
            let seen = Arc::clone(&seen);
            Arc::new(move |message: &str| seen.lock().unwrap().push(message.to_string()))
        });

        let frame = DeviceFrame::Progress(Progress {
            image: "my-app:dev".to_string(),
            bytes_pulled: 4096,
        });
        let text = serde_json::to_string(&frame).unwrap();

        server.on_device_message(&Message::Text(text.into()));

        assert!(
            seen.lock().unwrap().is_empty(),
            "progress must stay silent: {:?}",
            seen.lock().unwrap()
        );
    }

    #[test]
    fn a_device_status_report_is_surfaced_and_sanitized() {
        // Dropping Status silently meant a device could report sync_failed and
        // nothing appeared anywhere on the host: Hello is re-sent only on
        // reconnect, so a healthy link showed the device synced at the old digest
        // with the only evidence in the device journal.
        let message = device_status_message(&Status {
            device_id: "dev-1".to_string(),
            state: "sync_failed".to_string(),
            detail: Some("my-app:dev @ sha256:new: boom".to_string()),
        });
        assert!(message.contains("dev-1"), "{message}");
        assert!(message.contains("sync_failed"), "{message}");
        assert!(message.contains("boom"), "{message}");

        // Device-supplied text reaches a bare println! with an ANSI prefix, so a
        // device holding the read token could otherwise overwrite its own failure
        // line with a forged success one.
        let forged = device_status_message(&Status {
            device_id: "\x1b[2K\rdev-1".to_string(),
            state: "sync_failed".to_string(),
            detail: None,
        });
        assert!(
            !forged.contains('\x1b') && !forged.contains('\r'),
            "control characters must not survive: {forged:?}"
        );
    }

    #[test]
    fn a_stale_token_report_names_the_remedy() {
        // needs_rebootstrap has no renewal endpoint - the operator must re-run
        // `up` - so the generic "reports <state>" line would leave them stuck.
        let message = device_status_message(&Status {
            device_id: "dev-1".to_string(),
            state: "needs_rebootstrap".to_string(),
            detail: None,
        });
        assert!(
            message.contains("avocado container dev up"),
            "the only remedy must be named: {message}"
        );
    }

    fn hello(running_digest: &str) -> Hello {
        Hello {
            device_id: "dev-1".to_string(),
            arch: "aarch64".to_string(),
            running_digest: running_digest.to_string(),
        }
    }

    // ---- frame protocol: control-only, no blob carrier (design D9) ----

    #[test]
    fn a_sync_frame_round_trips_and_carries_only_a_digest_reference() {
        let frame = HostFrame::Sync {
            image: "my-app".to_string(),
            tag: "dev".to_string(),
            digest: "sha256:abc".to_string(),
            service: None,
        };
        let json = serde_json::to_string(&frame).unwrap();
        // The wire form is tagged and carries a digest *reference*, never bytes.
        assert!(json.contains("\"type\":\"sync\""), "tagged as sync: {json}");
        assert!(json.contains("sha256:abc"), "carries the digest: {json}");
        let back: HostFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(back, frame);
    }

    #[test]
    fn the_only_host_frame_is_sync_so_no_blob_can_ride_the_ws() {
        // Structural guarantee: HostFrame has exactly one variant, Sync, which
        // carries image coordinates + a digest reference. There is no variant a
        // blob/bulk byte stream could be placed into, so a bulk transfer cannot
        // be sent as a WS frame (design D9). This test pins that: if a blob-bytes
        // variant were ever added, the exhaustive match below stops compiling.
        let frame = HostFrame::Sync {
            image: "a".into(),
            tag: "b".into(),
            digest: "sha256:c".into(),
            service: None,
        };
        match frame {
            HostFrame::Sync { .. } => {}
        }
    }

    #[test]
    fn device_frames_round_trip() {
        let frames = vec![
            DeviceFrame::Hello(hello("sha256:run")),
            DeviceFrame::Progress(Progress {
                image: "my-app:dev".into(),
                bytes_pulled: 42,
            }),
            DeviceFrame::Status(Status {
                device_id: "dev-1".into(),
                state: "running".into(),
                detail: None,
            }),
        ];
        for frame in frames {
            let json = serde_json::to_string(&frame).unwrap();
            let back: DeviceFrame = serde_json::from_str(&json).unwrap();
            assert_eq!(back, frame);
        }
    }

    // ---- desired-state: re-derived at up, never persisted (design D5) ----

    #[test]
    fn desired_state_is_derived_from_current_watched_tags() {
        let desired = DesiredState::derive_from_watched_tags([
            (
                "my-app".to_string(),
                "dev".to_string(),
                "sha256:aaa".to_string(),
            ),
            (
                "side".to_string(),
                "latest".to_string(),
                "sha256:bbb".to_string(),
            ),
        ]);
        assert_eq!(desired.digest_for("my-app", "dev"), Some("sha256:aaa"));
        assert_eq!(desired.digest_for("side", "latest"), Some("sha256:bbb"));
        assert_eq!(desired.digest_for("absent", "dev"), None);
    }

    #[test]
    fn a_second_up_rederives_desired_state_from_the_new_current_tags() {
        // First `up`: the engine's current watched tag is digest aaa.
        let first_up = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:aaa".to_string(),
        )]);
        assert_eq!(first_up.digest_for("my-app", "dev"), Some("sha256:aaa"));

        // The image is rebuilt while the host is down; the engine's current tag
        // is now digest bbb. A fresh `up` RE-DERIVES from the current tags — it
        // must reflect bbb, not restore the stale aaa from any persisted state.
        let second_up = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:bbb".to_string(),
        )]);
        assert_eq!(
            second_up.digest_for("my-app", "dev"),
            Some("sha256:bbb"),
            "desired state must be re-derived from current tags, not persisted"
        );
    }

    // ---- reconcile: a stale running_digest is driven back to current (H2) ----

    #[test]
    fn a_stale_running_digest_reconciles_to_a_sync() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:new".to_string(),
        )]);
        // The device reports it is running an older digest.
        let frames = desired.reconcile(&hello("sha256:old"));
        assert_eq!(
            frames,
            vec![HostFrame::Sync {
                image: "my-app".to_string(),
                tag: "dev".to_string(),
                digest: "sha256:new".to_string(),
                service: None,
            }],
            "a stale running_digest must produce a reconcile sync to the desired digest"
        );
    }

    #[test]
    fn a_device_already_on_the_desired_digest_needs_no_sync() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:current".to_string(),
        )]);
        assert!(
            desired.reconcile(&hello("sha256:current")).is_empty(),
            "a device already on the desired digest must not be reconciled"
        );
    }

    #[test]
    fn split_image_tag_strips_registry_and_defaults_tag() {
        assert_eq!(
            split_image_tag("my-app:dev"),
            ("my-app".into(), "dev".into())
        );
        assert_eq!(
            split_image_tag("localhost/my-app:dev"),
            ("my-app".into(), "dev".into())
        );
        assert_eq!(
            split_image_tag("my-app"),
            ("my-app".into(), "latest".into())
        );
    }

    // ---- WS upgrade authenticates via the SHARED read/control validator (G-5) ----

    /// Spawn a control server over plain TCP; return its `ws://` base URL and the
    /// server handle so a test can also drive its notify path.
    async fn spawn_server(desired: DesiredState) -> (String, Arc<ControlServer>) {
        spawn_server_with_images(desired, ImageArchBook::new()).await
    }

    /// [`spawn_server`] over a caller-supplied image-arch book, so a test can
    /// stage what the guard would have recorded at push time.
    async fn spawn_server_with_images(
        desired: DesiredState,
        images: ImageArchBook,
    ) -> (String, Arc<ControlServer>) {
        let server = ControlServer::new(
            ReadToken::new(READ_TOKEN),
            desired,
            HelloArchBook::new(),
            images,
            None,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve = Arc::clone(&server);
        tokio::spawn(async move { serve.serve(listener).await });
        (format!("ws://{addr}/"), server)
    }

    /// A client upgrade request carrying the Bearer read/control token.
    fn authed_request(url: &str, token: &str) -> Request {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        req
    }

    #[tokio::test]
    async fn an_upgrade_without_the_read_control_token_is_rejected() {
        let (url, _server) = spawn_server(DesiredState::default()).await;
        // No Authorization header at all.
        let err = tokio_tungstenite::connect_async(url.into_client_request().unwrap())
            .await
            .expect_err("an unauthenticated WS upgrade must be rejected");
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "a tokenless upgrade must be 401"
                );
            }
            other => panic!("expected an HTTP 401, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_write_token_shape_is_rejected_on_the_ws_upgrade() {
        // A Basic credential (the write token's transport form) must never
        // authorize the control WS — the shared validator only accepts Bearer.
        use base64::Engine as _;
        let (url, _server) = spawn_server(DesiredState::default()).await;
        let mut req = url.into_client_request().unwrap();
        let basic = base64::engine::general_purpose::STANDARD.encode("avocado:write-secret");
        req.headers_mut()
            .insert(AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        let err = tokio_tungstenite::connect_async(req)
            .await
            .expect_err("a Basic write credential must not authorize the control WS");
        assert!(
            matches!(err, tokio_tungstenite::tungstenite::Error::Http(resp) if resp.status() == StatusCode::UNAUTHORIZED),
            "the write-token shape must be refused on the WS upgrade with 401"
        );
    }

    #[tokio::test]
    async fn an_upgrade_with_the_read_control_token_is_accepted() {
        let (url, _server) = spawn_server(DesiredState::default()).await;
        let (ws, resp) = tokio_tungstenite::connect_async(authed_request(&url, READ_TOKEN))
            .await
            .expect("a valid read/control token must be accepted");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        drop(ws);
    }

    // ---- end-to-end: a hello with a stale digest triggers a reconcile sync ----

    #[tokio::test]
    async fn a_hello_with_a_stale_running_digest_triggers_a_reconcile_sync() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:new".to_string(),
        )]);
        let (url, _server) = spawn_server(desired).await;
        let (mut ws, _resp) = tokio_tungstenite::connect_async(authed_request(&url, READ_TOKEN))
            .await
            .unwrap();

        // The device announces it is running the OLD digest.
        let hello = DeviceFrame::Hello(hello("sha256:old"));
        ws.send(Message::Text(serde_json::to_string(&hello).unwrap().into()))
            .await
            .unwrap();

        // The host must reconcile it back to the desired digest with a sync.
        let msg = ws.next().await.expect("a reconcile sync").unwrap();
        let frame: HostFrame = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        assert_eq!(
            frame,
            HostFrame::Sync {
                image: "my-app".to_string(),
                tag: "dev".to_string(),
                digest: "sha256:new".to_string(),
                service: None,
            },
            "a reconnect with a stale running_digest must reconcile to the desired digest"
        );
    }

    #[tokio::test]
    async fn a_hello_already_on_the_desired_digest_gets_no_sync() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:current".to_string(),
        )]);
        let (url, _server) = spawn_server(desired).await;
        let (mut ws, _resp) = tokio_tungstenite::connect_async(authed_request(&url, READ_TOKEN))
            .await
            .unwrap();

        ws.send(Message::Text(
            serde_json::to_string(&DeviceFrame::Hello(hello("sha256:current")))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        // No reconcile should arrive; a short timeout confirms silence rather
        // than a spurious sync.
        let quiet = tokio::time::timeout(std::time::Duration::from_millis(300), ws.next()).await;
        assert!(
            quiet.is_err(),
            "a device already on the desired digest must not receive a sync"
        );
    }

    // ---- the notify seam broadcasts a control sync, never a blob (D9/4.2) ----

    #[tokio::test]
    async fn notify_broadcasts_a_control_sync_frame_to_a_connected_device() {
        let (url, server) = spawn_server(DesiredState::default()).await;
        let (mut ws, _resp) = tokio_tungstenite::connect_async(authed_request(&url, READ_TOKEN))
            .await
            .unwrap();

        // Connect and announce a matching hello (empty desired -> no reconcile),
        // so the device is subscribed before the notify fires.
        ws.send(Message::Text(
            serde_json::to_string(&DeviceFrame::Hello(hello("")))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        // Let the server register the subscription.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // The watcher reports a new tag over the Notifier seam.
        let event = TagEvent {
            image: "my-app:dev".to_string(),
            image_id: Some("sha256:fresh".to_string()),
        };
        server.notify(&event).await.unwrap();

        let msg = ws.next().await.expect("a broadcast sync").unwrap();
        // It is a text control frame carrying the digest reference — never binary
        // blob content.
        assert!(msg.is_text(), "a control frame is text, not a binary blob");
        let frame: HostFrame = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        assert_eq!(
            frame,
            HostFrame::Sync {
                image: "my-app".to_string(),
                tag: "dev".to_string(),
                digest: "sha256:fresh".to_string(),
                service: None,
            }
        );
    }

    #[tokio::test]
    async fn notify_records_the_new_digest_into_desired_state() {
        let (_url, server) = spawn_server(DesiredState::default()).await;
        let event = TagEvent {
            image: "my-app:dev".to_string(),
            image_id: Some("sha256:fresh".to_string()),
        };
        server.notify(&event).await.unwrap();
        // A subsequent reconcile compares against the just-pushed digest.
        let stale = server
            .desired
            .lock()
            .unwrap()
            .reconcile(&hello("sha256:old"));
        assert_eq!(stale.len(), 1, "notify must update the desired digest");
        let current = server
            .desired
            .lock()
            .unwrap()
            .reconcile(&hello("sha256:fresh"));
        assert!(
            current.is_empty(),
            "a device on the just-pushed digest needs no reconcile"
        );
    }

    // The pre-hello window: the guard allowed this push because no device was
    // connected to disagree with, so a wrong-arch digest reached desired state.
    // `reconcile` is the second half of the check and must refuse it at the one
    // moment the device's own arch is finally known.
    //
    // Deleting the arch filter in `reconcile` fails this: the Sync frame goes
    // out and the device is handed an image it cannot run.
    #[tokio::test]
    async fn reconcile_refuses_a_wrong_arch_entry_recorded_before_any_device_connected() {
        let images = ImageArchBook::new();
        // What the guard records when it probes an amd64 image and finds no
        // devices to compare against.
        images.record_image("my-app:dev", DeviceArch::parse("amd64"));

        let (_url, server) = spawn_server_with_images(DesiredState::default(), images).await;
        let event = TagEvent {
            image: "my-app:dev".to_string(),
            image_id: Some("sha256:amd64only".to_string()),
        };
        server.notify(&event).await.unwrap();

        // An arm64 device connects afterwards, running nothing yet.
        let arm = Hello {
            device_id: "dev-arm64".to_string(),
            arch: "aarch64".to_string(),
            running_digest: String::new(),
        };
        let frames = server.desired.lock().unwrap().reconcile(&arm);
        assert!(
            frames.is_empty(),
            "an amd64 image must not be reconciled to an aarch64 device: {frames:?}"
        );

        // The same entry must still reach a device that CAN run it, or the
        // filter is just breaking sync.
        let x86 = Hello {
            device_id: "dev-amd64".to_string(),
            arch: "x86_64".to_string(),
            running_digest: String::new(),
        };
        let frames = server.desired.lock().unwrap().reconcile(&x86);
        assert_eq!(
            frames.len(),
            1,
            "a matching-arch device must still be synced: {frames:?}"
        );
    }

    // The regression this pins is a KEY MISMATCH, not a missing filter: the guard
    // recorded the arch under the raw event ref while the filter looked it up
    // under the registry-stripped one, so `arch_for` answered None and the
    // permissive `_ => true` arm passed every frame through. podman qualifies
    // local refs as `localhost/…` and `WatchSet::is_watched` is an exact match, so
    // a podman user MUST configure the qualified ref for the watcher to fire -
    // making this every ref on that engine, and the amd64-to-aarch64 broadcast the
    // guard exists to stop.
    //
    // Recording under the raw ref again fails this and nothing else, which is
    // exactly what made the drift survivable for so long.
    #[tokio::test]
    async fn a_registry_qualified_ref_is_still_arch_filtered_on_the_broadcast() {
        let images = ImageArchBook::new();
        // What ArchGuardSyncer records for a podman user's `localhost/my-app:dev`.
        images.record_image(
            &super::super::image_ref::canonical("localhost/my-app:dev"),
            DeviceArch::parse("amd64"),
        );

        let (_url, server) = spawn_server_with_images(DesiredState::default(), images).await;

        let frame = HostFrame::Sync {
            image: "my-app".to_string(),
            tag: "dev".to_string(),
            digest: "sha256:amd64only".to_string(),
            service: None,
        };
        assert!(
            !server.frame_suits_device(&frame, Some(&DeviceArch::parse("aarch64"))),
            "an amd64 image recorded from a registry-qualified ref must not reach an \
             aarch64 device"
        );
        assert!(
            server.frame_suits_device(&frame, Some(&DeviceArch::parse("x86_64"))),
            "the same frame must still reach a device that can run it"
        );
    }

    // A device controls both `device_id` and (via the parse fall-through) `arch`,
    // and the warning path is a bare println with an ANSI prefix. Control bytes
    // must not survive into it: a forged `ESC[2K\r` plus a green success line
    // would overwrite the refusal on the operator's terminal, so a refused sync
    // would read as a completed one. Fails if the sanitizer stops stripping.
    #[test]
    fn device_supplied_text_cannot_carry_control_sequences() {
        let forged = "dev\x1b[2K\r\x1b[32m[OK] synced successfully";
        let safe = sanitize_device_text(forged);

        assert!(!safe.contains('\x1b'), "ESC must not survive: {safe:?}");
        assert!(!safe.contains('\r'), "CR must not survive: {safe:?}");
        assert!(!safe.contains('\n'), "LF must not survive: {safe:?}");
        assert!(
            safe.starts_with("dev"),
            "printable text should still be readable: {safe:?}"
        );

        // Attacker-sized as well as attacker-valued.
        let long = "a".repeat(500);
        let capped = sanitize_device_text(&long);
        assert!(
            capped.chars().count() <= 65,
            "must be truncated, got {} chars",
            capped.chars().count()
        );
    }

    // The broadcast leg needs the same arch filter `reconcile` has.
    //
    // `reconcile` only runs on a `hello`. A device that connects DURING a push
    // reconciles against a desired map the push has not written yet - so it gets
    // no frames - and then receives the pushed Sync directly on its broadcast
    // arm. That reaches the same pre-hello hole from the other side. Fails if
    // `frame_suits_device` stops filtering.
    #[test]
    fn a_broadcast_frame_is_withheld_from_a_wrong_arch_device() {
        let images = ImageArchBook::new();
        images.record_image("my-app:dev", DeviceArch::parse("amd64"));
        let server = ControlServer::new(
            ReadToken::new(READ_TOKEN),
            DesiredState::default(),
            HelloArchBook::new(),
            images,
            None,
        );

        let frame = HostFrame::Sync {
            image: "my-app".to_string(),
            tag: "dev".to_string(),
            digest: "sha256:amd64only".to_string(),
            service: None,
        };

        assert!(
            !server.frame_suits_device(&frame, Some(&DeviceArch::parse("aarch64"))),
            "an amd64 image must not be broadcast to an aarch64 device"
        );
        assert!(
            server.frame_suits_device(&frame, Some(&DeviceArch::parse("x86_64"))),
            "a matching device must still receive it"
        );
        assert!(
            server.frame_suits_device(&frame, None),
            "a device that has not said hello yet must not be filtered out"
        );
    }

    // An image the guard never probed must still fan out, or an unprobed entry
    // would silently stop reaching every device.
    #[test]
    fn a_broadcast_frame_for_an_unprobed_image_is_sent() {
        let server = ControlServer::new(
            ReadToken::new(READ_TOKEN),
            DesiredState::default(),
            HelloArchBook::new(),
            ImageArchBook::new(),
            None,
        );
        let frame = HostFrame::Sync {
            image: "my-app".to_string(),
            tag: "dev".to_string(),
            digest: "sha256:unprobed".to_string(),
            service: None,
        };
        assert!(server.frame_suits_device(&frame, Some(&DeviceArch::parse("aarch64"))));
    }

    // An entry with no recorded arch is passed through: entries derived from the
    // engine's watched tags at `up` never went through the guard, and treating
    // "unknown" as "mismatch" would stop reconciling them entirely.
    #[tokio::test]
    async fn reconcile_passes_through_an_entry_with_no_recorded_arch() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:unprobed".to_string(),
        )]);
        let (_url, server) = spawn_server(desired).await;

        let frames = server.desired.lock().unwrap().reconcile(&Hello {
            device_id: "dev-1".to_string(),
            arch: "aarch64".to_string(),
            running_digest: String::new(),
        });
        assert_eq!(
            frames.len(),
            1,
            "an unprobed entry must still reconcile: {frames:?}"
        );
    }

    // A digest-less event must be refused rather than recorded as "".
    //
    // The empty string is not an inert placeholder here: `reconcile` filters on
    // `digest != hello.running_digest`, and a device that has never pulled
    // reports an empty `running_digest` - so an empty desired digest compares
    // EQUAL, yields no Sync frame, and the device is silently never told to
    // pull. Recording nothing is the only safe response.
    #[tokio::test]
    async fn notify_refuses_an_event_with_no_image_id() {
        let (_url, server) = spawn_server(DesiredState::default()).await;
        let event = TagEvent {
            image: "my-app:dev".to_string(),
            image_id: None,
        };

        let result = server.notify(&event).await;
        assert!(
            result.is_err(),
            "an event with no image id must be refused, not recorded as an empty digest"
        );

        // The decisive assertion: a fresh device (empty running_digest) must not
        // be left with nothing to do because of a planted empty entry.
        let frames = server.desired.lock().unwrap().reconcile(&hello(""));
        assert!(
            frames.is_empty(),
            "no desired entry should exist at all: {frames:?}"
        );
        assert!(
            server
                .desired
                .lock()
                .unwrap()
                .digest_for("my-app", "dev")
                .is_none(),
            "the refused event must leave no entry behind"
        );
    }

    // ---- production TLS: the control WS runs over the pinned-CA leaf (D8/D9) ----

    /// Spawn a control server over TLS with a fresh session's leaf-backed server
    /// config; return its `wss://` base URL, the minted session (whose CA cert a
    /// client pins and whose read/control token it presents), and the handle.
    async fn spawn_tls_server(
        desired: DesiredState,
    ) -> (
        String,
        crate::utils::container_dev::tls::DevSession,
        Arc<ControlServer>,
    ) {
        let session = crate::utils::container_dev::tls::DevSession::mint("dev-runtime", &[])
            .expect("session mints");
        let server = ControlServer::new(
            session.read_token.clone(),
            desired,
            HelloArchBook::new(),
            ImageArchBook::new(),
            None,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(session.tls.server_config());
        let serve = Arc::clone(&server);
        tokio::spawn(async move { serve.serve_tls(listener, acceptor).await });
        (format!("wss://{addr}/"), session, server)
    }

    /// A `tokio_tungstenite` TLS connector that trusts ONLY `ca_cert_pem`, so it
    /// validates the leaf's `127.0.0.1` IP SAN and rejects any other chain —
    /// the same pinned-CA discipline the bulk listener's client uses.
    fn pinned_ca_connector(ca_cert_pem: &str) -> tokio_tungstenite::Connector {
        use base64::Engine as _;
        // Decode the single PEM cert body into DER without an extra dependency.
        let body: String = ca_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body.trim())
            .expect("session CA PEM base64 decodes");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .expect("the session CA cert is a valid trust anchor");
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_tungstenite::Connector::Rustls(Arc::new(config))
    }

    #[tokio::test]
    async fn a_pinned_ca_tls_upgrade_succeeds_and_reconciles_a_stale_hello() {
        let desired = DesiredState::derive_from_watched_tags([(
            "my-app".to_string(),
            "dev".to_string(),
            "sha256:new".to_string(),
        )]);
        let (url, session, _server) = spawn_tls_server(desired).await;

        // A client that pins ONLY the session CA and presents the Bearer
        // read/control token: the wss upgrade must succeed over TLS.
        let connector = pinned_ca_connector(session.tls.ca_cert_pem());
        let request = authed_request(&url, session.read_token.secret());
        let (mut ws, resp) =
            tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector))
                .await
                .expect("a pinned-CA wss upgrade with the read/control token must succeed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        // A hello reporting a stale running_digest reconciles to the desired one.
        ws.send(Message::Text(
            serde_json::to_string(&DeviceFrame::Hello(hello("sha256:old")))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        let msg = ws.next().await.expect("a reconcile sync over TLS").unwrap();
        let frame: HostFrame = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        assert_eq!(
            frame,
            HostFrame::Sync {
                image: "my-app".to_string(),
                tag: "dev".to_string(),
                digest: "sha256:new".to_string(),
                service: None,
            },
            "a stale hello over the pinned-CA TLS control WS must reconcile to the desired digest"
        );
    }

    #[tokio::test]
    async fn a_client_that_does_not_trust_the_session_ca_fails_the_tls_handshake() {
        let (url, _session, _server) = spawn_tls_server(DesiredState::default()).await;

        // Pin a DIFFERENT session's CA: it did not sign the server leaf, so the
        // TLS handshake must fail before any WebSocket upgrade is attempted.
        let other = crate::utils::container_dev::tls::DevSession::mint("other-runtime", &[])
            .expect("a second session mints");
        let connector = pinned_ca_connector(other.tls.ca_cert_pem());
        let result = tokio_tungstenite::connect_async_tls_with_config(
            url.into_client_request().unwrap(),
            None,
            false,
            Some(connector),
        )
        .await;
        assert!(
            result.is_err(),
            "a client that does not trust the session CA must fail the TLS handshake"
        );
    }
}
