//! A fake Connect API for tests: an axum server on `127.0.0.1:0` that records
//! every request it receives and answers from per-route scripts.
//!
//! Include it from a top-level `tests/<name>.rs` with
//! `#[path = "support/fake_connect.rs"] mod fake_connect;`.
//!
//! ```ignore
//! let api = FakeConnect::start();
//! api.on("GET", "/api/orgs/o1/projects", Reply::json(200, json!({"data": []})));
//! // point the client or the CLI at api.base_url() ...
//! let req = api.only_request("GET", "/api/orgs/o1/projects");
//! assert_eq!(req.header("authorization"), Some("Bearer tok"));
//! ```
//!
//! Scripting: [`FakeConnect::on`] queues one reply for `METHOD path` (the path
//! without the query string). Several `on` calls for the same route form a
//! sequence: each request consumes the next reply and the last one repeats, so
//! `on(.., 503)` then `on(.., 200)` models a retry. A request to a route with
//! no script is recorded and answered `404 {"error":"fake_connect_no_route"}`.
//! [`Reply::delay`] holds the response back, [`Reply::header`] adds a response
//! header (e.g. `etag` for a presigned upload PUT).
//!
//! Recording: [`FakeConnect::requests`] returns every request in arrival order
//! with method, path, raw query, lower-cased headers and the body bytes.
//!
//! The server runs on its own thread and runtime, so callers may be plain
//! `#[test]` functions or async tests. It stops when the handle is dropped.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;

/// One scripted response.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub delay: Option<Duration>,
}

impl Reply {
    /// A reply with a raw body and no headers.
    pub fn raw(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Reply {
            status,
            body: body.into(),
            headers: Vec::new(),
            delay: None,
        }
    }

    /// A JSON reply (`content-type: application/json`).
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        Reply::raw(status, value.to_string().into_bytes())
            .header("content-type", "application/json")
    }

    /// An empty-bodied reply (e.g. 204 for a delete).
    pub fn empty(status: u16) -> Self {
        Reply::raw(status, Vec::new())
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Hold the response back by `d` after the request was recorded.
    pub fn delay(mut self, d: Duration) -> Self {
        self.delay = Some(d);
        self
    }
}

/// One request as the fake received it.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    /// The raw query string without the leading `?` (empty when none).
    pub query: String,
    /// Header names lower-cased, in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body parsed as JSON; panics when it is not.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("body of {} {} is not JSON: {e}", self.method, self.path))
    }
}

#[derive(Default)]
struct Shared {
    recorded: Mutex<Vec<Recorded>>,
    /// `"METHOD path"` -> (replies, next index).
    scripts: Mutex<HashMap<String, (Vec<Reply>, usize)>>,
}

/// Handle to a running fake. Dropping it shuts the server down.
pub struct FakeConnect {
    addr: SocketAddr,
    shared: Arc<Shared>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

async fn handle(State(shared): State<Arc<Shared>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let rec = Recorded {
        method: method.clone(),
        path: path.clone(),
        query: parts.uri.query().unwrap_or("").to_string(),
        headers: parts
            .headers
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: bytes.to_vec(),
    };
    shared.recorded.lock().unwrap().push(rec);

    let reply = {
        let mut scripts = shared.scripts.lock().unwrap();
        scripts.get_mut(&format!("{method} {path}")).map(|(rs, i)| {
            let r = rs[(*i).min(rs.len() - 1)].clone();
            *i += 1;
            r
        })
    };
    let reply = reply
        .unwrap_or_else(|| Reply::json(404, serde_json::json!({"error": "fake_connect_no_route"})));
    if let Some(d) = reply.delay {
        tokio::time::sleep(d).await;
    }
    let mut resp = Response::new(Body::from(reply.body));
    *resp.status_mut() = StatusCode::from_u16(reply.status).unwrap();
    for (n, v) in reply.headers {
        resp.headers_mut().append(
            HeaderName::from_bytes(n.as_bytes()).unwrap(),
            // Raw bytes, so a test can send a header value `to_str` rejects.
            HeaderValue::from_bytes(v.as_bytes()).unwrap(),
        );
    }
    resp
}

impl FakeConnect {
    /// Bind `127.0.0.1:0` and start serving.
    pub fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let state = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let app = Router::new().fallback(handle).with_state(state);
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await
                    .unwrap();
            });
        });
        FakeConnect {
            addr,
            shared,
            shutdown: Some(tx),
            thread: Some(thread),
        }
    }

    /// `http://127.0.0.1:<port>` with no trailing slash.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// `base_url()` plus `path` (which starts with `/`).
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url())
    }

    /// Queue `reply` for `method path` (see the module docs for sequencing).
    pub fn on(&self, method: &str, path: &str, reply: Reply) {
        self.shared
            .scripts
            .lock()
            .unwrap()
            .entry(format!("{method} {path}"))
            .or_insert_with(|| (Vec::new(), 0))
            .0
            .push(reply);
    }

    /// Every request received so far, oldest first.
    pub fn requests(&self) -> Vec<Recorded> {
        self.shared.recorded.lock().unwrap().clone()
    }

    /// The requests that hit `method path`.
    pub fn requests_to(&self, method: &str, path: &str) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(|r| r.method == method && r.path == path)
            .collect()
    }

    /// The single request that hit `method path`; panics unless there was exactly one
    /// and the fake received no request to any other route.
    pub fn only_request(&self, method: &str, path: &str) -> Recorded {
        let all = self.requests();
        assert_eq!(
            all.len(),
            1,
            "expected exactly one request, got: {:?}",
            all.iter()
                .map(|r| format!("{} {}", r.method, r.path))
                .collect::<Vec<_>>()
        );
        let r = all.into_iter().next().unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), (method, path));
        r
    }
}

impl Drop for FakeConnect {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A `http://127.0.0.1:<port>` URL nothing listens on (connection refused).
///
/// A fixed port below the ephemeral range, not one bound and released here: a
/// released ephemeral port can be handed to another test's fake server a
/// moment later, and this test's requests would then reach that server.
pub fn closed_url() -> String {
    "http://127.0.0.1:9".to_string()
}

/// The `credentials.json` text for one default profile named `default`.
pub fn credentials_json(api_url: &str, token: &str, organization_id: Option<&str>) -> String {
    let mut profile = serde_json::json!({
        "api_url": api_url,
        "token": token,
        "user": {"email": "dev@example.com", "name": "Dev"},
        "created_at": "2026-01-01T00:00:00Z",
    });
    if let Some(org) = organization_id {
        profile["organization_id"] = serde_json::json!(org);
    }
    serde_json::json!({"default_profile": "default", "profiles": {"default": profile}}).to_string()
}

/// Write the saved login the client reads, under `config_home`
/// (`<config_home>/avocado-connect/credentials.json`). Point `XDG_CONFIG_HOME`
/// at `config_home` (and `HOME` at a tempdir) for the process under test.
pub fn write_credentials(
    config_home: &Path,
    api_url: &str,
    token: &str,
    organization_id: Option<&str>,
) -> PathBuf {
    let dir = config_home.join("avocado-connect");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("credentials.json");
    std::fs::write(&path, credentials_json(api_url, token, organization_id)).unwrap();
    path
}
