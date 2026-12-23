//! The built-in docker client (`avocado __docker ...`, src/utils/engine/) against
//! a fake Engine API.
//!
//! The fake daemon is an axum router on a unix socket in a tempdir. It records
//! every request (method, path without the `/vN.NN` prefix, query, headers,
//! body) and answers from scripted rules. `attach` and `exec start` upgrade the
//! connection to a raw stream, which axum cannot hand out without naming hyper
//! types, so a small accept loop in front of the router serves those itself and
//! passes every other connection to axum.
//!
//! Each test starts its own daemon, points `DOCKER_HOST` at it and runs the
//! shim as a child process, then asserts on the exit code, the output and the
//! requests the daemon saw.
#![cfg(unix)]

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

// ---------------------------------------------------------------------------
// The fake daemon
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Seen {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("body of {} {} is not JSON: {e}", self.method, self.path))
    }

    fn param(&self, key: &str) -> Option<String> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k == key).then(|| percent_decode(v))
        })
    }

    fn line(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

#[derive(Clone)]
enum Chunk {
    Data(Vec<u8>),
    Sleep(u64),
}

#[derive(Clone)]
struct Rule {
    method: &'static str,
    path: String,
    status: u16,
    ctype: &'static str,
    headers: Vec<(String, String)>,
    chunks: Vec<Chunk>,
    once: bool,
    used: bool,
}

impl Rule {
    fn new(method: &'static str, path: impl Into<String>, status: u16) -> Rule {
        Rule {
            method,
            path: path.into(),
            status,
            ctype: "application/json",
            headers: Vec::new(),
            chunks: Vec::new(),
            once: false,
            used: false,
        }
    }

    fn json(mut self, v: Value) -> Rule {
        self.chunks = vec![Chunk::Data(v.to_string().into_bytes())];
        self
    }

    fn data(mut self, ctype: &'static str, bytes: Vec<u8>) -> Rule {
        self.ctype = ctype;
        self.chunks = vec![Chunk::Data(bytes)];
        self
    }

    /// Newline-delimited JSON, the shape of the events and pull streams.
    fn ndjson(mut self, lines: &[Value]) -> Rule {
        self.chunks = lines
            .iter()
            .map(|l| Chunk::Data(format!("{l}\n").into_bytes()))
            .collect();
        self
    }

    fn stream(mut self, chunks: Vec<Chunk>) -> Rule {
        self.chunks = chunks;
        self
    }

    fn once(mut self) -> Rule {
        self.once = true;
        self
    }

    fn header(mut self, k: &str, v: &str) -> Rule {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    fn matches(&self, method: &str, path: &str) -> bool {
        !(self.once && self.used) && self.method == method && self.path == path
    }
}

#[derive(Clone)]
enum Step {
    Write(Vec<u8>),
    ReadToEof,
    /// Wait until a request whose path contains this has been seen.
    WaitFor(&'static str),
}

#[derive(Clone)]
struct Attach {
    path: &'static str,
    steps: Vec<Step>,
}

#[derive(Default)]
struct Shared {
    rules: Mutex<Vec<Rule>>,
    attach: Mutex<Vec<Attach>>,
    seen: Mutex<Vec<Seen>>,
    input: Mutex<Vec<u8>>,
}

fn strip_version(path: &str) -> String {
    if let Some((first, rest)) = path.trim_start_matches('/').split_once('/') {
        if first.starts_with('v') && first[1..].chars().all(|c| c.is_ascii_digit() || c == '.') {
            return format!("/{rest}");
        }
    }
    path.to_string()
}

async fn handle(State(sh): State<Arc<Shared>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default()
        .to_vec();
    let seen = Seen {
        method: parts.method.to_string(),
        path: strip_version(parts.uri.path()),
        query: parts.uri.query().unwrap_or("").to_string(),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect(),
        body,
    };
    sh.seen.lock().unwrap().push(seen.clone());
    let rule = {
        let mut rules = sh.rules.lock().unwrap();
        rules
            .iter_mut()
            .find(|r| r.matches(&seen.method, &seen.path))
            .map(|r| {
                r.used = true;
                r.clone()
            })
    };
    let Some(rule) = rule else {
        return Response::builder()
            .status(404)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"message": format!("fake daemon: no rule for {}", seen.line())}).to_string(),
            ))
            .unwrap();
    };
    let mut resp = Response::builder()
        .status(rule.status)
        .header("content-type", rule.ctype);
    for (k, v) in &rule.headers {
        resp = resp.header(k, v);
    }
    let body = match rule.chunks.as_slice() {
        [] => Body::empty(),
        [Chunk::Data(d)] => Body::from(d.clone()),
        chunks => {
            use futures_util::StreamExt;
            let stream = futures_util::stream::iter(chunks.to_vec())
                .then(|c| async move {
                    match c {
                        Chunk::Data(d) => Some(Bytes::from(d)),
                        Chunk::Sleep(ms) => {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            None
                        }
                    }
                })
                .filter_map(|c| async move { c.map(Ok::<_, std::convert::Infallible>) });
            Body::from_stream(stream)
        }
    };
    resp.body(body).unwrap()
}

/// A connection whose first bytes were read to decide who serves it, handed
/// on with those bytes put back in front.
struct Prefixed {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: UnixStream,
}

impl tokio::io::AsyncRead for Prefixed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let rest = self.prefix.get_ref().len() - self.prefix.position() as usize;
        if rest > 0 {
            let at = self.prefix.position() as usize;
            let n = rest.min(buf.remaining());
            buf.put_slice(&self.prefix.get_ref()[at..at + n]);
            self.prefix.set_position((at + n) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Prefixed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Feeds the connections the accept loop hands over to `axum::serve`.
struct ChanListener(tokio::sync::mpsc::Receiver<Prefixed>);

impl axum::serve::Listener for ChanListener {
    type Io = Prefixed;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.recv().await {
            Some(s) => (s, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(())
    }
}

async fn accept_loop(
    listener: UnixListener,
    sh: Arc<Shared>,
    tx: tokio::sync::mpsc::Sender<Prefixed>,
) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (sh, tx) = (sh.clone(), tx.clone());
        tokio::spawn(async move {
            let mut read = Vec::new();
            let mut buf = [0u8; 4096];
            let head = loop {
                match stream.read(&mut buf).await {
                    Ok(n) if n > 0 => read.extend(&buf[..n]),
                    _ => return,
                }
                let head = String::from_utf8_lossy(&read).to_ascii_lowercase();
                if head.contains("\r\n\r\n") {
                    break head;
                }
            };
            let conn = Prefixed {
                prefix: std::io::Cursor::new(read),
                inner: stream,
            };
            if head.contains("\r\nupgrade: tcp") {
                raw_upgrade(conn, sh).await;
            } else {
                let _ = tx.send(conn).await;
            }
        });
    }
}

async fn raw_upgrade(mut s: Prefixed, sh: Arc<Shared>) {
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut headers = HashMap::new();
    for line in text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut body = vec![
        0u8;
        headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap())
    ];
    s.read_exact(&mut body).await.unwrap();
    let mut first = text.lines().next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_string();
    let target = first.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = strip_version(path);
    // An exec says whether it has a terminal when it starts; an attach takes
    // that from the container's create request.
    let has_tty =
        |body: &[u8]| serde_json::from_slice::<Value>(body).is_ok_and(|v| v["Tty"] == true);
    let tty = match path.starts_with("/exec/") {
        true => has_tty(&body),
        false => sh
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.path == "/containers/create" && has_tty(&r.body)),
    };
    sh.seen.lock().unwrap().push(Seen {
        method,
        path: path.clone(),
        query: query.to_string(),
        headers,
        body,
    });
    let steps = sh
        .attach
        .lock()
        .unwrap()
        .iter()
        .find(|a| path.contains(a.path))
        .map(|a| a.steps.clone());
    let Some(steps) = steps else {
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}")
            .await;
        return;
    };
    // Docker's content types from API 1.42 on; the client picks the stream
    // framing from them.
    let ctype = match tty {
        true => "application/vnd.docker.raw-stream",
        false => "application/vnd.docker.multiplexed-stream",
    };
    let head = format!(
        "HTTP/1.1 101 UPGRADED\r\nContent-Type: {ctype}\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    for step in steps {
        match step {
            Step::Write(data) => s.write_all(&data).await.unwrap(),
            Step::ReadToEof => {
                let mut data = Vec::new();
                s.read_to_end(&mut data).await.unwrap();
                sh.input.lock().unwrap().extend(data);
            }
            Step::WaitFor(needle) => {
                let deadline = Instant::now() + Duration::from_secs(20);
                while !sh
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|r| r.path.contains(needle))
                {
                    assert!(
                        Instant::now() < deadline,
                        "never saw a request for {needle}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
    let _ = s.shutdown().await;
}

struct Fake {
    _rt: tokio::runtime::Runtime,
    dir: tempfile::TempDir,
    sock: PathBuf,
    sh: Arc<Shared>,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Fake {
    fn new() -> Fake {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("d.sock");
        let sh = Arc::new(Shared::default());
        sh.rules.lock().unwrap().push(
            Rule::new("GET", "/version", 200)
                .json(json!({"ApiVersion": "1.45", "MinAPIVersion": "1.24", "Version": "27.0.0"})),
        );
        let listener = {
            let _enter = rt.enter();
            UnixListener::bind(&sock).unwrap()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let app = Router::new().fallback(handle).with_state(sh.clone());
        rt.spawn(async move {
            axum::serve(ChanListener(rx), app).await.unwrap();
        });
        rt.spawn(accept_loop(listener, sh.clone(), tx));
        Fake {
            _rt: rt,
            dir,
            sock,
            sh,
        }
    }

    fn rule(&self, r: Rule) {
        self.sh.rules.lock().unwrap().push(r);
    }

    fn attach(&self, path: &'static str, steps: Vec<Step>) {
        self.sh.attach.lock().unwrap().push(Attach { path, steps });
    }

    /// Every request, in arrival order, without the version probe.
    fn seen(&self) -> Vec<Seen> {
        self.sh
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path != "/version")
            .cloned()
            .collect()
    }

    fn lines(&self) -> Vec<String> {
        self.seen().iter().map(Seen::line).collect()
    }

    /// The one request to `method path`.
    fn only(&self, method: &str, path: &str) -> Seen {
        let found: Vec<Seen> = self
            .seen()
            .into_iter()
            .filter(|s| s.method == method && s.path == path)
            .collect();
        assert_eq!(found.len(), 1, "requests seen: {:?}", self.lines());
        found.into_iter().next().unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_avocado"));
        c.arg("__docker").current_dir(self.dir.path());
        for k in [
            "DOCKER_CONTEXT",
            "DOCKER_TLS_VERIFY",
            "DOCKER_TLS",
            "AVOCADO_DOCKER_CLI",
        ] {
            c.env_remove(k);
        }
        c.env("DOCKER_HOST", format!("unix://{}", self.sock.display()))
            .env("DOCKER_CONFIG", self.path("docker-config"))
            .env("HOME", self.dir.path())
            .env("HOSTVAR", "hv");
        c
    }

    fn docker(&self, args: &[&str]) -> Out {
        run_cmd(self.cmd().args(args), None)
    }

    fn docker_in(&self, args: &[&str], stdin: &[u8]) -> Out {
        run_cmd(self.cmd().args(args), Some(stdin))
    }

    fn write_config(&self, json: Value) {
        let dir = self.path("docker-config");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), json.to_string()).unwrap();
    }
}

fn run_cmd(cmd: &mut Command, stdin: Option<&[u8]>) -> Out {
    let mut child = spawn(cmd, stdin);
    finish(&mut child)
}

fn spawn(cmd: &mut Command, stdin: Option<&[u8]>) -> Running {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(data) = stdin {
        let mut si = child.stdin.take().unwrap();
        let data = data.to_vec();
        std::thread::spawn(move || {
            let _ = si.write_all(&data);
        });
    }
    let (mut so, mut se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            String::from_utf8_lossy(&v).into_owned()
        })
    };
    let _ = (&mut so, &mut se);
    Running {
        out: read(Box::new(so)),
        err: read(Box::new(se)),
        child,
    }
}

struct Running {
    child: std::process::Child,
    out: std::thread::JoinHandle<String>,
    err: std::thread::JoinHandle<String>,
}

fn finish(r: &mut Running) -> Out {
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(s) = r.child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > deadline {
            let _ = r.child.kill();
            panic!("the shim did not exit in 60s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // The reader threads are joined through a swap so `Running` stays usable.
    let out = std::mem::replace(&mut r.out, std::thread::spawn(String::new));
    let err = std::mem::replace(&mut r.err, std::thread::spawn(String::new));
    Out {
        code: status.code().unwrap_or(-1),
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Canned daemon answers
// ---------------------------------------------------------------------------

/// One frame of the multiplexed stream attach and logs use.
fn frame(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut f = vec![kind, 0, 0, 0];
    f.extend((data.len() as u32).to_be_bytes());
    f.extend(data);
    f
}

fn out_frame(data: &str) -> Vec<u8> {
    frame(1, data.as_bytes())
}

fn err_frame(data: &str) -> Vec<u8> {
    frame(2, data.as_bytes())
}

fn missing(method: &'static str, path: &str, message: &str) -> Rule {
    Rule::new(method, path, 404).json(json!({ "message": message }))
}

fn created(id: &str) -> Rule {
    Rule::new("POST", "/containers/create", 201).json(json!({"Id": id, "Warnings": []}))
}

fn started(id: &str) -> Rule {
    Rule::new("POST", format!("/containers/{id}/start"), 204)
}

fn waited(id: &str, code: i64) -> Rule {
    Rule::new("POST", format!("/containers/{id}/wait"), 200).json(json!({"StatusCode": code}))
}

fn container_json() -> Value {
    json!({
        "Id": "0123456789abcdef0123456789abcdef",
        "Created": "2024-01-01T00:00:00.000000000Z",
        "Name": "/web",
        "State": {"Status": "running", "ExitCode": 0},
        "Config": {"Image": "img:1", "Labels": {"k": "v"}}
    })
}

fn volume_json(name: &str) -> Value {
    json!({"Name": name, "Driver": "local", "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
           "Labels": {}, "Scope": "local", "Options": {}})
}

fn ok(out: &Out) {
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
}

fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, *data).unwrap();
    }
    b.into_inner().unwrap()
}

fn untar(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut a = tar::Archive::new(bytes);
    a.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let name = e.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Entry point, dispatch, connection
// ---------------------------------------------------------------------------

#[test]
fn no_subcommand_is_reported_and_exits_one() {
    let fake = Fake::new();
    let out = fake.docker(&[]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("no docker command given"),
        "{}",
        out.stderr
    );
}

#[test]
fn unknown_subcommand_names_itself_and_the_escape_hatch() {
    let fake = Fake::new();
    let out = fake.docker(&["frob"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains(
            "unsupported docker command 'frob' (set AVOCADO_DOCKER_CLI=1 to use the docker CLI)"
        ),
        "{}",
        out.stderr
    );
}

#[test]
fn an_unreachable_daemon_says_where_it_looked_and_run_exits_125() {
    let fake = Fake::new();
    let mut cmd = fake.cmd();
    cmd.env("DOCKER_HOST", "unix:///nonexistent/engine.sock");
    let out = run_cmd(cmd.args(["ps"]), None);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains(
            "Cannot connect to the Docker daemon at unix:///nonexistent/engine.sock. Is the docker daemon running?"
        ),
        "{}",
        out.stderr
    );

    let mut cmd = fake.cmd();
    cmd.env("DOCKER_HOST", "unix:///nonexistent/engine.sock");
    let out = run_cmd(cmd.args(["container", "run", "img"]), None);
    assert_eq!(
        out.code, 125,
        "run exits 125 when it fails before the command"
    );
}

#[test]
fn container_prefix_is_the_long_spelling_of_the_verb() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/json", 200).json(json!([])));
    let out = fake.docker(&["container", "ps", "-q"]);
    ok(&out);
    assert_eq!(fake.lines(), ["GET /containers/json"]);
}

#[test]
fn an_argv_file_stands_in_for_the_command_line() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/json", 200).json(json!([
        {"Id": "aaaaaaaaaaaabbbbbbbb", "Names": ["/x"], "Image": "i", "State": "running", "Status": "Up"}
    ])));
    let file = fake.path("argv.json");
    std::fs::write(&file, r#"["ps","-q"]"#).unwrap();
    let out = fake.docker(&[&format!("@{}", file.display())]);
    ok(&out);
    assert_eq!(out.stdout, "aaaaaaaaaaaa\n");
}

#[test]
fn an_unreadable_or_malformed_argv_file_exits_125_with_the_path() {
    let fake = Fake::new();
    let out = fake.docker(&["@/nonexistent/argv.json"]);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("reading docker argv file /nonexistent/argv.json"),
        "{}",
        out.stderr
    );

    let file = fake.path("bad.json");
    std::fs::write(&file, "not json").unwrap();
    let out = fake.docker(&[&format!("@{}", file.display())]);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains(&format!("parsing docker argv file {}", file.display())),
        "{}",
        out.stderr
    );
}

fn context_dir(fake: &Fake, name: &str, endpoint: Option<&str>) {
    use sha2::Digest;
    let id: String = sha2::Sha256::digest(name.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dir = fake.path("docker-config");
    if let Some(endpoint) = endpoint {
        let meta = dir.join("contexts/meta").join(id);
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("meta.json"),
            json!({"Name": name, "Endpoints": {"docker": {"Host": endpoint}}}).to_string(),
        )
        .unwrap();
    }
}

#[test]
fn the_selected_docker_context_supplies_the_endpoint() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/json", 200).json(json!([])));
    fake.write_config(json!({"currentContext": "remote"}));
    context_dir(
        &fake,
        "remote",
        Some(&format!("unix://{}", fake.sock.display())),
    );
    let mut cmd = fake.cmd();
    cmd.env_remove("DOCKER_HOST");
    let out = run_cmd(cmd.args(["ps"]), None);
    ok(&out);
    assert_eq!(fake.lines(), ["GET /containers/json"]);
}

#[test]
fn docker_context_env_overrides_the_config_and_a_missing_context_is_an_error() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/json", 200).json(json!([])));
    fake.write_config(json!({"currentContext": "ghost"}));
    context_dir(
        &fake,
        "real",
        Some(&format!("unix://{}", fake.sock.display())),
    );

    let mut cmd = fake.cmd();
    cmd.env_remove("DOCKER_HOST").env("DOCKER_CONTEXT", "real");
    ok(&run_cmd(cmd.args(["ps"]), None));
    assert_eq!(fake.lines(), ["GET /containers/json"]);

    let mut cmd = fake.cmd();
    cmd.env_remove("DOCKER_HOST");
    let out = run_cmd(cmd.args(["ps"]), None);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("docker context \"ghost\" cannot be loaded"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// ps, inspect, logs
// ---------------------------------------------------------------------------

fn ps_rule() -> Rule {
    Rule::new("GET", "/containers/json", 200).json(json!([{
        "Id": "0123456789abcdef0123456789abcdef",
        "Names": ["/web", "/alias"],
        "Image": "img:1",
        "State": "running",
        "Status": "Up 2 hours",
        "Labels": {"k": "v"}
    }]))
}

#[test]
fn ps_prints_short_id_image_status_and_names_tab_separated() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    let out = fake.docker(&["ps"]);
    ok(&out);
    assert_eq!(out.stdout, "0123456789ab\timg:1\tUp 2 hours\tweb,alias\n");
    assert_eq!(
        fake.only("GET", "/containers/json").param("all").as_deref(),
        Some("false")
    );
}

#[test]
fn ps_quiet_and_no_trunc_control_the_id() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    let out = fake.docker(&["ps", "-q"]);
    ok(&out);
    assert_eq!(out.stdout, "0123456789ab\n");
    let out = fake.docker(&["ps", "-q", "--no-trunc"]);
    ok(&out);
    assert_eq!(out.stdout, "0123456789abcdef0123456789abcdef\n");
}

#[test]
fn ps_short_flag_cluster_reaches_the_daemon_as_all_and_a_filter() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    let out = fake.docker(&["ps", "-aqfstatus=exited"]);
    ok(&out);
    let req = fake.only("GET", "/containers/json");
    assert_eq!(req.param("all").as_deref(), Some("true"));
    assert_eq!(
        serde_json::from_str::<Value>(&req.param("filters").unwrap()).unwrap(),
        json!({"status": ["exited"]})
    );
}

#[test]
fn ps_long_flag_forms_equals_and_separate_both_work() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    ok(&fake.docker(&["ps", "--filter=label=k=v", "--filter", "name=web"]));
    let req = fake.only("GET", "/containers/json");
    assert_eq!(
        serde_json::from_str::<Value>(&req.param("filters").unwrap()).unwrap(),
        json!({"label": ["k=v"], "name": ["web"]})
    );
}

#[test]
fn ps_format_renders_fields_labels_json_and_index() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    let out = fake.docker(&[
        "ps",
        "--format",
        r#"{{.Names}}|{{.State}}|{{.Label "k"}}|{{json .Labels}}|{{index .Labels "k"}}|{{.Nope}}\t{{index .Labels "zz"}}."#,
    ]);
    ok(&out);
    assert_eq!(
        out.stdout,
        "web,alias|running|v|{\"k\":\"v\"}|v|<no value>\t.\n"
    );
}

#[test]
fn ps_format_with_an_unsupported_action_or_unclosed_brace_fails() {
    let fake = Fake::new();
    fake.rule(ps_rule());
    let out = fake.docker(&["ps", "--format", "{{.A b c}}"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("unsupported --format action '{{.A b c}}'"),
        "{}",
        out.stderr
    );
    let out = fake.docker(&["ps", "--format", "{{.ID"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("unclosed action in template: {{.ID"),
        "{}",
        out.stderr
    );
}

#[test]
fn an_unknown_flag_or_a_flag_without_its_argument_is_refused() {
    let fake = Fake::new();
    let out = fake.docker(&["ps", "--bogus"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("unsupported docker flag '--bogus'"),
        "{}",
        out.stderr
    );
    let out = fake.docker(&["ps", "-z"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("unsupported docker flag '-z'"),
        "{}",
        out.stderr
    );
    let out = fake.docker(&["ps", "--format"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("flag needs an argument: --format"),
        "{}",
        out.stderr
    );
    // Nothing reached the daemon beyond the connection probe.
    assert!(fake.lines().is_empty(), "{:?}", fake.lines());
}

#[test]
fn inspect_prints_a_json_array_or_a_format_per_container() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/web/json", 200).json(container_json()));
    let out = fake.docker(&["inspect", "web"]);
    ok(&out);
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["Name"], "/web");
    assert_eq!(parsed[0]["State"]["Status"], "running");

    let out = fake.docker(&[
        "inspect",
        "-f",
        "{{.State.Status}}",
        "--type",
        "container",
        "web",
    ]);
    ok(&out);
    assert_eq!(out.stdout, "running\n");
}

#[test]
fn inspect_of_a_missing_container_relays_the_daemons_message() {
    let fake = Fake::new();
    fake.rule(missing(
        "GET",
        "/containers/nope/json",
        "No such container: nope",
    ));
    let out = fake.docker(&["inspect", "nope"]);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "");
    assert!(
        out.stderr
            .contains("Error response from daemon: No such container: nope"),
        "{}",
        out.stderr
    );
}

#[test]
fn inspect_refuses_non_container_types_and_accepts_a_leading_double_dash() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/-x/json", 200).json(container_json()));
    let out = fake.docker(&["inspect", "--type", "volume", "v"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("docker inspect: only containers are supported here"),
        "{}",
        out.stderr
    );
    ok(&fake.docker(&["inspect", "--", "-x"]));
    assert_eq!(fake.lines(), ["GET /containers/-x/json"]);
}

#[test]
fn logs_splits_stdout_and_stderr_frames_and_sends_the_options() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/web/logs", 200).data(
        "application/vnd.docker.multiplexed-stream",
        [out_frame("to out\n"), err_frame("to err\n")].concat(),
    ));
    let out = fake.docker(&["logs", "-n", "5", "-f", "--timestamps", "web"]);
    ok(&out);
    assert_eq!(out.stdout, "to out\n");
    assert_eq!(out.stderr, "to err\n");
    let req = fake.only("GET", "/containers/web/logs");
    assert_eq!(req.param("tail").as_deref(), Some("5"));
    assert_eq!(req.param("follow").as_deref(), Some("true"));
    assert_eq!(req.param("timestamps").as_deref(), Some("true"));
    assert_eq!(req.param("stdout").as_deref(), Some("true"));
    assert_eq!(req.param("stderr").as_deref(), Some("true"));
}

#[test]
fn logs_before_api_1_42_take_the_framing_from_the_containers_tty_setting() {
    let fake = Fake::new();
    fake.sh.rules.lock().unwrap().clear();
    fake.rule(Rule::new("GET", "/version", 200).json(json!({"ApiVersion": "1.41"})));
    fake.rule(
        Rule::new("GET", "/containers/web/json", 200).json(json!({"Config": {"Tty": false}})),
    );
    // Such a daemon labels both kinds of stream `raw-stream`.
    fake.rule(Rule::new("GET", "/containers/web/logs", 200).data(
        "application/vnd.docker.raw-stream",
        [out_frame("to out\n"), err_frame("to err\n")].concat(),
    ));
    let out = fake.docker(&["logs", "web"]);
    ok(&out);
    assert_eq!(out.stdout, "to out\n");
    assert_eq!(out.stderr, "to err\n");
}

#[test]
fn logs_defaults_to_the_whole_log_without_following_and_needs_a_container() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/containers/web/logs", 200).data(
        "application/vnd.docker.multiplexed-stream",
        out_frame("x\n"),
    ));
    ok(&fake.docker(&["logs", "web"]));
    let req = fake.only("GET", "/containers/web/logs");
    assert_eq!(req.param("tail").as_deref(), Some("all"));
    assert_eq!(req.param("follow").as_deref(), Some("false"));
    assert_eq!(req.param("timestamps").as_deref(), Some("false"));

    let out = fake.docker(&["logs"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker logs: no container given"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// stop, kill, rm
// ---------------------------------------------------------------------------

#[test]
fn stop_prints_each_name_and_sends_timeout_and_signal() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/containers/a/stop", 204));
    fake.rule(Rule::new("POST", "/containers/b/stop", 204));
    let out = fake.docker(&["stop", "--time", "5", "-s", "SIGINT", "a", "b"]);
    ok(&out);
    assert_eq!(out.stdout, "a\nb\n");
    let req = fake.seen().into_iter().next().unwrap();
    assert_eq!(req.param("t").as_deref(), Some("5"));
    assert_eq!(req.param("signal").as_deref(), Some("SIGINT"));
}

#[test]
fn stop_of_an_already_stopped_container_prints_its_name() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/containers/a/stop", 304));
    let out = fake.docker(&["stop", "a"]);
    ok(&out);
    assert_eq!(out.stdout, "a\n");
}

#[test]
fn stop_rejects_a_non_numeric_timeout_before_calling_the_daemon() {
    let fake = Fake::new();
    let out = fake.docker(&["stop", "-t", "soon", "a"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker stop: invalid timeout"),
        "{}",
        out.stderr
    );
    assert!(fake.lines().is_empty());
}

#[test]
fn stop_reports_a_failing_name_and_still_stops_the_rest() {
    let fake = Fake::new();
    fake.rule(missing(
        "POST",
        "/containers/a/stop",
        "No such container: a",
    ));
    fake.rule(Rule::new("POST", "/containers/b/stop", 204));
    let out = fake.docker(&["stop", "a", "b"]);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "b\n");
    assert!(
        out.stderr
            .contains("Error response from daemon: No such container: a"),
        "{}",
        out.stderr
    );
    assert_eq!(
        fake.lines(),
        ["POST /containers/a/stop", "POST /containers/b/stop"]
    );
}

#[test]
fn kill_defaults_to_sigkill_and_takes_a_signal() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/containers/a/kill", 204));
    let out = fake.docker(&["kill", "a"]);
    ok(&out);
    assert_eq!(out.stdout, "a\n");
    ok(&fake.docker(&["kill", "--signal", "HUP", "a"]));
    let signals: Vec<_> = fake
        .seen()
        .iter()
        .map(|s| s.param("signal").unwrap())
        .collect();
    assert_eq!(signals, ["KILL", "HUP"]);
}

#[test]
fn rm_force_ignores_a_missing_container_silently() {
    let fake = Fake::new();
    fake.rule(missing(
        "DELETE",
        "/containers/gone",
        "No such container: gone",
    ));
    fake.rule(Rule::new("DELETE", "/containers/here", 204));
    let out = fake.docker(&["rm", "-f", "-v", "gone", "here"]);
    ok(&out);
    assert_eq!(out.stdout, "here\n");
    assert_eq!(out.stderr, "");
    let req = fake.only("DELETE", "/containers/here");
    assert_eq!(req.param("force").as_deref(), Some("true"));
    assert_eq!(req.param("v").as_deref(), Some("true"));
}

#[test]
fn rm_without_force_reports_a_missing_container_and_exits_one() {
    let fake = Fake::new();
    fake.rule(missing(
        "DELETE",
        "/containers/gone",
        "No such container: gone",
    ));
    let out = fake.docker(&["rm", "gone"]);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "");
    assert!(
        out.stderr
            .contains("Error response from daemon: No such container: gone"),
        "{}",
        out.stderr
    );
}

#[test]
fn rm_force_still_reports_errors_other_than_not_found() {
    let fake = Fake::new();
    fake.rule(
        Rule::new("DELETE", "/containers/busy", 409)
            .json(json!({"message": "container busy is paused"})),
    );
    let out = fake.docker(&["rm", "-f", "busy"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("Error response from daemon: container busy is paused"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// volume
// ---------------------------------------------------------------------------

#[test]
fn volume_ls_prints_names_or_a_format_and_sends_filters() {
    let fake = Fake::new();
    fake.rule(
        Rule::new("GET", "/volumes", 200)
            .json(json!({"Volumes": [volume_json("v1"), volume_json("v2")], "Warnings": []})),
    );
    let out = fake.docker(&["volume", "ls", "-q", "-f", "dangling=true"]);
    ok(&out);
    assert_eq!(out.stdout, "v1\nv2\n");
    assert_eq!(
        serde_json::from_str::<Value>(&fake.only("GET", "/volumes").param("filters").unwrap())
            .unwrap(),
        json!({"dangling": ["true"]})
    );
    let out = fake.docker(&["volume", "ls", "--format", "{{.Name}}={{.Driver}}"]);
    ok(&out);
    assert_eq!(out.stdout, "v1=local\nv2=local\n");
}

#[test]
fn volume_inspect_prints_json_or_a_format_and_names_the_missing_one() {
    let fake = Fake::new();
    fake.rule(Rule::new("GET", "/volumes/v1", 200).json(volume_json("v1")));
    fake.rule(missing("GET", "/volumes/nope", "get nope: no such volume"));
    let out = fake.docker(&["volume", "inspect", "v1"]);
    ok(&out);
    assert_eq!(
        serde_json::from_str::<Value>(&out.stdout).unwrap()[0]["Name"],
        "v1"
    );
    let out = fake.docker(&["volume", "inspect", "-f", "{{.Mountpoint}}", "v1"]);
    ok(&out);
    assert_eq!(out.stdout, "/var/lib/docker/volumes/v1/_data\n");
    let out = fake.docker(&["volume", "inspect", "nope"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("Error response from daemon: get nope: no such volume"),
        "{}",
        out.stderr
    );
}

#[test]
fn volume_create_sends_name_driver_options_and_labels() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/volumes/create", 201).json(volume_json("data")));
    let out = fake.docker(&[
        "volume",
        "create",
        "--label",
        "a=b",
        "--label",
        "bare",
        "-d",
        "local",
        "-o",
        "type=tmpfs",
        "data",
    ]);
    ok(&out);
    assert_eq!(out.stdout, "data\n");
    let body = fake.only("POST", "/volumes/create").json();
    assert_eq!(body["Name"], "data");
    assert_eq!(body["Driver"], "local");
    assert_eq!(body["DriverOpts"], json!({"type": "tmpfs"}));
    assert_eq!(body["Labels"], json!({"a": "b", "bare": ""}));
}

#[test]
fn volume_rm_and_remove_delete_each_name_and_report_one_in_use() {
    let fake = Fake::new();
    fake.rule(Rule::new("DELETE", "/volumes/a", 204));
    fake.rule(
        Rule::new("DELETE", "/volumes/b", 409)
            .json(json!({"message": "remove b: volume is in use"})),
    );
    let out = fake.docker(&["volume", "rm", "-f", "a", "b"]);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "a\n");
    assert!(
        out.stderr
            .contains("Error response from daemon: remove b: volume is in use"),
        "{}",
        out.stderr
    );
    assert_eq!(
        fake.only("DELETE", "/volumes/a").param("force").as_deref(),
        Some("true")
    );
    ok(&fake.docker(&["volume", "remove", "a"]));
}

#[test]
fn volume_without_a_known_verb_is_refused() {
    let fake = Fake::new();
    let out = fake.docker(&["volume"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker volume: no command given"),
        "{}",
        out.stderr
    );
    let out = fake.docker(&["volume", "prune"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("unsupported docker command 'volume prune'"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// pull and registry credentials
// ---------------------------------------------------------------------------

fn pull_stream() -> Rule {
    Rule::new("POST", "/images/create", 200).ndjson(&[
        json!({"status": "Pulling from library/img", "id": "1.0"}),
        json!({"status": "Pulling fs layer", "id": "abc"}),
        json!({"status": "Downloading", "id": "abc", "progressDetail": {"current": 5, "total": 10}}),
        json!({"status": "Extracting", "id": "abc"}),
        json!({"status": "Pull complete", "id": "abc"}),
        json!({"status": "Status: Downloaded newer image for img:1.0"}),
    ])
}

#[test]
fn pull_reports_layer_state_changes_on_stderr_and_nothing_on_stdout() {
    let fake = Fake::new();
    fake.rule(pull_stream());
    let out = fake.docker(&["pull", "-q", "--platform", "linux/arm64", "img:1.0"]);
    ok(&out);
    assert_eq!(out.stdout, "");
    assert_eq!(
        out.stderr,
        "Pulling from library/img\nabc: Pulling fs layer\nabc: Pull complete\nStatus: Downloaded newer image for img:1.0\n"
    );
    let req = fake.only("POST", "/images/create");
    assert_eq!(req.param("fromImage").as_deref(), Some("img"));
    assert_eq!(req.param("tag").as_deref(), Some("1.0"));
    assert_eq!(req.param("platform").as_deref(), Some("linux/arm64"));
}

#[test]
fn pull_splits_repository_and_tag_the_way_the_docker_cli_does() {
    let cases = [
        ("ubuntu", "ubuntu", "latest"),
        ("host:5000/team/img", "host:5000/team/img", "latest"),
        ("host:5000/team/img:2", "host:5000/team/img", "2"),
        ("img@sha256:abc", "img", "sha256:abc"),
    ];
    for (image, repo, tag) in cases {
        let fake = Fake::new();
        fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
        ok(&fake.docker(&["pull", image]));
        let req = fake.only("POST", "/images/create");
        assert_eq!(req.param("fromImage").as_deref(), Some(repo), "{image}");
        assert_eq!(req.param("tag").as_deref(), Some(tag), "{image}");
    }
}

#[test]
fn pull_fails_when_the_stream_carries_an_error() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[
        json!({"status": "Pulling fs layer", "id": "abc"}),
        json!({"errorDetail": {"message": "manifest unknown"}, "error": "manifest unknown"}),
    ]));
    let out = fake.docker(&["pull", "img:9"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("Docker stream error: manifest unknown"),
        "{}",
        out.stderr
    );
}

#[test]
fn pull_without_an_image_is_refused() {
    let fake = Fake::new();
    let out = fake.docker(&["pull"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker pull: no image given"),
        "{}",
        out.stderr
    );
}

fn registry_auth(req: &Seen) -> Option<Value> {
    use base64::Engine;
    let raw = req.headers.get("x-registry-auth")?;
    let bytes = base64::engine::general_purpose::URL_SAFE
        .decode(raw)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw))
        .unwrap();
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[test]
fn pull_sends_the_stored_login_of_a_named_registry() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.write_config(json!({"auths": {"registry.example.com": {"auth": b64("user:pw")}}}));
    ok(&fake.docker(&["pull", "registry.example.com/team/img:1"]));
    let auth = registry_auth(&fake.only("POST", "/images/create")).expect("credentials sent");
    assert_eq!(auth["username"], "user");
    assert_eq!(auth["password"], "pw");
    assert_eq!(auth["serveraddress"], "registry.example.com");
}

#[test]
fn pull_files_docker_hub_images_under_the_v1_index_and_honours_identity_tokens() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.write_config(
        json!({"auths": {"https://index.docker.io/v1/": {"identitytoken": "tok123"}}}),
    );
    for image in ["library/img:1", "docker.io/library/img:1", "img"] {
        ok(&fake.docker(&["pull", image]));
    }
    for req in fake.seen() {
        let auth = registry_auth(&req).expect("credentials sent");
        assert_eq!(auth["serveraddress"], "https://index.docker.io/v1/");
        assert_eq!(auth["identitytoken"], "tok123");
        assert!(auth.get("username").is_none_or(Value::is_null), "{auth}");
    }
}

#[test]
fn pull_is_anonymous_without_a_matching_or_decodable_login() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    // No config file at all.
    ok(&fake.docker(&["pull", "registry.example.com/img:1"]));
    // A login for another registry, and an undecodable one for this registry.
    fake.write_config(json!({"auths": {
        "other.example.com": {"auth": b64("u:p")},
        "registry.example.com": {"auth": "***not base64***"}
    }}));
    ok(&fake.docker(&["pull", "registry.example.com/img:1"]));
    ok(&fake.docker(&["pull", "other.example.com:5000/img:1"]));
    let seen = fake.seen();
    assert_eq!(seen.len(), 3);
    for req in seen {
        assert!(registry_auth(&req).is_none(), "{:?}", req.headers);
    }
}

fn helper_dir(fake: &Fake, reply: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = fake.path("helpers");
    std::fs::create_dir_all(&dir).unwrap();
    let helper = dir.join("docker-credential-fake");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\nread server\necho \"$server\" > \"{}\"\ncat <<'EOF'\n{reply}\nEOF\n",
            fake.path("asked").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn with_path(fake: &Fake, dir: &std::path::Path) -> Command {
    let mut cmd = fake.cmd();
    cmd.env(
        "PATH",
        format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
    );
    cmd
}

#[test]
fn pull_asks_the_credentials_store_helper_for_the_registry() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.write_config(json!({"credsStore": "fake"}));
    let dir = helper_dir(&fake, r#"{"Username":"hu","Secret":"hs"}"#);
    let out = run_cmd(
        with_path(&fake, &dir).args(["pull", "registry.example.com/img:1"]),
        None,
    );
    ok(&out);
    assert_eq!(
        std::fs::read_to_string(fake.path("asked")).unwrap().trim(),
        "registry.example.com"
    );
    let auth = registry_auth(&fake.only("POST", "/images/create")).expect("credentials sent");
    assert_eq!(auth["username"], "hu");
    assert_eq!(auth["password"], "hs");
}

#[test]
fn pull_prefers_a_per_registry_helper_and_reads_its_identity_token_marker() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.write_config(json!({
        "credsStore": "missing-store",
        "credHelpers": {"registry.example.com": "fake"}
    }));
    let dir = helper_dir(&fake, r#"{"Username":"<token>","Secret":"idtok"}"#);
    ok(&run_cmd(
        with_path(&fake, &dir).args(["pull", "registry.example.com/img:1"]),
        None,
    ));
    let auth = registry_auth(&fake.only("POST", "/images/create")).expect("credentials sent");
    assert_eq!(auth["identitytoken"], "idtok");
    assert!(auth.get("username").is_none_or(Value::is_null), "{auth}");
}

#[test]
fn pull_is_anonymous_when_the_credentials_helper_is_not_installed() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.write_config(json!({"credsStore": "no-such-helper-installed"}));
    ok(&fake.docker(&["pull", "registry.example.com/img:1"]));
    assert!(registry_auth(&fake.only("POST", "/images/create")).is_none());
}

// ---------------------------------------------------------------------------
// create / run: the request a command line turns into
// ---------------------------------------------------------------------------

#[test]
fn create_sends_the_container_and_prints_its_id_without_starting_it() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    let out = fake.docker(&[
        "create",
        "--name",
        "box",
        "--platform",
        "linux/arm64",
        "img",
        "echo",
        "-n",
        "hi",
    ]);
    ok(&out);
    assert_eq!(out.stdout, "cid1\n");
    assert_eq!(fake.lines(), ["POST /containers/create"]);
    let req = fake.only("POST", "/containers/create");
    assert_eq!(req.param("name").as_deref(), Some("box"));
    assert_eq!(req.param("platform").as_deref(), Some("linux/arm64"));
    let body = req.json();
    assert_eq!(body["Image"], "img");
    // The container's own flags stay with its command.
    assert_eq!(body["Cmd"], json!(["echo", "-n", "hi"]));
}

#[test]
fn run_detached_creates_starts_and_prints_the_id() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    let out = fake.docker(&["run", "-d", "img"]);
    ok(&out);
    assert_eq!(out.stdout, "cid1\n");
    assert_eq!(
        fake.lines(),
        ["POST /containers/create", "POST /containers/cid1/start"]
    );
    let body = fake.only("POST", "/containers/create").json();
    assert_eq!(body["AttachStdout"], false);
    assert_eq!(body["AttachStderr"], false);
}

#[test]
fn run_translates_identity_environment_ports_and_mounts_into_the_request() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    std::fs::write(
        fake.path("envfile"),
        "# comment\n\n  FROM_FILE=1\nHOSTVAR\n",
    )
    .unwrap();
    let out = fake.docker(&[
        "run",
        "-d",
        "--env-file",
        "envfile",
        "-e",
        "A=1",
        "-e",
        "HOSTVAR",
        "-e",
        "NOT_ON_HOST",
        "-w",
        "/w",
        "-u",
        "1000:1000",
        "-h",
        "myhost",
        "-l",
        "k=v",
        "-l",
        "bare",
        "--entrypoint",
        "/bin/sh",
        "--stop-signal",
        "SIGINT",
        "-v",
        "./rel:/data:ro",
        "-v",
        "/abs:/abs",
        "-v",
        "/anon",
        "--mount",
        "type=bind,source=/s,target=/t,readonly",
        "--mount",
        "src=vol,dst=/v,ro=false",
        "-p",
        "8080:80",
        "-p",
        "127.0.0.1:9090:90/udp",
        "-p",
        "[::1]:7000:70",
        "-p",
        "81",
        "--net",
        "host",
        "--add-host",
        "a:1.2.3.4",
        "--dns",
        "1.1.1.1",
        "--volumes-from",
        "other",
        "-P",
        "-i",
        "img",
        "-x",
        "cmd",
    ]);
    ok(&out);
    let body = fake.only("POST", "/containers/create").json();
    assert_eq!(body["Image"], "img");
    assert_eq!(body["Cmd"], json!(["-x", "cmd"]));
    assert_eq!(body["Entrypoint"], json!(["/bin/sh"]));
    assert_eq!(body["Hostname"], "myhost");
    assert_eq!(body["User"], "1000:1000");
    assert_eq!(body["WorkingDir"], "/w");
    assert_eq!(body["StopSignal"], "SIGINT");
    assert_eq!(body["Labels"], json!({"k": "v", "bare": ""}));
    assert_eq!(
        body["Env"],
        json!([
            "FROM_FILE=1",
            "HOSTVAR=hv",
            "A=1",
            "HOSTVAR=hv",
            "NOT_ON_HOST"
        ])
    );
    assert_eq!(body["OpenStdin"], true);
    assert_eq!(body["StdinOnce"], true);
    assert_eq!(body["AttachStdin"], true);
    assert_eq!(body["Volumes"], json!({"/anon": {}}));
    let exposed = body["ExposedPorts"].as_object().unwrap();
    for port in ["80/tcp", "90/udp", "70/tcp", "81/tcp"] {
        assert!(exposed.contains_key(port), "{port} in {exposed:?}");
    }

    let host = &body["HostConfig"];
    let binds: Vec<&str> = host["Binds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_str().unwrap())
        .collect();
    assert_eq!(binds.len(), 2, "{binds:?}");
    assert!(
        binds[0].starts_with('/') && binds[0].ends_with("/rel:/data:ro"),
        "{binds:?}"
    );
    assert!(!binds[0].contains("/./"), "{binds:?}");
    assert_eq!(binds[1], "/abs:/abs");
    assert_eq!(
        host["Mounts"],
        json!([
            {"Type": "bind", "Source": "/s", "Target": "/t", "ReadOnly": true},
            {"Type": "volume", "Source": "vol", "Target": "/v", "ReadOnly": false},
        ])
    );
    assert_eq!(
        host["PortBindings"]["80/tcp"],
        json!([{"HostPort": "8080"}])
    );
    assert_eq!(
        host["PortBindings"]["90/udp"],
        json!([{"HostIp": "127.0.0.1", "HostPort": "9090"}])
    );
    assert_eq!(
        host["PortBindings"]["70/tcp"],
        json!([{"HostIp": "::1", "HostPort": "7000"}])
    );
    assert_eq!(host["PublishAllPorts"], true);
    assert_eq!(host["NetworkMode"], "host");
    assert_eq!(host["ExtraHosts"], json!(["a:1.2.3.4"]));
    assert_eq!(host["Dns"], json!(["1.1.1.1"]));
    assert_eq!(host["VolumesFrom"], json!(["other"]));
}

#[test]
fn run_translates_devices_capabilities_limits_and_security_into_the_request() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    std::fs::write(
        fake.path("seccomp.json"),
        r#"{ "defaultAction": "SCMP_ACT_ALLOW" }"#,
    )
    .unwrap();
    let out = fake.docker(&[
        "run",
        "-d",
        "--device",
        "/dev/a",
        "--device",
        "/dev/b:/dev/c:r",
        "--device",
        "/dev/d:rw",
        "--device-cgroup-rule",
        "c 1:3 mr",
        "--gpus",
        "all",
        "--runtime",
        "nvidia",
        "--cap-add",
        "NET_ADMIN",
        "--cap-drop",
        "MKNOD",
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        "seccomp=seccomp.json",
        "--security-opt",
        "seccomp=unconfined",
        "--group-add",
        "10",
        "--pid",
        "host",
        "--ipc",
        "host",
        "--uts",
        "host",
        "--userns",
        "host",
        "--cgroupns",
        "host",
        "--sysctl",
        "net.core.somaxconn=1",
        "--ulimit",
        "nofile=1024:2048",
        "--ulimit",
        "core=unlimited",
        "--shm-size",
        "64m",
        "-m",
        "1g",
        "--cpus",
        "1.5",
        "--cpuset-cpus",
        "0-1",
        "--pids-limit",
        "100",
        "--restart",
        "on-failure:3",
        "--init",
        "--read-only",
        "--privileged",
        "--tmpfs",
        "/run:rw,size=1m",
        "--tmpfs",
        "/tmp",
        "img",
    ]);
    ok(&out);
    let host = &fake.only("POST", "/containers/create").json()["HostConfig"];
    assert_eq!(
        host["Devices"],
        json!([
            {"PathOnHost": "/dev/a", "PathInContainer": "/dev/a", "CgroupPermissions": "rwm"},
            {"PathOnHost": "/dev/b", "PathInContainer": "/dev/c", "CgroupPermissions": "r"},
            {"PathOnHost": "/dev/d", "PathInContainer": "/dev/d", "CgroupPermissions": "rw"},
        ])
    );
    assert_eq!(host["DeviceCgroupRules"], json!(["c 1:3 mr"]));
    assert_eq!(host["DeviceRequests"][0]["Count"], -1);
    assert_eq!(host["DeviceRequests"][0]["Capabilities"], json!([["gpu"]]));
    assert_eq!(host["Runtime"], "nvidia");
    assert_eq!(host["CapAdd"], json!(["NET_ADMIN"]));
    assert_eq!(host["CapDrop"], json!(["MKNOD"]));
    assert_eq!(
        host["SecurityOpt"],
        json!([
            "no-new-privileges",
            r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW"}"#,
            "seccomp=unconfined"
        ])
    );
    assert_eq!(host["GroupAdd"], json!(["10"]));
    assert_eq!(host["PidMode"], "host");
    assert_eq!(host["IpcMode"], "host");
    assert_eq!(host["UTSMode"], "host");
    assert_eq!(host["UsernsMode"], "host");
    assert_eq!(host["CgroupnsMode"], "host");
    assert_eq!(host["Sysctls"], json!({"net.core.somaxconn": "1"}));
    assert_eq!(
        host["Ulimits"],
        json!([
            {"Name": "nofile", "Soft": 1024, "Hard": 2048},
            {"Name": "core", "Soft": -1, "Hard": -1},
        ])
    );
    assert_eq!(host["ShmSize"], 64 * 1024 * 1024);
    assert_eq!(host["Memory"], 1024 * 1024 * 1024);
    assert_eq!(host["NanoCpus"], 1_500_000_000i64);
    assert_eq!(host["CpusetCpus"], "0-1");
    assert_eq!(host["PidsLimit"], 100);
    assert_eq!(
        host["RestartPolicy"],
        json!({"Name": "on-failure", "MaximumRetryCount": 3})
    );
    assert_eq!(host["Init"], true);
    assert_eq!(host["ReadonlyRootfs"], true);
    assert_eq!(host["Privileged"], true);
    assert_eq!(host["Tmpfs"], json!({"/run": "rw,size=1m", "/tmp": ""}));
}

#[test]
fn run_gpu_forms_select_a_count_or_device_ids() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    ok(&fake.docker(&["run", "-d", "--gpus", "device=0,1", "img"]));
    ok(&fake.docker(&["run", "-d", "--gpus", "2", "img"]));
    let bodies: Vec<Value> = fake
        .seen()
        .iter()
        .filter(|s| s.path == "/containers/create")
        .map(Seen::json)
        .collect();
    assert_eq!(
        bodies[0]["HostConfig"]["DeviceRequests"][0]["DeviceIDs"],
        json!(["0", "1"])
    );
    assert_eq!(bodies[1]["HostConfig"]["DeviceRequests"][0]["Count"], 2);
}

#[test]
fn size_suffixes_are_binary_multiples() {
    let fake = Fake::new();
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    ok(&fake.docker(&["run", "-d", "-m", "512", "--shm-size", "2kb", "img"]));
    ok(&fake.docker(&["run", "-d", "-m", "1.5m", "--shm-size", "1T", "img"]));
    let hosts: Vec<Value> = fake
        .seen()
        .iter()
        .filter(|s| s.path == "/containers/create")
        .map(|s| s.json()["HostConfig"].clone())
        .collect();
    assert_eq!(hosts[0]["Memory"], 512);
    assert_eq!(hosts[0]["ShmSize"], 2048);
    assert_eq!(hosts[1]["Memory"], 1_572_864);
    assert_eq!(hosts[1]["ShmSize"], 1i64 << 40);
}

#[test]
fn run_refuses_options_it_cannot_translate_with_exit_125() {
    let cases: &[(&[&str], &str)] = &[
        (&["run"], "docker run: no image given"),
        (
            &["run", "--bogus", "img"],
            "unsupported docker flag '--bogus'",
        ),
        (
            &["run", "--network", "a", "--network", "b", "img"],
            "more than one --network is unsupported",
        ),
        (
            &["run", "--mount", "type=bogus,source=x", "img"],
            "--mount: bad type 'bogus'",
        ),
        (
            &["run", "--mount", "weird=1", "img"],
            "unsupported --mount option 'weird'",
        ),
        (
            &["run", "--gpus", "lots", "img"],
            "unsupported --gpus value 'lots'",
        ),
        (
            &["run", "--ulimit", "nofile", "img"],
            "--ulimit: expected name=soft[:hard], got 'nofile'",
        ),
        (
            &["run", "--ulimit", "nofile=x", "img"],
            "--ulimit: bad limit in 'nofile=x'",
        ),
        (
            &["run", "--restart", "sometimes", "img"],
            "--restart: bad policy 'sometimes'",
        ),
        (
            &["run", "--cgroupns", "weird", "img"],
            "--cgroupns: bad mode 'weird'",
        ),
        (&["run", "--cpus", "x", "img"], "--cpus: bad value 'x'"),
        (
            &["run", "--pids-limit", "x", "img"],
            "--pids-limit: bad value 'x'",
        ),
        (&["run", "-m", "lots", "img"], "invalid size 'lots'"),
        (
            &[
                "run",
                "--security-opt",
                "seccomp=/nonexistent/p.json",
                "img",
            ],
            "--security-opt: cannot read /nonexistent/p.json",
        ),
        (
            &["run", "--env-file", "/nonexistent/env", "img"],
            "--env-file: cannot read /nonexistent/env",
        ),
        (&["create"], "docker run: no image given"),
    ];
    let fake = Fake::new();
    std::fs::write(fake.path("notjson"), "not json").unwrap();
    for (args, message) in cases {
        let out = fake.docker(args);
        assert_eq!(out.code, 125, "{args:?}: {}", out.stderr);
        assert!(out.stderr.contains(message), "{args:?}: {}", out.stderr);
    }
    let out = fake.docker(&["run", "--security-opt", "seccomp=notjson", "img"]);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr.contains("--security-opt: notjson is not JSON"),
        "{}",
        out.stderr
    );
    assert!(
        fake.lines().is_empty(),
        "a refused command line must not reach the daemon: {:?}",
        fake.lines()
    );
}

#[test]
fn run_pull_always_pulls_before_creating() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    ok(&fake.docker(&["run", "-d", "--pull", "always", "img:1"]));
    assert_eq!(
        fake.lines(),
        [
            "POST /images/create",
            "POST /containers/create",
            "POST /containers/cid1/start"
        ]
    );
}

#[test]
fn run_pulls_and_retries_when_the_image_is_missing_locally() {
    let fake = Fake::new();
    fake.rule(missing("POST", "/containers/create", "No such image: img:1").once());
    fake.rule(Rule::new("POST", "/images/create", 200).ndjson(&[]));
    fake.rule(created("cid1"));
    fake.rule(started("cid1"));
    let out = fake.docker(&["run", "-d", "img:1"]);
    ok(&out);
    assert!(
        out.stderr.contains("Unable to find image 'img:1' locally"),
        "{}",
        out.stderr
    );
    assert_eq!(out.stdout, "cid1\n");
    assert_eq!(
        fake.lines(),
        [
            "POST /containers/create",
            "POST /images/create",
            "POST /containers/create",
            "POST /containers/cid1/start"
        ]
    );
}

#[test]
fn run_pull_never_does_not_pull_and_reports_the_missing_image() {
    let fake = Fake::new();
    fake.rule(missing(
        "POST",
        "/containers/create",
        "No such image: img:1",
    ));
    let out = fake.docker(&["run", "--pull", "never", "img:1"]);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("Error response from daemon: No such image: img:1"),
        "{}",
        out.stderr
    );
    assert_eq!(fake.lines(), ["POST /containers/create"]);
}

// ---------------------------------------------------------------------------
// run in the foreground: attach, start, wait
// ---------------------------------------------------------------------------

#[test]
fn foreground_run_streams_the_output_and_returns_the_containers_exit_code() {
    let fake = Fake::new();
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(waited("c1", 0));
    fake.attach(
        "/containers/c1/attach",
        vec![Step::Write(
            [out_frame("hello\n"), err_frame("warn\n")].concat(),
        )],
    );
    let out = fake.docker(&["run", "img", "echo", "hello"]);
    ok(&out);
    assert_eq!(out.stdout, "hello\n");
    assert_eq!(out.stderr, "warn\n");
    assert_eq!(
        fake.lines(),
        [
            "POST /containers/create",
            "POST /containers/c1/attach",
            "POST /containers/c1/start",
            "POST /containers/c1/wait"
        ]
    );
    assert_eq!(
        fake.only("POST", "/containers/c1/wait")
            .param("condition")
            .as_deref(),
        Some("not-running")
    );
    let attach = fake.only("POST", "/containers/c1/attach");
    assert_eq!(attach.param("stream").as_deref(), Some("true"));
    assert_eq!(attach.param("stdin").as_deref(), Some("false"));
}

#[test]
fn foreground_run_exits_with_the_containers_nonzero_status() {
    let fake = Fake::new();
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(waited("c1", 7));
    fake.attach("/containers/c1/attach", vec![]);
    let out = fake.docker(&["run", "img", "false"]);
    assert_eq!(out.code, 7, "stderr: {}", out.stderr);
}

#[test]
fn foreground_run_with_a_terminal_flag_reads_the_raw_stream() {
    let fake = Fake::new();
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(waited("c1", 0));
    fake.attach(
        "/containers/c1/attach",
        vec![Step::Write(b"tty out\r\n".to_vec())],
    );
    let out = fake.docker(&["run", "-t", "img"]);
    ok(&out);
    assert_eq!(out.stdout, "tty out\r\n");
    assert_eq!(fake.only("POST", "/containers/create").json()["Tty"], true);
}

#[test]
fn a_command_that_cannot_start_maps_to_the_docker_exit_codes() {
    let cases = [
        (
            "OCI runtime create failed: executable file not found in $PATH",
            127,
        ),
        ("fork/exec /x: no such file or directory", 127),
        ("exec /x: permission denied", 126),
        ("exec /x: not a directory", 126),
        ("something else broke", 125),
    ];
    for (message, code) in cases {
        let fake = Fake::new();
        fake.rule(created("c1"));
        fake.rule(Rule::new("POST", "/containers/c1/start", 400).json(json!({"message": message})));
        fake.attach("/containers/c1/attach", vec![]);
        let out = fake.docker(&["run", "img", "/x"]);
        assert_eq!(out.code, code, "{message}: {}", out.stderr);
        assert!(
            out.stderr
                .contains(&format!("Error response from daemon: {message}")),
            "{}",
            out.stderr
        );
    }
}

#[test]
fn foreground_run_forwards_stdin_to_the_container_and_closes_it_at_end_of_input() {
    let fake = Fake::new();
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(waited("c1", 0));
    fake.attach(
        "/containers/c1/attach",
        vec![Step::ReadToEof, Step::Write(out_frame("pong\n"))],
    );
    let out = fake.docker_in(&["run", "-i", "img", "cat"], b"ping");
    ok(&out);
    assert_eq!(out.stdout, "pong\n");
    assert_eq!(&*fake.sh.input.lock().unwrap(), b"ping");
    assert_eq!(
        fake.only("POST", "/containers/c1/attach")
            .param("stdin")
            .as_deref(),
        Some("true")
    );
}

#[test]
fn termination_signals_are_forwarded_to_the_container() {
    let fake = Fake::new();
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(waited("c1", 0));
    fake.rule(Rule::new("POST", "/containers/c1/kill", 204));
    fake.attach("/containers/c1/attach", vec![Step::WaitFor("/kill")]);
    let mut running = spawn(fake.cmd().args(["run", "img", "sleep"]), None);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !fake.lines().iter().any(|l| l.ends_with("/start")) {
        assert!(
            Instant::now() < deadline,
            "run never started: {:?}",
            fake.lines()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // The handlers are installed as `start` returns; give the select a beat.
    std::thread::sleep(Duration::from_millis(300));
    let pid = running.child.id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    let out = finish(&mut running);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert_eq!(
        fake.only("POST", "/containers/c1/kill")
            .param("signal")
            .as_deref(),
        Some("SIGTERM")
    );
}

// ---------------------------------------------------------------------------
// run --rm: the exit code comes from the events stream
// ---------------------------------------------------------------------------

fn event(action: &str, exit: Option<&str>) -> Value {
    let attributes = match exit {
        Some(code) => json!({"exitCode": code}),
        None => json!({}),
    };
    json!({"Type": "container", "Action": action, "Actor": {"ID": "c1", "Attributes": attributes}})
}

fn rm_run(fake: &Fake) -> Out {
    fake.attach(
        "/containers/c1/attach",
        vec![Step::Write(out_frame("done\n"))],
    );
    fake.docker(&["run", "--rm", "img"])
}

fn rm_rules(fake: &Fake, inspect: Vec<Rule>) {
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    for r in inspect {
        fake.rule(r);
    }
}

fn inspect_rule(status: &str, exit: i64) -> Rule {
    Rule::new("GET", "/containers/c1/json", 200).json(json!({
        "Id": "c1", "Created": "2024-01-01T00:00:00.5Z",
        "State": {"Status": status, "ExitCode": exit}
    }))
}

#[test]
fn run_rm_takes_the_exit_code_from_the_die_event_and_waits_for_destroy() {
    let fake = Fake::new();
    rm_rules(&fake, vec![inspect_rule("running", 0)]);
    fake.rule(Rule::new("GET", "/events", 200).ndjson(&[
        event("create", None),
        event("start", None),
        event("die", Some("3")),
        event("destroy", None),
    ]));
    let out = rm_run(&fake);
    assert_eq!(out.code, 3, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "done\n");
    let events = fake.only("GET", "/events");
    // 2024-01-01T00:00:00Z is 1704067200; the subscription starts a second early.
    assert_eq!(events.param("since").as_deref(), Some("1704067199"));
    let filters: Value = serde_json::from_str(&events.param("filters").unwrap()).unwrap();
    assert_eq!(filters, json!({"type": ["container"], "container": ["c1"]}));
    let body = fake.only("POST", "/containers/create").json();
    assert_eq!(body["HostConfig"]["AutoRemove"], true);
    // A --rm container is never waited on: it is gone before the wait.
    assert!(
        !fake.lines().iter().any(|l| l.ends_with("/wait")),
        "{:?}",
        fake.lines()
    );
}

#[test]
fn run_rm_fails_when_the_container_goes_away_without_a_die_event() {
    let fake = Fake::new();
    rm_rules(&fake, vec![inspect_rule("running", 0)]);
    fake.rule(
        Rule::new("GET", "/events", 200).ndjson(&[event("create", None), event("destroy", None)]),
    );
    let out = rm_run(&fake);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("container c1 went away without an exit status"),
        "{}",
        out.stderr
    );
}

#[test]
fn run_rm_without_a_creation_time_is_an_error() {
    let fake = Fake::new();
    rm_rules(
        &fake,
        vec![Rule::new("GET", "/containers/c1/json", 200).json(json!({"Id": "c1"}))],
    );
    let out = rm_run(&fake);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("the daemon gave no creation time for the container"),
        "{}",
        out.stderr
    );
}

fn quiet_events() -> Rule {
    // The replay says the subscription is live, then the stream stays quiet
    // for longer than the shim's 5s inspect interval, then ends.
    Rule::new("GET", "/events", 200).stream(vec![
        Chunk::Data(format!("{}\n", event("create", None)).into_bytes()),
        Chunk::Sleep(6_000),
    ])
}

#[test]
fn run_rm_inspects_a_quiet_container_and_uses_its_exit_code() {
    let fake = Fake::new();
    rm_rules(&fake, vec![inspect_rule("exited", 9)]);
    fake.rule(quiet_events());
    let out = rm_run(&fake);
    assert_eq!(out.code, 9, "stderr: {}", out.stderr);
}

#[test]
fn run_rm_keeps_waiting_while_an_inspected_container_is_still_running() {
    let fake = Fake::new();
    rm_rules(&fake, vec![inspect_rule("running", 0)]);
    fake.rule(quiet_events());
    let out = rm_run(&fake);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("container c1 went away without an exit status"),
        "{}",
        out.stderr
    );
    assert!(
        fake.lines()
            .iter()
            .filter(|l| l.ends_with("/containers/c1/json"))
            .count()
            >= 2
    );
}

#[test]
fn run_rm_treats_a_container_removed_before_the_inspect_as_gone() {
    let fake = Fake::new();
    rm_rules(
        &fake,
        vec![
            inspect_rule("running", 0).once(),
            missing("GET", "/containers/c1/json", "No such container: c1"),
        ],
    );
    fake.rule(quiet_events());
    let out = rm_run(&fake);
    assert_eq!(out.code, 125);
    assert!(
        out.stderr
            .contains("container c1 went away without an exit status"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// exec
// ---------------------------------------------------------------------------

fn exec_rules(fake: &Fake, exit: i64) {
    fake.rule(Rule::new("POST", "/containers/c1/exec", 201).json(json!({"Id": "e1"})));
    fake.rule(
        Rule::new("GET", "/exec/e1/json", 200)
            .json(json!({"ID": "e1", "ExitCode": exit, "Running": false})),
    );
}

#[test]
fn exec_creates_attaches_and_returns_the_commands_exit_code() {
    let fake = Fake::new();
    exec_rules(&fake, 4);
    fake.attach(
        "/exec/e1/start",
        vec![Step::Write(
            [out_frame("hi\n"), err_frame("oops\n")].concat(),
        )],
    );
    std::fs::write(fake.path("env"), "FROM_FILE=1\n").unwrap();
    let out = fake.docker(&[
        "exec",
        "-e",
        "A=1",
        "--env-file",
        "env",
        "-u",
        "root",
        "-w",
        "/x",
        "--privileged",
        "c1",
        "sh",
        "-c",
        "echo hi",
    ]);
    assert_eq!(out.code, 4, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hi\n");
    assert_eq!(out.stderr, "oops\n");
    let body = fake.only("POST", "/containers/c1/exec").json();
    assert_eq!(body["Cmd"], json!(["sh", "-c", "echo hi"]));
    assert_eq!(body["Env"], json!(["FROM_FILE=1", "A=1"]));
    assert_eq!(body["User"], "root");
    assert_eq!(body["WorkingDir"], "/x");
    assert_eq!(body["Privileged"], true);
    assert_eq!(body["AttachStdout"], true);
    assert_eq!(body["AttachStdin"], false);
    assert_eq!(body["Tty"], false);
    assert_eq!(fake.only("POST", "/exec/e1/start").json()["Detach"], false);
}

#[test]
fn exec_detached_does_not_attach_and_exits_zero() {
    let fake = Fake::new();
    fake.rule(Rule::new("POST", "/containers/c1/exec", 201).json(json!({"Id": "e1"})));
    fake.rule(Rule::new("POST", "/exec/e1/start", 200));
    let out = fake.docker(&["exec", "-d", "c1", "touch", "/x"]);
    ok(&out);
    assert_eq!(out.stdout, "");
    let body = fake.only("POST", "/containers/c1/exec").json();
    assert_eq!(body["AttachStdout"], false);
    assert_eq!(body["AttachStderr"], false);
    assert_eq!(fake.only("POST", "/exec/e1/start").json()["Detach"], true);
    assert!(!fake.lines().iter().any(|l| l.starts_with("GET /exec")));
}

#[test]
fn exec_forwards_stdin_and_a_terminal() {
    let fake = Fake::new();
    exec_rules(&fake, 0);
    fake.attach(
        "/exec/e1/start",
        vec![Step::ReadToEof, Step::Write(b"echoed\r\n".to_vec())],
    );
    let out = fake.docker_in(&["exec", "-i", "-t", "c1", "cat"], b"data");
    ok(&out);
    assert_eq!(out.stdout, "echoed\r\n");
    assert_eq!(&*fake.sh.input.lock().unwrap(), b"data");
    let body = fake.only("POST", "/containers/c1/exec").json();
    assert_eq!(body["AttachStdin"], true);
    assert_eq!(body["Tty"], true);
}

#[test]
fn exec_without_a_container_or_with_an_unreadable_env_file_is_refused() {
    let fake = Fake::new();
    let out = fake.docker(&["exec"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker exec: no container given"),
        "{}",
        out.stderr
    );
    let out = fake.docker(&["exec", "--env-file", "/nonexistent/env", "c1", "ls"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("--env-file: cannot read /nonexistent/env"),
        "{}",
        out.stderr
    );
    assert!(fake.lines().is_empty());
}

// ---------------------------------------------------------------------------
// cp
// ---------------------------------------------------------------------------

fn archive_rule(path: &str, tar: Vec<u8>) -> Rule {
    Rule::new("GET", path, 200).data("application/x-tar", tar)
}

fn dir_stat_rule(mode_dir: bool) -> Rule {
    use base64::Engine;
    let mode: u32 = if mode_dir { (1 << 31) | 0o755 } else { 0o644 };
    let stat = json!({"name": "x", "size": 0, "mode": mode, "mtime": "2024-01-01T00:00:00Z", "linkTarget": ""});
    Rule::new("HEAD", "/containers/c1/archive", 200).header(
        "X-Docker-Container-Path-Stat",
        &base64::engine::general_purpose::STANDARD.encode(stat.to_string()),
    )
}

#[test]
fn cp_from_a_container_to_a_new_name_renames_the_archive_root() {
    let fake = Fake::new();
    fake.rule(archive_rule(
        "/containers/c1/archive",
        tar_of(&[("data/f.txt", b"payload")]),
    ));
    let out = fake.docker(&["cp", "c1:/opt/data", "out"]);
    ok(&out);
    assert_eq!(
        std::fs::read_to_string(fake.path("out/f.txt")).unwrap(),
        "payload"
    );
    assert_eq!(
        fake.only("GET", "/containers/c1/archive")
            .param("path")
            .as_deref(),
        Some("/opt/data")
    );
    // The staging directory next to the destination is gone again.
    let leftovers: Vec<_> = std::fs::read_dir(fake.dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".avocado-cp-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn cp_from_a_container_into_an_existing_directory_keeps_the_archive_root() {
    let fake = Fake::new();
    fake.rule(archive_rule(
        "/containers/c1/archive",
        tar_of(&[("data/f.txt", b"payload")]),
    ));
    std::fs::create_dir(fake.path("dest")).unwrap();
    ok(&fake.docker(&["cp", "-q", "c1:/opt/data", "dest"]));
    assert_eq!(
        std::fs::read_to_string(fake.path("dest/data/f.txt")).unwrap(),
        "payload"
    );
}

#[test]
fn cp_of_directory_contents_into_an_existing_directory_is_refused() {
    let fake = Fake::new();
    fake.rule(archive_rule(
        "/containers/c1/archive",
        tar_of(&[("data/f.txt", b"x")]),
    ));
    std::fs::create_dir(fake.path("dest")).unwrap();
    let out = fake.docker(&["cp", "c1:/opt/data/.", "dest"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains(
            "merging a directory's contents (SRC/.) into an existing directory is unsupported"
        ),
        "{}",
        out.stderr
    );
    assert!(!fake.path("dest/data").exists());
}

#[test]
fn cp_of_a_missing_container_path_relays_the_daemons_message() {
    let fake = Fake::new();
    fake.rule(missing(
        "GET",
        "/containers/c1/archive",
        "Could not find the file /nope in container c1",
    ));
    let out = fake.docker(&["cp", "c1:/nope", "out"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("Error response from daemon: Could not find the file /nope in container c1"),
        "{}",
        out.stderr
    );
    assert!(!fake.path("out").exists());
}

#[test]
fn cp_of_an_empty_archive_to_a_new_name_is_an_error() {
    let fake = Fake::new();
    fake.rule(archive_rule("/containers/c1/archive", Vec::new()));
    let out = fake.docker(&["cp", "c1:/opt/data", "out"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("the daemon sent an empty archive"),
        "{}",
        out.stderr
    );
}

#[test]
fn cp_of_a_corrupt_archive_names_the_source() {
    let fake = Fake::new();
    fake.rule(archive_rule("/containers/c1/archive", vec![b'x'; 2048]));
    let out = fake.docker(&["cp", "c1:/opt/data", "out"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker cp: cannot unpack c1:/opt/data"),
        "{}",
        out.stderr
    );
}

#[test]
fn cp_into_a_read_only_archive_root_still_lands_with_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let fake = Fake::new();
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Directory);
    h.set_size(0);
    h.set_mode(0o555);
    h.set_cksum();
    b.append_data(&mut h, "ro/", std::io::empty()).unwrap();
    fake.rule(archive_rule(
        "/containers/c1/archive",
        b.into_inner().unwrap(),
    ));
    ok(&fake.docker(&["cp", "c1:/ro", "out"]));
    let mode = std::fs::metadata(fake.path("out"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o555);
    std::fs::set_permissions(fake.path("out"), std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn cp_needs_exactly_one_container_side() {
    let fake = Fake::new();
    let out = fake.docker(&["cp", "only-one"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("docker cp: expected a source and a destination"),
        "{}",
        out.stderr
    );
    for args in [["cp", "./a:b", "./c"], ["cp", "c1:/a", "c2:/b"]] {
        let out = fake.docker(&args);
        assert_eq!(out.code, 1, "{args:?}");
        assert!(
            out.stderr
                .contains("one of the source and the destination must be CONTAINER:PATH"),
            "{args:?}: {}",
            out.stderr
        );
    }
}

#[test]
fn cp_a_file_into_a_container_path_that_is_not_a_directory() {
    let fake = Fake::new();
    fake.rule(missing("HEAD", "/containers/c1/archive", "no such path"));
    fake.rule(Rule::new("PUT", "/containers/c1/archive", 200));
    std::fs::write(fake.path("sig.bin"), b"signature").unwrap();
    ok(&fake.docker(&["cp", "sig.bin", "c1:/etc/keys/sig.bin"]));
    let req = fake.only("PUT", "/containers/c1/archive");
    assert_eq!(req.param("path").as_deref(), Some("/etc/keys"));
    assert_eq!(
        untar(&req.body),
        [("sig.bin".to_string(), b"signature".to_vec())]
    );
}

#[test]
fn cp_a_file_to_the_container_root_uploads_into_slash() {
    let fake = Fake::new();
    fake.rule(missing("HEAD", "/containers/c1/archive", "no such path"));
    fake.rule(Rule::new("PUT", "/containers/c1/archive", 200));
    std::fs::write(fake.path("a.txt"), b"a").unwrap();
    ok(&fake.docker(&["cp", "a.txt", "c1:/renamed.txt"]));
    let req = fake.only("PUT", "/containers/c1/archive");
    assert_eq!(req.param("path").as_deref(), Some("/"));
    assert_eq!(untar(&req.body)[0].0, "renamed.txt");
}

#[test]
fn cp_a_directory_into_an_existing_container_directory_keeps_its_name() {
    let fake = Fake::new();
    fake.rule(dir_stat_rule(true));
    fake.rule(Rule::new("PUT", "/containers/c1/archive", 200));
    std::fs::create_dir_all(fake.path("tree/sub")).unwrap();
    std::fs::write(fake.path("tree/sub/f"), b"deep").unwrap();
    ok(&fake.docker(&["cp", "tree", "c1:/opt"]));
    let req = fake.only("PUT", "/containers/c1/archive");
    assert_eq!(req.param("path").as_deref(), Some("/opt"));
    let entries = untar(&req.body);
    assert!(
        entries.contains(&("tree/sub/f".to_string(), b"deep".to_vec())),
        "{entries:?}"
    );
}

#[test]
fn cp_a_file_to_a_container_path_the_daemon_calls_a_plain_file_replaces_it_by_name() {
    let fake = Fake::new();
    fake.rule(dir_stat_rule(false));
    fake.rule(Rule::new("PUT", "/containers/c1/archive", 200));
    std::fs::write(fake.path("new"), b"n").unwrap();
    ok(&fake.docker(&["cp", "new", "c1:/etc/old"]));
    let req = fake.only("PUT", "/containers/c1/archive");
    assert_eq!(req.param("path").as_deref(), Some("/etc"));
    assert_eq!(untar(&req.body)[0].0, "old");
}

#[test]
fn cp_of_a_missing_local_source_names_it() {
    let fake = Fake::new();
    fake.rule(missing("HEAD", "/containers/c1/archive", "no such path"));
    let out = fake.docker(&["cp", "./nope", "c1:/x"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("docker cp: cannot read ./nope"),
        "{}",
        out.stderr
    );
    assert!(!fake.lines().iter().any(|l| l.starts_with("PUT")));
}

#[test]
fn cp_to_a_container_reports_a_daemon_refusal() {
    let fake = Fake::new();
    fake.rule(missing("HEAD", "/containers/c1/archive", "no such path"));
    fake.rule(
        Rule::new("PUT", "/containers/c1/archive", 403)
            .json(json!({"message": "container rootfs is marked read-only"})),
    );
    std::fs::write(fake.path("f"), b"x").unwrap();
    let out = fake.docker(&["cp", "f", "c1:/x"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains("Error response from daemon: container rootfs is marked read-only"),
        "{}",
        out.stderr
    );
}

// ---------------------------------------------------------------------------
// The CLI picks the built-in client for `docker`
// ---------------------------------------------------------------------------

impl Fake {
    /// The full CLI, with the daemon found through `DOCKER_HOST` and no
    /// `AVOCADO_DOCKER_CLI`, so a `docker` call re-executes this binary as the
    /// built-in client.
    fn cli(&self, args: &[&str]) -> Command {
        let shim = self.cmd();
        let mut full = Command::new(env!("CARGO_BIN_EXE_avocado"));
        for (k, v) in shim.get_envs() {
            match v {
                Some(v) => full.env(k, v),
                None => full.env_remove(k),
            };
        }
        full.current_dir(self.dir.path()).args(args);
        full
    }
}

const CLEAN_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
extensions: {}
";

#[test]
fn the_cli_runs_a_container_through_the_built_in_client_when_docker_is_reachable() {
    let fake = Fake::new();
    std::fs::write(fake.path("avocado.yaml"), CLEAN_CONFIG).unwrap();
    fake.rule(Rule::new("GET", "/volumes", 200).json(json!({"Volumes": [], "Warnings": []})));
    fake.rule(Rule::new("POST", "/volumes/create", 201).json(volume_json("v")));
    fake.rule(Rule::new("GET", "/containers/json", 200).json(json!([])));
    fake.rule(created("c1"));
    fake.rule(started("c1"));
    fake.rule(inspect_rule("running", 0));
    fake.rule(Rule::new("GET", "/events", 200).ndjson(&[
        event("create", None),
        event("die", Some("0")),
        event("destroy", None),
    ]));
    fake.attach(
        "/containers/c1/attach",
        vec![Step::Write(out_frame("hi\n"))],
    );
    let out = run_cmd(
        &mut fake.cli(&["--offline", "sdk", "run", "echo", "hi"]),
        None,
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("hi\n"), "{}", out.stdout);
    // A session container, then the one-shot that runs the command.
    let creates: Vec<Value> = fake
        .seen()
        .iter()
        .filter(|s| s.path == "/containers/create")
        .map(Seen::json)
        .collect();
    assert_eq!(creates.len(), 2, "{:?}", fake.lines());
    for body in &creates {
        assert_eq!(
            body["Image"],
            "ghcr.io/avocado-framework/avocado-sdk:latest"
        );
    }
    let script = creates[1]["Cmd"][2].as_str().unwrap();
    assert!(
        script.ends_with("'echo' 'hi'"),
        "script ends: {}",
        &script[script.len() - 40..]
    );
}

#[test]
fn the_cli_keeps_the_docker_cli_when_the_daemon_needs_tls() {
    let fake = Fake::new();
    std::fs::write(fake.path("avocado.yaml"), CLEAN_CONFIG).unwrap();
    let mut cli = fake.cli(&["--offline", "sdk", "run", "echo", "hi"]);
    cli.env("DOCKER_TLS_VERIFY", "1");
    // No docker binary exists in the test PATH, so the run fails at spawn; what
    // matters is that the built-in client was not used to reach the daemon.
    cli.env("PATH", fake.dir.path());
    let out = run_cmd(&mut cli, None);
    assert_ne!(out.code, 0, "{}", out.stdout);
    assert!(fake.lines().is_empty(), "{:?}", fake.lines());
}

#[test]
fn the_cli_keeps_the_docker_cli_for_an_ssh_daemon_and_for_the_explicit_override() {
    for (var, value) in [
        ("DOCKER_HOST", "ssh://user@host"),
        ("DOCKER_HOST", "https://host:2376"),
        ("AVOCADO_DOCKER_CLI", "1"),
    ] {
        let fake = Fake::new();
        std::fs::write(fake.path("avocado.yaml"), CLEAN_CONFIG).unwrap();
        let mut cli = fake.cli(&["--offline", "sdk", "run", "echo", "hi"]);
        cli.env(var, value);
        cli.env("PATH", fake.dir.path());
        let out = run_cmd(&mut cli, None);
        assert_ne!(out.code, 0, "{var}={value}: {}", out.stdout);
        assert!(fake.lines().is_empty(), "{var}={value}: {:?}", fake.lines());
    }
}

#[test]
fn the_cli_follows_the_selected_context_to_a_local_socket_but_not_to_an_ssh_endpoint() {
    for (endpoint, reaches_daemon) in [(None, true), (Some("ssh://user@host"), false)] {
        let fake = Fake::new();
        std::fs::write(fake.path("avocado.yaml"), CLEAN_CONFIG).unwrap();
        let socket = format!("unix://{}", fake.sock.display());
        fake.write_config(json!({"currentContext": "ctx"}));
        context_dir(&fake, "ctx", Some(endpoint.unwrap_or(&socket)));
        let mut cli = fake.cli(&["--offline", "sdk", "run", "echo", "hi"]);
        cli.env_remove("DOCKER_HOST").env("PATH", fake.dir.path());
        let out = run_cmd(&mut cli, None);
        // The daemon has no volume rules, so the run fails once it is reached.
        assert_ne!(out.code, 0, "{endpoint:?}: {}", out.stdout);
        assert_eq!(
            fake.lines().first().map(String::as_str),
            reaches_daemon.then_some("GET /volumes"),
            "{endpoint:?}: {}",
            out.stderr
        );
    }
}
