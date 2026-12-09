//! `avocado upgrade` against a fake release served on loopback.
//!
//! The binary honors `AVOCADO_UPGRADE_TEST_BASE_URL`, `AVOCADO_UPGRADE_TEST_INSTALL_PATH`
//! and `AVOCADO_UPGRADE_TEST_TIMEOUT_SECS` only when the base URL is a loopback
//! address, so these tests drive the real command without touching the network or
//! the test runner's own executable.

#![cfg(unix)]

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const TAG: &str = "v99.0.0";
const OLD_EXE: &str = "#!/bin/sh\necho old-avocado 1.0.0\n";
const GOOD_NEW_EXE: &str = "#!/bin/sh\necho avocado 99.0.0\n";
const BROKEN_NEW_EXE: &str = "#!/bin/sh\nexit 1\n";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn archive_name() -> String {
    format!("avocado-{TAG}_{}.tar.gz", env!("TARGET"))
}

/// A gzip tarball holding one executable named `avocado`, like the release's.
fn make_archive(script: &str) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut header = tar::Header::new_gnu();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "./avocado", script.as_bytes())
            .unwrap();
        builder.finish().unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

#[derive(Clone)]
enum Reply {
    Body(u16, Vec<u8>),
    /// Read the request, then hold the connection open without answering.
    Stall,
}

struct Server {
    base: String,
}

/// Serve `routes` (path -> reply) from a thread per connection. Unknown paths 404.
fn serve(routes: Vec<(String, Reply)>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            thread::spawn(move || handle(conn, &routes));
        }
    });
    Server { base }
}

fn handle(mut conn: TcpStream, routes: &[(String, Reply)]) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let path = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string();
    let reply = routes
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, r)| r.clone())
        .unwrap_or(Reply::Body(404, b"not found".to_vec()));
    match reply {
        Reply::Stall => thread::sleep(Duration::from_secs(60)),
        Reply::Body(status, body) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(&body);
        }
    }
}

fn release_json(base: &str, with_checksum_asset: bool) -> Vec<u8> {
    let name = archive_name();
    let mut assets = vec![format!(
        r#"{{"name":"{name}","browser_download_url":"{base}/dl/{name}"}}"#
    )];
    if with_checksum_asset {
        assets.push(format!(
            r#"{{"name":"{name}.sha256","browser_download_url":"{base}/dl/{name}.sha256"}}"#
        ));
    }
    format!(r#"{{"tag_name":"{TAG}","assets":[{}]}}"#, assets.join(",")).into_bytes()
}

struct Env {
    dir: tempfile::TempDir,
    exe: PathBuf,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("install").join("avocado");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, OLD_EXE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        Env { dir, exe }
    }

    fn exe_sha(&self) -> String {
        sha256_hex(&std::fs::read(&self.exe).unwrap())
    }

    fn run(&self, base: &str, timeout_secs: Option<u64>) -> Output {
        self.run_with(base, timeout_secs, &[])
    }

    /// `avocado upgrade` plus `extra` arguments.
    fn run_with(&self, base: &str, timeout_secs: Option<u64>, extra: &[&str]) -> Output {
        let home = self.dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
        cmd.arg("upgrade")
            .args(extra)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("TMPDIR", self.dir.path())
            .env("AVOCADO_UPGRADE_TEST_BASE_URL", base)
            .env("AVOCADO_UPGRADE_TEST_INSTALL_PATH", &self.exe);
        if let Some(s) = timeout_secs {
            cmd.env("AVOCADO_UPGRADE_TEST_TIMEOUT_SECS", s.to_string());
        }
        cmd.output().unwrap()
    }
}

fn latest_route(base: &str, with_checksum_asset: bool) -> (String, Reply) {
    (
        "/releases/latest".to_string(),
        Reply::Body(200, release_json(base, with_checksum_asset)),
    )
}

/// Routes for a release whose archive holds `script`, published checksum `published`.
fn release_routes(script: &str, published: &str) -> Server {
    // Bind first: the release JSON embeds the port in its download URLs.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let archive = make_archive(script);
    let name = archive_name();
    let routes = Arc::new(vec![
        latest_route(&base, true),
        (format!("/dl/{name}"), Reply::Body(200, archive)),
        (
            format!("/dl/{name}.sha256"),
            Reply::Body(200, format!("{published}  {name}\n").into_bytes()),
        ),
    ]);
    spawn_on(listener, routes);
    Server { base }
}

fn spawn_on(listener: TcpListener, routes: Arc<Vec<(String, Reply)>>) {
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            thread::spawn(move || handle(conn, &routes));
        }
    });
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn no_stray_files(env: &Env) {
    let names: Vec<_> = std::fs::read_dir(env.exe.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["avocado".to_string()], "left files: {names:?}");
}

#[test]
fn matching_checksum_replaces_executable_with_new_version() {
    let env = Env::new();
    let archive = make_archive(GOOD_NEW_EXE);
    let server = release_routes(GOOD_NEW_EXE, &sha256_hex(&archive));
    let out = env.run(&server.base, None);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&env.exe).unwrap(), GOOD_NEW_EXE);
    assert!(
        stdout(&out).contains("upgraded successfully"),
        "{}",
        stdout(&out)
    );
    no_stray_files(&env);
}

#[test]
fn checksum_mismatch_refuses_and_keeps_executable() {
    let env = Env::new();
    let before = env.exe_sha();
    let wrong = "0".repeat(64);
    let server = release_routes(GOOD_NEW_EXE, &wrong);
    let out = env.run(&server.base, None);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).to_lowercase().contains("checksum"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
    no_stray_files(&env);
}

#[test]
fn missing_checksum_asset_refuses_and_keeps_executable() {
    let env = Env::new();
    let before = env.exe_sha();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let name = archive_name();
    spawn_on(
        listener,
        Arc::new(vec![
            latest_route(&base, false),
            (
                format!("/dl/{name}"),
                Reply::Body(200, make_archive(GOOD_NEW_EXE)),
            ),
        ]),
    );
    let out = env.run(&base, None);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).to_lowercase().contains("checksum"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
}

#[test]
fn checksum_404_refuses_and_keeps_executable() {
    let env = Env::new();
    let before = env.exe_sha();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let name = archive_name();
    // The release lists a checksum asset, but fetching it 404s.
    spawn_on(
        listener,
        Arc::new(vec![
            latest_route(&base, true),
            (
                format!("/dl/{name}"),
                Reply::Body(200, make_archive(GOOD_NEW_EXE)),
            ),
        ]),
    );
    let out = env.run(&base, None);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).to_lowercase().contains("checksum"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
}

#[test]
fn lookup_http_500_exits_nonzero_with_status() {
    let env = Env::new();
    let before = env.exe_sha();
    let server = serve(vec![(
        "/releases/latest".to_string(),
        Reply::Body(500, b"boom".to_vec()),
    )]);
    let out = env.run(&server.base, None);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("500"), "stderr: {}", stderr(&out));
    assert_eq!(env.exe_sha(), before);
}

#[test]
fn new_binary_failing_version_check_is_rolled_back() {
    let env = Env::new();
    let before = env.exe_sha();
    let archive = make_archive(BROKEN_NEW_EXE);
    let server = release_routes(BROKEN_NEW_EXE, &sha256_hex(&archive));
    let out = env.run(&server.base, None);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("--version"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
    // The restored executable is the old one and still runs.
    let v = Command::new(&env.exe).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&v.stdout).contains("old-avocado 1.0.0"));
    no_stray_files(&env);
}

#[test]
fn stalled_download_times_out_and_keeps_executable() {
    let env = Env::new();
    let before = env.exe_sha();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let name = archive_name();
    spawn_on(
        listener,
        Arc::new(vec![
            latest_route(&base, true),
            (
                format!("/dl/{name}.sha256"),
                Reply::Body(200, format!("{}  {name}\n", "0".repeat(64)).into_bytes()),
            ),
            (format!("/dl/{name}"), Reply::Stall),
        ]),
    );
    let start = Instant::now();
    let out = env.run(&base, Some(2));
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).to_lowercase().contains("timed out"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(start.elapsed() < Duration::from_secs(30));
    assert_eq!(env.exe_sha(), before);
    no_stray_files(&env);
}

// The non-loopback case lives in src/commands/upgrade.rs as a unit test of
// `Target::resolve_with`: running the binary with such a base URL would send
// a real release lookup to api.github.com and, on a networked host, replace
// the executable under test.

#[test]
fn a_version_that_climbs_out_of_the_tag_path_is_refused_before_any_request() {
    let env = Env::new();
    let before = env.exe_sha();
    let archive = make_archive(GOOD_NEW_EXE);
    let name = archive_name();
    // A valid release answers exactly where `../../latest` would land after
    // URL normalization, so a missing check shows as a completed upgrade.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(vec![
        (
            "/latest".to_string(),
            Reply::Body(200, release_json(&base, true)),
        ),
        (format!("/dl/{name}"), Reply::Body(200, archive.clone())),
        (
            format!("/dl/{name}.sha256"),
            Reply::Body(
                200,
                format!("{}  {name}\n", sha256_hex(&archive)).into_bytes(),
            ),
        ),
    ]);
    spawn_on(listener, routes);

    let out = env.run_with(&base, None, &["--version", "../../latest"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("Invalid version '../../latest'"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
    no_stray_files(&env);
}

#[test]
fn an_unmatched_version_reports_no_release_and_keeps_the_executable() {
    let env = Env::new();
    let before = env.exe_sha();
    // No routes: every path, including /releases/tags/0.0.0, answers 404.
    let server = serve(vec![]);

    let out = env.run_with(&server.base, None, &["--version", "0.0.0"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No releases match version '0.0.0'"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(env.exe_sha(), before);
}
