//! `avocado connect upload` (src/commands/connect/upload.rs) against a fake
//! Connect API: the multipart flow, retries and presigned-URL refresh, the
//! publish and deploy-after-upload options, and the refusals before any bytes
//! are sent.
//!
//! The binary runs as a subprocess from a per-test tempdir with `HOME` and
//! `XDG_CONFIG_HOME` confined to it and a saved login pointing at the fake
//! (`tests/support/fake_connect.rs`). The presigned part URLs point back at the
//! fake too, so every PUT is recorded with its body and checksum header.
//! `--file` selects the host-side flow, which needs no container engine.

#[path = "support/fake_connect.rs"]
mod fake_connect;

use base64::prelude::*;
use fake_connect::{write_credentials, FakeConnect, Recorded, Reply};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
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

const IMG_A: &str = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const IMG_B: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
const IMG_OS: &str = "cccccccc-3333-4333-8333-cccccccccccc";
const RUNTIMES: &str = "/api/orgs/o1/projects/p1/runtimes";

struct Env {
    dir: tempfile::TempDir,
}

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
    fn json_events(&self) -> Vec<Value> {
        self.stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }
    fn event(&self, name: &str) -> Vec<Value> {
        self.json_events()
            .into_iter()
            .filter(|e| e["event"] == name)
            .collect()
    }
}

impl Env {
    fn new(api: &FakeConnect) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proj")).unwrap();
        fs::write(dir.path().join("proj/avocado.yaml"), CONFIG).unwrap();
        write_credentials(
            &dir.path().join("home/.config"),
            &api.base_url(),
            "tok-1",
            Some("o1"),
        );
        Env { dir }
    }

    fn proj(&self) -> PathBuf {
        self.dir.path().join("proj")
    }

    fn art(&self) -> PathBuf {
        self.dir.path().join("art")
    }

    fn write_config(&self, text: &str) {
        fs::write(self.proj().join("avocado.yaml"), text).unwrap();
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
        cmd.current_dir(self.proj())
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("home/.config"))
            .env("XDG_DATA_HOME", self.dir.path().join("home/.local/share"))
            .env("TMPDIR", self.dir.path())
            .env_remove("AVOCADO_CONNECT_TOKEN")
            .env_remove("AVOCADO_CONNECT_URL")
            .stdin(std::process::Stdio::null());
        cmd
    }

    /// `avocado connect upload default --version v1.0.0 --org o1 --project p1
    /// --file <art>` plus `extra`.
    fn upload(&self, extra: &[&str]) -> Out {
        let art = self.art();
        self.upload_file(art.to_str().unwrap(), extra)
    }

    fn upload_file(&self, file: &str, extra: &[&str]) -> Out {
        let mut cmd = self.command();
        cmd.args([
            "connect",
            "upload",
            "default",
            "--version",
            "v1.0.0",
            "--org",
            "o1",
            "--project",
            "p1",
            "--file",
            file,
        ])
        .args(extra);
        collect(cmd.output().unwrap())
    }
}

fn collect(o: Output) -> Out {
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Write a runtime manifest and the `<image_id>.raw` files it names under `art`.
fn artifacts(art: &Path, images: &[(&str, &[u8])], os_bundle: Option<(&str, &[u8])>) {
    let dir = art.join("lib/avocado/active");
    fs::create_dir_all(&dir).unwrap();
    let imgs = art.join("lib/avocado/images");
    fs::create_dir_all(&imgs).unwrap();
    let mut exts = Vec::new();
    for (i, (id, bytes)) in images.iter().enumerate() {
        exts.push(json!({"name": format!("ext{i}"), "image_id": id}));
        fs::write(imgs.join(format!("{id}.raw")), bytes).unwrap();
    }
    let mut manifest = json!({"id": "build-77", "extensions": exts});
    if let Some((id, bytes)) = os_bundle {
        manifest["os_bundle"] = json!({"image_id": id});
        fs::write(imgs.join(format!("{id}.raw")), bytes).unwrap();
    }
    fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
}

fn b64_sha(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(Sha256::digest(bytes))
}

fn hex_sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A create-runtime reply: `specs` is (image_id, part URLs) per artifact.
fn created(status: &str, specs: &[(&str, Vec<String>)]) -> Reply {
    let arts: Vec<Value> = specs
        .iter()
        .map(|(id, urls)| {
            let parts: Vec<Value> = urls
                .iter()
                .enumerate()
                .map(|(i, u)| json!({"part_number": i + 1, "upload_url": u}))
                .collect();
            json!({"image_id": id, "upload_id": "up-1", "parts": parts})
        })
        .collect();
    Reply::json(
        201,
        json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": status, "artifacts": arts}}),
    )
}

fn put_ok(api: &FakeConnect, path: &str, etag: &str) {
    api.on("PUT", path, Reply::empty(200).header("etag", etag));
}

fn complete_ok(api: &FakeConnect, status: &str) {
    api.on(
        "POST",
        &format!("{RUNTIMES}/rt-1/complete"),
        Reply::json(
            200,
            json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": status}}),
        ),
    );
}

fn one_image_flow(api: &FakeConnect, data: &[u8]) -> Env {
    let env = Env::new(api);
    artifacts(&env.art(), &[(IMG_A, data)], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(api, "/s3/a1", "\"etag-a1\"");
    complete_ok(api, "draft");
    env
}

fn body_of(r: &Recorded) -> Value {
    r.json()
}

// ---------------------------------------------------------------------------
// The multipart flow
// ---------------------------------------------------------------------------

#[test]
fn upload_sends_runtime_metadata_part_bytes_and_completion() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    let a = vec![7u8; 2048];
    let b = b"second image".to_vec();
    let os = b"os bundle".to_vec();
    artifacts(&env.art(), &[(IMG_A, &a), (IMG_B, &b)], Some((IMG_OS, &os)));
    api.on(
        "POST",
        RUNTIMES,
        created(
            "uploading",
            &[
                (IMG_A, vec![api.url("/s3/a1")]),
                (IMG_B, vec![api.url("/s3/b1")]),
                (IMG_OS, vec![api.url("/s3/o1")]),
            ],
        ),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");
    put_ok(&api, "/s3/b1", "\"eb\"");
    put_ok(&api, "/s3/o1", "\"eo\"");
    complete_ok(&api, "draft");

    let out = env.upload(&["--description", "nightly build"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let create = body_of(&api.requests_to("POST", RUNTIMES)[0]);
    let rt = &create["runtime"];
    assert_eq!(rt["version"], "v1.0.0");
    assert_eq!(rt["build_id"], "build-77");
    assert_eq!(rt["description"], "nightly build");
    assert_eq!(rt["manifest"]["extensions"][0]["image_id"], IMG_A);
    assert_eq!(rt["config"]["default_target"], "x86_64-unknown-linux-gnu");
    let arts = rt["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 3);
    assert_eq!(arts[0]["image_id"], IMG_A);
    assert_eq!(arts[0]["size_bytes"], 2048);
    assert_eq!(arts[0]["sha256"], hex_sha(&a));
    assert_eq!(arts[0]["part_size"], 52_428_800);
    assert_eq!(arts[0]["part_checksums"], json!([b64_sha(&a)]));
    assert_eq!(arts[1]["sha256"], hex_sha(&b));
    assert_eq!(arts[2]["image_id"], IMG_OS);
    assert_eq!(arts[2]["sha256"], hex_sha(&os));
    assert!(arts[0].get("sbom").is_none_or(|v| v.is_null()));

    let put_a = &api.requests_to("PUT", "/s3/a1")[0];
    assert_eq!(put_a.body, a);
    assert_eq!(
        put_a.header("x-amz-checksum-sha256"),
        Some(b64_sha(&a).as_str())
    );
    assert_eq!(api.requests_to("PUT", "/s3/b1")[0].body, b);
    assert_eq!(api.requests_to("PUT", "/s3/o1")[0].body, os);

    let complete = body_of(&api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0]);
    let blobs = complete["parts"].as_array().unwrap();
    assert_eq!(blobs.len(), 3);
    assert_eq!(blobs[0]["image_id"], IMG_A);
    assert_eq!(blobs[0]["parts"][0]["part_number"], 1);
    assert_eq!(blobs[0]["parts"][0]["etag"], "\"ea\"");
    assert_eq!(blobs[0]["parts"][0]["checksum_sha256"], b64_sha(&a));
    assert_eq!(blobs[2]["parts"][0]["etag"], "\"eo\"");
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 uploaded (status: draft, 3 artifact(s))"));
    assert!(out.stdout.contains(&format!("  {IMG_A} (2.0 KB)")));
    assert!(out.stdout.contains(&format!("  {IMG_B} (12 B)")));
    // the bearer token reaches the API, not the presigned storage URLs' semantics
    assert_eq!(
        api.requests_to("POST", RUNTIMES)[0].header("authorization"),
        Some("Bearer tok-1")
    );
    // a plain upload neither publishes nor deploys
    assert!(api
        .requests()
        .iter()
        .all(|r| r.method != "PUT" || r.path.starts_with("/s3/")));
    assert!(api
        .requests_to("POST", "/api/orgs/o1/projects/p1/deployments")
        .is_empty());
}

#[test]
fn upload_of_a_file_over_the_part_size_sends_two_parts_with_their_own_checksums() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    let part: usize = 52_428_800;
    let mut data = vec![1u8; part];
    data.extend_from_slice(b"tail-bytes");
    artifacts(&env.art(), &[(IMG_A, &data)], None);
    api.on(
        "POST",
        RUNTIMES,
        created(
            "uploading",
            &[(IMG_A, vec![api.url("/s3/p1"), api.url("/s3/p2")])],
        ),
    );
    put_ok(&api, "/s3/p1", "\"e1\"");
    put_ok(&api, "/s3/p2", "\"e2\"");
    complete_ok(&api, "draft");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let create = body_of(&api.requests_to("POST", RUNTIMES)[0]);
    assert_eq!(
        create["runtime"]["artifacts"][0]["part_checksums"],
        json!([b64_sha(&data[..part]), b64_sha(&data[part..])])
    );
    assert_eq!(api.requests_to("PUT", "/s3/p1")[0].body.len(), part);
    assert_eq!(api.requests_to("PUT", "/s3/p2")[0].body, b"tail-bytes");
    let complete = body_of(&api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0]);
    let parts = &complete["parts"][0]["parts"];
    assert_eq!(parts[0]["part_number"], 1);
    assert_eq!(parts[0]["etag"], "\"e1\"");
    assert_eq!(parts[1]["part_number"], 2);
    assert_eq!(parts[1]["etag"], "\"e2\"");
    assert_eq!(parts[1]["checksum_sha256"], b64_sha(b"tail-bytes"));
}

#[test]
fn upload_skips_an_artifact_the_server_already_has_and_sends_only_the_rest() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"have"), (IMG_B, b"need")], None);
    api.on(
        "POST",
        RUNTIMES,
        created(
            "uploading",
            &[(IMG_A, vec![]), (IMG_B, vec![api.url("/s3/b1")])],
        ),
    );
    put_ok(&api, "/s3/b1", "\"eb\"");
    complete_ok(&api, "draft");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains(&format!("  {IMG_A} (already uploaded, skipping)")));
    assert!(out
        .stdout
        .contains("Uploading 1 artifact(s) (1 already uploaded)..."));
    let complete = body_of(&api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0]);
    assert_eq!(complete["parts"].as_array().unwrap().len(), 1);
    assert_eq!(complete["parts"][0]["image_id"], IMG_B);
}

#[test]
fn upload_with_every_artifact_already_stored_skips_the_complete_call() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"have"), (IMG_B, b"also")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![]), (IMG_B, vec![])]),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out.stdout.contains("All 2 artifact(s) already uploaded."));
    assert!(
        out.stdout
            .contains("Runtime v1.0.0 already up to date (status: draft, 2 artifact(s))"),
        "{}",
        out.all()
    );
    assert!(api
        .requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))
        .is_empty());
}

#[test]
fn upload_of_a_runtime_the_server_already_marks_draft_uploads_nothing() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"same")], None);
    api.on("POST", RUNTIMES, created("draft", &[(IMG_A, vec![])]));

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 already up to date (status: draft, 1 artifact(s))"));
    assert_eq!(api.requests().len(), 1);
}

#[test]
fn upload_aborts_when_the_api_names_an_image_that_was_not_discovered() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_B, vec![api.url("/s3/b1")])]),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains(&format!("API returned unknown image_id '{IMG_B}'")));
    assert!(api.requests_to("PUT", "/s3/b1").is_empty());
}

// ---------------------------------------------------------------------------
// Retries and URL refresh
// ---------------------------------------------------------------------------

#[test]
fn a_part_put_that_fails_twice_is_retried_and_the_third_attempt_succeeds() {
    let api2 = FakeConnect::start();
    let env2 = Env::new(&api2);
    artifacts(&env2.art(), &[(IMG_A, b"retry me")], None);
    api2.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api2.url("/s3/flaky")])]),
    );
    api2.on("PUT", "/s3/flaky", Reply::raw(503, "slow down"));
    api2.on("PUT", "/s3/flaky", Reply::raw(500, "oops"));
    api2.on(
        "PUT",
        "/s3/flaky",
        Reply::empty(200).header("etag", "\"third\""),
    );
    complete_ok(&api2, "draft");

    let out = env2.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let puts = api2.requests_to("PUT", "/s3/flaky");
    assert_eq!(puts.len(), 3);
    assert!(puts.iter().all(|p| p.body == b"retry me"));
    assert!(out.stderr.contains("Retrying part 1 of"));
    assert!(out.stderr.contains("(attempt 2/3)"));
    assert!(out.stderr.contains("(attempt 3/3)"));
    let complete = body_of(&api2.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0]);
    assert_eq!(complete["parts"][0]["parts"][0]["etag"], "\"third\"");
}

#[test]
fn a_part_put_that_keeps_failing_aborts_after_three_attempts_without_completing() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"doomed")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/down")])]),
    );
    api.on("PUT", "/s3/down", Reply::raw(500, "storage down"));

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/down").len(), 3);
    assert!(out.stderr.contains(&format!(
        "Failed to upload part 1 of '{IMG_A}' after 3 attempt(s): part upload failed (HTTP 500): storage down"
    )), "{}", out.all());
    assert!(api
        .requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))
        .is_empty());
}

#[test]
fn an_expired_presigned_url_is_refreshed_and_the_part_is_sent_to_the_new_url() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"expiring")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/old")])]),
    );
    api.on(
        "PUT",
        "/s3/old",
        Reply::raw(403, "<Error><Code>RequestExpired</Code></Error>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::json(
            200,
            json!({"data": {"image_id": IMG_A,
                "parts": [{"part_number": 1, "upload_url": api.url("/s3/new")}]}}),
        ),
    );
    put_ok(&api, "/s3/new", "\"fresh\"");
    complete_ok(&api, "draft");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/old").len(), 1);
    assert_eq!(api.requests_to("PUT", "/s3/new")[0].body, b"expiring");
    assert!(out
        .stderr
        .contains(&format!("Presigned URL expired for part 1 of {IMG_A}")));
    let complete = body_of(&api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0]);
    assert_eq!(complete["parts"][0]["parts"][0]["etag"], "\"fresh\"");
}

#[test]
fn a_failed_url_refresh_aborts_the_upload_with_the_refresh_error() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"expiring")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/old")])]),
    );
    api.on(
        "PUT",
        "/s3/old",
        Reply::raw(400, "<Error><Code>ExpiredToken</Code></Error>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::raw(500, "no urls"),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains(&format!(
        "Failed to refresh upload URLs for artifact '{IMG_A}'"
    )));
    assert!(out
        .stderr
        .contains("Failed to get upload URLs (HTTP 500 Internal Server Error): no urls"));
}

#[test]
fn a_part_missing_from_the_refreshed_urls_aborts_naming_the_part() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"expiring")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/old")])]),
    );
    api.on(
        "PUT",
        "/s3/old",
        Reply::raw(403, "<Message>Request has expired</Message>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::json(200, json!({"data": {"image_id": IMG_A, "parts": []}})),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains(&format!("Part 1 missing from upload spec for {IMG_A}")));
}

#[test]
fn a_put_reply_without_an_etag_is_retried_and_then_fails() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"no etag")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/noetag")])]),
    );
    api.on("PUT", "/s3/noetag", Reply::empty(200));

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/noetag").len(), 3);
    assert!(out.stderr.contains("S3 response missing ETag header"));
}

// ---------------------------------------------------------------------------
// API failures
// ---------------------------------------------------------------------------

#[test]
fn a_rejected_create_reports_the_http_status_and_body_and_uploads_nothing() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    api.on(
        "POST",
        RUNTIMES,
        Reply::json(
            422,
            json!({"errors": {"version": ["has already been taken"]}}),
        ),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to create runtime (HTTP 422 Unprocessable Entity)"));
    assert!(out.stderr.contains("has already been taken"));
    assert_eq!(api.requests().len(), 1);
}

#[test]
fn a_rejected_complete_reports_the_http_status() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"e\"");
    api.on(
        "POST",
        &format!("{RUNTIMES}/rt-1/complete"),
        Reply::raw(409, "parts mismatch"),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to complete runtime (HTTP 409 Conflict): parts mismatch"));
}

#[test]
fn upload_without_a_saved_login_says_to_log_in_and_sends_no_request() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    fs::remove_file(
        env.dir
            .path()
            .join("home/.config/avocado-connect/credentials.json"),
    )
    .unwrap();
    artifacts(&env.art(), &[(IMG_A, b"x")], None);

    let out = env.upload(&[]);

    // org and project are given, so resolution passes and the command itself refuses
    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Not logged in. Run 'avocado connect auth login' first."));
    assert!(api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// Publish and deploy options
// ---------------------------------------------------------------------------

#[test]
fn publish_flag_puts_status_published_after_the_upload_completes() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"pub");
    api.on(
        "PUT",
        &format!("{RUNTIMES}/rt-1"),
        Reply::json(
            200,
            json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": "published"}}),
        ),
    );

    let out = env.upload(&["--publish"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let put = &api.requests_to("PUT", &format!("{RUNTIMES}/rt-1"))[0];
    assert_eq!(put.json(), json!({"runtime": {"status": "published"}}));
    assert!(out.stdout.contains("Publishing runtime..."));
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 published (status: published)"));
    let order: Vec<String> = api
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    let complete_at = order.iter().position(|r| r.ends_with("/complete")).unwrap();
    let publish_at = order
        .iter()
        .position(|r| r == &format!("PUT {RUNTIMES}/rt-1"))
        .unwrap();
    assert!(complete_at < publish_at, "{order:?}");
}

#[test]
fn a_failed_publish_fails_the_command_with_the_http_status() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"pub");
    api.on(
        "PUT",
        &format!("{RUNTIMES}/rt-1"),
        Reply::raw(403, "not allowed"),
    );

    let out = env.upload(&["--publish"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to publish runtime (HTTP 403 Forbidden): not allowed"));
}

#[test]
fn a_runtime_already_draft_is_still_published_when_asked() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"same")], None);
    api.on("POST", RUNTIMES, created("draft", &[(IMG_A, vec![])]));
    api.on(
        "PUT",
        &format!("{RUNTIMES}/rt-1"),
        Reply::json(
            200,
            json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": "published"}}),
        ),
    );

    let out = env.upload(&["--publish"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out.stdout.contains("already up to date (status: draft"));
    assert_eq!(api.requests_to("PUT", &format!("{RUNTIMES}/rt-1")).len(), 1);
}

fn deployments_ok(api: &FakeConnect) {
    api.on(
        "POST",
        "/api/orgs/o1/projects/p1/deployments",
        Reply::json(
            201,
            json!({"data": {"id": "dep-1", "name": "rollout", "status": "draft",
                "cohort_id": "c1", "runtime_id": "rt-1"}}),
        ),
    );
}

#[test]
fn deploy_options_create_a_deployment_with_name_tags_cohort_and_description() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"dep");
    deployments_ok(&api);

    let out = env.upload(&[
        "--description",
        "for the field",
        "--deploy-cohort",
        "c1",
        "--deploy-name",
        "rollout",
        "--deploy-tag",
        "canary",
        "--deploy-tag",
        "eu",
    ]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let dep = &api.requests_to("POST", "/api/orgs/o1/projects/p1/deployments")[0];
    assert_eq!(
        dep.json(),
        json!({"deployment": {"name": "rollout", "cohort_id": "c1",
            "runtime_id": "rt-1", "description": "for the field",
            "filter_tags": ["canary", "eu"]}})
    );
    assert!(out.stdout.contains("Creating deployment 'rollout'..."));
    assert!(out
        .stdout
        .contains("Deployment 'rollout' created (id: dep-1)"));
    assert!(out.stdout.contains("  Status: draft"));
    // no --deploy-activate: the deployment is left in draft
    assert!(api
        .requests_to("PUT", "/api/orgs/o1/projects/p1/deployments/dep-1")
        .is_empty());
}

#[test]
fn deploy_activate_flips_the_deployment_to_active_and_reports_its_status() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"dep");
    deployments_ok(&api);
    api.on(
        "PUT",
        "/api/orgs/o1/projects/p1/deployments/dep-1",
        Reply::json(
            200,
            json!({"data": {"id": "dep-1", "name": "rollout", "status": "active",
                "cohort_id": "c1", "runtime_id": "rt-1"}}),
        ),
    );

    let out = env.upload(&[
        "--deploy-cohort",
        "c1",
        "--deploy-name",
        "rollout",
        "--deploy-activate",
    ]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let act = &api.requests_to("PUT", "/api/orgs/o1/projects/p1/deployments/dep-1")[0];
    assert_eq!(act.json(), json!({"deployment": {"status": "active"}}));
    assert!(out.stdout.contains("Activating deployment..."));
    assert!(out.stdout.contains("  Status: active"));
}

#[test]
fn a_failed_activation_warns_and_leaves_the_deployment_draft_with_exit_zero() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"dep");
    deployments_ok(&api);
    api.on(
        "PUT",
        "/api/orgs/o1/projects/p1/deployments/dep-1",
        Reply::raw(500, "boom"),
    );

    let out = env.upload(&["--deploy-cohort", "c1", "--deploy-activate"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .all()
        .contains("Activation failed: Failed to activate deployment (HTTP 500"));
    assert!(out.stdout.contains("  Status: draft"));
}

#[test]
fn an_unnamed_deployment_is_named_after_the_runtime_version_and_a_timestamp() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"dep");
    deployments_ok(&api);

    let out = env.upload(&["--deploy-cohort", "c1"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let name = api.requests_to("POST", "/api/orgs/o1/projects/p1/deployments")[0].json()
        ["deployment"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let (version, stamp) = name.split_once('-').unwrap();
    assert_eq!(version, "v1.0.0");
    assert_eq!(stamp.len(), "20260101-120000".len(), "{name}");
    assert!(
        stamp.chars().all(|c| c.is_ascii_digit() || c == '-'),
        "{name}"
    );
}

#[test]
fn a_rejected_deployment_fails_the_command() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"dep");
    api.on(
        "POST",
        "/api/orgs/o1/projects/p1/deployments",
        Reply::raw(404, "no such cohort"),
    );

    let out = env.upload(&["--deploy-cohort", "ghost"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to create deployment (HTTP 404 Not Found): no such cohort"));
}

#[test]
fn deploy_name_tag_or_activate_without_a_cohort_is_refused_before_any_request() {
    for flag in [
        vec!["--deploy-name", "x"],
        vec!["--deploy-tag", "t"],
        vec!["--deploy-activate"],
        vec!["--deploy-max-failures", "3"],
    ] {
        let api = FakeConnect::start();
        let env = Env::new(&api);
        artifacts(&env.art(), &[(IMG_A, b"x")], None);

        let out = env.upload(&flag);

        assert_eq!(out.code, Some(1), "{flag:?}: {}", out.all());
        assert!(
            out.stderr.contains(
                "--deploy-cohort is required when using --deploy-name, --deploy-tag, --deploy-activate, or --deploy-max-failures"
            ),
            "{flag:?}: {}",
            out.all()
        );
        assert!(api.requests().is_empty(), "{flag:?}");
    }
}

// ---------------------------------------------------------------------------
// Artifact sources: tarball, directory layouts, refusals
// ---------------------------------------------------------------------------

#[test]
fn a_gzip_tarball_is_extracted_and_uploaded_like_a_directory() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"from a tarball")], None);
    let tarball = env.dir.path().join("rt.tar.gz");
    {
        let gz = flate2::write::GzEncoder::new(
            fs::File::create(&tarball).unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gz);
        tar.append_dir_all("lib", env.art().join("lib")).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    fs::remove_dir_all(env.art()).unwrap();
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"e\"");
    complete_ok(&api, "draft");

    let out = env.upload_file(tarball.to_str().unwrap(), &[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/a1")[0].body, b"from a tarball");
}

#[test]
fn a_file_that_is_not_a_gzip_tarball_fails_to_extract() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    let bogus = env.dir.path().join("bogus.tar.gz");
    fs::write(&bogus, b"not gzip at all").unwrap();

    let out = env.upload_file(bogus.to_str().unwrap(), &[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains("Failed to extract"));
    assert!(api.requests().is_empty());
}

#[test]
fn a_missing_file_path_is_reported_by_name() {
    let api = FakeConnect::start();
    let env = Env::new(&api);

    let out = env.upload_file("/nonexistent/artifacts", &[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Path not found: /nonexistent/artifacts"));
}

#[test]
fn the_manifest_is_found_under_runtimes_when_there_is_no_active_one() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"alt layout")], None);
    let active = env.art().join("lib/avocado/active");
    let rt_dir = env.art().join("lib/avocado/runtimes/rt-x");
    fs::create_dir_all(&rt_dir).unwrap();
    fs::rename(active.join("manifest.json"), rt_dir.join("manifest.json")).unwrap();
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"e\"");
    complete_ok(&api, "draft");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/a1")[0].body, b"alt layout");
}

#[test]
fn a_directory_with_no_manifest_says_to_run_build() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    fs::create_dir_all(env.art().join("lib/avocado")).unwrap();

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains("manifest.json not found in"));
    assert!(out.stderr.contains("Have you run 'avocado build'?"));
}

#[test]
fn a_manifest_that_is_not_json_is_reported() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    let dir = env.art().join("lib/avocado/active");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("manifest.json"), "{not json").unwrap();

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains("Failed to parse manifest.json"));
}

fn write_manifest(env: &Env, manifest: Value) {
    let dir = env.art().join("lib/avocado/active");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(env.art().join("lib/avocado/images")).unwrap();
    fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
}

#[test]
fn manifest_problems_are_refused_before_any_request() {
    let cases: Vec<(Value, &str)> = vec![
        (json!({"id": "b"}), "Manifest missing 'extensions' array"),
        (
            json!({"extensions": [{"name": "e"}]}),
            "Extension missing 'image_id' field",
        ),
        (
            json!({"extensions": [{"name": "e", "image_id": IMG_A}]}),
            "Artifact file not found:",
        ),
        (
            json!({"extensions": [], "os_bundle": {}}),
            "os_bundle missing 'image_id' field",
        ),
        (
            json!({"extensions": [], "os_bundle": {"image_id": IMG_OS}}),
            "OS bundle artifact not found:",
        ),
        (
            json!({"extensions": []}),
            "No artifacts found in manifest. Have you run 'avocado build'?",
        ),
    ];
    for (manifest, want) in cases {
        let api = FakeConnect::start();
        let env = Env::new(&api);
        write_manifest(&env, manifest.clone());

        let out = env.upload(&[]);

        assert_eq!(out.code, Some(1), "{manifest}: {}", out.all());
        assert!(out.stderr.contains(want), "{manifest}: {}", out.all());
        assert!(api.requests().is_empty(), "{manifest}");
    }
}

#[test]
fn an_extension_with_a_verity_root_hash_is_refused_with_the_reason() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    write_manifest(
        &env,
        json!({"extensions": [{"name": "e", "image_id": IMG_A, "root_hash": "abc"}]}),
    );

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("connect upload does not publish their dm-verity hash trees yet"));
    assert!(api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// Config, lockfile and signing
// ---------------------------------------------------------------------------

#[test]
fn an_unreadable_project_config_is_reported_before_any_request() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    env.write_config("distro: [unterminated");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains("Failed to load avocado.yaml"));
    assert!(api.requests().is_empty());
}

#[test]
fn a_lockfile_is_shipped_with_the_create_request() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"locked");
    fs::write(
        env.proj().join("avocado.lock"),
        r#"{"version": 1, "pins": {"a": "1"}}"#,
    )
    .unwrap();

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let create = api.requests_to("POST", RUNTIMES)[0].json();
    assert_eq!(
        create["runtime"]["lockfile"],
        json!({"version": 1, "pins": {"a": "1"}})
    );
    assert!(!out.all().contains("No lockfile found"));
}

#[test]
fn the_legacy_lockfile_location_is_used_when_there_is_no_top_level_lockfile() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"legacy");
    fs::create_dir_all(env.proj().join(".avocado")).unwrap();
    fs::write(env.proj().join(".avocado/lock.json"), r#"{"legacy": true}"#).unwrap();

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(
        api.requests_to("POST", RUNTIMES)[0].json()["runtime"]["lockfile"],
        json!({"legacy": true})
    );
}

#[test]
fn a_missing_lockfile_warns_and_uploads_without_one() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"nolock");

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out.all().contains("No lockfile found at"));
    assert!(out.all().contains("uploading without lockfile data."));
    let create = api.requests_to("POST", RUNTIMES)[0].json();
    assert!(create["runtime"]["lockfile"].is_null());
}

#[test]
fn a_lockfile_that_is_not_json_aborts_the_upload() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"badlock");
    fs::write(env.proj().join("avocado.lock"), "not json").unwrap();

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains("as JSON"));
    assert!(api.requests().is_empty());
}

const SIGNED_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  default:
    target: x86_64-unknown-linux-gnu
    signing:
      content_key: content
extensions: {}
";

fn write_tuf_staging(art: &Path) {
    let staging = art.join("lib/avocado/tuf-staging");
    fs::create_dir_all(staging.join("delegations")).unwrap();
    fs::write(
        staging.join("targets.json"),
        json!({"signed": {"delegations": {
            "keys": {"kid-1": {"keyval": {"public": "pubhex"}}},
            "roles": [{"name": "runtime-abc", "keyids": ["kid-1"]}]}}})
        .to_string(),
    )
    .unwrap();
    fs::write(
        staging.join("delegations/runtime-abc.json"),
        r#"{"deleg":1}"#,
    )
    .unwrap();
}

#[test]
fn a_content_key_sends_the_tuf_delegation_with_the_create_request() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"signed");
    env.write_config(SIGNED_CONFIG);
    write_tuf_staging(&env.art());

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let rt = &api.requests_to("POST", RUNTIMES)[0].json()["runtime"];
    assert_eq!(rt["delegated_targets_json"], r#"{"deleg":1}"#);
    assert_eq!(rt["content_key_hex"], "pubhex");
    assert_eq!(rt["content_keyid"], "kid-1");
}

#[test]
fn a_content_key_without_delegation_files_says_to_run_build() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"signed");
    env.write_config(SIGNED_CONFIG);

    let out = env.upload(&[]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("No TUF delegation files found in build volume"));
    assert!(api.requests().is_empty());
}

#[test]
fn malformed_delegation_files_count_as_absent() {
    type Mutation = Box<dyn Fn(&Path)>;
    let broken: Vec<(&str, Mutation)> = vec![
        (
            "targets not json",
            Box::new(|s: &Path| fs::write(s.join("targets.json"), "{").unwrap()),
        ),
        (
            "no delegations",
            Box::new(|s: &Path| fs::write(s.join("targets.json"), r#"{"signed":{}}"#).unwrap()),
        ),
        (
            "role name without the runtime- prefix",
            Box::new(|s: &Path| {
                fs::write(
                    s.join("targets.json"),
                    json!({"signed": {"delegations": {
                        "keys": {"kid-1": {"keyval": {"public": "p"}}},
                        "roles": [{"name": "other", "keyids": ["kid-1"]}]}}})
                    .to_string(),
                )
                .unwrap()
            }),
        ),
        (
            "delegation file missing",
            Box::new(|s: &Path| fs::remove_file(s.join("delegations/runtime-abc.json")).unwrap()),
        ),
    ];
    for (label, mutate) in broken {
        let api = FakeConnect::start();
        let env = one_image_flow(&api, b"signed");
        env.write_config(SIGNED_CONFIG);
        write_tuf_staging(&env.art());
        mutate(&env.art().join("lib/avocado/tuf-staging"));

        let out = env.upload(&[]);

        assert_eq!(out.code, Some(1), "{label}: {}", out.all());
        assert!(
            out.stderr.contains("No TUF delegation files found"),
            "{label}: {}",
            out.all()
        );
    }
}

#[test]
fn provisionable_with_json_output_is_refused() {
    let api = FakeConnect::start();
    let env = Env::new(&api);

    let mut cmd = env.command();
    cmd.args([
        "connect",
        "upload",
        "default",
        "--version",
        "v1",
        "--org",
        "o1",
        "--project",
        "p1",
        "--provisionable",
        "--output",
        "json",
    ]);
    let out = collect(cmd.output().unwrap());

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("--provisionable can't be used with --output json"));
    assert!(api.requests().is_empty());
}

#[test]
fn provisionable_on_a_runtime_with_a_signing_key_is_refused_before_uploading() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    env.write_config(&CONFIG.replace(
        "    target: x86_64-unknown-linux-gnu\nextensions",
        "    target: x86_64-unknown-linux-gnu\n    signing:\n      key: mykey\nextensions",
    ));
    assert!(fs::read_to_string(env.proj().join("avocado.yaml"))
        .unwrap()
        .contains("key: mykey"));

    let mut cmd = env.command();
    cmd.args([
        "connect",
        "upload",
        "default",
        "--version",
        "v1",
        "--org",
        "o1",
        "--project",
        "p1",
        "--provisionable",
    ]);
    let out = collect(cmd.output().unwrap());

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("runtime 'default' signs with key 'mykey'"));
    assert!(api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// JSON event stream
// ---------------------------------------------------------------------------

#[test]
fn json_output_emits_artifact_and_complete_events_and_the_sbom_skip_reason() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"json");

    let out = env.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let skipped = out.event("sbom_skipped");
    assert_eq!(skipped.len(), 1, "{}", out.stdout);
    assert_eq!(skipped[0]["reason"], "file");
    let uploaded = out.event("artifact_uploaded");
    assert_eq!(uploaded.len(), 1);
    assert_eq!(uploaded[0]["image_id"], IMG_A);
    assert_eq!(uploaded[0]["bytes"], 4);
    let complete = out.event("complete");
    assert_eq!(complete.len(), 1);
    assert_eq!(complete[0]["runtime_id"], "rt-1");
    assert_eq!(complete[0]["version"], "v1.0.0");
    assert_eq!(complete[0]["status"], "draft");
    assert!(out.event("error").is_empty());
}

#[test]
fn json_output_reports_a_published_status_and_a_deployed_event() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"json");
    api.on(
        "PUT",
        &format!("{RUNTIMES}/rt-1"),
        Reply::json(
            200,
            json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": "published"}}),
        ),
    );
    deployments_ok(&api);

    let out = env.upload(&[
        "--output",
        "json",
        "--publish",
        "--deploy-cohort",
        "c1",
        "--deploy-name",
        "rollout",
    ]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(out.event("complete")[0]["status"], "published");
    let deployed = out.event("deployed");
    assert_eq!(deployed.len(), 1, "{}", out.stdout);
    assert_eq!(deployed[0]["deployment_id"], "dep-1");
    assert_eq!(deployed[0]["deployment_name"], "rollout");
    assert_eq!(deployed[0]["cohort_id"], "c1");
    assert_eq!(deployed[0]["status"], "draft");
}

#[test]
fn json_output_turns_a_failure_into_an_error_event_with_the_reason() {
    let api = FakeConnect::start();
    let env = Env::new(&api);
    artifacts(&env.art(), &[(IMG_A, b"x")], None);
    api.on("POST", RUNTIMES, Reply::raw(500, "kaput"));

    let out = env.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    let errors = out.event("error");
    assert_eq!(errors.len(), 1, "{}", out.stdout);
    assert!(errors[0]["message"]
        .as_str()
        .unwrap()
        .contains("Failed to create runtime (HTTP 500 Internal Server Error): kaput"));
}

#[test]
fn json_output_marks_no_sbom_as_the_skip_reason_when_asked() {
    let api = FakeConnect::start();
    let env = one_image_flow(&api, b"json");

    let out = env.upload(&["--output", "json", "--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(out.event("sbom_skipped")[0]["reason"], "no_sbom");
}

// ---------------------------------------------------------------------------
// The container flow (no --file): discovery, prerequisites and streaming run
// through the recording fake `docker`
// ---------------------------------------------------------------------------

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn volume_rel(image_id: &str) -> String {
    format!("{TARGET}/runtimes/default/var-staging/lib/avocado/images/{image_id}.raw")
}

/// One image the fake volume holds.
struct VolImage {
    id: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
    /// Overrides the per-part checksums discovery reports.
    part_checksums: Option<Vec<String>>,
    /// Overrides the bytes and exit status the `cat` container streams.
    streamed: Option<(i32, Vec<u8>)>,
}

fn vol(id: &'static str, name: &'static str, bytes: &[u8]) -> VolImage {
    VolImage {
        id,
        name,
        bytes: bytes.to_vec(),
        part_checksums: None,
        streamed: None,
    }
}

struct Cx {
    engine: FakeEngine,
    proj: tempfile::TempDir,
    rules: Vec<String>,
}

fn runtime_build_stamp() -> String {
    use avocado_cli::utils::stamps::{Stamp, StampInputs, StampOutputs};
    let s = Stamp::runtime_build(
        "default",
        TARGET,
        StampInputs::new("sha256:0".into()),
        StampOutputs::default(),
    );
    let v: Value = serde_json::from_str(&s.to_json().unwrap()).unwrap();
    v.to_string()
}

impl Cx {
    fn new(api: &FakeConnect) -> Self {
        Self::with_stamp(api, true)
    }

    /// `stamp` false leaves the volume without the runtime build stamp.
    fn with_stamp(api: &FakeConnect, stamp: bool) -> Self {
        let engine = FakeEngine::new();
        write_credentials(
            &engine.home().join(".config"),
            &api.base_url(),
            "tok-1",
            Some("o1"),
        );
        let proj = tempfile::tempdir().unwrap();
        fs::write(proj.path().join("avocado.yaml"), CONFIG).unwrap();
        let mut cx = Cx {
            engine,
            proj,
            rules: Vec::new(),
        };
        // The stamp read the prerequisite check runs.
        let reply = if stamp {
            runtime_build_stamp()
        } else {
            "null".to_string()
        };
        cx.rule(
            "exec",
            0,
            &format!("runtime/default/build.stamp:::{reply}\n"),
            "runtime/default/build.stamp",
        );
        cx
    }

    /// Answer a `docker` call whose arguments start with `prefix` and mention
    /// `needle` (first rule added wins).
    fn rule(&mut self, prefix: &str, exit: i32, stdout: &str, needle: &str) {
        let n = self.rules.len();
        let file = format!("rule{n}.out");
        fs::write(self.engine.state_dir().join(&file), stdout).unwrap();
        self.rules
            .push(format!("{prefix}\t{exit}\t{file}\t-\t{needle}"));
        let mut body = self.rules.join("\n");
        body.push('\n');
        fs::write(self.engine.state_dir().join("rules"), body).unwrap();
    }

    /// What the in-container discovery script prints, and the bytes the `cat`
    /// containers stream for each image.
    fn volume(&mut self, images: &[VolImage], delegation: Option<Value>) {
        let arts: Vec<Value> = images
            .iter()
            .map(|i| {
                let checks = i.part_checksums.clone().unwrap_or_else(|| {
                    i.bytes
                        .chunks(52_428_800)
                        .map(b64_sha)
                        .collect::<Vec<String>>()
                });
                json!({"image_id": i.id, "name": i.name, "size_bytes": i.bytes.len(),
                    "sha256": hex_sha(&i.bytes), "part_checksums": checks,
                    "container_path": format!("/opt/_avocado/{}", volume_rel(i.id))})
            })
            .collect();
        let exts: Vec<Value> = images
            .iter()
            .map(|i| json!({"name": i.name, "image_id": i.id}))
            .collect();
        let discovery = json!({
            "manifest": {"id": "build-77", "extensions": exts},
            "artifacts": arts,
            "delegation": delegation,
        });
        self.rule("exec", 0, &discovery.to_string(), "ARTIFACT_ENTRIES");
        for i in images {
            let (exit, bytes) = i.streamed.clone().unwrap_or((0, i.bytes.clone()));
            let n = self.rules.len();
            let file = format!("rule{n}.out");
            fs::write(self.engine.state_dir().join(&file), &bytes).unwrap();
            self.rules.push(format!(
                "run\t{exit}\t{file}\t-\t/data/{}",
                volume_rel(i.id)
            ));
            let mut body = self.rules.join("\n");
            body.push('\n');
            fs::write(self.engine.state_dir().join("rules"), body).unwrap();
        }
    }

    fn upload(&self, extra: &[&str]) -> Out {
        let mut args = vec![
            "connect",
            "upload",
            "default",
            "--version",
            "v1.0.0",
            "--org",
            "o1",
            "--project",
            "p1",
        ];
        args.extend_from_slice(extra);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &args);
        cmd.current_dir(self.proj.path())
            .env_remove("AVOCADO_CONNECT_TOKEN")
            .env_remove("AVOCADO_CONNECT_URL");
        collect(cmd.output().unwrap())
    }

    fn docker_text(&self) -> String {
        self.engine
            .calls()
            .iter()
            .map(|c| c.argv.join(" "))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[test]
fn container_upload_streams_each_image_from_the_volume_to_its_presigned_parts() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    let a = vec![9u8; 5000];
    let os = b"os-bundle-bytes".to_vec();
    cx.volume(
        &[
            vol(IMG_A, "avocado-ext-a", &a),
            vol(IMG_OS, "os-bundle", &os),
        ],
        None,
    );
    api.on(
        "POST",
        RUNTIMES,
        created(
            "uploading",
            &[
                (IMG_A, vec![api.url("/s3/a1")]),
                (IMG_OS, vec![api.url("/s3/o1")]),
            ],
        ),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");
    put_ok(&api, "/s3/o1", "\"eo\"");
    complete_ok(&api, "draft");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    let create = api.requests_to("POST", RUNTIMES)[0].json();
    assert_eq!(create["runtime"]["build_id"], "build-77");
    assert_eq!(create["runtime"]["artifacts"][0]["sha256"], hex_sha(&a));
    assert_eq!(create["runtime"]["artifacts"][1]["size_bytes"], os.len());
    assert_eq!(api.requests_to("PUT", "/s3/a1")[0].body, a);
    assert_eq!(api.requests_to("PUT", "/s3/o1")[0].body, os);
    assert_eq!(
        api.requests_to("PUT", "/s3/a1")[0].header("x-amz-checksum-sha256"),
        Some(b64_sha(&a).as_str())
    );
    let complete = api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0].json();
    assert_eq!(complete["parts"][0]["image_id"], IMG_A);
    assert_eq!(complete["parts"][0]["parts"][0]["etag"], "\"ea\"");
    assert_eq!(complete["parts"][1]["parts"][0]["etag"], "\"eo\"");
    assert!(out.stdout.contains("  avocado-ext-a (4.9 KB)"));
    assert!(out
        .stdout
        .contains("Discovering artifacts in build volume..."));
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 uploaded (status: draft, 2 artifact(s))"));
    let docker = cx.docker_text();
    assert!(
        docker.contains(&format!(
            ":/data:ro ghcr.io/avocado-framework/avocado-sdk:latest cat /data/{}",
            volume_rel(IMG_A)
        )),
        "{docker}"
    );
}

fn one_vol_flow(api: &FakeConnect, cx: &mut Cx, bytes: &[u8]) {
    cx.volume(&[vol(IMG_A, "ext-a", bytes)], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(api, "/s3/a1", "\"ea\"");
    complete_ok(api, "draft");
}

#[test]
fn container_upload_json_output_walks_every_step_and_names_the_uploaded_artifact() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    one_vol_flow(&api, &mut cx, b"stream me");

    let out = cx.upload(&["--no-sbom", "--output", "json"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    let steps: Vec<(String, String)> = out
        .event("step")
        .iter()
        .map(|e| {
            (
                e["name"].as_str().unwrap().to_string(),
                e["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("prerequisites", "running"),
        ("prerequisites", "success"),
        ("discover", "running"),
        ("discover", "success"),
        ("create-runtime", "running"),
        ("create-runtime", "success"),
        ("upload-artifacts", "running"),
        ("upload-artifacts", "success"),
        ("finalize", "running"),
        ("finalize", "success"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(steps, want);
    let registered: Vec<String> = out
        .event("task_registered")
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        registered,
        [
            "prerequisites",
            "discover",
            "create-runtime",
            "upload-artifacts",
            "finalize"
        ]
    );
    let uploaded = out.event("artifact_uploaded");
    assert_eq!(uploaded.len(), 1);
    assert_eq!(uploaded[0]["artifact"], "ext-a");
    assert_eq!(uploaded[0]["image_id"], IMG_A);
    assert_eq!(uploaded[0]["bytes"], 9);
    assert_eq!(out.event("complete")[0]["status"], "draft");
    assert_eq!(out.event("sbom_skipped")[0]["reason"], "no_sbom");
}

#[test]
fn container_upload_of_an_already_complete_runtime_skips_upload_and_finalize_steps() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"have it")], None);
    api.on("POST", RUNTIMES, created("draft", &[(IMG_A, vec![])]));

    let out = cx.upload(&["--no-sbom", "--output", "json"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    let skipped: Vec<String> = out
        .event("step")
        .iter()
        .filter(|e| e["status"] == "skipped")
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(skipped, ["upload-artifacts", "finalize"]);
    assert_eq!(api.requests().len(), 1);
    assert!(!cx.docker_text().contains(" cat /data/"));
}

#[test]
fn container_upload_with_every_artifact_already_stored_streams_nothing_and_skips_complete() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(
        &[vol(IMG_A, "ext-a", b"x"), vol(IMG_B, "ext-b", b"y")],
        None,
    );
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![]), (IMG_B, vec![])]),
    );

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    assert!(out.stdout.contains("All artifact(s) already uploaded."));
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 already up to date (status: draft, 2 artifact(s))"));
    assert!(!cx.docker_text().contains(" cat /data/"));
    assert!(api
        .requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))
        .is_empty());
}

#[test]
fn container_upload_streams_only_the_artifacts_that_still_need_parts() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(
        &[vol(IMG_A, "ext-a", b"x"), vol(IMG_B, "ext-b", b"yy")],
        None,
    );
    api.on(
        "POST",
        RUNTIMES,
        created(
            "uploading",
            &[(IMG_A, vec![]), (IMG_B, vec![api.url("/s3/b1")])],
        ),
    );
    put_ok(&api, "/s3/b1", "\"eb\"");
    complete_ok(&api, "draft");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    assert!(out
        .stdout
        .contains("Uploading 1 artifact(s) (1 already uploaded)..."));
    let docker = cx.docker_text();
    assert!(docker.contains(&volume_rel(IMG_B)), "{docker}");
    assert!(!docker.contains(&volume_rel(IMG_A)), "{docker}");
}

#[test]
fn container_upload_aborts_when_the_api_names_an_image_discovery_did_not_find() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"x")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_B, vec![api.url("/s3/b1")])]),
    );

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out.stderr.contains(&format!(
        "API returned image_id '{IMG_B}' not found in discovery"
    )));
}

#[test]
fn container_upload_refuses_a_part_whose_streamed_bytes_differ_from_discovery_and_stops_the_container(
) {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    let mut img = vol(IMG_A, "ext-a", b"original");
    img.streamed = Some((0, b"tampered".to_vec()));
    cx.volume(&[img], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Part 1 of 'ext-a' checksum mismatch (data changed since discovery)"));
    assert!(api.requests_to("PUT", "/s3/a1").is_empty());
    let docker = cx.docker_text();
    assert!(docker.contains("stop -t 2 avocado-upload-"), "{docker}");
}

#[test]
fn container_upload_fails_when_the_volume_holds_fewer_bytes_than_discovery_reported() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    let mut img = vol(IMG_A, "ext-a", b"twelve bytes");
    img.streamed = Some((0, b"short".to_vec()));
    cx.volume(&[img], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to read part 1 of 'ext-a' from container"));
}

#[test]
fn container_upload_reports_a_streaming_container_that_exits_non_zero() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    let mut img = vol(IMG_A, "ext-a", b"payload");
    img.streamed = Some((3, b"payload".to_vec()));
    cx.volume(&[img], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Container streaming failed for 'ext-a' (exit code Some(3))"));
    assert!(api
        .requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))
        .is_empty());
}

#[test]
fn container_upload_retries_a_failing_part_and_gives_up_after_three_attempts() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/down")])]),
    );
    api.on("PUT", "/s3/down", Reply::raw(500, "storage down"));

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert_eq!(api.requests_to("PUT", "/s3/down").len(), 3);
    assert!(out.stderr.contains(
        "Failed to upload part 1 of 'ext-a' after 3 attempts: part upload failed (HTTP 500): storage down"
    ));
    assert!(cx.docker_text().contains("stop -t 2 avocado-upload-"));
}

#[test]
fn container_upload_recovers_when_a_part_succeeds_on_the_second_attempt() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/flaky")])]),
    );
    api.on("PUT", "/s3/flaky", Reply::raw(503, "busy"));
    api.on(
        "PUT",
        "/s3/flaky",
        Reply::empty(200).header("etag", "\"second\""),
    );
    complete_ok(&api, "draft");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let puts = api.requests_to("PUT", "/s3/flaky");
    assert_eq!(puts.len(), 2);
    assert_eq!(puts[0].body, puts[1].body);
    let complete = api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))[0].json();
    assert_eq!(complete["parts"][0]["parts"][0]["etag"], "\"second\"");
}

#[test]
fn container_upload_publishes_and_deploys_after_the_runtime_is_complete() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    one_vol_flow(&api, &mut cx, b"stream me");
    api.on(
        "PUT",
        &format!("{RUNTIMES}/rt-1"),
        Reply::json(
            200,
            json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": "published"}}),
        ),
    );
    deployments_ok(&api);

    let out = cx.upload(&[
        "--no-sbom",
        "--publish",
        "--deploy-cohort",
        "c1",
        "--deploy-name",
        "rollout",
    ]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("Runtime v1.0.0 published (status: published)"));
    let dep = api.requests_to("POST", "/api/orgs/o1/projects/p1/deployments")[0].json();
    assert_eq!(dep["deployment"]["cohort_id"], "c1");
    assert_eq!(dep["deployment"]["runtime_id"], "rt-1");
}

#[test]
fn container_upload_sends_the_delegation_discovery_found_when_a_content_key_is_set() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    fs::write(cx.proj.path().join("avocado.yaml"), SIGNED_CONFIG).unwrap();
    cx.volume(
        &[vol(IMG_A, "ext-a", b"signed")],
        Some(json!({"delegated_targets_json": "{\"d\":1}",
            "content_key_hex": "pub", "content_keyid": "kid"})),
    );
    api.on("POST", RUNTIMES, created("draft", &[(IMG_A, vec![])]));

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let rt = &api.requests_to("POST", RUNTIMES)[0].json()["runtime"];
    assert_eq!(rt["delegated_targets_json"], "{\"d\":1}");
    assert_eq!(rt["content_key_hex"], "pub");
    assert_eq!(rt["content_keyid"], "kid");
}

#[test]
fn container_upload_with_a_content_key_but_no_delegation_in_the_volume_says_to_build() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    fs::write(cx.proj.path().join("avocado.yaml"), SIGNED_CONFIG).unwrap();
    cx.volume(&[vol(IMG_A, "ext-a", b"signed")], None);

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("No TUF delegation files found in build volume"));
    assert!(api.requests().is_empty());
}

#[test]
fn container_upload_without_the_runtime_build_stamp_stops_and_names_the_missing_step() {
    let api = FakeConnect::start();
    let mut cx = Cx::with_stamp(&api, false);
    cx.volume(&[vol(IMG_A, "ext-a", b"x")], None);

    let out = cx.upload(&["--no-sbom"]);

    assert_ne!(out.code, Some(0), "{}", out.all());
    assert!(out.all().contains("Cannot upload runtime 'default'"));
    assert!(out
        .all()
        .contains("runtime 'default' build (runtime/default/build.stamp)"));
    assert!(api.requests().is_empty());
}

#[test]
fn container_upload_reports_discovery_output_that_is_not_json_with_its_start() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.rule("exec", 0, "this is not json", "ARTIFACT_ENTRIES");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("Failed to parse discovery output as JSON (first 500 chars): this is not json"));
    assert!(api.requests().is_empty());
}

#[test]
fn container_upload_reports_a_discovery_script_that_fails_in_the_container() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.rule("exec", 1, "", "ARTIFACT_ENTRIES");

    let out = cx.upload(&["--no-sbom", "--output", "json"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    let failed: Vec<String> = out
        .event("step")
        .iter()
        .filter(|e| e["status"] == "failed")
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(failed, ["discover"]);
    let step_error = out.event("step_error");
    assert_eq!(step_error[0]["name"], "discover");
    assert!(step_error[0]["message"]
        .as_str()
        .unwrap()
        .contains("Discovery script failed inside container"));
    assert!(out.event("error")[0]["message"]
        .as_str()
        .unwrap()
        .contains("Discovery script failed inside container"));
    assert!(api.requests().is_empty());
}

#[test]
fn container_discovery_script_reads_the_named_runtimes_staging_directory() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    one_vol_flow(&api, &mut cx, b"stream me");

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let calls = cx.engine.calls();
    let script = calls
        .iter()
        .map(|c| format!("{}\n{}", c.argv.join(" "), c.stdin_text()))
        .find(|t| t.contains("ARTIFACT_ENTRIES"))
        .expect("a discovery call");
    assert!(script.contains("runtimes/default/var-staging/lib/avocado"));
    assert!(script.contains("PART_SIZE=52428800"));
}

#[test]
fn container_upload_without_an_sdk_image_in_the_config_is_refused() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    fs::write(
        cx.proj.path().join("avocado.yaml"),
        CONFIG.replace(
            "sdk:\n  image: ghcr.io/avocado-framework/avocado-sdk:latest\n",
            "",
        ),
    )
    .unwrap();
    cx.volume(&[vol(IMG_A, "ext-a", b"x")], None);

    let out = cx.upload(&["--no-sbom"]);

    assert_eq!(out.code, Some(1), "{}", out.all());
    assert!(out
        .stderr
        .contains("No SDK container image specified in configuration"));
    assert!(api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// SBOM fragments: built from the scan container, declared at create, PUT after
// ---------------------------------------------------------------------------

/// A scan dump with one package in `scope`.
fn scan_dump(scope: &str) -> String {
    let row = [
        "libfoo",
        "1.2.3",
        "r0",
        "core2_64",
        "",
        "MIT",
        "https://example.org/foo",
        "Packager",
        "libfoo-1.2.3-r0.src.rpm",
        "deadbeef",
        "1700000000",
        "1700000001",
        "A package",
    ]
    .join("\t");
    format!("##SCOPE\t{scope}\t/opt/_avocado/{TARGET}/{scope}\n{row}\n")
}

/// A create reply that declares SBOM support: `urls` is (image_id, SBOM URL the
/// server still wants a fragment at).
fn created_with_sbom(parts: &[(&str, Vec<String>)], urls: &[(&str, Option<String>)]) -> Reply {
    let arts: Vec<Value> = parts
        .iter()
        .map(|(id, p)| {
            let parts: Vec<Value> = p
                .iter()
                .enumerate()
                .map(|(i, u)| json!({"part_number": i + 1, "upload_url": u}))
                .collect();
            let url = urls
                .iter()
                .find(|(i, _)| i == id)
                .and_then(|(_, u)| u.clone());
            json!({"image_id": id, "upload_id": "up-1", "parts": parts, "sbom_upload_url": url})
        })
        .collect();
    Reply::json(
        201,
        json!({"data": {"id": "rt-1", "version": "v1.0.0", "status": "uploading",
            "sbom": {"accepted": true}, "artifacts": arts}}),
    )
}

fn sbom_flow(api: &FakeConnect, cx: &mut Cx, sbom_url: Option<String>) {
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    cx.rule("exec", 0, &scan_dump("ext:default/ext-a"), "##SCOPE");
    api.on(
        "POST",
        RUNTIMES,
        created_with_sbom(&[(IMG_A, vec![api.url("/s3/a1")])], &[(IMG_A, sbom_url)]),
    );
    put_ok(api, "/s3/a1", "\"ea\"");
    complete_ok(api, "draft");
}

#[test]
fn sbom_fragment_is_declared_at_create_and_put_with_the_declared_digest() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, Some(api.url("/s3/sbom-a")));
    put_ok(&api, "/s3/sbom-a", "\"es\"");

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}\n{}", out.all(), cx.docker_text());
    let create = api.requests_to("POST", RUNTIMES)[0].json();
    let declared = &create["runtime"]["artifacts"][0]["sbom"];
    let put = &api.requests_to("PUT", "/s3/sbom-a")[0];
    assert_eq!(put.header("content-type"), Some("application/json"));
    assert_eq!(declared["size_bytes"], put.body.len());
    assert!(
        declared["digest"]
            .as_str()
            .unwrap()
            .ends_with(&hex_sha(&put.body)),
        "declared {declared} vs body sha {}",
        hex_sha(&put.body)
    );
    let doc: Value = serde_json::from_slice(&put.body).unwrap();
    assert!(doc.to_string().contains("libfoo"));
    let frag = out.event("sbom_fragment");
    assert_eq!(frag.len(), 1, "{}", out.stdout);
    assert_eq!(frag[0]["image_id"], IMG_A);
    assert_eq!(frag[0]["status"], "uploaded");
    assert!(out
        .stdout
        .contains("1 SBOM fragment(s) uploaded, 0 image(s) already indexed"));
    assert!(out.event("sbom_skipped").is_empty());
}

#[test]
fn sbom_fragment_the_server_already_has_is_counted_as_indexed_and_not_sent() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, None);

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(out.event("sbom_fragment")[0]["status"], "skipped");
    assert!(out
        .stdout
        .contains("0 SBOM fragment(s) uploaded, 1 image(s) already indexed"));
    assert!(api.requests().iter().all(|r| !r.path.contains("sbom")));
}

#[test]
fn a_server_that_does_not_accept_sboms_gets_none_and_the_user_is_told() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    cx.rule("exec", 0, &scan_dump("ext:default/ext-a"), "##SCOPE");
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");
    complete_ok(&api, "draft");

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert_eq!(out.event("sbom_skipped")[0]["reason"], "unsupported");
    assert!(out
        .stdout
        .contains("SBOMs not uploaded: this Connect does not accept them"));
}

#[test]
fn an_sbom_put_that_fails_warns_and_still_completes_the_upload() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, Some(api.url("/s3/sbom-a")));
    api.on("PUT", "/s3/sbom-a", Reply::raw(500, "sbom store down"));

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out.stdout.contains(
        "Could not upload the SBOM fragment for ext-a (part upload failed (HTTP 500): sbom store down); Connect will report the image as unindexed."
    ));
    assert_eq!(out.event("sbom_fragment")[0]["status"], "failed");
    assert_eq!(
        api.requests_to("POST", &format!("{RUNTIMES}/rt-1/complete"))
            .len(),
        1
    );
}

#[test]
fn an_expired_sbom_url_is_refreshed_once_and_the_fragment_goes_to_the_new_url() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, Some(api.url("/s3/sbom-old")));
    api.on(
        "PUT",
        "/s3/sbom-old",
        Reply::raw(403, "<Error><Code>RequestExpired</Code></Error>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::json(
            200,
            json!({"data": {"image_id": IMG_A, "parts": [],
                "sbom_upload_url": api.url("/s3/sbom-new")}}),
        ),
    );
    put_ok(&api, "/s3/sbom-new", "\"es\"");

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    let old = &api.requests_to("PUT", "/s3/sbom-old")[0];
    let new = &api.requests_to("PUT", "/s3/sbom-new")[0];
    assert_eq!(old.body, new.body);
    assert_eq!(out.event("sbom_fragment")[0]["status"], "uploaded");
}

#[test]
fn an_expired_sbom_url_whose_refresh_carries_no_sbom_url_is_reported_as_failed() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, Some(api.url("/s3/sbom-old")));
    api.on(
        "PUT",
        "/s3/sbom-old",
        Reply::raw(403, "<Error><Code>RequestExpired</Code></Error>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::json(200, json!({"data": {"image_id": IMG_A, "parts": []}})),
    );

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("The refreshed upload URLs carry no SBOM URL"));
    assert_eq!(out.event("sbom_fragment")[0]["status"], "failed");
}

#[test]
fn an_expired_sbom_url_whose_refresh_request_fails_is_reported_as_failed() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    sbom_flow(&api, &mut cx, Some(api.url("/s3/sbom-old")));
    api.on(
        "PUT",
        "/s3/sbom-old",
        Reply::raw(403, "<Error><Code>RequestExpired</Code></Error>"),
    );
    api.on(
        "GET",
        &format!("{RUNTIMES}/rt-1/artifacts/{IMG_A}/upload-urls"),
        Reply::raw(500, "nope"),
    );

    let out = cx.upload(&[]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("Failed to refresh the expired SBOM upload URL"));
}

#[test]
fn a_failed_sbom_scan_uploads_the_runtime_without_one_and_says_why() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    cx.rule("exec", 1, "", "##SCOPE");
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");
    complete_ok(&api, "draft");

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("Could not build the runtime's SBOM (Could not query the sysroots of target"));
    assert!(out.stdout.contains("uploading without it."));
    assert_eq!(out.event("sbom_skipped")[0]["reason"], "scan_failed");
    let create = api.requests_to("POST", RUNTIMES)[0].json();
    assert!(create["runtime"]["artifacts"][0]["sbom"].is_null());
}

#[test]
fn a_scan_whose_packages_belong_to_no_uploaded_image_skips_the_sbom_with_a_reason() {
    let api = FakeConnect::start();
    let mut cx = Cx::new(&api);
    cx.volume(&[vol(IMG_A, "ext-a", b"payload")], None);
    cx.rule("exec", 0, &scan_dump("ext:default/stranger"), "##SCOPE");
    api.on(
        "POST",
        RUNTIMES,
        created("uploading", &[(IMG_A, vec![api.url("/s3/a1")])]),
    );
    put_ok(&api, "/s3/a1", "\"ea\"");
    complete_ok(&api, "draft");

    let out = cx.upload(&["--output", "json"]);

    assert_eq!(out.code, Some(0), "{}", out.all());
    assert!(out
        .stdout
        .contains("1 scope(s) belong to no uploaded image and are left out of the SBOM: ext:default/stranger."));
    assert_eq!(out.event("sbom_skipped")[0]["reason"], "no_packages");
}
