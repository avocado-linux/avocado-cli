//! `avocado connect` auth, hub, claim-token and device-reclaim commands, run
//! as the real binary against the shared fake Connect API
//! (`tests/support/fake_connect.rs`). Each test gets its own HOME and
//! XDG_CONFIG_HOME, so the saved login (`credentials.json`) is the one the
//! test wrote or the one the command under test produced.
//!
//! The browser login is driven end to end: the test reads the login URL the
//! command prints, then plays the browser by sending the callback request to
//! the local listener the command opened.

#[path = "support/fake_connect.rs"]
mod fake_connect;

use base64::{prelude::BASE64_STANDARD, Engine};
use fake_connect::{write_credentials, FakeConnect, Reply};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use tempfile::TempDir;

const ORG: &str = "org-1";

/// One test's sandbox: a HOME, an XDG_CONFIG_HOME and a working directory.
struct Sandbox {
    home: TempDir,
    xdg: TempDir,
    work: TempDir,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    /// Asserts a failed run (exit code 1) whose output carries `needle`.
    fn assert_fails_with(&self, needle: &str) {
        assert_eq!(self.code, 1, "expected exit 1\n{}", self.combined());
        assert!(
            self.combined().contains(needle),
            "missing {needle:?} in:\n{}",
            self.combined()
        );
    }

    fn assert_ok(&self) {
        assert_eq!(self.code, 0, "expected exit 0\n{}", self.combined());
    }

    fn json_stdout(&self) -> Value {
        serde_json::from_str(self.stdout.trim())
            .unwrap_or_else(|e| panic!("stdout is not one JSON object ({e}):\n{}", self.stdout))
    }
}

impl Sandbox {
    fn new() -> Self {
        Sandbox {
            home: TempDir::new().unwrap(),
            xdg: TempDir::new().unwrap(),
            work: TempDir::new().unwrap(),
        }
    }

    /// Logged in to `api` as profile `default`, scoped to `ORG`.
    fn logged_in(api: &FakeConnect) -> Self {
        let sb = Sandbox::new();
        write_credentials(sb.xdg.path(), &api.base_url(), "tok-1", Some(ORG));
        sb
    }

    fn credentials_path(&self) -> PathBuf {
        self.xdg.path().join("avocado-connect/credentials.json")
    }

    fn credentials(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.credentials_path()).unwrap()).unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
        cmd.args(args)
            .current_dir(self.work.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.xdg.path())
            .env("HOSTNAME", "testhost");
        // Keep coverage instrumentation writing the child's profile.
        if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", v);
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Out {
        self.run_with_stdin(args, "")
    }

    fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Out {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        Out {
            code: o.status.code().unwrap(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }
}

fn data(v: Value) -> Reply {
    Reply::json(200, json!({ "data": v }))
}

fn me_reply() -> Reply {
    data(json!({
        "user": {"email": "a@b.c", "name": "Ann"},
        "organizations": [{"id": "o1", "name": "Acme", "role": "admin", "extensions": ["observability"]}],
        "token": null,
    }))
}

fn org_token_reply() -> Reply {
    data(json!({"token": {"token": "new-tok", "organization_id": "o1"}}))
}

fn json_lines(s: &str) -> Vec<Value> {
    s.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}")))
        .collect()
}

// ---------------------------------------------------------------------------
// auth status
// ---------------------------------------------------------------------------

#[test]
fn status_without_a_saved_login_says_so_and_exits_zero() {
    let sb = Sandbox::new();
    let out = sb.run(&["connect", "auth", "status"]);
    out.assert_ok();
    assert!(out.stdout.contains("Not logged in."), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("Run 'avocado connect auth login' to authenticate."),
        "{}",
        out.stdout
    );
}

#[test]
fn status_json_without_a_saved_login_reports_logged_in_false() {
    let sb = Sandbox::new();
    let out = sb.run(&["connect", "auth", "status", "--output", "json"]);
    out.assert_ok();
    assert_eq!(out.json_stdout(), json!({"logged_in": false}));
}

#[test]
fn status_prints_the_profile_and_the_live_token_scope_and_orgs() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({
            "user": {"email": "a@b.c", "name": "Ann"},
            "organizations": [{"id": "o1", "name": "Acme", "role": "admin", "extensions": ["observability", "logging"]}],
            "token": {"name": "cli", "organization_id": "o1"},
        })),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "status"]);
    out.assert_ok();
    let s = &out.stdout;
    assert!(s.contains("Profile: default\n"), "{s}");
    assert!(s.contains("Logged in as Dev (dev@example.com)\n"), "{s}");
    assert!(s.contains(&format!("API URL: {}\n", api.base_url())), "{s}");
    assert!(s.contains("Token created: 2026-01-01T00:00:00Z\n"), "{s}");
    assert!(s.contains("Token scope: org org-1\n"), "{s}");
    assert!(s.contains("Token is valid."), "{s}");
    assert!(s.contains("API token scope: org o1 (token: cli)\n"), "{s}");
    assert!(
        s.contains("  Acme  (id: o1)  role: admin  extensions: observability, logging\n"),
        "{s}"
    );
    assert!(s.contains("Tip: Use org ID with --org"), "{s}");
    let req = api.only_request("GET", "/api/me");
    assert_eq!(req.header("authorization"), Some("Bearer tok-1"));
}

#[test]
fn status_for_an_unscoped_token_says_unscoped_locally_and_remotely() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({
            "user": {"email": "a@b.c", "name": "Ann"},
            "token": {"name": "cli", "organization_id": null},
        })),
    );
    let sb = Sandbox::new();
    write_credentials(sb.xdg.path(), &api.base_url(), "tok-1", None);
    let out = sb.run(&["connect", "auth", "status"]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Token scope: unscoped (all orgs)\n"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("API token scope: unscoped (token: cli)\n"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("Organizations:"), "{}", out.stdout);
}

#[test]
fn status_reports_a_rejected_token_without_failing() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::raw(401, "nope"));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "status"]);
    out.assert_ok();
    assert!(
        out.stderr
            .contains("Token may be invalid: Auth check failed (HTTP 401 Unauthorized)"),
        "{}",
        out.stderr
    );
    assert!(!out.stdout.contains("Token is valid."), "{}", out.stdout);
}

#[test]
fn status_with_an_unknown_profile_prints_the_available_ones() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "status", "--profile", "nope"]);
    out.assert_ok();
    assert!(
        out.stderr
            .contains("Profile 'nope' not found. Available profiles: default"),
        "{}",
        out.stderr
    );
    assert!(
        api.requests().is_empty(),
        "no API call for a missing profile"
    );
}

#[test]
fn status_json_lists_the_orgs_and_marks_the_token_valid() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me_reply());
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "status", "--output", "json"]);
    out.assert_ok();
    assert_eq!(
        out.json_stdout(),
        json!({
            "logged_in": true,
            "profile_name": "default",
            "user": {"email": "dev@example.com", "name": "Dev"},
            "api_url": api.base_url(),
            "created_at": "2026-01-01T00:00:00Z",
            "organization_id": "org-1",
            "token_valid": true,
            "organizations": [{"id": "o1", "name": "Acme", "role": "admin", "extensions": ["observability"]}],
        })
    );
}

#[test]
fn status_json_marks_a_rejected_token_invalid_with_the_error() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::raw(401, "nope"));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "status", "--output", "json"]);
    out.assert_ok();
    let v = out.json_stdout();
    assert_eq!(v["logged_in"], true);
    assert_eq!(v["token_valid"], false);
    assert_eq!(
        v["token_error"],
        "Auth check failed (HTTP 401 Unauthorized)"
    );
    assert_eq!(v["token_error_status"], 401);
    assert_eq!(v["organizations"], json!([]));
}

#[test]
fn status_json_with_an_unknown_profile_reports_logged_in_false_with_a_reason() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "auth",
        "status",
        "--profile",
        "nope",
        "--output",
        "json",
    ]);
    out.assert_ok();
    assert_eq!(
        out.json_stdout(),
        json!({
            "logged_in": false,
            "reason": "Profile 'nope' not found. Available profiles: default",
        })
    );
}

// ---------------------------------------------------------------------------
// auth logout
// ---------------------------------------------------------------------------

fn two_profile_credentials(sb: &Sandbox, url: &str) {
    let dir = sb.xdg.path().join("avocado-connect");
    std::fs::create_dir_all(&dir).unwrap();
    let p = |token: &str| {
        json!({
            "api_url": url, "token": token,
            "user": {"email": "dev@example.com", "name": "Dev"},
            "created_at": "2026-01-01T00:00:00Z",
        })
    };
    let cfg =
        json!({"default_profile": "default", "profiles": {"default": p("t1"), "other": p("t2")}});
    std::fs::write(dir.join("credentials.json"), cfg.to_string()).unwrap();
}

#[test]
fn logout_of_the_only_profile_deletes_the_credentials_file() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "logout"]);
    out.assert_ok();
    assert!(
        out.stdout
            .contains("Logged out of profile 'default'. Credentials removed."),
        "{}",
        out.stdout
    );
    assert!(!sb.credentials_path().exists());
}

#[test]
fn logout_of_one_of_two_profiles_keeps_the_other_in_the_file() {
    let sb = Sandbox::new();
    two_profile_credentials(&sb, "http://127.0.0.1:9");
    let out = sb.run(&["connect", "auth", "logout", "--profile", "other"]);
    out.assert_ok();
    assert!(
        out.stdout
            .contains("Logged out of profile 'other'. Credentials removed."),
        "{}",
        out.stdout
    );
    let cfg = sb.credentials();
    let profiles = cfg["profiles"].as_object().unwrap();
    assert_eq!(profiles.keys().collect::<Vec<_>>(), vec!["default"]);
    assert_eq!(profiles["default"]["token"], "t1");
}

#[test]
fn logout_json_confirms_the_removed_profile() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "logout", "--output", "json"]);
    out.assert_ok();
    assert_eq!(
        out.json_stdout(),
        json!({"logged_out": true, "profile_name": "default", "default_profile": null})
    );
}

#[test]
fn logout_of_an_unknown_profile_lists_the_available_ones_and_keeps_the_file() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "auth", "logout", "--profile", "nope"]);
    out.assert_ok();
    assert!(
        out.stderr
            .contains("Profile 'nope' not found. Available profiles: default"),
        "{}",
        out.stderr
    );
    assert_eq!(sb.credentials()["profiles"]["default"]["token"], "tok-1");
}

#[test]
fn logout_json_of_an_unknown_profile_reports_the_available_ones() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "auth",
        "logout",
        "--profile",
        "nope",
        "--output",
        "json",
    ]);
    out.assert_ok();
    assert_eq!(
        out.json_stdout(),
        json!({
            "logged_out": false,
            "profile_name": "nope",
            "reason": "profile not found (available: default)",
        })
    );
}

#[test]
fn logout_when_not_logged_in_says_so_in_both_formats() {
    let sb = Sandbox::new();
    let out = sb.run(&["connect", "auth", "logout"]);
    out.assert_ok();
    assert!(out.stdout.contains("Not logged in."), "{}", out.stdout);
    let out = sb.run(&["connect", "auth", "logout", "--output", "json"]);
    out.assert_ok();
    assert_eq!(
        out.json_stdout(),
        json!({"logged_out": false, "reason": "not logged in"})
    );
}

// ---------------------------------------------------------------------------
// auth login --token
// ---------------------------------------------------------------------------

#[test]
fn token_login_for_an_unscoped_token_mints_an_org_token_and_saves_it() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me_reply());
    api.on("POST", "/api/orgs/o1/api-tokens", org_token_reply());
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "raw-tok",
    ]);
    out.assert_ok();
    let s = &out.stdout;
    assert!(s.contains("Validating token..."), "{s}");
    assert!(s.contains("Creating org-scoped token for 'Acme'..."), "{s}");
    assert!(
        s.contains(&format!(
            "Logged in as Ann (a@b.c) at {}\n  Created new profile 'default' (set as default)",
            api.base_url()
        )),
        "{s}"
    );
    let mint = api.requests_to("POST", "/api/orgs/o1/api-tokens");
    assert_eq!(mint.len(), 1);
    assert_eq!(mint[0].header("authorization"), Some("Bearer raw-tok"));
    assert_eq!(
        mint[0].json(),
        json!({"api_token": {"name": "avocado-cli-testhost-default"}})
    );
    let p = &sb.credentials()["profiles"]["default"];
    assert_eq!(p["token"], "new-tok");
    assert_eq!(p["organization_id"], "o1");
    assert_eq!(p["api_url"], api.base_url());
    assert_eq!(p["user"], json!({"email": "a@b.c", "name": "Ann"}));
    assert_eq!(sb.credentials()["default_profile"], "default");
}

#[test]
fn token_login_for_an_org_scoped_token_saves_it_as_is() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({
            "user": {"email": "a@b.c", "name": "Ann"},
            "organizations": [{"id": "o1", "name": "Acme", "role": "admin"}],
            "token": {"name": "cli", "organization_id": "o9"},
        })),
    );
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "raw-tok",
    ]);
    out.assert_ok();
    assert_eq!(api.requests().len(), 1, "no org token is minted");
    let p = &sb.credentials()["profiles"]["default"];
    assert_eq!(p["token"], "raw-tok");
    assert_eq!(p["organization_id"], "o9");
}

#[test]
fn token_login_falls_back_to_an_unscoped_save_when_minting_fails() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me_reply());
    api.on("POST", "/api/orgs/o1/api-tokens", Reply::raw(500, "boom"));
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "raw-tok",
    ]);
    out.assert_ok();
    assert!(
        out.stdout.contains(
            "Warning: could not create org-scoped token: Failed to create org-scoped token (HTTP 500 Internal Server Error): boom"
        ),
        "{}",
        out.stdout
    );
    let p = &sb.credentials()["profiles"]["default"];
    assert_eq!(p["token"], "raw-tok");
    assert!(p.get("organization_id").is_none(), "{p}");
}

#[test]
fn token_login_without_orgs_saves_the_token_unscoped() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({"user": {"email": "a@b.c", "name": "Ann"}, "token": null})),
    );
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "raw-tok",
    ]);
    out.assert_ok();
    assert_eq!(api.requests().len(), 1);
    assert_eq!(sb.credentials()["profiles"]["default"]["token"], "raw-tok");
}

#[test]
fn token_login_with_a_rejected_token_fails_and_saves_nothing() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::raw(401, "nope"));
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "bad",
    ]);
    out.assert_fails_with("token validation failed");
    assert!(!sb.credentials_path().exists());
}

#[test]
fn token_login_json_emits_events_and_a_complete_record() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me_reply());
    api.on("POST", "/api/orgs/o1/api-tokens", org_token_reply());
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "raw-tok",
        "--profile",
        "work",
        "--output",
        "json",
    ]);
    out.assert_ok();
    assert_eq!(
        json_lines(&out.stdout),
        vec![
            json!({"event": "info", "message": "Creating org-scoped token for 'Acme'..."}),
            json!({
                "event": "complete",
                "profile_name": "work",
                "user": {"email": "a@b.c", "name": "Ann"},
                "api_url": api.base_url(),
                "organization_id": "o1",
            }),
        ]
    );
    let mint = api.requests_to("POST", "/api/orgs/o1/api-tokens");
    assert_eq!(
        mint[0].json()["api_token"]["name"],
        "avocado-cli-testhost-work"
    );
}

#[test]
fn token_login_json_failure_emits_an_error_event() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::raw(403, "no"));
    let sb = Sandbox::new();
    let out = sb.run(&[
        "connect",
        "auth",
        "login",
        "--url",
        &api.base_url(),
        "--token",
        "bad",
        "--output",
        "json",
    ]);
    assert_eq!(out.code, 1, "{}", out.combined());
    let events = json_lines(&out.stdout);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event"], "error");
    assert_eq!(
        events[0]["message"],
        "token validation failed: is the token valid?"
    );
}

#[test]
fn token_login_to_an_existing_config_says_created_or_updated() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me_reply());
    api.on("POST", "/api/orgs/o1/api-tokens", org_token_reply());
    let sb = Sandbox::logged_in(&api);
    let login = |profile: &str| {
        sb.run(&[
            "connect",
            "auth",
            "login",
            "--url",
            &api.base_url(),
            "--token",
            "raw-tok",
            "--profile",
            profile,
        ])
    };
    let created = login("second");
    created.assert_ok();
    assert!(
        created
            .stdout
            .contains("\n  Created new profile 'second'\n"),
        "{}",
        created.stdout
    );
    let updated = login("second");
    updated.assert_ok();
    assert!(
        updated.stdout.contains("\n  Updated profile 'second'\n"),
        "{}",
        updated.stdout
    );
    let cfg = sb.credentials();
    assert_eq!(cfg["default_profile"], "default", "default is unchanged");
    assert_eq!(cfg["profiles"]["default"]["token"], "tok-1");
    assert_eq!(cfg["profiles"]["second"]["token"], "new-tok");
}

#[test]
fn login_takes_its_url_from_avocado_connect_url_when_no_flag_is_given() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({"user": {"email": "a@b.c", "name": "Ann"}, "token": null})),
    );
    let sb = Sandbox::new();
    let out = sb
        .command(&["connect", "auth", "login", "--token", "raw-tok"])
        .env("AVOCADO_CONNECT_URL", api.base_url())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        sb.credentials()["profiles"]["default"]["api_url"],
        api.base_url()
    );
}

// ---------------------------------------------------------------------------
// auth login (browser flow, played by the test)
// ---------------------------------------------------------------------------

struct BrowserLogin {
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
    /// What was read while looking for the login URL.
    seen: String,
    port: u16,
    state: String,
}

/// Starts `connect auth login` (no `--token`) and reads the login URL it
/// prints. `json` selects `--output json`.
fn start_browser_login(
    sb: &Sandbox,
    api: &FakeConnect,
    json: bool,
    extra: &[&str],
    stdin: &str,
) -> BrowserLogin {
    let url = api.base_url();
    let mut args = vec!["connect", "auth", "login", "--url", url.as_str()];
    if json {
        args.extend(["--output", "json"]);
    }
    args.extend(extra);
    let mut child = sb
        .command(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    let (port, state) = loop {
        let mut line = String::new();
        assert!(
            stdout.read_line(&mut line).unwrap() > 0,
            "the command exited before printing a login URL"
        );
        seen.push_str(&line);
        if let Some(rest) = line.split("/cli/login?port=").nth(1) {
            let (port, rest) = rest.split_once("&state=").unwrap();
            let state: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            break (port.parse().unwrap(), state);
        }
    };
    BrowserLogin {
        child,
        stdout,
        seen,
        port,
        state,
    }
}

impl BrowserLogin {
    /// The browser landing on the local listener; returns its HTTP response.
    fn callback(&self, path_and_query: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        // The listener may answer and close before the request is fully
        // written (wrong-state callbacks); the response is the assertion.
        // One write: `write!` on a socket emits several small segments, and a
        // listener that answers after the first one resets the rest.
        let req = format!("GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = s.write_all(req.as_bytes());
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    }

    fn callback_ok(&self, code: &str) -> String {
        self.callback(&format!("/callback?code={code}&state={}", self.state))
    }

    /// The rest of stdout, stderr and the exit code.
    fn finish(mut self) -> Out {
        let mut stdout = std::mem::take(&mut self.seen);
        self.stdout.read_to_string(&mut stdout).unwrap();
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let code = self.child.wait().unwrap().code().unwrap();
        Out {
            code,
            stdout,
            stderr,
        }
    }
}

fn location(resp: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix("Location: "))
        .unwrap_or_else(|| panic!("no Location header in:\n{resp}"))
        .trim()
        .to_string()
}

fn one_org() -> Reply {
    data(json!({"organizations": [{"id": "o1", "name": "Acme", "role": "admin"}]}))
}

fn two_orgs() -> Reply {
    data(json!({"organizations": [
        {"id": "o1", "name": "Acme", "role": "admin"},
        {"id": "o2", "name": "Beta", "role": "member"},
    ]}))
}

fn exchange_ok() -> Reply {
    data(json!({
        "token": "browser-tok",
        "organization_id": "o1",
        "user": {"email": "a@b.c", "name": "Ann"},
    }))
}

#[test]
fn browser_login_exchanges_the_code_and_redirects_the_browser_to_success() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    let resp = login.callback_ok("the-code");
    assert!(resp.starts_with("HTTP/1.1 302 Found"), "{resp}");
    assert_eq!(location(&resp), format!("{}/cli/success", api.base_url()));
    let out = login.finish();
    out.assert_ok();

    let list = api.requests_to("POST", "/auth/cli/list-orgs");
    assert_eq!(list[0].json(), json!({"code": "the-code"}));
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(
        ex[0].json(),
        json!({
            "code": "the-code",
            "cli_token_name": "avocado-cli-testhost-default",
            "organization_id": "o1",
        })
    );
    let events = json_lines(&out.stdout);
    assert_eq!(events[0]["event"], "login_url");
    assert_eq!(
        events[1],
        json!({"event": "info", "message": "Auto-selected only available organization: Acme"})
    );
    assert_eq!(events[2]["event"], "complete");
    assert_eq!(events[2]["organization_id"], "o1");
    let p = &sb.credentials()["profiles"]["default"];
    assert_eq!(p["token"], "browser-tok");
    assert_eq!(p["user"], json!({"email": "a@b.c", "name": "Ann"}));
    assert_eq!(p["organization_id"], "o1");
}

#[test]
fn browser_login_decodes_percent_and_plus_escapes_in_the_code() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    login.callback_ok("a%2Bb+c%41");
    login.finish().assert_ok();
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(ex[0].json()["code"], "a+b cA");
}

#[test]
fn browser_login_in_human_mode_prints_the_url_and_a_success_line() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &["--profile", "work"], "");
    login.callback_ok("c1");
    let out = login.finish();
    out.assert_ok();
    let s = &out.stdout;
    assert!(
        s.contains("Open this URL in your browser to log in:"),
        "{s}"
    );
    assert!(s.contains("Waiting for authentication..."), "{s}");
    assert!(
        s.contains("Auto-selected only available organization: Acme"),
        "{s}"
    );
    assert!(
        s.contains("Logged in as Ann (a@b.c)")
            && s.contains("Created new profile 'work' (set as default)"),
        "{s}"
    );
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(ex[0].json()["cli_token_name"], "avocado-cli-testhost-work");
}

#[test]
fn browser_login_with_a_wrong_state_redirects_to_an_error_and_exchanges_nothing() {
    let api = FakeConnect::start();
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    let resp = login.callback("/callback?code=c1&state=not-the-state");
    assert_eq!(
        location(&resp),
        format!("{}/cli/login?error=state_mismatch", api.base_url())
    );
    let out = login.finish();
    assert_eq!(out.code, 1, "{}", out.combined());
    assert!(out.stdout.contains("state mismatch"), "{}", out.stdout);
    assert!(api.requests().is_empty(), "no API call after a bad state");
    assert!(!sb.credentials_path().exists());
}

#[test]
fn browser_login_with_a_callback_lacking_the_code_fails_naming_it() {
    let api = FakeConnect::start();
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &[], "");
    let state = login.state.clone();
    login.callback(&format!("/callback?state={state}"));
    let out = login.finish();
    out.assert_fails_with("no 'code' parameter in the callback URL");
    assert!(api.requests().is_empty());
}

#[test]
fn browser_login_with_a_rejected_exchange_reports_the_server_message() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    api.on(
        "POST",
        "/auth/cli/exchange",
        Reply::json(400, json!({"message": "bad code"})),
    );
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    let resp = login.callback_ok("c1");
    assert_eq!(
        location(&resp),
        format!("{}/cli/login?error=exchange_failed", api.base_url())
    );
    let out = login.finish();
    assert_eq!(out.code, 1, "{}", out.combined());
    let err = json_lines(&out.stdout)
        .into_iter()
        .find(|e| e["event"] == "error")
        .expect("an error event");
    assert_eq!(
        err["message"],
        "code exchange failed (400 Bad Request): bad code"
    );
    assert!(!sb.credentials_path().exists());
}

#[test]
fn browser_login_with_an_exchange_lacking_a_token_fails() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    api.on("POST", "/auth/cli/exchange", data(json!({"user": {}})));
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &[], "");
    login.callback_ok("c1");
    login
        .finish()
        .assert_fails_with("no token in exchange response");
}

#[test]
fn browser_login_with_an_unknown_org_flag_lists_the_available_orgs() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", one_org());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &["--org", "zzz"], "");
    let resp = login.callback_ok("c1");
    assert_eq!(
        location(&resp),
        format!("{}/cli/login?error=org_not_member", api.base_url())
    );
    login
        .finish()
        .assert_fails_with("organization 'zzz' not found. Available: Acme (o1)");
    assert!(api.requests_to("POST", "/auth/cli/exchange").is_empty());
}

#[test]
fn browser_login_with_a_failing_org_lookup_reports_the_status_and_message() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/auth/cli/list-orgs",
        Reply::json(401, json!({"error": "expired"})),
    );
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &[], "");
    let resp = login.callback_ok("c1");
    assert_eq!(
        location(&resp),
        format!("{}/cli/login?error=org_resolution_failed", api.base_url())
    );
    login
        .finish()
        .assert_fails_with("list-orgs failed (401 Unauthorized): expired");
}

#[test]
fn browser_login_json_with_several_orgs_picks_the_first_without_prompting() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", two_orgs());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    login.callback_ok("c1");
    let out = login.finish();
    out.assert_ok();
    assert!(
        out.stdout
            .contains("Auto-selected default organization: Acme"),
        "{}",
        out.stdout
    );
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(ex[0].json()["organization_id"], "o1");
}

#[test]
fn browser_login_with_an_org_flag_picks_that_org_among_several_and_stays_quiet() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", two_orgs());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &["--org", "o2"], "");
    login.callback_ok("c1");
    let out = login.finish();
    out.assert_ok();
    assert!(!out.stdout.contains("Auto-selected"), "{}", out.stdout);
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(ex[0].json()["organization_id"], "o2");
}

#[test]
fn browser_login_human_with_several_orgs_uses_the_number_typed_at_the_prompt() {
    let api = FakeConnect::start();
    api.on("POST", "/auth/cli/list-orgs", two_orgs());
    api.on("POST", "/auth/cli/exchange", exchange_ok());
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, false, &[], "2\n");
    login.callback_ok("c1");
    let out = login.finish();
    out.assert_ok();
    assert!(
        out.stdout.contains("[2] Beta (o2) - role: member"),
        "{}",
        out.stdout
    );
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert_eq!(ex[0].json()["organization_id"], "o2");
}

#[test]
fn browser_login_human_rejects_an_out_of_range_or_non_numeric_org_choice() {
    for (input, needle) in [("9\n", "selection out of range"), ("x\n", "invalid number")] {
        let api = FakeConnect::start();
        api.on("POST", "/auth/cli/list-orgs", two_orgs());
        let sb = Sandbox::new();
        let login = start_browser_login(&sb, &api, false, &[], input);
        login.callback_ok("c1");
        login.finish().assert_fails_with(needle);
        assert!(api.requests_to("POST", "/auth/cli/exchange").is_empty());
    }
}

#[test]
fn browser_login_with_no_orgs_exchanges_without_an_organization_id() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/auth/cli/list-orgs",
        data(json!({"organizations": []})),
    );
    api.on(
        "POST",
        "/auth/cli/exchange",
        data(json!({"token": "t", "user": {"email": "a@b.c", "name": "Ann"}})),
    );
    let sb = Sandbox::new();
    let login = start_browser_login(&sb, &api, true, &[], "");
    login.callback_ok("c1");
    login.finish().assert_ok();
    let ex = api.requests_to("POST", "/auth/cli/exchange");
    assert!(ex[0].json().get("organization_id").is_none());
    let p = &sb.credentials()["profiles"]["default"];
    assert_eq!(p["token"], "t");
    assert!(p.get("organization_id").is_none(), "{p}");
}

// ---------------------------------------------------------------------------
// claim tokens
// ---------------------------------------------------------------------------

const CT: &str = "/api/orgs/org-1/claim_tokens";

fn ct_create_reply() -> Reply {
    data(json!({
        "id": "ct-9", "name": "n", "token": "RAW-VALUE",
        "expires_at": "2099-12-31T23:59:59Z",
    }))
}

#[test]
fn claim_tokens_commands_fail_when_not_logged_in() {
    let sb = Sandbox::new();
    for args in [
        vec!["connect", "claim-tokens", "list", "--org", ORG],
        vec![
            "connect",
            "claim-tokens",
            "create",
            "--org",
            ORG,
            "--name",
            "n",
            "--cohort",
            "c",
        ],
        vec![
            "connect",
            "claim-tokens",
            "delete",
            "--org",
            ORG,
            "--id",
            "ct-1",
            "--yes",
        ],
    ] {
        sb.run(&args)
            .assert_fails_with("Not logged in. Run 'avocado connect auth login'");
    }
}

#[test]
fn claim_tokens_list_prints_an_aligned_table_with_never_and_utc_expiries() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        CT,
        data(json!([
            {"id": "ct-1", "name": "alpha", "expires_at": "2099-12-31T23:59:59Z"},
            {"id": "ct-22222", "name": null, "expires_at": "2027-03-04T05:06:07Z"},
            {"id": "ct-3", "name": "gamma", "expires_at": "not a date"},
        ])),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "claim-tokens", "list"]);
    out.assert_ok();
    assert_eq!(
        out.stdout,
        "NAME   ID        EXPIRES\n\
         alpha  ct-1      never\n\
         -      ct-22222  2027-03-04 05:06:07 UTC\n\
         gamma  ct-3      not a date\n"
    );
    let req = api.only_request("GET", CT);
    assert_eq!(req.header("authorization"), Some("Bearer tok-1"));
}

#[test]
fn claim_tokens_list_with_none_says_so() {
    let api = FakeConnect::start();
    api.on("GET", CT, data(json!([])));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "claim-tokens", "list"]);
    out.assert_ok();
    assert!(
        out.stdout.contains("No claim tokens found in org 'org-1'."),
        "{}",
        out.stdout
    );
}

#[test]
fn claim_tokens_list_reports_a_server_error() {
    let api = FakeConnect::start();
    api.on("GET", CT, Reply::raw(500, "kaput"));
    let sb = Sandbox::logged_in(&api);
    sb.run(&["connect", "claim-tokens", "list"])
        .assert_fails_with("Failed to list claim tokens (HTTP 500 Internal Server Error): kaput");
}

#[test]
fn claim_tokens_create_with_a_cohort_flag_sends_every_field_and_prints_the_raw_token() {
    let api = FakeConnect::start();
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c1",
        "--tag",
        "a",
        "-t",
        "b",
        "--max-uses",
        "3",
        "--no-expiration",
    ]);
    out.assert_ok();
    let s = &out.stdout;
    assert!(s.contains("Created claim token 'n' (id: ct-9)"), "{s}");
    assert!(s.contains("  Cohort:  c1\n"), "{s}");
    assert!(s.contains("  Tags:    a, b\n"), "{s}");
    assert!(s.contains("  Expires: never\n"), "{s}");
    assert!(
        s.contains("Token value (save this, it cannot be retrieved later):\n  RAW-VALUE\n"),
        "{s}"
    );
    // The cohort flag is used as is: no project or cohort lookup.
    let req = api.only_request("POST", CT);
    assert_eq!(
        req.json(),
        json!({"claim_token": {
            "name": "n", "cohort_id": "c1", "max_uses": 3,
            "expires_at": "2099-12-31T23:59:59Z", "tags": ["a", "b"],
        }})
    );
}

#[test]
fn claim_tokens_create_without_an_expiry_flag_omits_expires_at() {
    let api = FakeConnect::start();
    api.on("POST", CT, data(json!({"id": "ct-9", "name": "n"})));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c1",
    ]);
    out.assert_ok();
    assert_eq!(
        api.only_request("POST", CT).json(),
        json!({"claim_token": {"name": "n", "cohort_id": "c1"}})
    );
    assert!(!out.stdout.contains("Token value"), "{}", out.stdout);
    assert!(!out.stdout.contains("Tags:"), "{}", out.stdout);
}

#[test]
fn claim_tokens_create_with_a_date_sends_the_end_of_that_day_in_utc() {
    let api = FakeConnect::start();
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c1",
        "--expires-at",
        "2098-05-06",
    ])
    .assert_ok();
    assert_eq!(
        api.only_request("POST", CT).json()["claim_token"]["expires_at"],
        "2098-05-06T23:59:59Z"
    );
}

#[test]
fn claim_tokens_create_with_a_past_expiry_fails_before_any_request() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c1",
        "--expires-at",
        "2020-01-01",
    ]);
    out.assert_fails_with("--expires-at 2020-01-01 23:59:59 UTC is not in the future");
    assert!(api.requests().is_empty());
}

#[test]
fn claim_tokens_create_rejects_bad_expiry_values_at_parse_time() {
    let sb = Sandbox::new();
    let bad = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c",
        "--expires-at",
        "tomorrow",
    ]);
    assert_eq!(bad.code, 2, "{}", bad.combined());
    assert!(
        bad.stderr.contains("'tomorrow' is not a valid date"),
        "{}",
        bad.stderr
    );
    let far = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c",
        "--expires-at",
        "2099-01-01",
    ]);
    assert_eq!(far.code, 2, "{}", far.combined());
    assert!(far.stderr.contains("Use --no-expiration"), "{}", far.stderr);
    let both = sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c",
        "--expires-at",
        "2098-01-01",
        "--no-expiration",
    ]);
    assert_eq!(both.code, 2, "{}", both.combined());
}

#[test]
fn claim_tokens_create_auto_selects_a_single_project_and_cohort() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "Proj"}])),
    );
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!([{"id": "c1", "name": "Dev"}])),
    );
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "claim-tokens", "create", "--name", "n"]);
    out.assert_ok();
    let s = &out.stdout;
    assert!(s.contains("Auto-selected project: Proj (p1)"), "{s}");
    assert!(s.contains("Auto-selected cohort: Dev (c1)"), "{s}");
    assert!(s.contains("  Cohort:  Dev (c1)\n"), "{s}");
    assert_eq!(
        api.requests_to("POST", CT)[0].json()["claim_token"]["cohort_id"],
        "c1"
    );
}

#[test]
fn claim_tokens_create_with_a_project_flag_picks_that_project_among_several() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "One"}, {"id": "p2", "name": "Two"}])),
    );
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p2/cohorts",
        data(json!([{"id": "c2", "name": "Prod"}])),
    );
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--project",
        "p2",
    ])
    .assert_ok();
    assert_eq!(
        api.requests_to("POST", CT)[0].json()["claim_token"]["cohort_id"],
        "c2"
    );
    assert!(api
        .requests_to("GET", "/api/orgs/org-1/projects/p1/cohorts")
        .is_empty());
}

#[test]
fn claim_tokens_create_with_an_unknown_project_flag_lists_the_available_names() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "One"}, {"id": "p2", "name": "Two"}])),
    );
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--project",
        "zz",
    ])
    .assert_fails_with("Project 'zz' not found. Available: One, Two");
    assert!(api.requests_to("POST", CT).is_empty());
}

#[test]
fn claim_tokens_create_without_projects_makes_an_org_scoped_token() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/org-1/projects", data(json!([])));
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "claim-tokens", "create", "--name", "n"]);
    out.assert_ok();
    assert!(
        out.stdout
            .contains("No projects found. The claim token will be org-scoped."),
        "{}",
        out.stdout
    );
    assert_eq!(
        api.requests_to("POST", CT)[0].json(),
        json!({"claim_token": {"name": "n"}})
    );
    assert!(!out.stdout.contains("Cohort:"), "{}", out.stdout);
}

#[test]
fn claim_tokens_create_with_a_project_without_cohorts_fails_naming_the_project() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "Proj"}])),
    );
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!([])),
    );
    let sb = Sandbox::logged_in(&api);
    sb.run(&["connect", "claim-tokens", "create", "--name", "n"])
        .assert_fails_with(
            "No cohorts found in project 'Proj'. Create a cohort first, or use --cohort to specify one directly.",
        );
    assert!(api.requests_to("POST", CT).is_empty());
}

#[test]
fn claim_tokens_create_prompts_for_the_project_and_cohort_when_there_are_several() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "One"}, {"id": "p2", "name": "Two"}])),
    );
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p2/cohorts",
        data(json!([{"id": "c1", "name": "Dev"}, {"id": "c2", "name": "Prod"}])),
    );
    api.on("POST", CT, ct_create_reply());
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(
        &["connect", "claim-tokens", "create", "--name", "n"],
        "2\n2\n",
    );
    out.assert_ok();
    let s = &out.stdout;
    assert!(
        s.contains("Select a project:\n  [1] One (id: p1)\n  [2] Two (id: p2)\n"),
        "{s}"
    );
    assert!(
        s.contains("Select a cohort:\n  [1] Dev (id: c1)\n  [2] Prod (id: c2)\n"),
        "{s}"
    );
    assert!(s.contains("  Cohort:  Prod (c2)\n"), "{s}");
    assert_eq!(
        api.requests_to("POST", CT)[0].json()["claim_token"]["cohort_id"],
        "c2"
    );
}

#[test]
fn claim_tokens_create_rejects_a_bad_project_or_cohort_choice() {
    let projects = data(json!([{"id": "p1", "name": "One"}, {"id": "p2", "name": "Two"}]));
    let cohorts = data(json!([{"id": "c1", "name": "Dev"}, {"id": "c2", "name": "Prod"}]));
    for (stdin, needle) in [
        ("0\n", "Selection out of range"),
        ("abc\n", "Invalid number"),
        ("1\n3\n", "Selection out of range"),
        ("1\nx\n", "Invalid number"),
    ] {
        let api = FakeConnect::start();
        api.on("GET", "/api/orgs/org-1/projects", projects.clone());
        api.on(
            "GET",
            "/api/orgs/org-1/projects/p1/cohorts",
            cohorts.clone(),
        );
        let sb = Sandbox::logged_in(&api);
        sb.run_with_stdin(&["connect", "claim-tokens", "create", "--name", "n"], stdin)
            .assert_fails_with(needle);
        assert!(api.requests_to("POST", CT).is_empty(), "stdin {stdin:?}");
    }
}

#[test]
fn claim_tokens_create_reports_a_server_rejection() {
    let api = FakeConnect::start();
    api.on("POST", CT, Reply::raw(422, "{\"error\":\"bad\"}"));
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "claim-tokens",
        "create",
        "--name",
        "n",
        "--cohort",
        "c",
    ])
    .assert_fails_with("Failed to create claim token (HTTP 422 Unprocessable Entity)");
}

#[test]
fn claim_tokens_delete_with_yes_deletes_without_asking() {
    let api = FakeConnect::start();
    api.on("DELETE", &format!("{CT}/ct-1"), Reply::empty(204));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "claim-tokens", "delete", "--id", "ct-1", "--yes"]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Deleted claim token 'ct-1'."),
        "{}",
        out.stdout
    );
    api.only_request("DELETE", &format!("{CT}/ct-1"));
}

#[test]
fn claim_tokens_delete_cancelled_at_the_prompt_sends_nothing() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    for answer in ["n\n", "\n", "yes please\n"] {
        let out = sb.run_with_stdin(
            &["connect", "claim-tokens", "delete", "--id", "ct-1"],
            answer,
        );
        out.assert_ok();
        assert!(
            out.stdout.contains("Cancelled."),
            "{answer:?}: {}",
            out.stdout
        );
        assert!(
            out.stderr
                .contains("Are you sure you want to delete claim token 'ct-1'?"),
            "{}",
            out.stderr
        );
    }
    assert!(api.requests().is_empty());
}

#[test]
fn claim_tokens_delete_confirmed_with_y_in_any_case_deletes() {
    let api = FakeConnect::start();
    api.on("DELETE", &format!("{CT}/ct-1"), Reply::empty(204));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(
        &["connect", "claim-tokens", "delete", "--id", "ct-1"],
        "Y\n",
    );
    out.assert_ok();
    assert!(out.stdout.contains("Deleted claim token 'ct-1'."));
    api.only_request("DELETE", &format!("{CT}/ct-1"));
}

#[test]
fn claim_tokens_delete_reports_a_missing_token() {
    let api = FakeConnect::start();
    api.on("DELETE", &format!("{CT}/ct-1"), Reply::raw(404, "gone"));
    let sb = Sandbox::logged_in(&api);
    sb.run(&["connect", "claim-tokens", "delete", "--id", "ct-1", "--yes"])
        .assert_fails_with("Failed to delete claim token (HTTP 404 Not Found): gone");
}

// ---------------------------------------------------------------------------
// device reclaim
// ---------------------------------------------------------------------------

const RC: &str = "/api/orgs/org-1/reclaim-requests";
const DEV_UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

fn reclaim_json(id: &str, name: Option<&str>, status: &str) -> Value {
    json!({
        "id": id, "device_id": "dev-2", "status": status,
        "device": {"id": "d", "name": name, "identifier": "cam-01"},
    })
}

#[test]
fn reclaim_commands_fail_when_not_logged_in() {
    let sb = Sandbox::new();
    for args in [
        vec!["connect", "devices", "reclaim", "list", "--org", ORG],
        vec![
            "connect", "devices", "reclaim", "approve", "r1", "--org", ORG, "-y",
        ],
        vec![
            "connect", "devices", "reclaim", "deny", "r1", "--org", ORG, "-y", "--reason", "x",
        ],
        vec![
            "connect", "devices", "reclaim", "delete", "r1", "--org", ORG, "-y",
        ],
    ] {
        sb.run(&args)
            .assert_fails_with("Not logged in. Run 'avocado connect auth login'");
    }
}

#[test]
fn reclaim_list_defaults_to_pending_and_prints_aligned_columns() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        RC,
        data(json!([
            {
                "id": "r1", "device_id": "d1", "status": "pending",
                "device": {"id": "d1", "name": "Cam", "identifier": "cam-01"},
                "requested_at": "2026-01-02T03:04:05Z",
                "expires_at": "2026-01-03T03:04:05Z",
                "request_ip": "10.0.0.5",
            },
            {"id": "r-22", "device_id": "dev-2", "status": "approved"},
        ])),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "devices", "reclaim", "list"]);
    out.assert_ok();
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", out.stdout);
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["ID", "DEVICE", "STATUS", "REQUESTED", "EXPIRES", "IP"]
    );
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        [
            "r1",
            "Cam",
            "(cam-01)",
            "pending",
            "2026-01-02T03:04:05Z",
            "2026-01-03T03:04:05Z",
            "10.0.0.5"
        ]
    );
    // A device without a record is shown by its id; missing columns are "-".
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        ["r-22", "dev-2", "approved", "-", "-", "-"]
    );
    // Every column starts at the same offset on every row.
    assert_eq!(lines[0].find("STATUS"), lines[1].find("pending"));
    assert_eq!(lines[0].find("STATUS"), lines[2].find("approved"));
    assert_eq!(lines[0].find("REQUESTED"), lines[1].find("2026-01-02"));
    assert_eq!(lines[0].find("EXPIRES"), lines[1].find("2026-01-03"));
    assert_eq!(lines[0].find("IP"), lines[1].find("10.0.0.5"));
    let req = api.only_request("GET", RC);
    assert_eq!(req.query, "status=pending");
}

#[test]
fn reclaim_list_passes_the_status_and_a_canonical_device_id_to_the_api() {
    let api = FakeConnect::start();
    api.on("GET", RC, data(json!([])));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "devices",
        "reclaim",
        "list",
        "--status",
        "all",
        "--device-id",
        &DEV_UUID.to_uppercase(),
    ]);
    out.assert_ok();
    assert_eq!(
        api.only_request("GET", RC).query,
        format!("status=all&device_id={DEV_UUID}")
    );
    assert!(
        out.stdout.contains(&format!(
            "No reclaim requests found in org 'org-1' with any status for device '{DEV_UUID}'."
        )),
        "{}",
        out.stdout
    );
}

#[test]
fn reclaim_list_empty_names_the_status_filter() {
    let api = FakeConnect::start();
    api.on("GET", RC, data(json!([])));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect", "devices", "reclaim", "list", "--status", "denied",
    ]);
    out.assert_ok();
    assert!(
        out.stdout
            .contains("No reclaim requests found in org 'org-1' with status 'denied'."),
        "{}",
        out.stdout
    );
}

#[test]
fn reclaim_list_rejects_a_bad_device_id_and_status_at_parse_time() {
    let sb = Sandbox::new();
    let bad_id = sb.run(&[
        "connect",
        "devices",
        "reclaim",
        "list",
        "--org",
        ORG,
        "--device-id",
        "not-a-uuid",
    ]);
    assert_eq!(bad_id.code, 2, "{}", bad_id.combined());
    assert!(
        bad_id.stderr.contains("'not-a-uuid' is not a valid UUID"),
        "{}",
        bad_id.stderr
    );
    let bad_status = sb.run(&[
        "connect", "devices", "reclaim", "list", "--org", ORG, "--status", "weird",
    ]);
    assert_eq!(bad_status.code, 2, "{}", bad_status.combined());
}

#[test]
fn reclaim_approve_with_yes_posts_and_names_the_device() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/approve"),
        data(reclaim_json("r1", Some("Cam"), "approved")),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "devices", "reclaim", "approve", "r1", "--yes"]);
    out.assert_ok();
    assert!(
        out.stdout.contains(
            "Reclaim approved for device 'Cam (cam-01)'. Device will receive new credentials on next /claim attempt."
        ),
        "{}",
        out.stdout
    );
    api.only_request("POST", &format!("{RC}/r1/approve"));
}

#[test]
fn reclaim_approve_asks_first_and_cancels_on_anything_but_y() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(&["connect", "devices", "reclaim", "approve", "r1"], "n\n");
    out.assert_ok();
    assert!(out.stdout.contains("Cancelled."), "{}", out.stdout);
    assert!(
        out.stderr.contains("Approve reclaim request 'r1'? [y/N]: "),
        "{}",
        out.stderr
    );
    assert!(api.requests().is_empty());
}

#[test]
fn reclaim_approve_confirmed_with_a_capital_y_posts() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/approve"),
        data(reclaim_json("r1", None, "approved")),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(&["connect", "devices", "reclaim", "approve", "r1"], "Y\n");
    out.assert_ok();
    // No device name: the identifier alone labels the device.
    assert!(
        out.stdout.contains("Reclaim approved for device 'cam-01'."),
        "{}",
        out.stdout
    );
}

#[test]
fn reclaim_approve_of_a_non_pending_request_says_why() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/approve"),
        Reply::json(422, json!({"error": "not_pending"})),
    );
    let sb = Sandbox::logged_in(&api);
    sb.run(&["connect", "devices", "reclaim", "approve", "r1", "-y"])
        .assert_fails_with(
            "Failed to approve reclaim request: request is not pending (already approved, denied, completed, or expired)",
        );
}

#[test]
fn reclaim_deny_sends_the_trimmed_reason_and_says_credentials_are_revoked() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/deny"),
        data(reclaim_json("r1", Some("Cam"), "denied")),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "devices",
        "reclaim",
        "deny",
        "r1",
        "--yes",
        "--reason",
        "  stolen unit ",
    ]);
    out.assert_ok();
    assert!(
        out.stdout.contains(
            "Reclaim denied for device 'Cam (cam-01)'. Device's existing credentials are revoked."
        ),
        "{}",
        out.stdout
    );
    assert_eq!(
        api.only_request("POST", &format!("{RC}/r1/deny")).json(),
        json!({"reason": "stolen unit"})
    );
}

#[test]
fn reclaim_deny_with_a_blank_reason_sends_no_body() {
    for reason in ["", "   "] {
        let api = FakeConnect::start();
        api.on(
            "POST",
            &format!("{RC}/r1/deny"),
            data(reclaim_json("r1", None, "denied")),
        );
        let sb = Sandbox::logged_in(&api);
        sb.run(&[
            "connect", "devices", "reclaim", "deny", "r1", "-y", "--reason", reason,
        ])
        .assert_ok();
        let req = api.only_request("POST", &format!("{RC}/r1/deny"));
        assert!(
            req.body.is_empty(),
            "reason {reason:?}: {}",
            req.body_text()
        );
    }
}

#[test]
fn reclaim_deny_without_a_reason_flag_reads_it_from_stdin() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/deny"),
        data(reclaim_json("r1", None, "denied")),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(
        &["connect", "devices", "reclaim", "deny", "r1", "-y"],
        "wrong site\n",
    );
    out.assert_ok();
    assert!(
        out.stderr
            .contains("Reason for denial (optional, press Enter to skip): "),
        "{}",
        out.stderr
    );
    assert_eq!(
        api.only_request("POST", &format!("{RC}/r1/deny")).json(),
        json!({"reason": "wrong site"})
    );
}

#[test]
fn reclaim_deny_cancelled_at_the_confirmation_sends_nothing() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(
        &[
            "connect", "devices", "reclaim", "deny", "r1", "--reason", "x",
        ],
        "n\n",
    );
    out.assert_ok();
    assert!(out.stdout.contains("Cancelled."), "{}", out.stdout);
    assert!(
        out.stderr.contains("Deny reclaim request 'r1'? [y/N]: "),
        "{}",
        out.stderr
    );
    assert!(api.requests().is_empty());
}

#[test]
fn reclaim_deny_confirmed_at_the_prompt_posts_the_reason() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        &format!("{RC}/r1/deny"),
        data(reclaim_json("r1", None, "denied")),
    );
    let sb = Sandbox::logged_in(&api);
    sb.run_with_stdin(
        &[
            "connect", "devices", "reclaim", "deny", "r1", "--reason", "x",
        ],
        "y\n",
    )
    .assert_ok();
    assert_eq!(
        api.only_request("POST", &format!("{RC}/r1/deny")).json(),
        json!({"reason": "x"})
    );
}

#[test]
fn reclaim_delete_with_yes_deletes_and_confirms() {
    let api = FakeConnect::start();
    api.on("DELETE", &format!("{RC}/r1"), Reply::empty(204));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&["connect", "devices", "reclaim", "delete", "r1", "-y"]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Deleted reclaim request 'r1'."),
        "{}",
        out.stdout
    );
    api.only_request("DELETE", &format!("{RC}/r1"));
}

#[test]
fn reclaim_delete_cancelled_at_the_prompt_sends_nothing() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let out = sb.run_with_stdin(&["connect", "devices", "reclaim", "delete", "r1"], "no\n");
    out.assert_ok();
    assert!(out.stdout.contains("Cancelled."), "{}", out.stdout);
    assert!(
        out.stderr
            .contains("Delete denied reclaim request 'r1'? This removes the audit row. [y/N]: "),
        "{}",
        out.stderr
    );
    assert!(api.requests().is_empty());
}

#[test]
fn reclaim_delete_of_a_request_that_was_not_denied_says_so() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        &format!("{RC}/r1"),
        Reply::json(422, json!({"error": "not_denied"})),
    );
    let sb = Sandbox::logged_in(&api);
    sb.run(&["connect", "devices", "reclaim", "delete", "r1", "-y"])
        .assert_fails_with("only denied reclaim requests can be deleted");
}

// ---------------------------------------------------------------------------
// hub: bundle upload and provision jobs
// ---------------------------------------------------------------------------

const BLOB: &[u8] = b"hello";

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A bundle directory named `name` holding one small-files blob. `blob`
/// is what is written under `blobs/`; `declared` is what `bundle.json` says
/// it is.
fn make_bundle(root: &Path, name: &str, declared: &[u8], blob: &[u8]) -> (PathBuf, String) {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join("blobs")).unwrap();
    let sha = sha_hex(declared);
    std::fs::write(dir.join("blobs").join(&sha), blob).unwrap();
    let meta = json!({
        "format": 1, "target": "qemux86-64", "runtime": "dev",
        "sdk_host_arch": "x86_64", "env": {}, "avocado_yaml": "", "avocado_lock": "",
        "provision_script": "", "clear": [], "files": [],
        "small_files": [{"root": "etc", "sha256": sha, "size": declared.len()}],
        "created_at": "2026-01-01T00:00:00Z", "cli_version": "0.0.0",
    });
    std::fs::write(dir.join("bundle.json"), meta.to_string()).unwrap();
    (dir, sha)
}

fn b64_sha(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(Sha256::digest(bytes))
}

const BLOBS_MISSING: &str = "/api/orgs/org-1/blobs/missing";
const BUNDLES: &str = "/api/orgs/org-1/provision-bundles";

fn script_upload(api: &FakeConnect, sha: &str) {
    api.on(
        "POST",
        BLOBS_MISSING,
        Reply::json(200, json!({"missing": [sha]})),
    );
    api.on(
        "POST",
        BUNDLES,
        data(json!({"id": "b1", "uploads": [{
            "sha256": sha,
            "parts": [{"part_number": 1, "upload_url": api.url("/put/1")}],
        }]})),
    );
    api.on(
        "POST",
        &format!("{BUNDLES}/b1/complete"),
        Reply::json(200, json!({})),
    );
}

#[test]
fn bundle_upload_sends_the_missing_blob_in_parts_and_completes_with_the_etags() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "mybundle", BLOB, BLOB);
    script_upload(&api, &sha);
    api.on("PUT", "/put/1", Reply::empty(200).header("etag", "etag-1"));

    let out = sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Bundle 'mybundle' uploaded (id b1): 1 blobs, 0 MiB total; 0 MiB already in Connect, 0 MiB sent"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(&format!("uploaded {}", &sha[..12])),
        "{}",
        out.stdout
    );

    let missing = api.requests_to("POST", BLOBS_MISSING);
    assert_eq!(missing[0].json(), json!({"sha256": [sha]}));
    let create = api.requests_to("POST", BUNDLES)[0].json();
    let bundle = &create["bundle"];
    assert_eq!(bundle["name"], "mybundle");
    assert_eq!(bundle["target"], "qemux86-64");
    assert_eq!(bundle["runtime"], "dev");
    assert_eq!(bundle["blobs"][0]["sha256"], sha);
    assert_eq!(bundle["blobs"][0]["size_bytes"], 5);
    assert_eq!(
        bundle["blobs"][0]["part_checksums"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(bundle["bundle_json"]["runtime"], "dev");

    let put = api.requests_to("PUT", "/put/1");
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].body, BLOB);
    assert_eq!(
        put[0].header("x-amz-checksum-sha256"),
        Some(b64_sha(BLOB).as_str())
    );
    let complete = api.requests_to("POST", &format!("{BUNDLES}/b1/complete"));
    assert_eq!(
        complete[0].json(),
        json!({"blobs": [{"sha256": sha, "parts": [
            {"part_number": 1, "etag": "etag-1", "checksum_sha256": b64_sha(BLOB)},
        ]}]})
    );
}

#[test]
fn bundle_upload_does_not_resend_content_connect_already_has() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "b", BLOB, BLOB);
    api.on(
        "POST",
        BLOBS_MISSING,
        Reply::json(200, json!({"missing": []})),
    );
    api.on("POST", BUNDLES, data(json!({"id": "b1", "uploads": []})));
    api.on(
        "POST",
        &format!("{BUNDLES}/b1/complete"),
        Reply::json(200, json!({})),
    );
    let out = sb.run(&[
        "connect",
        "bundle",
        "upload",
        dir.to_str().unwrap(),
        "--name",
        "given-name",
    ]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Bundle 'given-name' uploaded (id b1)"),
        "{}",
        out.stdout
    );
    let create = api.requests_to("POST", BUNDLES)[0].json();
    assert_eq!(create["bundle"]["blobs"][0]["sha256"], sha);
    assert!(
        create["bundle"]["blobs"][0].get("part_checksums").is_none(),
        "{create}"
    );
    assert!(api.requests().iter().all(|r| r.method != "PUT"));
    assert_eq!(
        api.requests_to("POST", &format!("{BUNDLES}/b1/complete"))[0].json(),
        json!({"blobs": []})
    );
}

#[test]
fn bundle_upload_retries_a_failed_part_on_refreshed_urls() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "b", BLOB, BLOB);
    script_upload(&api, &sha);
    api.on("PUT", "/put/1", Reply::raw(500, "s3 down"));
    api.on("PUT", "/put/2", Reply::empty(200).header("etag", "etag-2"));
    api.on(
        "GET",
        &format!("{BUNDLES}/b1/upload-urls"),
        data(json!({"parts": [{"part_number": 1, "upload_url": api.url("/put/2")}]})),
    );
    let out = sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()]);
    out.assert_ok();
    assert!(
        out.stderr.contains("part 1:") && out.stderr.contains("refreshing URLs and retrying"),
        "{}",
        out.stderr
    );
    let refresh = api.requests_to("GET", &format!("{BUNDLES}/b1/upload-urls"));
    assert_eq!(refresh.len(), 1);
    assert_eq!(refresh[0].query, format!("sha256={sha}"));
    let complete = api.requests_to("POST", &format!("{BUNDLES}/b1/complete"));
    assert_eq!(complete[0].json()["blobs"][0]["parts"][0]["etag"], "etag-2");
}

#[test]
fn bundle_upload_gives_up_after_the_retries_and_names_the_part() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "b", BLOB, BLOB);
    script_upload(&api, &sha);
    api.on("PUT", "/put/1", Reply::raw(500, "s3 down"));
    api.on(
        "GET",
        &format!("{BUNDLES}/b1/upload-urls"),
        data(json!({"parts": [{"part_number": 1, "upload_url": api.url("/put/1")}]})),
    );
    let out = sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()]);
    out.assert_fails_with("part 1 failed");
    assert_eq!(
        api.requests_to("PUT", "/put/1").len(),
        4,
        "1 try + 3 retries"
    );
    assert!(api
        .requests_to("POST", &format!("{BUNDLES}/b1/complete"))
        .is_empty());
}

#[test]
fn bundle_upload_of_a_plain_directory_says_it_is_not_a_bundle() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let dir = sb.work.path().join("plain");
    std::fs::create_dir_all(&dir).unwrap();
    sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()])
        .assert_fails_with("is not a bundle directory (make one with `avocado provision --pack`)");
    assert!(api.requests().is_empty());
}

#[test]
fn bundle_upload_refuses_a_blob_whose_content_does_not_match_its_name() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "b", BLOB, b"tampered");
    api.on(
        "POST",
        BLOBS_MISSING,
        Reply::json(200, json!({"missing": [sha]})),
    );
    let out = sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()]);
    out.assert_fails_with(&format!(
        "blob {sha} on disk does not match its name (sha256 {})",
        sha_hex(b"tampered")
    ));
    assert!(api.requests_to("POST", BUNDLES).is_empty());
}

#[test]
fn bundle_upload_fails_when_the_create_response_has_no_id() {
    let api = FakeConnect::start();
    let sb = Sandbox::logged_in(&api);
    let (dir, sha) = make_bundle(sb.work.path(), "b", BLOB, BLOB);
    api.on(
        "POST",
        BLOBS_MISSING,
        Reply::json(200, json!({"missing": [sha]})),
    );
    api.on("POST", BUNDLES, data(json!({})));
    sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()])
        .assert_fails_with("no bundle id in response");
}

#[test]
fn hub_commands_need_an_org_from_the_flag_or_the_profile() {
    let api = FakeConnect::start();
    let sb = Sandbox::new();
    write_credentials(sb.xdg.path(), &api.base_url(), "tok-1", None);
    let (dir, _) = make_bundle(sb.work.path(), "b", BLOB, BLOB);
    sb.run(&["connect", "bundle", "upload", dir.to_str().unwrap()])
        .assert_fails_with("no organization: pass --org or use an org-scoped profile");
    sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
    ])
    .assert_fails_with("no organization: pass --org or use an org-scoped profile");
    assert!(api.requests().is_empty());
}

#[test]
fn hub_commands_fail_when_not_logged_in() {
    let sb = Sandbox::new();
    sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
        "--org",
        ORG,
    ])
    .assert_fails_with("Not logged in. Run 'avocado connect auth login'");
}

const CMDS: &str = "/api/orgs/org-1/vms/vm1/commands";

#[test]
fn provision_job_records_the_origin_and_exits_without_waiting() {
    let api = FakeConnect::start();
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
        "--profile",
        "ci",
        "--repository",
        "o/r",
        "--pr",
        "https://github.com/o/r/pull/42",
        "--commit",
        "abc123",
        "--run-url",
        "https://ci/run/9",
    ]);
    out.assert_ok();
    assert!(
        out.stdout.contains("Provision job c1 queued"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("job c1:"), "{}", out.stdout);
    assert_eq!(
        api.only_request("POST", CMDS).json(),
        json!({
            "command": "provision",
            "params": {
                "address": "thor", "bundle_id": "b1",
                "runtime_id": null, "profile": "ci",
            },
            "source": {
                "repository": "o/r",
                "pr_url": "https://github.com/o/r/pull/42",
                "commit_sha": "abc123",
                "ci_run_url": "https://ci/run/9",
                "pr_number": 42,
            },
        })
    );
}

#[test]
fn provision_job_by_runtime_with_no_origin_sends_an_empty_source() {
    let api = FakeConnect::start();
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--runtime",
        "rt9",
    ])
    .assert_ok();
    let body = api.only_request("POST", CMDS).json();
    assert_eq!(body["params"]["runtime_id"], "rt9");
    assert_eq!(body["params"]["bundle_id"], Value::Null);
    assert_eq!(body["source"], json!({}));
    assert!(body["params"].get("interactive").is_none());
}

#[test]
fn provision_job_with_a_pr_url_that_has_no_number_omits_pr_number() {
    let api = FakeConnect::start();
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
        "--pr",
        "https://github.com/o/r",
    ])
    .assert_ok();
    let source = &api.only_request("POST", CMDS).json()["source"];
    assert_eq!(source, &json!({"pr_url": "https://github.com/o/r"}));
}

#[test]
fn provision_job_without_a_command_id_in_the_response_fails() {
    let api = FakeConnect::start();
    api.on("POST", CMDS, data(json!({})));
    let sb = Sandbox::logged_in(&api);
    sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
    ])
    .assert_fails_with("no command id");
}

#[test]
fn provision_job_requires_a_bundle_or_a_runtime() {
    let sb = Sandbox::new();
    let out = sb.run(&["connect", "provision", "--vm", "vm1", "--rubicon", "thor"]);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.stderr.contains("--bundle"), "{}", out.stderr);
}

fn script_job(api: &FakeConnect, result: Value) {
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    // First read returns a log chunk; the repeat of the empty answer ends it.
    api.on(
        "GET",
        &format!("{CMDS}/c1/logs"),
        Reply::json(
            200,
            json!({"data": [{"lines": ["flashing...", "booted"]}], "next_after_seq": 4}),
        ),
    );
    api.on(
        "GET",
        &format!("{CMDS}/c1/logs"),
        Reply::json(200, json!({"data": []})),
    );
    api.on(
        "GET",
        &format!("{CMDS}/c1"),
        data(json!({"state": "completed", "result": result})),
    );
}

#[test]
fn provision_job_wait_streams_the_log_and_passes_when_the_job_passes() {
    let api = FakeConnect::start();
    script_job(
        &api,
        json!({"status": "pass", "checks": [{"name": "boot", "status": "pass"}]}),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
        "--wait",
    ]);
    out.assert_ok();
    let s = &out.stdout;
    assert!(s.contains("Provision job c1 queued"), "{s}");
    assert!(s.contains("flashing...\nbooted\n"), "{s}");
    assert!(s.contains("job c1: completed, result pass\n"), "{s}");
    assert!(s.contains("check boot: pass\n"), "{s}");
    let first = &api.requests_to("GET", &format!("{CMDS}/c1/logs"))[0];
    assert_eq!(first.query, "after_seq=-1");
}

#[test]
fn provision_job_wait_fails_with_the_job_error_when_it_does_not_pass() {
    let api = FakeConnect::start();
    script_job(
        &api,
        json!({"status": "fail", "error": "boot timeout",
               "checks": [{"name": "boot", "status": "fail"}]}),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--runtime",
        "rt9",
        "--wait",
    ]);
    out.assert_fails_with("provision job did not pass: boot timeout");
    assert!(
        out.stdout.contains("job c1: completed, result fail\n"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("check boot: fail\n"), "{}", out.stdout);
}

#[test]
fn provision_job_wait_on_a_job_with_no_result_reports_the_state() {
    let api = FakeConnect::start();
    api.on("POST", CMDS, data(json!({"id": "c1"})));
    api.on(
        "GET",
        &format!("{CMDS}/c1/logs"),
        Reply::json(200, json!({"data": []})),
    );
    api.on(
        "GET",
        &format!("{CMDS}/c1"),
        data(json!({"state": "expired", "result": null})),
    );
    let sb = Sandbox::logged_in(&api);
    let out = sb.run(&[
        "connect",
        "provision",
        "--vm",
        "vm1",
        "--rubicon",
        "thor",
        "--bundle",
        "b1",
        "--wait",
    ]);
    out.assert_fails_with("provision job did not pass: expired");
    assert!(
        out.stdout.contains("job c1: expired, result none\n"),
        "{}",
        out.stdout
    );
}
