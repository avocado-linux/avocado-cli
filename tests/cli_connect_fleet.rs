//! `avocado connect {orgs,projects,devices,cohorts,server-key,keys,trust}`:
//! the spawned binary against the shared fake Connect API
//! (`tests/support/fake_connect.rs`). Asserts the exact table/JSON/prose the
//! user sees, the requests the fake recorded (method, path, query, body) and
//! the signatures handed to the server.
//!
//! Hermetic: HOME and XDG_* are a tempdir (so the saved login and the signing
//! key registry live there, never in the host config) and the only network is
//! the loopback fake.

#[path = "support/fake_connect.rs"]
mod fake_connect;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use base64::prelude::*;
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
use fake_connect::{write_credentials, FakeConnect, Reply};
use fake_engine::FakeEngine;
use serde_json::json;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Output, Stdio};

const ORG: &str = "org-1";
const TOKEN: &str = "tok-fleet";
const KEY_NAME: &str = "root-key";

struct Rig {
    engine: FakeEngine,
    api: FakeConnect,
}

impl Rig {
    /// A logged-in rig: credentials for the fake under the tempdir HOME.
    fn new() -> Self {
        let rig = Self::logged_out();
        write_credentials(
            &rig.engine.home().join(".config"),
            &rig.api.base_url(),
            TOKEN,
            Some(ORG),
        );
        rig
    }

    fn logged_out() -> Self {
        Rig {
            engine: FakeEngine::new(),
            api: FakeConnect::start(),
        }
    }

    fn cmd(&self, args: &[&str]) -> std::process::Command {
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), args);
        cmd.env_remove("AVOCADO_CONNECT_TOKEN")
            .env_remove("AVOCADO_CONNECT_URL")
            .env_remove("AVOCADO_SIGNING_KEYS_DIR")
            .current_dir(self.engine.home());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().expect("run avocado")
    }

    fn run_stdin(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn avocado");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn keys_dir(&self) -> PathBuf {
        self.engine.home().join(".config/avocado/signing-keys")
    }

    /// Register a local ed25519 key (seed = 32 x `fill`) under `name` and write
    /// its `.key` (base64 seed) and `.pub` (base64 public key) files.
    fn local_key(&self, name: &str, fill: u8) -> KeyPair {
        let kp = KeyPair::from_seed(Seed::from_slice(&[fill; 32]).unwrap());
        let keyid = format!("{fill:02x}").repeat(32);
        let dir = self.keys_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("{keyid}.key")),
            BASE64_STANDARD.encode([fill; 32]),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("{keyid}.pub")),
            BASE64_STANDARD.encode(kp.pk.as_ref()),
        )
        .unwrap();
        let reg_path = dir.join("keys.json");
        let mut reg: serde_json::Value = std::fs::read_to_string(&reg_path)
            .ok()
            .map(|s| serde_json::from_str(&s).unwrap())
            .unwrap_or_else(|| json!({"keys": {}}));
        reg["keys"][name] = json!({
            "keyid": keyid,
            "algorithm": "ed25519",
            "created_at": "2026-01-01T00:00:00Z",
            "uri": format!("file://{}", dir.join(&keyid).display()),
        });
        std::fs::write(&reg_path, reg.to_string()).unwrap();
        kp
    }

    fn key_file(&self, fill: u8, ext: &str) -> PathBuf {
        self.keys_dir()
            .join(format!("{}.{ext}", format!("{fill:02x}").repeat(32)))
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for n in chars.by_ref() {
                if n == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn stdout(o: &Output) -> String {
    strip_ansi(&String::from_utf8_lossy(&o.stdout))
}

fn stderr(o: &Output) -> String {
    strip_ansi(&String::from_utf8_lossy(&o.stderr))
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn lines(o: &Output) -> Vec<String> {
    stdout(o).lines().map(str::to_string).collect()
}

fn data(v: serde_json::Value) -> Reply {
    Reply::json(200, json!({ "data": v }))
}

// ---------------------------------------------------------------------------
// Not logged in: every command reports it before any request
// ---------------------------------------------------------------------------

#[test]
fn every_fleet_command_without_a_saved_login_fails_before_any_request() {
    let rig = Rig::logged_out();
    rig.local_key(KEY_NAME, 7);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["connect", "orgs", "list"],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec!["connect", "projects", "list", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec!["connect", "projects", "create", "--org", ORG, "--name", "p"],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect", "projects", "delete", "--org", ORG, "--id", "p1", "-y",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec!["connect", "devices", "list", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect",
                "devices",
                "create",
                "--org",
                ORG,
                "--name",
                "n",
                "--identifier",
                "i",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect", "devices", "delete", "--org", ORG, "--id", "d1", "-y",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect",
                "cohorts",
                "list",
                "--org",
                ORG,
                "--project",
                "p1",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect",
                "cohorts",
                "create",
                "--org",
                ORG,
                "--project",
                "p1",
                "--name",
                "c",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec![
                "connect",
                "cohorts",
                "delete",
                "--org",
                ORG,
                "--project",
                "p1",
                "--id",
                "c1",
                "-y",
            ],
            "Not logged in. Run 'avocado connect auth login'",
        ),
        (
            vec!["connect", "server-key", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec!["connect", "keys", "list", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec!["connect", "keys", "approve", "kid", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec!["connect", "keys", "retire", "kid", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec![
                "connect", "keys", "register", "--type", "root", "--key", KEY_NAME, "--org", ORG,
            ],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec!["connect", "trust", "status", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec![
                "connect",
                "trust",
                "promote-root",
                "--key",
                KEY_NAME,
                "--org",
                ORG,
            ],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
        (
            vec!["connect", "trust", "rotate-server-key", "--org", ORG],
            "Not logged in. Run 'avocado connect auth login' first.",
        ),
    ];
    for (args, msg) in cases {
        let out = rig.run(&args);
        assert_eq!(code(&out), 1, "{args:?}");
        assert!(stderr(&out).contains(msg), "{args:?}: {}", stderr(&out));
    }
    assert!(rig.api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// orgs
// ---------------------------------------------------------------------------

fn me(orgs: serde_json::Value) -> Reply {
    data(json!({
        "user": {"email": "a@b.c", "name": "Ann"},
        "organizations": orgs,
        "token": null,
    }))
}

#[test]
fn orgs_list_prints_a_table_sized_to_the_longest_name() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/me",
        me(json!([
            {"id": "o1", "name": "Acme", "role": "admin", "extensions": ["observability", "logging"]},
            {"id": "o2", "name": "Globex Corp", "role": "member", "extensions": []},
        ])),
    );
    let out = rig.run(&["connect", "orgs", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let id_pad = |id: &str| format!("{id}{}", " ".repeat(36 - id.len()));
    assert_eq!(
        lines(&out),
        vec![
            format!("NAME         {}  ROLE    EXTENSIONS", id_pad("ID")),
            format!(
                "Acme         {}  admin   observability, logging",
                id_pad("o1")
            ),
            format!("Globex Corp  {}  member  -", id_pad("o2")),
        ]
    );
    let r = rig.api.only_request("GET", "/api/me");
    assert_eq!(r.header("authorization"), Some("Bearer tok-fleet"));
}

#[test]
fn orgs_list_json_emits_one_object_with_id_name_role_and_extensions() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/me",
        me(json!([
            {"id": "o1", "name": "Acme", "role": "admin", "extensions": ["logging"]},
            {"id": "o2", "name": "Old", "role": "member"},
        ])),
    );
    let out = rig.run(&["connect", "orgs", "list", "--output", "json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let l = lines(&out);
    assert_eq!(l.len(), 1);
    let v: serde_json::Value = serde_json::from_str(&l[0]).unwrap();
    // An org from a Connect without the field has `extensions: null`.
    assert_eq!(
        v,
        json!({"organizations": [
            {"id": "o1", "name": "Acme", "role": "admin", "extensions": ["logging"]},
            {"id": "o2", "name": "Old", "role": "member", "extensions": null},
        ]})
    );
}

#[test]
fn orgs_list_without_organizations_says_none_found() {
    let rig = Rig::new();
    rig.api.on("GET", "/api/me", me(json!([])));
    let out = rig.run(&["connect", "orgs", "list"]);
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["[INFO] No organizations found."]);
}

#[test]
fn orgs_list_surfaces_an_auth_failure_with_exit_1() {
    let rig = Rig::new();
    rig.api.on("GET", "/api/me", Reply::raw(401, "nope"));
    let out = rig.run(&["connect", "orgs", "list"]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Auth check failed (HTTP 401 Unauthorized)"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// projects
// ---------------------------------------------------------------------------

#[test]
fn projects_list_prints_name_and_id_columns() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "alpha"}, {"id": "p2", "name": "be"}])),
    );
    let out = rig.run(&["connect", "projects", "list", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["NAME   ID", "alpha  p1", "be     p2"]);
}

#[test]
fn projects_list_json_emits_id_and_name_only() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "alpha"}])),
    );
    let out = rig.run(&[
        "connect", "projects", "list", "--org", ORG, "--output", "json",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&lines(&out)[0]).unwrap();
    assert_eq!(v, json!({"projects": [{"id": "p1", "name": "alpha"}]}));
}

#[test]
fn projects_list_empty_names_the_org() {
    let rig = Rig::new();
    rig.api
        .on("GET", "/api/orgs/org-1/projects", data(json!([])));
    let out = rig.run(&["connect", "projects", "list", "--org", ORG]);
    assert_eq!(code(&out), 0);
    assert_eq!(
        lines(&out),
        vec!["[INFO] No projects found in org 'org-1'."]
    );
}

#[test]
fn projects_list_http_failure_reports_status_and_body() {
    let rig = Rig::new();
    rig.api
        .on("GET", "/api/orgs/org-1/projects", Reply::raw(500, "boom"));
    let out = rig.run(&["connect", "projects", "list", "--org", ORG]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to list projects (HTTP 500 Internal Server Error): boom"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn projects_create_posts_name_and_description_and_prints_the_id() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/projects",
        data(json!({"id": "p9", "name": "gamma"})),
    );
    let out = rig.run(&[
        "connect",
        "projects",
        "create",
        "--org",
        ORG,
        "--name",
        "gamma",
        "--description",
        "the third",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec!["[SUCCESS] Created project 'gamma' (id: p9)"]
    );
    let r = rig.api.only_request("POST", "/api/orgs/org-1/projects");
    assert_eq!(
        r.json(),
        json!({"project": {"name": "gamma", "description": "the third"}})
    );
}

#[test]
fn projects_create_json_emits_org_id_and_name() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/projects",
        data(json!({"id": "p9", "name": "gamma"})),
    );
    let out = rig.run(&[
        "connect", "projects", "create", "--org", ORG, "--name", "gamma", "--output", "json",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&lines(&out)[0]).unwrap();
    assert_eq!(v, json!({"org": "org-1", "id": "p9", "name": "gamma"}));
    // No description flag: the field is omitted from the request.
    let r = rig.api.only_request("POST", "/api/orgs/org-1/projects");
    assert_eq!(r.json(), json!({"project": {"name": "gamma"}}));
}

#[test]
fn projects_delete_with_yes_sends_delete_without_prompting() {
    let rig = Rig::new();
    rig.api
        .on("DELETE", "/api/orgs/org-1/projects/p1", Reply::empty(204));
    let out = rig.run(&[
        "connect", "projects", "delete", "--org", ORG, "--id", "p1", "-y",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted project 'p1'."]);
    rig.api
        .only_request("DELETE", "/api/orgs/org-1/projects/p1");
}

#[test]
fn projects_delete_declined_at_the_prompt_sends_nothing() {
    let rig = Rig::new();
    let out = rig.run_stdin(
        &["connect", "projects", "delete", "--org", ORG, "--id", "p1"],
        "n\n",
    );
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["Cancelled."]);
    assert!(stderr(&out)
        .contains("Are you sure you want to delete project 'p1'? This cannot be undone. [y/N]: "));
    assert!(rig.api.requests().is_empty());
}

#[test]
fn projects_delete_accepts_an_uppercase_y_at_the_prompt() {
    let rig = Rig::new();
    rig.api
        .on("DELETE", "/api/orgs/org-1/projects/p1", Reply::empty(204));
    let out = rig.run_stdin(
        &["connect", "projects", "delete", "--org", ORG, "--id", "p1"],
        "Y\n",
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted project 'p1'."]);
}

#[test]
fn projects_delete_http_failure_exits_1_with_the_server_body() {
    let rig = Rig::new();
    rig.api.on(
        "DELETE",
        "/api/orgs/org-1/projects/p1",
        Reply::raw(404, "no such project"),
    );
    let out = rig.run(&[
        "connect", "projects", "delete", "--org", ORG, "--id", "p1", "-y",
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to delete project (HTTP 404 Not Found): no such project"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// devices
// ---------------------------------------------------------------------------

#[test]
fn devices_list_pads_columns_and_dashes_missing_fields() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/devices",
        data(json!([
            {"id": "d1", "identifier": "dev-alpha-001", "name": "Alpha", "status": "online"},
            {"id": "d2", "identifier": "b", "name": null},
        ])),
    );
    let out = rig.run(&["connect", "devices", "list", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "IDENTIFIER     NAME   STATUS",
            "dev-alpha-001  Alpha  online",
            "b              -      -",
        ]
    );
}

#[test]
fn devices_list_empty_names_the_org() {
    let rig = Rig::new();
    rig.api
        .on("GET", "/api/orgs/org-1/devices", data(json!([])));
    let out = rig.run(&["connect", "devices", "list", "--org", ORG]);
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["[INFO] No devices found in org 'org-1'."]);
}

#[test]
fn devices_create_posts_name_and_identifier_and_reports_the_ids() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/devices",
        data(json!({"id": "d7", "identifier": "ident-7", "name": "Seven"})),
    );
    let out = rig.run(&[
        "connect",
        "devices",
        "create",
        "--org",
        ORG,
        "--name",
        "Seven",
        "--identifier",
        "ident-7",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec!["[SUCCESS] Created device 'Seven' (identifier: ident-7, id: d7)"]
    );
    let r = rig.api.only_request("POST", "/api/orgs/org-1/devices");
    assert_eq!(
        r.json(),
        json!({"device": {"name": "Seven", "identifier": "ident-7"}})
    );
}

#[test]
fn devices_create_falls_back_to_the_requested_name_when_the_server_omits_it() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/devices",
        data(json!({"id": "d7", "identifier": "ident-7"})),
    );
    let out = rig.run(&[
        "connect",
        "devices",
        "create",
        "--org",
        ORG,
        "--name",
        "Asked",
        "--identifier",
        "ident-7",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec!["[SUCCESS] Created device 'Asked' (identifier: ident-7, id: d7)"]
    );
}

#[test]
fn devices_delete_with_yes_sends_delete_for_that_device() {
    let rig = Rig::new();
    rig.api
        .on("DELETE", "/api/orgs/org-1/devices/d1", Reply::empty(204));
    let out = rig.run(&[
        "connect", "devices", "delete", "--org", ORG, "--id", "d1", "-y",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted device 'd1'."]);
    rig.api.only_request("DELETE", "/api/orgs/org-1/devices/d1");
}

#[test]
fn devices_delete_without_confirmation_cancels_and_sends_nothing() {
    let rig = Rig::new();
    let out = rig.run_stdin(
        &["connect", "devices", "delete", "--org", ORG, "--id", "d1"],
        "\n",
    );
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["Cancelled."]);
    assert!(rig.api.requests().is_empty());
}

#[test]
fn devices_delete_confirmed_with_y_sends_the_delete() {
    let rig = Rig::new();
    rig.api
        .on("DELETE", "/api/orgs/org-1/devices/d1", Reply::empty(204));
    let out = rig.run_stdin(
        &["connect", "devices", "delete", "--org", ORG, "--id", "d1"],
        "y\n",
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted device 'd1'."]);
}

// ---------------------------------------------------------------------------
// cohorts
// ---------------------------------------------------------------------------

#[test]
fn cohorts_list_prints_name_and_id_columns() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!([{"id": "c1", "name": "stable"}, {"id": "c2", "name": "beta"}])),
    );
    let out = rig.run(&[
        "connect",
        "cohorts",
        "list",
        "--org",
        ORG,
        "--project",
        "p1",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["NAME    ID", "stable  c1", "beta    c2"]);
}

#[test]
fn cohorts_list_json_emits_id_and_name() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!([{"id": "c1", "name": "stable"}])),
    );
    let out = rig.run(&[
        "connect",
        "cohorts",
        "list",
        "--org",
        ORG,
        "--project",
        "p1",
        "--output",
        "json",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&lines(&out)[0]).unwrap();
    assert_eq!(v, json!({"cohorts": [{"id": "c1", "name": "stable"}]}));
}

#[test]
fn cohorts_list_empty_says_no_cohorts_found() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!([])),
    );
    let out = rig.run(&[
        "connect",
        "cohorts",
        "list",
        "--org",
        ORG,
        "--project",
        "p1",
    ]);
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["[INFO] No cohorts found."]);
}

#[test]
fn cohorts_create_posts_under_the_project_with_name_and_description() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/cohorts",
        data(json!({"id": "c5", "name": "canary"})),
    );
    let out = rig.run(&[
        "connect",
        "cohorts",
        "create",
        "--org",
        ORG,
        "--project",
        "p1",
        "--name",
        "canary",
        "--description",
        "first to update",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec!["[SUCCESS] Created cohort 'canary' (id: c5)"]
    );
    let r = rig
        .api
        .only_request("POST", "/api/orgs/org-1/projects/p1/cohorts");
    assert_eq!(
        r.json(),
        json!({"cohort": {"name": "canary", "description": "first to update"}})
    );
}

#[test]
fn cohorts_delete_with_yes_sends_delete_under_the_project() {
    let rig = Rig::new();
    rig.api.on(
        "DELETE",
        "/api/orgs/org-1/projects/p1/cohorts/c1",
        Reply::empty(204),
    );
    let out = rig.run(&[
        "connect",
        "cohorts",
        "delete",
        "--org",
        ORG,
        "--project",
        "p1",
        "--id",
        "c1",
        "-y",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted cohort 'c1'."]);
    rig.api
        .only_request("DELETE", "/api/orgs/org-1/projects/p1/cohorts/c1");
}

#[test]
fn cohorts_delete_declined_cancels_without_a_request() {
    let rig = Rig::new();
    let out = rig.run_stdin(
        &[
            "connect",
            "cohorts",
            "delete",
            "--org",
            ORG,
            "--project",
            "p1",
            "--id",
            "c1",
        ],
        "no\n",
    );
    assert_eq!(code(&out), 0);
    assert_eq!(lines(&out), vec!["Cancelled."]);
    assert!(stderr(&out).contains("delete cohort 'c1'?"));
    assert!(rig.api.requests().is_empty());
}

#[test]
fn cohorts_delete_confirmed_at_the_prompt_sends_the_delete() {
    let rig = Rig::new();
    rig.api.on(
        "DELETE",
        "/api/orgs/org-1/projects/p1/cohorts/c1",
        Reply::empty(204),
    );
    let out = rig.run_stdin(
        &[
            "connect",
            "cohorts",
            "delete",
            "--org",
            ORG,
            "--project",
            "p1",
            "--id",
            "c1",
        ],
        "y\n",
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[SUCCESS] Deleted cohort 'c1'."]);
}

// ---------------------------------------------------------------------------
// server-key
// ---------------------------------------------------------------------------

#[test]
fn server_key_prints_the_keyid_and_public_key() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/signing/server-key",
        data(json!({"keyid": "kid-abc", "public_key_hex": "deadbeef"})),
    );
    let out = rig.run(&["connect", "server-key", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "[INFO] Server signing key for org: org-1",
            "[INFO]   Key ID:     kid-abc",
            "[INFO]   Public key: deadbeef",
        ]
    );
}

#[test]
fn server_key_http_failure_exits_1() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/signing/server-key",
        Reply::raw(403, "forbidden"),
    );
    let out = rig.run(&["connect", "server-key", "--org", ORG]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to fetch server key (HTTP 403 Forbidden): forbidden"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// keys list / approve / retire / register
// ---------------------------------------------------------------------------

#[test]
fn keys_list_prints_the_table_with_truncated_user_and_a_total() {
    let rig = Rig::new();
    let kid1 = "a".repeat(64);
    let kid2 = "b".repeat(64);
    rig.api.on(
        "GET",
        "/api/orgs/org-1/signing/keys",
        data(json!([
            {"keyid": kid1, "status": "active", "key_type": "root",
             "user_id": "12345678-aaaa-bbbb", "activated_at": "2026-02-02T00:00:00Z"},
            {"keyid": kid2, "status": "staged", "key_type": "content"},
        ])),
    );
    let out = rig.run(&["connect", "keys", "list", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let l = lines(&out);
    assert_eq!(l.len(), 6, "{l:?}");
    assert_eq!(
        l[0].split_whitespace().collect::<Vec<_>>(),
        vec!["TYPE", "STATUS", "USER", "KEYID", "ACTIVATED"]
    );
    assert_eq!(l[1], "-".repeat(122));
    assert_eq!(
        l[2].split_whitespace().collect::<Vec<_>>(),
        vec![
            "root",
            "active",
            "12345678",
            kid1.as_str(),
            "2026-02-02T00:00:00Z"
        ]
    );
    assert_eq!(
        l[3].split_whitespace().collect::<Vec<_>>(),
        vec!["content", "staged", "-", kid2.as_str(), "-"]
    );
    assert_eq!(l[4], "");
    assert_eq!(l[5], "2 key(s) total");
    // No --type: no query string.
    let r = rig.api.only_request("GET", "/api/orgs/org-1/signing/keys");
    assert_eq!(r.query, "");
}

#[test]
fn keys_list_type_filter_goes_in_the_query_string() {
    let rig = Rig::new();
    rig.api
        .on("GET", "/api/orgs/org-1/signing/keys", data(json!([])));
    let out = rig.run(&["connect", "keys", "list", "--org", ORG, "--type", "root"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(lines(&out), vec!["[INFO] No delegate keys found."]);
    let r = rig.api.only_request("GET", "/api/orgs/org-1/signing/keys");
    assert_eq!(r.query, "key_type=root");
}

#[test]
fn keys_list_keeps_a_short_user_id_whole() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/signing/keys",
        data(json!([
            {"keyid": "k1", "status": "active", "key_type": "root", "user_id": "abc"},
        ])),
    );
    let out = rig.run(&["connect", "keys", "list", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let row = lines(&out)[2].clone();
    assert_eq!(
        row.split_whitespace().collect::<Vec<_>>(),
        vec!["root", "active", "abc", "k1", "-"]
    );
}

#[test]
fn keys_approve_posts_the_keyid_and_reports_the_new_state() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/signing/keys/approve",
        data(json!({"keyid": "kid-9", "status": "active", "key_type": "content"})),
    );
    let out = rig.run(&["connect", "keys", "approve", "kid-9", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "[INFO] Approving key kid-9 in org org-1...",
            "[SUCCESS] Key approved (keyid: kid-9, type: content, status: active). Previous active key retired.",
        ]
    );
    let r = rig
        .api
        .only_request("POST", "/api/orgs/org-1/signing/keys/approve");
    assert_eq!(r.json(), json!({"keyid": "kid-9"}));
}

#[test]
fn keys_approve_http_failure_exits_1() {
    let rig = Rig::new();
    rig.api.on(
        "POST",
        "/api/orgs/org-1/signing/keys/approve",
        Reply::raw(403, "admin only"),
    );
    let out = rig.run(&["connect", "keys", "approve", "kid-9", "--org", ORG]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to approve delegate key (HTTP 403 Forbidden): admin only"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn keys_retire_deletes_the_staged_key_by_keyid_query() {
    let rig = Rig::new();
    rig.api.on(
        "DELETE",
        "/api/orgs/org-1/signing/keys/staged",
        Reply::empty(204),
    );
    let out = rig.run(&["connect", "keys", "retire", "kid-3", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "[INFO] Discarding key kid-3 in org org-1...",
            "[SUCCESS] Staged key discarded.",
        ]
    );
    let r = rig
        .api
        .only_request("DELETE", "/api/orgs/org-1/signing/keys/staged");
    assert_eq!(r.query, "keyid=kid-3");
}

#[test]
fn keys_register_sends_the_hex_public_key_and_type() {
    let rig = Rig::new();
    let kp = rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "POST",
        "/api/orgs/org-1/signing/keys",
        data(json!({"keyid": "srv-kid", "status": "staged", "key_type": "root"})),
    );
    let out = rig.run(&[
        "connect", "keys", "register", "--type", "root", "--key", KEY_NAME, "--org", ORG,
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "[INFO] Registering root key 'root-key' with org org-1...",
            "[SUCCESS] Key staged (keyid: srv-kid, type: root). An org admin must approve before it can be used.",
        ]
    );
    let hex: String = kp.pk.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let r = rig.api.only_request("POST", "/api/orgs/org-1/signing/keys");
    assert_eq!(r.json(), json!({"public_key_hex": hex, "key_type": "root"}));
}

#[test]
fn keys_register_unknown_local_key_fails_before_any_request() {
    let rig = Rig::new();
    let out = rig.run(&[
        "connect", "keys", "register", "--type", "root", "--key", "ghost", "--org", ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains(
            "Signing key 'ghost' not found. Run 'avocado signing-keys list' to see available keys."
        ),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

#[test]
fn keys_register_missing_public_key_file_names_the_path() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    std::fs::remove_file(rig.key_file(7, "pub")).unwrap();
    let out = rig.run(&[
        "connect", "keys", "register", "--type", "root", "--key", KEY_NAME, "--org", ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to read public key file: "),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains(&format!("{}", rig.key_file(7, "pub").display())));
    assert!(rig.api.requests().is_empty());
}

#[test]
fn keys_register_corrupt_public_key_reports_the_base64_failure() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    std::fs::write(rig.key_file(7, "pub"), "not base64 !!!").unwrap();
    let out = rig.run(&[
        "connect", "keys", "register", "--type", "root", "--key", KEY_NAME, "--org", ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to decode public key from base64"),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

// ---------------------------------------------------------------------------
// trust status
// ---------------------------------------------------------------------------

fn trust_status(level: i64, pending: bool, dist: serde_json::Value) -> Reply {
    Reply::json(
        200,
        json!({
            "current_root_version": 4,
            "setup_complete": true,
            "root_rotated": false,
            "security_level": level,
            "has_pending_promotion": pending,
            "root_version_distribution": dist,
            "total_tracked_devices": 12,
            "stale_device_count": 3,
        }),
    )
}

#[test]
fn trust_status_prints_every_field_and_the_version_distribution() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(
            2,
            true,
            json!([{"root_version": 3, "count": 2}, {"root_version": 4, "count": 10}]),
        ),
    );
    let out = rig.run(&["connect", "trust", "status", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        lines(&out),
        vec![
            "[INFO] Fleet trust status for org: org-1",
            "[INFO]   Current root version: 4",
            "[INFO]   Setup complete:       true",
            "[INFO]   Root rotated:         false",
            "[INFO]   Security level:       2 (user-controlled root)",
            "[INFO]   Pending promotion:    yes (awaiting co-signature)",
            "[INFO]   Tracked devices:      12",
            "[INFO]   Stale devices:        3",
            "[INFO]   Root version distribution:",
            "[INFO]     v3: 2 devices",
            "[INFO]     v4: 10 devices",
        ]
    );
}

#[test]
fn trust_status_labels_each_security_level_and_omits_empty_sections() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(0, false, json!([])),
    );
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(1, false, json!([])),
    );
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(9, false, json!([])),
    );
    let level_line = |o: &Output| {
        lines(o)
            .into_iter()
            .find(|l| l.contains("Security level"))
            .unwrap()
    };
    let o0 = rig.run(&["connect", "trust", "status", "--org", ORG]);
    assert_eq!(
        level_line(&o0),
        "[INFO]   Security level:       0 (server-managed)"
    );
    assert!(!stdout(&o0).contains("Pending promotion"));
    assert!(!stdout(&o0).contains("Root version distribution"));
    let o1 = rig.run(&["connect", "trust", "status", "--org", ORG]);
    assert_eq!(
        level_line(&o1),
        "[INFO]   Security level:       1 (content-delegated)"
    );
    let o9 = rig.run(&["connect", "trust", "status", "--org", ORG]);
    assert_eq!(
        level_line(&o9),
        "[INFO]   Security level:       9 (unknown)"
    );
}

// ---------------------------------------------------------------------------
// trust promote-root
// ---------------------------------------------------------------------------

const PENDING_ROOT: &str = r#"{"signed":{"b":1,"a":[2,{"z":true,"y":"s"}]},"signatures":[]}"#;
/// JCS form of the `signed` map above (keys sorted at every level).
const PENDING_CANON: &str = r#"{"a":[2,{"y":"s","z":true}],"b":1}"#;

fn assert_signature_over(body: &serde_json::Value, kp: &KeyPair, canon: &str) {
    let sig = &body["signature"];
    let pk_hex: String = kp.pk.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let canonical_key =
        format!(r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#);
    use sha2::{Digest, Sha256};
    let want_keyid: String = Sha256::digest(canonical_key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(sig["keyid"], json!(want_keyid));
    let sig_hex = sig["sig"].as_str().unwrap();
    let sig_bytes: Vec<u8> = (0..sig_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
        .collect();
    let signature = Signature::from_slice(&sig_bytes).unwrap();
    let pk = PublicKey::from_slice(kp.pk.as_ref()).unwrap();
    pk.verify(canon.as_bytes(), &signature)
        .expect("signature verifies over the JCS-canonical signed map");
}

#[test]
fn promote_root_signs_the_canonical_signed_map_and_commits_it() {
    let rig = Rig::new();
    let kp = rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/propose",
        data(json!({"pending_root_json": PENDING_ROOT, "version": 5})),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/commit",
        data(json!({"version": 5, "security_level": 2})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let l = lines(&out);
    assert_eq!(
        &l[..4],
        &[
            "[INFO] Proposing root trust transfer for org: org-1",
            "[INFO] Server prepared transition (configuration version 5).",
            "[INFO] Signing with key: root-key...",
            "[INFO] Submitting signed configuration...",
        ]
    );
    let tail = l[4..].join("\n");
    assert!(
        tail.contains("[SUCCESS] \nRoot trust promoted successfully.")
            && tail.contains("Security level: 2 (user-controlled root)")
            && tail.contains("Configuration version: 5")
            && tail.contains("rebuild device images"),
        "{tail}"
    );
    let commit = rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/promote-root/commit");
    assert_eq!(commit.len(), 1);
    assert_signature_over(&commit[0].json(), &kp, PENDING_CANON);
}

#[test]
fn promote_root_unknown_key_fails_before_proposing() {
    let rig = Rig::new();
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        "ghost",
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Signing key 'ghost' not found in registry"),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

#[test]
fn promote_root_missing_private_key_file_fails_before_proposing() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    std::fs::remove_file(rig.key_file(7, "key")).unwrap();
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to read private key"),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

#[test]
fn promote_root_corrupt_private_key_reports_decode_failure() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    std::fs::write(rig.key_file(7, "key"), "%%%not-base64").unwrap();
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to decode private key"),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

#[test]
fn promote_root_wrong_length_seed_reports_invalid_seed() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    std::fs::write(rig.key_file(7, "key"), BASE64_STANDARD.encode([1u8; 5])).unwrap();
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Invalid ed25519 seed length"),
        "{}",
        stderr(&out)
    );
    assert!(rig.api.requests().is_empty());
}

#[test]
fn promote_root_unparsable_pending_root_aborts_before_committing() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/propose",
        data(json!({"pending_root_json": "{not json", "version": 5})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to parse pending root JSON"),
        "{}",
        stderr(&out)
    );
    assert!(rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/promote-root/commit")
        .is_empty());
}

#[test]
fn promote_root_pending_root_without_signed_aborts_before_committing() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/propose",
        data(json!({"pending_root_json": r#"{"other":1}"#, "version": 5})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Pending root JSON missing 'signed' field"),
        "{}",
        stderr(&out)
    );
    assert!(rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/promote-root/commit")
        .is_empty());
}

#[test]
fn promote_root_server_rejecting_the_proposal_exits_1() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/propose",
        Reply::raw(409, "already promoted"),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "promote-root",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out)
            .contains("Failed to propose root promotion (HTTP 409 Conflict): already promoted"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// trust rotate-server-key
// ---------------------------------------------------------------------------

#[test]
fn rotate_server_key_below_level_two_rotates_server_side_without_signing() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(1, false, json!([])),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key",
        data(json!({"version": 8})),
    );
    let out = rig.run(&["connect", "trust", "rotate-server-key", "--org", ORG]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("[INFO] Rotating server signing key for org: org-1 (security level 1)..."),
        "{text}"
    );
    assert!(
        text.contains("Server signing key rotated successfully.")
            && text.contains("Configuration version: 8")
            && text.contains("'avocado connect init'"),
        "{text}"
    );
    let paths: Vec<String> = rig
        .api
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert_eq!(
        paths,
        vec![
            "GET /api/orgs/org-1/trust/status",
            "POST /api/orgs/org-1/trust/rotate-server-key",
        ]
    );
}

#[test]
fn rotate_server_key_at_level_two_requires_a_key_flag() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(2, false, json!([])),
    );
    let out = rig.run(&["connect", "trust", "rotate-server-key", "--org", ORG]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out)
            .contains("At security level 2, --key is required to co-sign the key rotation."),
        "{}",
        stderr(&out)
    );
    // Only the status read happened; nothing was rotated.
    rig.api.only_request("GET", "/api/orgs/org-1/trust/status");
}

#[test]
fn rotate_server_key_at_level_two_unknown_key_fails_before_proposing() {
    let rig = Rig::new();
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(2, false, json!([])),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "rotate-server-key",
        "--key",
        "ghost",
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Signing key 'ghost' not found in registry"),
        "{}",
        stderr(&out)
    );
    rig.api.only_request("GET", "/api/orgs/org-1/trust/status");
}

#[test]
fn rotate_server_key_at_level_two_signs_the_canonical_signed_map_and_commits() {
    let rig = Rig::new();
    let kp = rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(2, false, json!([])),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/propose",
        data(json!({"pending_root_json": PENDING_ROOT, "version": 6})),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/commit",
        data(json!({"version": 6, "security_level": 2})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "rotate-server-key",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let l = lines(&out);
    assert_eq!(
        &l[..4],
        &[
            "[INFO] Proposing server key rotation for org: org-1 (security level 2)...",
            "[INFO] Server prepared rotation (configuration version 6).",
            "[INFO] Signing with key: root-key...",
            "[INFO] Submitting signed configuration...",
        ]
    );
    let tail = l[4..].join("\n");
    assert!(
        tail.contains("Server signing key rotated successfully.")
            && tail.contains("Configuration version: 6")
            && tail.contains("Existing devices will transition on next update check."),
        "{tail}"
    );
    let commit = rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/rotate-server-key/commit");
    assert_eq!(commit.len(), 1);
    assert_signature_over(&commit[0].json(), &kp, PENDING_CANON);
    // The level-1 shortcut endpoint was not used.
    assert!(rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/rotate-server-key")
        .is_empty());
}

#[test]
fn rotate_server_key_at_level_two_bad_pending_root_aborts_before_committing() {
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(2, false, json!([])),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/propose",
        data(json!({"pending_root_json": "{nope", "version": 6})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "rotate-server-key",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Failed to parse pending root JSON"),
        "{}",
        stderr(&out)
    );
    assert!(rig
        .api
        .requests_to("POST", "/api/orgs/org-1/trust/rotate-server-key/commit")
        .is_empty());

    // Same flow, valid JSON but no `signed` map.
    let rig = Rig::new();
    rig.local_key(KEY_NAME, 7);
    rig.api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        trust_status(2, false, json!([])),
    );
    rig.api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/propose",
        data(json!({"pending_root_json": "{}", "version": 6})),
    );
    let out = rig.run(&[
        "connect",
        "trust",
        "rotate-server-key",
        "--key",
        KEY_NAME,
        "--org",
        ORG,
    ]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("Pending root JSON missing 'signed' field"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn rotate_server_key_at_level_two_corrupt_key_files_fail_before_proposing() {
    for (content, want) in [
        (None, "Failed to read private key"),
        (Some("%%%".to_string()), "Failed to decode private key"),
        (
            Some(BASE64_STANDARD.encode([1u8; 5])),
            "Invalid ed25519 seed length",
        ),
    ] {
        let rig = Rig::new();
        rig.local_key(KEY_NAME, 7);
        match content {
            None => std::fs::remove_file(rig.key_file(7, "key")).unwrap(),
            Some(c) => std::fs::write(rig.key_file(7, "key"), c).unwrap(),
        }
        rig.api.on(
            "GET",
            "/api/orgs/org-1/trust/status",
            trust_status(2, false, json!([])),
        );
        let out = rig.run(&[
            "connect",
            "trust",
            "rotate-server-key",
            "--key",
            KEY_NAME,
            "--org",
            ORG,
        ]);
        assert_eq!(code(&out), 1, "{want}");
        assert!(stderr(&out).contains(want), "{want}: {}", stderr(&out));
        rig.api.only_request("GET", "/api/orgs/org-1/trust/status");
    }
}
