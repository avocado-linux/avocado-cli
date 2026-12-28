//! `avocado connect` project commands: `init`, `clean`, `ext`, `deploy`
//! and `runtimes list`, driven as the real binary against a fake Connect API
//! (`tests/support/fake_connect.rs`). Every test runs in its own tempdir with
//! `HOME` and `XDG_CONFIG_HOME` confined, so the saved login is the one the
//! test writes. `deploy_after_upload` and `validate_deploy_flags` are library
//! entry points (called by `connect upload`), so they are driven in-process.

#[path = "support/fake_connect.rs"]
mod fake_connect;

use avocado_cli::commands::connect::client::{ConnectClient, Profile, ProfileUser};
use avocado_cli::commands::connect::deploy::{
    deploy_after_upload, validate_deploy_flags, DeployAfterUploadParams,
};
use fake_connect::{write_credentials, FakeConnect, Recorded, Reply};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BASE_YAML: &str = "\
distro:
  release: r1
  channel: stable
extensions:
  app:
    types:
      - sysext
runtimes:
  dev:
    extensions:
      - app
";

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    /// Every stdout line parsed as JSON (NDJSON); panics on a non-JSON line.
    fn events(&self) -> Vec<Value> {
        self.stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON {l:?}: {e}")))
            .collect()
    }

    /// The last stdout line parsed as JSON.
    fn last_json(&self) -> Value {
        let l = self.stdout.lines().last().expect("empty stdout");
        serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON {l:?}: {e}"))
    }

    fn event(&self, name: &str) -> Value {
        self.events()
            .into_iter()
            .find(|e| e["event"] == name)
            .unwrap_or_else(|| panic!("no {name} event in {:?}", self.stdout))
    }
}

struct Env {
    _tmp: TempDir,
    home: PathBuf,
    xdg: PathBuf,
    proj: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = tmp.path().join("xdg");
        let proj = tmp.path().join("proj");
        for d in [&home, &xdg, &proj] {
            std::fs::create_dir_all(d).unwrap();
        }
        Env {
            _tmp: tmp,
            home,
            xdg,
            proj,
        }
    }

    /// An env with the saved login (profile `default`, optionally scoped to `org`).
    fn logged_in(api: &FakeConnect, org: Option<&str>) -> Self {
        let env = Env::new();
        write_credentials(&env.xdg, &api.base_url(), "tok-user", org);
        env
    }

    fn yaml(&self) -> PathBuf {
        self.proj.join("avocado.yaml")
    }

    fn write_yaml(&self, text: &str) {
        std::fs::write(self.yaml(), text).unwrap();
    }

    fn read_yaml(&self) -> String {
        std::fs::read_to_string(self.yaml()).unwrap()
    }

    fn run(&self, args: &[&str], stdin: &str) -> Out {
        self.run_env(args, stdin, &[])
    }

    fn run_env(&self, args: &[&str], stdin: &str, extra: &[(&str, &str)]) -> Out {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
        cmd.args(args)
            .current_dir(&self.proj)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("HOSTNAME", "testhost")
            .env_remove("AVOCADO_CONNECT_TOKEN")
            .env_remove("AVOCADO_CONNECT_URL")
            .env_remove("AVOCADO_DISTRO_RELEASE")
            .env_remove("AVOCADO_DISTRO_CHANNEL")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    fn credentials(&self) -> Value {
        let p = self.xdg.join("avocado-connect/credentials.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    fn config_toml(&self) -> PathBuf {
        self.proj.join("overlay/etc/avocado-conn/config.toml")
    }
}

fn data(v: Value) -> Reply {
    Reply::json(200, json!({ "data": v }))
}

fn bearer(r: &Recorded, token: &str) {
    assert_eq!(
        r.header("authorization"),
        Some(format!("Bearer {token}").as_str()),
        "{} {}",
        r.method,
        r.path
    );
}

fn paths(api: &FakeConnect) -> Vec<String> {
    api.requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect()
}

// ---------------------------------------------------------------------------
// connect init
// ---------------------------------------------------------------------------

fn me(orgs: Value) -> Reply {
    data(json!({
        "user": {"email": "dev@example.com", "name": "Dev"},
        "organizations": orgs,
    }))
}

fn acme() -> Value {
    json!([{"id": "o1", "name": "Acme Co", "role": "admin"}])
}

/// Script every endpoint `connect init` needs for org `o1`, project `p1` and
/// one cohort `c1`.
fn script_init(api: &FakeConnect) {
    script_init_except(api, &[]);
}

const SKIP_PROJECTS: &str = "GET /api/orgs/o1/projects";
const SKIP_INIT_COHORTS: &str = "GET /api/orgs/o1/projects/p1/cohorts";
const SKIP_CLAIM: &str = "POST /api/orgs/o1/claim_tokens";

/// Like [`script_init`] but leaves the named `"METHOD path"` routes unscripted:
/// a route's replies are a sequence, so a test that overrides one has to skip
/// the default.
fn script_init_except(api: &FakeConnect, skip: &[&str]) {
    let routes: Vec<(&str, &str, Reply)> = vec![
        ("GET", "/api/me", me(acme())),
        (
            "GET",
            "/api/orgs/o1/projects",
            data(json!([{"id": "p1", "name": "Proj One"}])),
        ),
        (
            "GET",
            "/api/orgs/o1/projects/p1/cohorts",
            data(json!([{"id": "c1", "name": "Cohort One"}])),
        ),
        (
            "GET",
            "/api/orgs/o1/signing/server-key",
            data(json!({"public_key_hex": "ab".repeat(32), "keyid": "cd".repeat(32)})),
        ),
        (
            "POST",
            "/api/orgs/o1/claim_tokens",
            data(json!({"id": "ct1", "token": "RAW-CLAIM-TOKEN"})),
        ),
    ];
    for (m, path, reply) in routes {
        if !skip.contains(&format!("{m} {path}").as_str()) {
            api.on(m, path, reply);
        }
    }
}

#[test]
fn init_json_without_org_fails_before_any_request() {
    let api = FakeConnect::start();
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);
    let out = env.run(
        &["connect", "init", "--output", "json", "--project", "p1"],
        "",
    );
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("--org is required when using --output json"),
        "{}",
        out.all()
    );
    assert!(api.requests().is_empty());
}

#[test]
fn init_json_without_project_fails_before_any_request() {
    let api = FakeConnect::start();
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init", "--output", "json", "--org", "o1"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("--project is required when using --output json"),
        "{}",
        out.all()
    );
    assert!(api.requests().is_empty());
}

#[test]
fn init_without_saved_login_says_to_log_in() {
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Not logged in. Run 'avocado connect auth login'"),
        "{}",
        out.all()
    );
}

#[test]
fn init_json_creates_org_profile_writes_config_and_claim_token() {
    let api = FakeConnect::start();
    script_init(&api);
    api.on(
        "POST",
        "/api/orgs/o1/api-tokens",
        data(json!({"token": {"token": "tok-org", "organization_id": "o1"}})),
    );
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);

    let out = env.run(
        &[
            "connect",
            "init",
            "--output",
            "json",
            "--org",
            "o1",
            "--project",
            "p1",
        ],
        "",
    );
    assert_eq!(out.code, 0, "{}", out.all());

    // The org token is requested with the user token; every later call uses it.
    let reqs = api.requests();
    assert_eq!(
        paths(&api),
        [
            "GET /api/me",
            "POST /api/orgs/o1/api-tokens",
            "GET /api/orgs/o1/projects",
            "GET /api/orgs/o1/projects/p1/cohorts",
            "GET /api/orgs/o1/signing/server-key",
            "POST /api/orgs/o1/claim_tokens",
        ]
    );
    bearer(&reqs[0], "tok-user");
    bearer(&reqs[1], "tok-user");
    assert_eq!(
        reqs[1].json(),
        json!({"api_token": {"name": "avocado-cli-testhost-acme-co"}})
    );
    for r in &reqs[2..] {
        bearer(r, "tok-org");
    }
    let claim = reqs[5].json();
    assert_eq!(claim["claim_token"]["cohort_id"], "c1");
    assert_eq!(claim["claim_token"]["expires_at"], "2099-12-31T23:59:59Z");
    let name = claim["claim_token"]["name"].as_str().unwrap();
    assert!(name.starts_with("connect-init-"), "{name}");

    // The new profile is saved under the org's slug with the org id.
    let creds = env.credentials();
    let p = &creds["profiles"]["acme-co"];
    assert_eq!(p["token"], "tok-org");
    assert_eq!(p["organization_id"], "o1");
    assert_eq!(p["api_url"], api.base_url());

    // avocado.yaml carries the connect block and the extensions.
    let yaml = env.read_yaml();
    assert!(yaml.contains("org: o1"), "{yaml}");
    assert!(yaml.contains("project: p1"), "{yaml}");
    assert!(yaml.contains(&"ab".repeat(32)), "{yaml}");
    for ext in [
        "avocado-ext-connect-config",
        "avocado-ext-connect",
        "avocado-ext-tunnels",
    ] {
        assert!(yaml.contains(ext), "{ext} missing from {yaml}");
    }
    assert!(yaml.contains("overlay: overlay"), "{yaml}");

    // The device config holds the raw claim token.
    let toml = std::fs::read_to_string(env.config_toml()).unwrap();
    assert!(toml.contains("claim_token = \"RAW-CLAIM-TOKEN\""), "{toml}");
    assert!(toml.contains("device_id_source = \"nic-mac\""), "{toml}");
    assert!(toml.contains("keepalive_secs = 30"), "{toml}");

    // JSON mode ends with exactly one completion event and no prose.
    let ev = out.events();
    assert_eq!(ev.len(), 1, "{}", out.stdout);
    assert_eq!(ev[0]["event"], "complete");
    assert_eq!(ev[0]["org"], "o1");
    assert_eq!(ev[0]["org_name"], "Acme Co");
    assert_eq!(ev[0]["project"], "p1");
    assert_eq!(ev[0]["project_name"], "Proj One");
    assert_eq!(ev[0]["cohort"], "c1");
    assert_eq!(ev[0]["claim_token"], name);
}

#[test]
fn init_human_reuses_org_scoped_profile_and_auto_selects_everything() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);

    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    let all = out.all();
    for line in [
        "Authenticated as Dev (dev@example.com)",
        "Auto-selected organization: Acme Co (o1)",
        "Using existing org-scoped profile for 'Acme Co'.",
        "Auto-selected project: Proj One (p1)",
        "Auto-selected cohort: Cohort One (c1)",
        "Added connect extensions to runtime 'dev'.",
        "  Org:          Acme Co (o1)",
        "  Project:      Proj One (p1)",
        "  Cohort:       Cohort One (c1)",
        "(keyid: cdcdcdcdcdcd...)",
        "(no expiration)",
        "Updated avocado.yaml with connect settings.",
    ] {
        assert!(all.contains(line), "missing {line:?} in {all}");
    }
    assert!(all.contains(&format!("Server key:   {}...", "ab".repeat(8))));
    // No token was minted: the saved profile already belonged to the org.
    assert!(!paths(&api).iter().any(|p| p.contains("api-tokens")));
    assert!(env.config_toml().exists());
}

#[test]
fn init_second_run_reports_extensions_already_present() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let first = env.run(
        &[
            "connect",
            "init",
            "--output",
            "json",
            "--org",
            "o1",
            "--project",
            "p1",
        ],
        "",
    );
    assert_eq!(first.code, 0, "{}", first.all());

    let second = env.run(&["connect", "init"], "n\n");
    assert_eq!(second.code, 0, "{}", second.all());
    assert!(second
        .all()
        .contains("Connect extensions already present in config."));
}

#[test]
fn init_with_no_cohorts_creates_an_org_scoped_claim_token() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_INIT_COHORTS]);
    api.on("GET", "/api/orgs/o1/projects/p1/cohorts", data(json!([])));
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);

    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out
        .all()
        .contains("No cohorts found — claim token will be org-scoped."));
    assert!(!out.stdout.contains("Cohort:"), "{}", out.stdout);
    let body = api.requests_to("POST", "/api/orgs/o1/claim_tokens")[0].json();
    assert_eq!(body["claim_token"]["cohort_id"], Value::Null);
}

#[test]
fn init_declined_overwrite_keeps_config_toml_and_creates_no_claim_token() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    std::fs::create_dir_all(env.config_toml().parent().unwrap()).unwrap();
    std::fs::write(env.config_toml(), "claim_token = \"OLD\"\n").unwrap();

    let out = env.run(&["connect", "init"], "n\n");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out
        .all()
        .contains("Device already has connect configuration at:"));
    assert!(out
        .stdout
        .contains("Skipping config.toml and claim token creation."));
    // The summary is printed without a claim token line.
    assert!(
        out.stdout.contains("Connect initialized:"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("Claim token:"), "{}", out.stdout);
    assert_eq!(
        std::fs::read_to_string(env.config_toml()).unwrap(),
        "claim_token = \"OLD\"\n"
    );
    assert!(api
        .requests_to("POST", "/api/orgs/o1/claim_tokens")
        .is_empty());
}

#[test]
fn init_accepted_overwrite_replaces_config_toml_with_new_claim_token() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    std::fs::create_dir_all(env.config_toml().parent().unwrap()).unwrap();
    std::fs::write(env.config_toml(), "claim_token = \"OLD\"\n").unwrap();

    let out = env.run(&["connect", "init"], "Y\n");
    assert_eq!(out.code, 0, "{}", out.all());
    let toml = std::fs::read_to_string(env.config_toml()).unwrap();
    assert!(toml.contains("claim_token = \"RAW-CLAIM-TOKEN\""), "{toml}");
    assert!(!toml.contains("OLD"), "{toml}");
}

#[test]
fn init_json_overwrites_existing_config_toml_without_prompting() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    std::fs::create_dir_all(env.config_toml().parent().unwrap()).unwrap();
    std::fs::write(env.config_toml(), "claim_token = \"OLD\"\n").unwrap();

    let out = env.run(
        &[
            "connect",
            "init",
            "--output",
            "json",
            "--org",
            "o1",
            "--project",
            "p1",
        ],
        "",
    );
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(std::fs::read_to_string(env.config_toml())
        .unwrap()
        .contains("RAW-CLAIM-TOKEN"));
}

#[test]
fn init_prompts_pick_the_chosen_org_project_and_cohort() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        me(json!([
            {"id": "o1", "name": "Acme Co", "role": "admin"},
            {"id": "o2", "name": "Beta", "role": "member"},
        ])),
    );
    api.on(
        "GET",
        "/api/orgs/o2/projects",
        data(json!([{"id": "pa", "name": "Alpha"}, {"id": "pb", "name": "Bravo"}])),
    );
    api.on(
        "GET",
        "/api/orgs/o2/projects/pb/cohorts",
        data(json!([{"id": "ca", "name": "CA"}, {"id": "cb", "name": "CB"}])),
    );
    api.on(
        "GET",
        "/api/orgs/o2/signing/server-key",
        data(json!({"public_key_hex": "ab".repeat(32), "keyid": "cd".repeat(32)})),
    );
    api.on(
        "POST",
        "/api/orgs/o2/claim_tokens",
        data(json!({"id": "ct1", "token": "RAW"})),
    );
    let env = Env::logged_in(&api, Some("o2"));
    env.write_yaml(BASE_YAML);

    let out = env.run(&["connect", "init"], "2\n2\n2\n");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        out.stdout.contains("  [2] Beta (o2) - role: member"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("  [2] Bravo (id: pb)"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("  [2] CB (id: cb)"), "{}", out.stdout);
    assert!(out.stderr.contains("Enter number (1-2): "));
    let body = api.requests_to("POST", "/api/orgs/o2/claim_tokens")[0].json();
    assert_eq!(body["claim_token"]["cohort_id"], "cb");
    assert!(
        out.stdout.contains("  Org:          Beta (o2)"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("  Project:      Bravo (pb)"),
        "{}",
        out.stdout
    );
}

#[test]
fn init_org_prompt_rejects_non_numeric_and_out_of_range_choices() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        me(json!([
            {"id": "o1", "name": "A", "role": "admin"},
            {"id": "o2", "name": "B", "role": "admin"},
        ])),
    );
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);

    let bad = env.run(&["connect", "init"], "abc\n");
    assert_eq!(bad.code, 1, "{}", bad.all());
    assert!(bad.stderr.contains("Invalid number"), "{}", bad.all());

    let zero = env.run(&["connect", "init"], "0\n");
    assert_eq!(zero.code, 1, "{}", zero.all());
    assert!(
        zero.stderr.contains("Selection out of range"),
        "{}",
        zero.all()
    );

    let high = env.run(&["connect", "init"], "3\n");
    assert_eq!(high.code, 1, "{}", high.all());
    assert!(
        high.stderr.contains("Selection out of range"),
        "{}",
        high.all()
    );
}

#[test]
fn init_project_and_cohort_prompts_reject_out_of_range_choices() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_PROJECTS]);
    api.on(
        "GET",
        "/api/orgs/o1/projects",
        data(json!([{"id": "pa", "name": "Alpha"}, {"id": "pb", "name": "Bravo"}])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);

    let proj = env.run(&["connect", "init"], "9\n");
    assert_eq!(proj.code, 1, "{}", proj.all());
    assert!(
        proj.stderr.contains("Selection out of range"),
        "{}",
        proj.all()
    );
    let proj_bad = env.run(&["connect", "init"], "x\n");
    assert!(
        proj_bad.stderr.contains("Invalid number"),
        "{}",
        proj_bad.all()
    );

    // Two cohorts, project fixed by flag: the cohort prompt rejects 0 and text.
    api.on(
        "GET",
        "/api/orgs/o1/projects/pa/cohorts",
        data(json!([{"id": "ca", "name": "CA"}, {"id": "cb", "name": "CB"}])),
    );
    let coh = env.run(&["connect", "init", "--project", "pa"], "0\n");
    assert_eq!(coh.code, 1, "{}", coh.all());
    assert!(
        coh.stderr.contains("Selection out of range"),
        "{}",
        coh.all()
    );
    let coh_bad = env.run(&["connect", "init", "--project", "pa"], "x\n");
    assert!(
        coh_bad.stderr.contains("Invalid number"),
        "{}",
        coh_bad.all()
    );
}

#[test]
fn init_with_no_organizations_fails() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", me(json!([])));
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(out
        .stderr
        .contains("No organizations found for your account."));
}

#[test]
fn init_unknown_org_flag_lists_available_organizations() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        me(json!([
            {"id": "o1", "name": "Acme Co", "role": "admin"},
            {"id": "o2", "name": "Beta", "role": "admin"},
        ])),
    );
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init", "--org", "nope"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Organization 'nope' not found. Available: Acme Co, Beta"),
        "{}",
        out.all()
    );
}

#[test]
fn init_with_no_projects_tells_the_user_to_create_one() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_PROJECTS]);
    api.on("GET", "/api/orgs/o1/projects", data(json!([])));
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("No projects found in org 'Acme Co'. Create a project in the web UI first."),
        "{}",
        out.all()
    );
}

#[test]
fn init_unknown_project_flag_lists_available_projects() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init", "--project", "zz"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Project 'zz' not found. Available: Proj One"),
        "{}",
        out.all()
    );
}

#[test]
fn init_unknown_cohort_flag_lists_available_cohorts() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init", "--cohort", "zz"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Cohort 'zz' not found. Available: Cohort One"),
        "{}",
        out.all()
    );
}

#[test]
fn init_cohort_flag_selects_that_cohort_among_several() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_INIT_COHORTS]);
    api.on(
        "GET",
        "/api/orgs/o1/projects/p1/cohorts",
        data(json!([{"id": "c1", "name": "One"}, {"id": "c2", "name": "Two"}])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init", "--cohort", "c2"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    let body = api.requests_to("POST", "/api/orgs/o1/claim_tokens")[0].json();
    assert_eq!(body["claim_token"]["cohort_id"], "c2");
}

#[test]
fn init_json_with_several_cohorts_requires_the_cohort_flag() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_INIT_COHORTS]);
    api.on(
        "GET",
        "/api/orgs/o1/projects/p1/cohorts",
        data(json!([{"id": "c1", "name": "One"}, {"id": "c2", "name": "Two"}])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(
        &[
            "connect",
            "init",
            "--output",
            "json",
            "--org",
            "o1",
            "--project",
            "p1",
        ],
        "",
    );
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains(
            "--cohort is required when using --output json and multiple cohorts exist. Available: One (c1), Two (c2)"
        ),
        "{}",
        out.all()
    );
}

#[test]
fn init_missing_config_file_fails_before_writing_anything() {
    let api = FakeConnect::start();
    script_init(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains(
            "Config file 'avocado.yaml' not found. Run this command from your project directory."
        ),
        "{}",
        out.all()
    );
    assert!(!env.config_toml().exists());
    assert!(api
        .requests_to("POST", "/api/orgs/o1/claim_tokens")
        .is_empty());
}

#[test]
fn init_claim_token_response_without_token_value_fails() {
    let api = FakeConnect::start();
    script_init_except(&api, &[SKIP_CLAIM]);
    api.on(
        "POST",
        "/api/orgs/o1/claim_tokens",
        data(json!({"id": "ct1"})),
    );
    let env = Env::logged_in(&api, Some("o1"));
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Claim token response missing raw token value"),
        "{}",
        out.all()
    );
    assert!(!env.config_toml().exists());
}

#[test]
fn init_failed_auth_check_reports_the_http_status() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::json(401, json!({"error": "no"})));
    let env = Env::logged_in(&api, None);
    env.write_yaml(BASE_YAML);
    let out = env.run(&["connect", "init"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("Auth check failed (HTTP 401"),
        "{}",
        out.all()
    );
}

// ---------------------------------------------------------------------------
// connect clean
// ---------------------------------------------------------------------------

const CONNECTED_YAML: &str = "\
connect:
  org: o1
  project: p1
  server_key: abcd
extensions:
  app:
    types:
      - sysext
  avocado-ext-connect-config:
    types:
      - confext
    overlay: overlay
runtimes:
  dev:
    extensions:
      - avocado-ext-connect-config
      - app
";

fn seed_overlay(env: &Env) {
    std::fs::create_dir_all(env.config_toml().parent().unwrap()).unwrap();
    std::fs::write(env.config_toml(), "claim_token = \"X\"\n").unwrap();
}

#[test]
fn clean_removes_connect_section_extension_and_overlay_directory() {
    let env = Env::new();
    env.write_yaml(CONNECTED_YAML);
    seed_overlay(&env);

    let out = env.run(&["connect", "clean"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    let all = out.all();
    for line in [
        "Removed connect section from avocado.yaml.",
        "Removed avocado-ext-connect-config extension from avocado.yaml.",
        "Connect configuration cleaned.",
    ] {
        assert!(all.contains(line), "missing {line:?} in {all}");
    }
    assert!(all.contains("Removed ") && all.contains("overlay/etc/avocado-conn"));
    let yaml = env.read_yaml();
    assert!(!yaml.contains("connect:"), "{yaml}");
    assert!(!yaml.contains("server_key"), "{yaml}");
    assert!(!yaml.contains("avocado-ext-connect-config"), "{yaml}");
    assert!(yaml.contains("app"), "{yaml}");
    assert!(!env.proj.join("overlay/etc/avocado-conn").exists());
}

#[test]
fn clean_on_a_project_without_connect_reports_nothing_to_clean() {
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let before = env.read_yaml();

    let out = env.run(&["connect", "clean"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    let all = out.all();
    for line in [
        "No connect section found in avocado.yaml.",
        "No avocado-ext-connect-config extension found in avocado.yaml.",
        "does not exist, skipping.",
        "Nothing to clean — no connect configuration found.",
    ] {
        assert!(all.contains(line), "missing {line:?} in {all}");
    }
    assert!(!all.contains("Connect configuration cleaned."));
    assert_eq!(env.read_yaml(), before);
}

#[test]
fn clean_json_reports_exactly_what_was_removed() {
    let env = Env::new();
    env.write_yaml(CONNECTED_YAML);
    seed_overlay(&env);

    let out = env.run(&["connect", "clean", "--output", "json"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.last_json(),
        json!({
            "removed_connect_section": true,
            "removed_extension": true,
            "removed_overlay": true,
        })
    );

    let again = env.run(&["connect", "clean", "--output", "json"], "");
    assert_eq!(
        again.last_json(),
        json!({
            "removed_connect_section": false,
            "removed_extension": false,
            "removed_overlay": false,
        })
    );
}

#[test]
#[ignore = "bug: connect clean --output json prints prose lines before the JSON object (no JsonOutputGuard), so stdout is not a single object"]
fn clean_json_stdout_is_exactly_one_object() {
    let env = Env::new();
    env.write_yaml(CONNECTED_YAML);
    seed_overlay(&env);
    let out = env.run(&["connect", "clean", "--output", "json"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
}

#[test]
fn clean_json_reports_only_the_overlay_when_just_the_directory_exists() {
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    seed_overlay(&env);
    let out = env.run(&["connect", "clean", "--output", "json"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.last_json(),
        json!({
            "removed_connect_section": false,
            "removed_extension": false,
            "removed_overlay": true,
        })
    );
}

#[test]
fn clean_missing_config_file_fails() {
    let env = Env::new();
    let out = env.run(&["connect", "clean"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains(
            "Config file 'avocado.yaml' not found. Run this command from your project directory."
        ),
        "{}",
        out.all()
    );
}

#[test]
fn clean_runtime_flag_targets_that_runtimes_extension_list() {
    let env = Env::new();
    env.write_yaml(
        "\
extensions:
  avocado-ext-connect-config:
    types:
      - confext
runtimes:
  prod:
    extensions:
      - avocado-ext-connect-config
",
    );
    let out = env.run(
        &["connect", "clean", "--runtime", "prod", "--output", "json"],
        "",
    );
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(out.last_json()["removed_extension"], true, "{}", out.all());
    assert!(!env.read_yaml().contains("avocado-ext-connect-config"));
}

// ---------------------------------------------------------------------------
// connect ext
// ---------------------------------------------------------------------------

/// A real RPM providing `avocado-target(*)`: publish reads the header before any request,
/// so arbitrary bytes are refused. Built once so every use sees the same bytes.
static RPM_BYTES: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    let mut package = rpm::PackageBuilder::new("e", "1.0.0", "MIT", "noarch", "test");
    package.provides(rpm::Dependency::any("avocado-target(*)"));
    let mut bytes = Vec::new();
    package.build().unwrap().write(&mut bytes).unwrap();
    bytes
});

fn write_rpm(env: &Env, file: &str) -> String {
    let p = env.proj.join(file);
    std::fs::write(&p, &*RPM_BYTES).unwrap();
    file.to_string()
}

fn sha_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn ext_env(api: &FakeConnect) -> [(&'static str, String); 2] {
    [
        ("AVOCADO_CONNECT_TOKEN", "tok-env".to_string()),
        ("AVOCADO_CONNECT_URL", api.base_url()),
    ]
}

fn run_ext(env: &Env, api: &FakeConnect, args: &[&str]) -> Out {
    let e = ext_env(api);
    let extra: Vec<(&str, &str)> = e.iter().map(|(k, v)| (*k, v.as_str())).collect();
    env.run_env(args, "", &extra)
}

fn script_publish_ok(api: &FakeConnect) {
    api.on(
        "POST",
        "/api/admin/extensions/publish",
        data(json!({"id": "ver-1", "upload_url": api.url("/staging/ver-1")})),
    );
    api.on("PUT", "/staging/ver-1", Reply::empty(200));
    api.on(
        "POST",
        "/api/admin/extensions/ver-1/confirm",
        Reply::empty(200),
    );
}

#[test]
fn ext_publish_reserves_uploads_and_confirms_with_parsed_rpm_identity() {
    let api = FakeConnect::start();
    script_publish_ok(&api);
    let env = Env::new();
    env.write_yaml(&format!(
        "{BASE_YAML}supported_targets:\n  - qemux86-64\n  - raspberrypi4\n"
    ));
    let rpm = write_rpm(&env, "my-ext-1.2.3~rc1-r4.noarch.rpm");

    let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(out.code, 0, "{}", out.all());

    assert_eq!(
        paths(&api),
        [
            "POST /api/admin/extensions/publish",
            "PUT /staging/ver-1",
            "POST /api/admin/extensions/ver-1/confirm",
        ]
    );
    let reqs = api.requests();
    bearer(&reqs[0], "tok-env");
    assert_eq!(
        reqs[0].json(),
        json!({
            "organization_id": null,
            "name": "my-ext",
            "version": "1.2.3-rc1",
            "release": "r4",
            "arch": "noarch",
            "sha256": sha_hex(&RPM_BYTES),
            "size_bytes": RPM_BYTES.len(),
            "target_release": "r1",
            "target_channel": "stable",
            "target_machines": ["qemux86-64", "raspberrypi4"],
        })
    );
    // The RPM bytes go straight to staging, without the Connect bearer token.
    assert_eq!(reqs[1].body, *RPM_BYTES);
    assert_eq!(reqs[1].header("authorization"), None);
    bearer(&reqs[2], "tok-env");
    let all = out.all();
    assert!(
        all.contains("Publishing my-ext-1.2.3-rc1-r4.noarch to public channel r1/stable via"),
        "{all}"
    );
    assert!(all.contains("(org platform)"), "{all}");
    assert!(
        all.contains("Published my-ext-1.2.3-rc1 to public channel r1/stable; ingest queued."),
        "{all}"
    );
    assert!(
        all.contains("Track it:  avocado connect ext status ver-1"),
        "{all}"
    );
}

#[test]
fn ext_publish_flags_override_parsed_identity_targets_and_config_feed() {
    let api = FakeConnect::start();
    script_publish_ok(&api);
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "weird.rpm");

    let mut e = ext_env(&api).to_vec();
    e.push(("AVOCADO_DISTRO_RELEASE", "r9".to_string()));
    e.push(("AVOCADO_DISTRO_CHANNEL", "edge".to_string()));
    let extra: Vec<(&str, &str)> = e.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let out = env.run_env(
        &[
            "connect",
            "ext",
            "publish",
            &rpm,
            "--name",
            "custom",
            "--version",
            "7.0.0",
            "--release",
            "r2",
            "--arch",
            "aarch64",
            "--targets",
            "a, b,,c ",
        ],
        "",
        &extra,
    );
    assert_eq!(out.code, 0, "{}", out.all());
    let body = api.requests_to("POST", "/api/admin/extensions/publish")[0].json();
    assert_eq!(body["name"], "custom");
    assert_eq!(body["version"], "7.0.0");
    assert_eq!(body["release"], "r2");
    assert_eq!(body["arch"], "aarch64");
    assert_eq!(body["target_machines"], json!(["a", "b", "c"]));
    // The environment wins over distro.* in avocado.yaml.
    assert_eq!(body["target_release"], "r9");
    assert_eq!(body["target_channel"], "edge");
}

#[test]
fn ext_publish_defaults_release_and_arch_when_filename_lacks_them() {
    let api = FakeConnect::start();
    script_publish_ok(&api);
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "bare.rpm");
    let out = run_ext(
        &env,
        &api,
        &[
            "connect",
            "ext",
            "publish",
            &rpm,
            "--name",
            "n",
            "--version",
            "1.0.0",
        ],
    );
    assert_eq!(out.code, 0, "{}", out.all());
    let body = api.requests_to("POST", "/api/admin/extensions/publish")[0].json();
    assert_eq!(body["release"], "r0");
    assert_eq!(body["arch"], "noarch");
    assert_eq!(body["target_machines"], json!([]));
}

#[test]
fn ext_publish_org_comes_from_connect_org_in_the_config() {
    let api = FakeConnect::start();
    script_publish_ok(&api);
    let env = Env::new();
    env.write_yaml(&format!("{BASE_YAML}connect:\n  org: o7\n"));
    // Two profiles: only the o7 profile may be used.
    let creds = json!({
        "default_profile": "default",
        "profiles": {
            "default": {"api_url": "http://127.0.0.1:1", "token": "tok-default",
                "user": {"email": "e", "name": "n"}, "created_at": "x"},
            "seven": {"api_url": api.base_url(), "token": "tok-seven",
                "user": {"email": "e", "name": "n"}, "created_at": "x",
                "organization_id": "o7"},
        }
    });
    std::fs::create_dir_all(env.xdg.join("avocado-connect")).unwrap();
    std::fs::write(
        env.xdg.join("avocado-connect/credentials.json"),
        creds.to_string(),
    )
    .unwrap();
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");

    let out = env.run(&["connect", "ext", "publish", &rpm], "");
    assert_eq!(out.code, 0, "{}", out.all());
    let reqs = api.requests();
    bearer(&reqs[0], "tok-seven");
    assert_eq!(reqs[0].json()["organization_id"], "o7");
    assert!(out.all().contains("(org o7)"), "{}", out.all());
}

#[test]
fn ext_publish_maps_api_error_statuses_to_actionable_messages() {
    for (status, body, expected) in [
        (
            409,
            "taken",
            "that extension version is already taken — bump the version and republish",
        ),
        (
            422,
            "bad sha",
            "the request was rejected as invalid: bad sha",
        ),
        (
            401,
            "x",
            "not authenticated — run 'avocado connect auth login'",
        ),
        (
            403,
            "x",
            "not authorized — extension publish is super-admin only for now",
        ),
        (404, "x", "not found"),
        (500, "boom", "HTTP 500: boom"),
    ] {
        let api = FakeConnect::start();
        api.on(
            "POST",
            "/api/admin/extensions/publish",
            Reply::raw(status, body),
        );
        let env = Env::new();
        env.write_yaml(BASE_YAML);
        let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
        let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
        assert_eq!(out.code, 1, "{status}: {}", out.all());
        assert!(out.stderr.contains(expected), "{status}: {}", out.all());
        // A rejected reservation never uploads.
        assert_eq!(
            paths(&api),
            ["POST /api/admin/extensions/publish"],
            "{status}"
        );
    }
}

#[test]
fn ext_publish_403_prints_the_servers_message_and_error_code() {
    let message = "Only the platform org may publish to a public channel. Publish to your org's own channel instead: `orgs/<organization-id>/<branch>`.";
    let body = json!({
        "error": "public_channel_requires_platform_org",
        "message": message,
    })
    .to_string();
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/admin/extensions/publish",
        Reply::raw(403, body.as_str()),
    );
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(out.stderr.contains(message), "{}", out.all());
    assert!(
        out.stderr.contains("public_channel_requires_platform_org"),
        "{}",
        out.all()
    );
    assert!(!out.stderr.contains("super-admin"), "{}", out.all());
}

#[test]
fn ext_publish_403_message_cannot_write_control_characters_or_flood_the_terminal() {
    let body = json!({
        "error": "bad\u{1b}[31mcode",
        "message": format!("\u{1b}[2J\u{1b}[1;1Hfake prompt\nsecond line {}", "x".repeat(2000)),
    })
    .to_string();
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/admin/extensions/publish",
        Reply::raw(403, body.as_str()),
    );
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(!out.stderr.contains('\u{1b}'), "{:?}", out.stderr);
    assert!(out.stderr.contains("fake prompt"), "{}", out.all());
    assert!(
        out.stderr.len() < 1000,
        "{} bytes of stderr",
        out.stderr.len()
    );
}

#[test]
fn ext_publish_403_without_a_usable_body_keeps_the_generic_text() {
    for body in [
        "",
        "forbidden",
        "{}",
        r#"{"error":"public_channel_requires_platform_org"}"#,
        r#"{"message":""}"#,
        r#"{"message":42}"#,
        r#"["message"]"#,
    ] {
        let api = FakeConnect::start();
        api.on(
            "POST",
            "/api/admin/extensions/publish",
            Reply::raw(403, body),
        );
        let env = Env::new();
        env.write_yaml(BASE_YAML);
        let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
        let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
        assert_eq!(out.code, 1, "{body:?}: {}", out.all());
        assert!(
            out.stderr
                .contains("not authorized — extension publish is super-admin only for now"),
            "{body:?}: {}",
            out.all()
        );
    }
}

#[test]
fn ext_publish_without_feed_release_or_channel_fails_before_any_request() {
    let api = FakeConnect::start();
    let env = Env::new();
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");

    env.write_yaml("runtimes:\n  dev:\n    extensions: []\n");
    let no_release = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(no_release.code, 1, "{}", no_release.all());
    assert!(
        no_release.stderr.contains(
            "no target feed release - set distro.release in avocado.yaml (or AVOCADO_DISTRO_RELEASE)"
        ),
        "{}",
        no_release.all()
    );

    env.write_yaml("distro:\n  release: r1\n");
    let no_channel = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(no_channel.code, 1, "{}", no_channel.all());
    assert!(
        no_channel.stderr.contains(
            "no target feed channel - set distro.channel in avocado.yaml (or AVOCADO_DISTRO_CHANNEL)"
        ),
        "{}",
        no_channel.all()
    );
    assert!(api.requests().is_empty());
}

#[test]
fn ext_publish_unreadable_rpm_and_undeterminable_identity_fail() {
    let api = FakeConnect::start();
    let env = Env::new();
    env.write_yaml(BASE_YAML);

    let missing = run_ext(&env, &api, &["connect", "ext", "publish", "nope.rpm"]);
    assert_eq!(missing.code, 1, "{}", missing.all());
    assert!(
        missing.stderr.contains("Failed to read nope.rpm"),
        "{}",
        missing.all()
    );

    // "x.rpm" has no name-version-release.arch shape and no override flags.
    let rpm = write_rpm(&env, "x.rpm");
    let bad = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(bad.code, 1, "{}", bad.all());
    assert!(
        bad.stderr
            .contains("could not determine extension name/version — pass --name and --version"),
        "{}",
        bad.all()
    );
    assert!(api.requests().is_empty());
}

#[test]
fn ext_publish_without_saved_login_says_to_log_in() {
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let out = env.run(&["connect", "ext", "publish", &rpm], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Not logged in. Run 'avocado connect auth login' first."),
        "{}",
        out.all()
    );
}

#[test]
fn ext_publish_staging_upload_failure_reports_status_and_skips_confirm() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/admin/extensions/publish",
        data(json!({"id": "ver-1", "upload_url": api.url("/staging/ver-1")})),
    );
    api.on("PUT", "/staging/ver-1", Reply::raw(403, "denied"));
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("staging upload failed (HTTP 403): denied"),
        "{}",
        out.all()
    );
    assert_eq!(
        paths(&api),
        ["POST /api/admin/extensions/publish", "PUT /staging/ver-1"]
    );
}

#[test]
fn ext_publish_confirm_rejection_maps_the_status_and_is_not_reported_published() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/admin/extensions/publish",
        data(json!({"id": "ver-1", "upload_url": api.url("/staging/ver-1")})),
    );
    api.on("PUT", "/staging/ver-1", Reply::empty(200));
    api.on(
        "POST",
        "/api/admin/extensions/ver-1/confirm",
        Reply::raw(422, "digest mismatch"),
    );
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("the request was rejected as invalid: digest mismatch"),
        "{}",
        out.all()
    );
    assert!(!out.all().contains("ingest queued"));
}

#[test]
fn ext_publish_malformed_reservation_responses_fail_with_the_missing_field() {
    for (reply, expected) in [
        (
            Reply::raw(200, "not json"),
            "failed to parse publish response",
        ),
        (
            data(json!({"upload_url": "http://x"})),
            "publish response missing version id",
        ),
        (
            data(json!({"id": "v"})),
            "publish response missing upload_url",
        ),
    ] {
        let api = FakeConnect::start();
        api.on("POST", "/api/admin/extensions/publish", reply);
        let env = Env::new();
        env.write_yaml(BASE_YAML);
        let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
        let out = run_ext(&env, &api, &["connect", "ext", "publish", &rpm]);
        assert_eq!(out.code, 1, "{expected}: {}", out.all());
        assert!(out.stderr.contains(expected), "{expected}: {}", out.all());
        assert_eq!(api.requests().len(), 1);
    }
}

#[test]
fn ext_publish_unreachable_api_reports_the_failed_request() {
    let env = Env::new();
    env.write_yaml(BASE_YAML);
    let rpm = write_rpm(&env, "e-1.0.0-r0.noarch.rpm");
    let url = fake_connect::closed_url();
    let out = env.run_env(
        &["connect", "ext", "publish", &rpm],
        "",
        &[
            ("AVOCADO_CONNECT_TOKEN", "t"),
            ("AVOCADO_CONNECT_URL", &url),
        ],
    );
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("publish request failed"),
        "{}",
        out.all()
    );
}

#[test]
fn ext_status_prints_the_data_object_and_sends_the_id() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/admin/extensions/ver-9",
        data(json!({"id": "ver-9", "status": "ingested"})),
    );
    let env = Env::new();
    let out = run_ext(&env, &api, &["connect", "ext", "status", "ver-9"]);
    assert_eq!(out.code, 0, "{}", out.all());
    let printed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(printed, json!({"id": "ver-9", "status": "ingested"}));
    bearer(
        &api.only_request("GET", "/api/admin/extensions/ver-9"),
        "tok-env",
    );
}

#[test]
fn ext_status_unknown_version_is_not_found() {
    let api = FakeConnect::start();
    api.on("GET", "/api/admin/extensions/zz", Reply::raw(404, ""));
    let env = Env::new();
    let out = run_ext(&env, &api, &["connect", "ext", "status", "zz"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(out.stderr.contains("not found"), "{}", out.all());
}

#[test]
fn ext_status_uses_the_org_profile_named_by_connect_org_in_the_config() {
    let api = FakeConnect::start();
    api.on("GET", "/api/admin/extensions/v", data(json!({"id": "v"})));
    let env = Env::new();
    env.write_yaml("connect:\n  org: o7\n");
    let creds = json!({
        "default_profile": "default",
        "profiles": {
            "default": {"api_url": "http://127.0.0.1:1", "token": "tok-default",
                "user": {"email": "e", "name": "n"}, "created_at": "x"},
            "seven": {"api_url": format!("{}/", api.base_url()), "token": "tok-seven",
                "user": {"email": "e", "name": "n"}, "created_at": "x",
                "organization_id": "o7"},
        }
    });
    std::fs::create_dir_all(env.xdg.join("avocado-connect")).unwrap();
    std::fs::write(
        env.xdg.join("avocado-connect/credentials.json"),
        creds.to_string(),
    )
    .unwrap();
    let out = env.run(&["connect", "ext", "status", "v"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    // The profile's trailing slash is trimmed, so the path has no double slash.
    bearer(
        &api.only_request("GET", "/api/admin/extensions/v"),
        "tok-seven",
    );
}

#[test]
fn ext_status_without_login_says_to_log_in() {
    let env = Env::new();
    let out = env.run(&["connect", "ext", "status", "v"], "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(out
        .stderr
        .contains("Not logged in. Run 'avocado connect auth login' first."));
}

#[test]
fn ext_list_prints_one_aligned_row_per_version_and_filters_by_name() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/admin/extensions",
        data(json!([
            {"package": "alpha", "version": "1.0.0", "status": "ingested",
             "nevra": "alpha-1.0.0-r0.noarch"},
            {"package": "beta"},
        ])),
    );
    let env = Env::new();
    let out = run_ext(&env, &api, &["connect", "ext", "list", "--name", "alpha"]);
    assert_eq!(out.code, 0, "{}", out.all());
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        lines,
        [
            format!(
                "{:<28} {:<12} {:<10} {}",
                "alpha", "1.0.0", "ingested", "alpha-1.0.0-r0.noarch"
            ),
            format!("{:<28} {:<12} {:<10} {}", "beta", "?", "?", ""),
        ]
    );
    let r = &api.requests()[0];
    assert_eq!(r.query, "name=alpha");
    bearer(r, "tok-env");
}

#[test]
fn ext_list_without_filter_sends_no_query_and_prints_non_array_data_as_json() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/admin/extensions",
        Reply::json(200, json!({"data": {"unexpected": true}})),
    );
    let env = Env::new();
    let out = run_ext(&env, &api, &["connect", "ext", "list"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(api.requests()[0].query, "");
    let printed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(printed, json!({"data": {"unexpected": true}}));
}

#[test]
fn ext_list_forbidden_maps_to_not_authorized() {
    let api = FakeConnect::start();
    api.on("GET", "/api/admin/extensions", Reply::raw(403, ""));
    let env = Env::new();
    let out = run_ext(&env, &api, &["connect", "ext", "list"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("not authorized — extension publish is super-admin only for now"),
        "{}",
        out.all()
    );
}

// ---------------------------------------------------------------------------
// connect runtimes list
// ---------------------------------------------------------------------------

fn runtimes_args<'a>() -> Vec<&'a str> {
    vec![
        "connect",
        "runtimes",
        "list",
        "--org",
        "o1",
        "--project",
        "p1",
    ]
}

#[test]
fn runtimes_list_prints_a_table_with_display_versions_and_sbom_state() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/o1/projects/p1/runtimes",
        data(json!([
            {"id": "r-1", "version": "1.0.0", "display_version": "1.0.0-rc1",
             "status": "published", "sbom_state": "indexed"},
            {"id": "r-2", "version": "2.0.0", "status": "draft"},
        ])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&runtimes_args(), "");
    assert_eq!(out.code, 0, "{}", out.all());
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        lines,
        [
            "VERSION    STATUS      SBOM      ID",
            "1.0.0-rc1  published   indexed   r-1",
            "2.0.0      draft       ?         r-2",
        ]
    );
    let r = api.only_request("GET", "/api/orgs/o1/projects/p1/runtimes");
    assert_eq!(r.query, "");
    bearer(&r, "tok-user");
}

#[test]
fn runtimes_list_empty_says_no_runtimes_found() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/o1/projects/p1/runtimes", data(json!([])));
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&runtimes_args(), "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out.all().contains("No runtimes found."), "{}", out.all());
    assert!(!out.stdout.contains("VERSION"), "{}", out.stdout);
}

#[test]
fn runtimes_list_json_emits_one_object_with_every_runtime() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/o1/projects/p1/runtimes",
        data(json!([
            {"id": "r-1", "version": "1.0.0", "display_version": "1.0.0-rc1",
             "status": "published", "sbom_state": "indexed"},
            {"id": "r-2", "version": "2.0.0", "status": "draft"},
        ])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let mut args = runtimes_args();
    args.extend(["--output", "json"]);
    let out = env.run(&args, "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.events(),
        [json!({"runtimes": [
            {"id": "r-1", "version": "1.0.0", "display_version": "1.0.0-rc1",
             "status": "published", "sbom_state": "indexed"},
            {"id": "r-2", "version": "2.0.0", "display_version": null,
             "status": "draft", "sbom_state": null},
        ]})]
    );
}

#[test]
fn runtimes_list_json_with_no_runtimes_still_emits_an_empty_list() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/o1/projects/p1/runtimes", data(json!([])));
    let env = Env::logged_in(&api, Some("o1"));
    let mut args = runtimes_args();
    args.extend(["--output", "json"]);
    let out = env.run(&args, "");
    assert_eq!(out.events(), [json!({"runtimes": []})]);
}

#[test]
fn runtimes_list_org_and_project_come_from_the_project_config() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/o1/projects/p1/runtimes", data(json!([])));
    let env = Env::logged_in(&api, None);
    env.write_yaml("connect:\n  org: o1\n  project: p1\n");
    let out = env.run(&["connect", "runtimes", "list"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    api.only_request("GET", "/api/orgs/o1/projects/p1/runtimes");
}

#[test]
fn runtimes_list_server_error_is_reported_with_status_and_body() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/o1/projects/p1/runtimes",
        Reply::raw(500, "kaput"),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&runtimes_args(), "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Failed to list runtimes (HTTP 500 Internal Server Error): kaput"),
        "{}",
        out.all()
    );
}

// ---------------------------------------------------------------------------
// connect deploy
// ---------------------------------------------------------------------------

fn deploy_args<'a>() -> Vec<&'a str> {
    vec!["connect", "deploy", "--org", "o1", "--project", "p1"]
}

const RUNTIMES: &str = "/api/orgs/o1/projects/p1/runtimes";
const COHORTS: &str = "/api/orgs/o1/projects/p1/cohorts";
const DEPLOYMENTS: &str = "/api/orgs/o1/projects/p1/deployments";

fn script_deploy(api: &FakeConnect) {
    script_deploy_except(api, &[]);
}

/// Like [`script_deploy`] but leaves the named `"METHOD path"` routes
/// unscripted: a route's replies are a sequence, so a test that overrides one
/// has to skip the default.
fn script_deploy_except(api: &FakeConnect, skip: &[&str]) {
    let dep = |status: &str| {
        data(json!({"id": "d1", "name": "n", "status": status,
                    "cohort_id": "c1", "runtime_id": "r-1"}))
    };
    let routes: Vec<(&str, String, Reply)> = vec![
        (
            "GET",
            RUNTIMES.to_string(),
            data(
                json!([{"id": "r-1", "version": "1.0.0", "display_version": "1.0.0-rc1",
                         "status": "published"}]),
            ),
        ),
        (
            "GET",
            COHORTS.to_string(),
            data(json!([{"id": "c1", "name": "Cohort One"}])),
        ),
        ("POST", DEPLOYMENTS.to_string(), dep("draft")),
        ("PUT", format!("{DEPLOYMENTS}/d1"), dep("active")),
    ];
    for (m, path, reply) in routes {
        if !skip.contains(&format!("{m} {path}").as_str()) {
            api.on(m, &path, reply);
        }
    }
}

const SKIP_RUNTIMES: &str = "GET /api/orgs/o1/projects/p1/runtimes";
const SKIP_COHORTS: &str = "GET /api/orgs/o1/projects/p1/cohorts";
const SKIP_CREATE: &str = "POST /api/orgs/o1/projects/p1/deployments";
const SKIP_ACTIVATE: &str = "PUT /api/orgs/o1/projects/p1/deployments/d1";

#[test]
fn deploy_json_requires_runtime_and_cohort_before_any_request() {
    let api = FakeConnect::start();
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--output", "json", "--cohort", "c1"]);
    let no_runtime = env.run(&a, "");
    assert_eq!(no_runtime.code, 1, "{}", no_runtime.all());
    assert!(no_runtime
        .stderr
        .contains("--runtime is required when using --output json"));

    let mut b = deploy_args();
    b.extend(["--output", "json", "--runtime", "r-1"]);
    let no_cohort = env.run(&b, "");
    assert_eq!(no_cohort.code, 1, "{}", no_cohort.all());
    assert!(no_cohort
        .stderr
        .contains("--cohort is required when using --output json"));
    assert!(api.requests().is_empty());
}

#[test]
fn deploy_auto_selects_single_runtime_and_cohort_and_creates_a_draft() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--description", "nightly", "-t", "edge", "-t", "lab"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());

    // Only published runtimes are offered.
    let rt = api.requests_to("GET", RUNTIMES);
    assert_eq!(rt[0].query, "status=published");
    let create = api.requests_to("POST", DEPLOYMENTS)[0].json();
    let d = &create["deployment"];
    assert_eq!(d["cohort_id"], "c1");
    assert_eq!(d["runtime_id"], "r-1");
    assert_eq!(d["description"], "nightly");
    assert_eq!(d["filter_tags"], json!(["edge", "lab"]));
    let name = d["name"].as_str().unwrap();
    assert!(name.starts_with("1.0.0-rc1-"), "{name}");
    assert_eq!(
        name.len(),
        "1.0.0-rc1-".len() + "20260101-000000".len(),
        "{name}"
    );
    bearer(&api.requests_to("POST", DEPLOYMENTS)[0], "tok-user");

    // Not activated: no PUT, and the draft status is reported.
    assert!(api
        .requests_to("PUT", &format!("{DEPLOYMENTS}/d1"))
        .is_empty());
    let all = out.all();
    for line in [
        "Auto-selected runtime: 1.0.0-rc1 (r-1)",
        "Auto-selected cohort: Cohort One (c1)",
        &format!("Creating deployment '{name}'..."),
        &format!("Deployment '{name}' created (id: d1)"),
        "  Runtime:  1.0.0-rc1 (r-1)",
        "  Cohort:   Cohort One (c1)",
        "  Tags:     edge, lab",
        "  Status:   draft",
    ] {
        assert!(all.contains(line), "missing {line:?} in {all}");
    }
}

#[test]
fn deploy_activate_puts_active_status_and_reports_it() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--name", "release-1", "--activate"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    let put = api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1"));
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].json(), json!({"deployment": {"status": "active"}}));
    assert_eq!(
        api.requests_to("POST", DEPLOYMENTS)[0].json()["deployment"]["name"],
        "release-1"
    );
    let all = out.all();
    assert!(all.contains("Activating deployment..."), "{all}");
    assert!(all.contains("  Status:   active"), "{all}");
    // No tags: the Tags line is omitted.
    assert!(!all.contains("Tags:"), "{all}");
}

#[test]
fn deploy_activation_failure_warns_and_still_succeeds_with_draft_status() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_ACTIVATE]);
    api.on(
        "PUT",
        &format!("{DEPLOYMENTS}/d1"),
        Reply::raw(422, "no devices"),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--name", "n", "--activate"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    let all = out.all();
    assert!(
        all.contains("Deployment created but activation failed: Failed to activate deployment (HTTP 422 Unprocessable Entity): no devices"),
        "{all}"
    );
    assert!(all.contains("The deployment is still in draft."), "{all}");
    assert!(all.contains("  Status:   draft"), "{all}");
}

/// A create reply whose `max_failures` is `limit`; `None` leaves the field out,
/// as a Connect that does not know it does.
fn created_with_limit(limit: Option<u32>) -> Reply {
    let mut d = json!({"id": "d1", "name": "n", "status": "draft",
                       "cohort_id": "c1", "runtime_id": "r-1"});
    if let Some(n) = limit {
        d["max_failures"] = json!(n);
    }
    Reply::json(201, json!({ "data": d }))
}

#[test]
fn deploy_max_failures_not_stored_by_connect_fails_and_never_activates() {
    // Field absent, and a value other than the one asked for.
    for (returned, cause) in [
        (None, "this Connect may not support failure limits"),
        (Some(5), "Connect stored a failure limit of 5"),
    ] {
        let api = FakeConnect::start();
        script_deploy_except(&api, &[SKIP_CREATE]);
        api.on("POST", DEPLOYMENTS, created_with_limit(returned));
        let env = Env::logged_in(&api, Some("o1"));
        let mut a = deploy_args();
        a.extend(["--name", "n", "--max-failures", "3", "--activate"]);
        let out = env.run(&a, "");
        assert_eq!(out.code, 1, "{returned:?}: {}", out.all());
        assert!(
            out.stderr.contains("d1") && out.stderr.contains("failure limit of 3"),
            "{returned:?}: {}",
            out.all()
        );
        assert!(
            api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1"))
                .is_empty(),
            "{returned:?}: left in draft"
        );
        assert!(!out.all().contains("created (id: d1)"), "{}", out.all());
        assert!(out.stderr.contains(cause), "{returned:?}: {}", out.all());
        assert!(
            out.stderr.contains("still in draft") && out.stderr.contains("Delete it"),
            "{returned:?}: {}",
            out.all()
        );
    }
}

#[test]
fn deploy_max_failures_stored_by_connect_activates() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_CREATE]);
    api.on("POST", DEPLOYMENTS, created_with_limit(Some(3)));
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--name", "n", "--max-failures", "3", "--activate"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1")).len(),
        1
    );
}

#[test]
fn deploy_cohort_without_a_name_prints_only_its_id() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_COHORTS]);
    api.on("GET", COHORTS, data(json!([{"id": "c1", "name": ""}])));
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&deploy_args(), "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        out.stdout.lines().any(|l| l == "  Cohort:   c1"),
        "{}",
        out.stdout
    );
}

#[test]
fn deploy_json_emits_step_events_and_a_complete_event() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend([
        "--output",
        "json",
        "--runtime",
        "r-1",
        "--cohort",
        "c1",
        "--name",
        "dn",
        "--activate",
    ]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    let ev = out.events();
    let steps: Vec<(String, String)> = ev
        .iter()
        .filter(|e| e["event"] == "step")
        .map(|e| {
            (
                e["name"].as_str().unwrap().to_string(),
                e["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let s = |n: &str, st: &str| (n.to_string(), st.to_string());
    assert_eq!(
        steps,
        [
            s("resolve", "running"),
            s("resolve", "success"),
            s("create-deployment", "running"),
            s("create-deployment", "success"),
            s("activate", "running"),
            s("activate", "success"),
        ]
    );
    let registered: Vec<&str> = ev
        .iter()
        .filter(|e| e["event"] == "task_registered")
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(registered, ["resolve", "create-deployment", "activate"]);
    assert_eq!(
        out.event("complete"),
        json!({
            "event": "complete",
            "deployment_id": "d1",
            "deployment_name": "dn",
            "runtime_id": "r-1",
            "cohort_id": "c1",
            "status": "active",
        })
    );
    // JSON mode prints no prose.
    assert!(
        !out.stdout.contains("Deployment 'dn' created"),
        "{}",
        out.stdout
    );
}

#[test]
fn deploy_json_without_activate_marks_the_activate_step_skipped() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--output", "json", "--runtime", "r-1", "--cohort", "c1"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    let skipped = out
        .events()
        .into_iter()
        .any(|e| e["event"] == "step" && e["name"] == "activate" && e["status"] == "skipped");
    assert!(skipped, "{}", out.stdout);
    assert_eq!(out.event("complete")["status"], "draft");
}

#[test]
fn deploy_json_activation_failure_emits_step_error_and_failed_but_completes() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_ACTIVATE]);
    api.on("PUT", &format!("{DEPLOYMENTS}/d1"), Reply::raw(500, "oops"));
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend([
        "--output",
        "json",
        "--runtime",
        "r-1",
        "--cohort",
        "c1",
        "--activate",
    ]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 0, "{}", out.all());
    let ev = out.events();
    let err = ev
        .iter()
        .find(|e| e["event"] == "step_error")
        .unwrap_or_else(|| panic!("no step_error in {}", out.stdout));
    assert_eq!(err["name"], "activate");
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .contains("Failed to activate deployment (HTTP 500"),
        "{err}"
    );
    assert!(ev
        .iter()
        .any(|e| e["event"] == "step" && e["name"] == "activate" && e["status"] == "failed"));
    assert_eq!(out.event("complete")["status"], "draft");
}

#[test]
fn deploy_json_unknown_runtime_emits_resolve_failure_and_error_event() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--output", "json", "--runtime", "zz", "--cohort", "c1"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 1, "{}", out.all());
    let expected = "Runtime 'zz' not found in project. Use 'avocado connect upload' first.";
    let ev = out.events();
    assert!(ev
        .iter()
        .any(|e| e["event"] == "step_error" && e["name"] == "resolve" && e["message"] == expected));
    assert!(ev
        .iter()
        .any(|e| e["event"] == "step" && e["name"] == "resolve" && e["status"] == "failed"));
    assert_eq!(out.event("error")["message"], expected);
    assert!(api.requests_to("POST", DEPLOYMENTS).is_empty());
}

#[test]
fn deploy_json_without_saved_login_emits_an_error_event() {
    let env = Env::new();
    let mut a = deploy_args();
    a.extend(["--output", "json", "--runtime", "r-1", "--cohort", "c1"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert_eq!(
        out.event("error")["message"],
        "Not logged in. Run 'avocado connect auth login'"
    );
}

#[test]
fn deploy_unknown_cohort_flag_is_reported() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, Some("o1"));
    let mut a = deploy_args();
    a.extend(["--cohort", "zz"]);
    let out = env.run(&a, "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains(
            "Cohort 'zz' not found in project. Available: none (or check project membership)"
        ),
        "{}",
        out.all()
    );
    assert!(api.requests_to("POST", DEPLOYMENTS).is_empty());
}

#[test]
fn deploy_with_no_runtimes_or_no_cohorts_explains_what_to_do() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_RUNTIMES]);
    api.on("GET", RUNTIMES, data(json!([])));
    let env = Env::logged_in(&api, Some("o1"));
    let none = env.run(&deploy_args(), "");
    assert_eq!(none.code, 1, "{}", none.all());
    assert!(
        none.stderr
            .contains("No runtimes found. Upload one first with 'avocado connect upload'."),
        "{}",
        none.all()
    );

    let api2 = FakeConnect::start();
    script_deploy_except(&api2, &[SKIP_COHORTS]);
    api2.on("GET", COHORTS, data(json!([])));
    let env2 = Env::logged_in(&api2, Some("o1"));
    let nocoh = env2.run(&deploy_args(), "");
    assert_eq!(nocoh.code, 1, "{}", nocoh.all());
    assert!(
        nocoh
            .stderr
            .contains("No cohorts found in project. Create one first in the web UI."),
        "{}",
        nocoh.all()
    );
}

#[test]
fn deploy_prompts_pick_the_chosen_runtime_and_cohort() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_RUNTIMES, SKIP_COHORTS]);
    api.on(
        "GET",
        RUNTIMES,
        data(json!([
            {"id": "r-1", "version": "1.0.0", "status": "published"},
            {"id": "r-2", "version": "2.0.0", "display_version": "2.0.0-b", "status": "published"},
        ])),
    );
    api.on(
        "GET",
        COHORTS,
        data(json!([{"id": "c1", "name": "One"}, {"id": "c2", "name": "Two"}])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&deploy_args(), "2\n2\n");
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        out.stdout
            .contains("  [1] 1.0.0 (id: r-1, status: published)"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("  [2] 2.0.0-b (id: r-2, status: published)"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("  [2] Two (id: c2)"), "{}", out.stdout);
    let d = &api.requests_to("POST", DEPLOYMENTS)[0].json()["deployment"];
    assert_eq!(d["runtime_id"], "r-2");
    assert_eq!(d["cohort_id"], "c2");
}

#[test]
fn deploy_prompts_reject_non_numeric_and_out_of_range_choices() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_RUNTIMES, SKIP_COHORTS]);
    api.on(
        "GET",
        RUNTIMES,
        data(json!([
            {"id": "r-1", "version": "1", "status": "published"},
            {"id": "r-2", "version": "2", "status": "published"},
        ])),
    );
    api.on(
        "GET",
        COHORTS,
        data(json!([{"id": "c1", "name": "One"}, {"id": "c2", "name": "Two"}])),
    );
    let env = Env::logged_in(&api, Some("o1"));
    let rt_bad = env.run(&deploy_args(), "x\n");
    assert!(rt_bad.stderr.contains("Invalid number"), "{}", rt_bad.all());
    let rt_range = env.run(&deploy_args(), "3\n");
    assert!(
        rt_range.stderr.contains("Selection out of range"),
        "{}",
        rt_range.all()
    );
    // Runtime fixed by flag; the cohort prompt then rejects the choice.
    let mut a = deploy_args();
    a.extend(["--runtime", "r-1"]);
    let co_bad = env.run(&a, "x\n");
    assert!(co_bad.stderr.contains("Invalid number"), "{}", co_bad.all());
    let co_range = env.run(&a, "0\n");
    assert!(
        co_range.stderr.contains("Selection out of range"),
        "{}",
        co_range.all()
    );
    assert!(api.requests_to("POST", DEPLOYMENTS).is_empty());
}

#[test]
fn deploy_create_failure_reports_status_and_body() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_CREATE]);
    api.on("POST", DEPLOYMENTS, Reply::raw(409, "name taken"));
    let env = Env::logged_in(&api, Some("o1"));
    let out = env.run(&deploy_args(), "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("Failed to create deployment (HTTP 409 Conflict): name taken"),
        "{}",
        out.all()
    );
}

#[test]
fn deploy_org_and_project_come_from_the_project_config() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let env = Env::logged_in(&api, None);
    env.write_yaml("connect:\n  org: o1\n  project: p1\n");
    let out = env.run(&["connect", "deploy"], "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(api.requests_to("POST", DEPLOYMENTS).len(), 1);
}

// ---------------------------------------------------------------------------
// deploy_after_upload / validate_deploy_flags (library entry points)
// ---------------------------------------------------------------------------

fn lib_client(api: &FakeConnect) -> ConnectClient {
    ConnectClient::from_profile(&Profile {
        api_url: api.base_url(),
        token: "tok-lib".into(),
        user: ProfileUser {
            email: "e".into(),
            name: "n".into(),
        },
        created_at: "x".into(),
        organization_id: None,
    })
    .unwrap()
}

fn lib_params<'a>(
    client: &'a ConnectClient,
    name: Option<&'a str>,
    tags: &'a [String],
    activate: bool,
) -> DeployAfterUploadParams<'a> {
    DeployAfterUploadParams {
        client,
        org: "o1",
        project: "p1",
        runtime_id: "r-1",
        runtime_version: "3.1.4",
        cohort_id: "c1",
        name,
        description: Some("after upload"),
        tags,
        activate,
        max_failures: None,
    }
}

#[tokio::test]
async fn deploy_after_upload_creates_a_draft_named_from_the_runtime_version() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let client = lib_client(&api);
    let tags = vec!["edge".to_string()];
    deploy_after_upload(&lib_params(&client, None, &tags, false))
        .await
        .unwrap();
    let reqs = api.requests();
    assert_eq!(reqs.len(), 1, "{:?}", paths(&api));
    let d = &reqs[0].json()["deployment"];
    assert!(d["name"].as_str().unwrap().starts_with("3.1.4-"), "{d}");
    assert_eq!(d["runtime_id"], "r-1");
    assert_eq!(d["cohort_id"], "c1");
    assert_eq!(d["description"], "after upload");
    assert_eq!(d["filter_tags"], json!(["edge"]));
    bearer(&reqs[0], "tok-lib");
}

#[tokio::test]
async fn deploy_after_upload_activates_when_asked() {
    let api = FakeConnect::start();
    script_deploy(&api);
    let client = lib_client(&api);
    deploy_after_upload(&lib_params(&client, Some("fixed"), &[], true))
        .await
        .unwrap();
    assert_eq!(
        api.requests_to("POST", DEPLOYMENTS)[0].json()["deployment"]["name"],
        "fixed"
    );
    let put = api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1"));
    assert_eq!(put.len(), 1);
    assert_eq!(put[0].json(), json!({"deployment": {"status": "active"}}));
}

#[tokio::test]
async fn deploy_after_upload_survives_an_activation_failure() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_ACTIVATE]);
    api.on("PUT", &format!("{DEPLOYMENTS}/d1"), Reply::raw(500, "x"));
    let client = lib_client(&api);
    deploy_after_upload(&lib_params(&client, Some("fixed"), &[], true))
        .await
        .unwrap();
    assert_eq!(
        api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1")).len(),
        1
    );
}

#[tokio::test]
async fn deploy_after_upload_limit_not_stored_by_connect_fails_and_never_activates() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_CREATE]);
    api.on("POST", DEPLOYMENTS, created_with_limit(None));
    let client = lib_client(&api);
    let mut params = lib_params(&client, Some("fixed"), &[], true);
    params.max_failures = Some(3);
    let err = deploy_after_upload(&params).await.unwrap_err().to_string();
    assert!(
        err.contains("d1") && err.contains("failure limit of 3"),
        "{err}"
    );
    assert_eq!(api.requests().len(), 1, "{:?}", paths(&api));
}

#[tokio::test]
async fn deploy_after_upload_limit_stored_by_connect_activates() {
    let api = FakeConnect::start();
    script_deploy_except(&api, &[SKIP_CREATE]);
    api.on("POST", DEPLOYMENTS, created_with_limit(Some(3)));
    let client = lib_client(&api);
    let mut params = lib_params(&client, Some("fixed"), &[], true);
    params.max_failures = Some(3);
    deploy_after_upload(&params).await.unwrap();
    assert_eq!(
        api.requests_to("PUT", &format!("{DEPLOYMENTS}/d1")).len(),
        1
    );
}

#[tokio::test]
async fn deploy_after_upload_propagates_a_create_failure() {
    let api = FakeConnect::start();
    api.on("POST", DEPLOYMENTS, Reply::raw(422, "bad cohort"));
    let client = lib_client(&api);
    let err = deploy_after_upload(&lib_params(&client, Some("n"), &[], true))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to create deployment (HTTP 422 Unprocessable Entity): bad cohort"),
        "{err}"
    );
    // A failed create is never followed by an activation.
    assert_eq!(api.requests().len(), 1);
}

#[test]
fn validate_deploy_flags_requires_a_cohort_for_every_deploy_option() {
    let msg = "--deploy-cohort is required when using --deploy-name, --deploy-tag, \
               --deploy-activate, or --deploy-max-failures";
    let name = validate_deploy_flags(&None, &Some("n".into()), &[], false, None).unwrap_err();
    assert_eq!(name.to_string(), msg);
    let tag = validate_deploy_flags(&None, &None, &["t".to_string()], false, None).unwrap_err();
    assert_eq!(tag.to_string(), msg);
    let act = validate_deploy_flags(&None, &None, &[], true, None).unwrap_err();
    assert_eq!(act.to_string(), msg);
    let max = validate_deploy_flags(&None, &None, &[], false, Some(3)).unwrap_err();
    assert_eq!(max.to_string(), msg);
    assert!(validate_deploy_flags(&None, &None, &[], false, None).is_ok());
    assert!(validate_deploy_flags(
        &Some("c".into()),
        &Some("n".into()),
        &["t".to_string()],
        true,
        Some(3)
    )
    .is_ok());
}
