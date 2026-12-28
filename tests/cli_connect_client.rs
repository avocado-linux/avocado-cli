//! `commands::connect::client`: every `ConnectClient` call against a fake
//! Connect API that records method, path, query, headers and body, plus the
//! saved-login config I/O (profiles, env overrides, file permissions).
//!
//! The client is driven in-process through the library; the fake is the
//! shared `tests/support/fake_connect.rs`.

#[path = "support/fake_connect.rs"]
mod fake_connect;

use avocado_cli::commands::connect::client::*;
use avocado_cli::utils::update_repo::TargetFileInfo;
use fake_connect::{closed_url, credentials_json, write_credentials, FakeConnect, Recorded, Reply};
use serde_json::json;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const TOKEN: &str = "tok-123";
const ORG: &str = "org-1";

fn profile(url: &str) -> Profile {
    Profile {
        api_url: url.to_string(),
        token: TOKEN.to_string(),
        user: ProfileUser {
            email: "dev@example.com".into(),
            name: "Dev".into(),
        },
        created_at: "2026-01-01T00:00:00Z".into(),
        organization_id: None,
    }
}

fn client(api: &FakeConnect) -> ConnectClient {
    ConnectClient::from_profile(&profile(&api.base_url())).unwrap()
}

fn bearer(r: &Recorded) {
    assert_eq!(r.header("authorization"), Some("Bearer tok-123"));
}

fn data(v: serde_json::Value) -> Reply {
    Reply::json(200, json!({ "data": v }))
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_me_full_parses_user_orgs_and_token_and_sends_bearer() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({
            "user": {"email": "a@b.c", "name": "Ann"},
            "organizations": [{"id": "o1", "name": "Acme", "role": "admin"}],
            "token": {"name": "cli", "organization_id": "o1"},
        })),
    );
    let me = client(&api).get_me_full().await.unwrap();
    assert_eq!(
        (me.user.email.as_str(), me.user.name.as_str()),
        ("a@b.c", "Ann")
    );
    assert_eq!(me.organizations.len(), 1);
    assert_eq!(me.organizations[0].role, "admin");
    let t = me.token.unwrap();
    assert_eq!(
        (t.name.as_str(), t.organization_id.as_deref()),
        ("cli", Some("o1"))
    );
    bearer(&api.only_request("GET", "/api/me"));
}

#[tokio::test]
async fn get_me_full_without_orgs_or_token_defaults_to_empty_and_none() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/me",
        data(json!({"user": {"email": "a@b.c", "name": "Ann"}, "token": null})),
    );
    let me = client(&api).get_me_full().await.unwrap();
    assert!(me.organizations.is_empty());
    assert!(me.token.is_none());
}

#[tokio::test]
async fn get_me_full_reports_the_http_status_on_auth_failure() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::raw(401, "nope"));
    let err = client(&api).get_me_full().await.unwrap_err();
    assert_eq!(err.to_string(), "Auth check failed (HTTP 401 Unauthorized)");
}

#[tokio::test]
async fn get_me_full_errors_when_data_is_missing() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", Reply::json(200, json!({"nothing": 1})));
    let err = client(&api).get_me_full().await.unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn get_me_full_errors_when_user_is_missing() {
    let api = FakeConnect::start();
    api.on("GET", "/api/me", data(json!({"organizations": []})));
    let err = client(&api).get_me_full().await.unwrap_err();
    assert_eq!(err.to_string(), "Response missing data.user");
}

#[tokio::test]
async fn a_refused_connection_reports_the_failed_call() {
    let c = ConnectClient::from_profile(&profile(&closed_url())).unwrap();
    let err = c.get_me_full().await.unwrap_err();
    assert_eq!(err.to_string(), "Failed to connect to API");
}

#[tokio::test]
async fn create_org_token_posts_the_name_and_returns_token_and_org() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/api-tokens",
        data(json!({"token": {"token": "new-secret", "organization_id": "org-1"}})),
    );
    let (tok, org) = client(&api).create_org_token(ORG, "ci").await.unwrap();
    assert_eq!((tok.as_str(), org.as_str()), ("new-secret", "org-1"));
    let r = api.only_request("POST", "/api/orgs/org-1/api-tokens");
    bearer(&r);
    assert_eq!(r.json(), json!({"api_token": {"name": "ci"}}));
}

#[tokio::test]
async fn create_org_token_errors_when_the_token_is_missing() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/api-tokens",
        data(json!({"token": {"organization_id": "org-1"}})),
    );
    let err = client(&api).create_org_token(ORG, "ci").await.unwrap_err();
    assert_eq!(err.to_string(), "no token in create-org-token response");
}

#[tokio::test]
async fn create_org_token_errors_when_the_org_is_missing() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/api-tokens",
        data(json!({"token": {"token": "t"}})),
    );
    let err = client(&api).create_org_token(ORG, "ci").await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "no organization_id in create-org-token response"
    );
}

// ---------------------------------------------------------------------------
// Failure messages: every call names the operation, status and body
// ---------------------------------------------------------------------------

macro_rules! fails_with {
    ($name:ident, $method:literal, $path:literal, |$c:ident| $call:expr, $msg:literal) => {
        #[tokio::test]
        async fn $name() {
            let api = FakeConnect::start();
            api.on($method, $path, Reply::raw(500, "boom"));
            let $c = client(&api);
            let err = $call.await.unwrap_err();
            assert_eq!(err.to_string(), $msg);
            let r = api.only_request($method, $path);
            bearer(&r);
        }
    };
}

fn project_req() -> CreateProjectRequest {
    CreateProjectRequest {
        project: CreateProjectParams {
            name: "p".into(),
            description: None,
        },
    }
}
fn device_req() -> CreateDeviceRequest {
    CreateDeviceRequest {
        device: CreateDeviceParams {
            name: "d".into(),
            identifier: "id-1".into(),
        },
    }
}
fn cohort_req() -> CreateCohortRequest {
    CreateCohortRequest {
        cohort: CreateCohortParams {
            name: "c".into(),
            description: None,
        },
    }
}
fn claim_req() -> CreateClaimTokenRequest {
    CreateClaimTokenRequest {
        claim_token: CreateClaimTokenParams {
            name: "t".into(),
            cohort_id: None,
            max_uses: None,
            expires_at: None,
            tags: vec![],
            kind: None,
        },
    }
}
fn runtime_req() -> CreateRuntimeRequest {
    CreateRuntimeRequest {
        runtime: RuntimeParams {
            version: "1.0.0".into(),
            build_id: None,
            description: None,
            manifest: None,
            artifacts: vec![],
            delegated_targets_json: None,
            content_key_hex: None,
            content_keyid: None,
            config: None,
            lockfile: None,
        },
    }
}
fn deployment_req() -> CreateDeploymentRequest {
    CreateDeploymentRequest {
        deployment: CreateDeploymentParams {
            name: "dep".into(),
            cohort_id: "c1".into(),
            runtime_id: "r1".into(),
            description: None,
            filter_tags: vec![],
            max_failures: None,
        },
    }
}
fn complete_req() -> CompleteRuntimeRequest {
    CompleteRuntimeRequest { parts: vec![] }
}

fails_with!(
    create_org_token_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/api-tokens",
    |c| c.create_org_token(ORG, "n"),
    "Failed to create org-scoped token (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_projects_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/projects",
    |c| c.list_projects(ORG),
    "Failed to list projects (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_devices_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/devices",
    |c| c.list_devices(ORG),
    "Failed to list devices (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_cohorts_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/projects/p1/cohorts",
    |c| c.list_cohorts(ORG, "p1"),
    "Failed to list cohorts (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_claim_tokens_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/claim_tokens",
    |c| c.list_claim_tokens(ORG),
    "Failed to list claim tokens (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_project_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/projects",
    |c| c.create_project(ORG, &project_req()),
    "Failed to create project (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    delete_project_failure_includes_status_and_body,
    "DELETE",
    "/api/orgs/org-1/projects/p1",
    |c| c.delete_project(ORG, "p1"),
    "Failed to delete project (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_device_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/devices",
    |c| c.create_device(ORG, &device_req()),
    "Failed to create device (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    delete_device_failure_includes_status_and_body,
    "DELETE",
    "/api/orgs/org-1/devices/d1",
    |c| c.delete_device(ORG, "d1"),
    "Failed to delete device (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_cohort_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/projects/p1/cohorts",
    |c| c.create_cohort(ORG, "p1", &cohort_req()),
    "Failed to create cohort (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    delete_cohort_failure_includes_status_and_body,
    "DELETE",
    "/api/orgs/org-1/projects/p1/cohorts/c1",
    |c| c.delete_cohort(ORG, "p1", "c1"),
    "Failed to delete cohort (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_claim_token_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/claim_tokens",
    |c| c.create_claim_token(ORG, &claim_req()),
    "Failed to create claim token (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    delete_claim_token_failure_includes_status_and_body,
    "DELETE",
    "/api/orgs/org-1/claim_tokens/t1",
    |c| c.delete_claim_token(ORG, "t1"),
    "Failed to delete claim token (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_runtime_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/projects/p1/runtimes",
    |c| c.create_runtime(ORG, "p1", &runtime_req()),
    "Failed to create runtime (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    complete_runtime_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/projects/p1/runtimes/r1/complete",
    |c| c.complete_runtime(ORG, "p1", "r1", &complete_req()),
    "Failed to complete runtime (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    publish_runtime_failure_includes_status_and_body,
    "PUT",
    "/api/orgs/org-1/projects/p1/runtimes/r1",
    |c| c.publish_runtime(ORG, "p1", "r1"),
    "Failed to publish runtime (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    get_upload_urls_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/projects/p1/runtimes/r1/artifacts/img/upload-urls",
    |c| c.get_upload_urls(ORG, "p1", "r1", "img"),
    "Failed to get upload URLs (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    get_tuf_server_key_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/signing/server-key",
    |c| c.get_tuf_server_key(ORG),
    "Failed to fetch server key (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    sign_for_deploy_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/signing/sign-for-deploy",
    |c| c.sign_for_deploy(ORG, &[], "u1"),
    "Failed to sign deploy metadata (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    register_delegate_key_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/signing/keys",
    |c| c.register_delegate_key(
        ORG,
        &RegisterDelegateKeyRequest {
            public_key_hex: "ab".into(),
            key_type: None
        }
    ),
    "Failed to register delegate key (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    approve_delegate_key_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/signing/keys/approve",
    |c| c.approve_delegate_key(ORG, &ApproveDelegateKeyRequest { keyid: "k".into() }),
    "Failed to approve delegate key (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_delegate_keys_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/signing/keys",
    |c| c.list_delegate_keys(ORG, None),
    "Failed to list delegate keys (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    discard_staged_key_failure_includes_status_and_body,
    "DELETE",
    "/api/orgs/org-1/signing/keys/staged",
    |c| c.discard_staged_key(ORG, "k"),
    "Failed to discard staged key (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    get_trust_status_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/trust/status",
    |c| c.get_trust_status(ORG),
    "Failed to fetch trust status (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    propose_promote_root_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/trust/promote-root/propose",
    |c| c.propose_promote_root(ORG),
    "Failed to propose root promotion (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    commit_promote_root_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/trust/promote-root/commit",
    |c| c.commit_promote_root(ORG, &json!({})),
    "Failed to commit root promotion (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    rotate_server_key_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/trust/rotate-server-key",
    |c| c.rotate_server_key(ORG),
    "Failed to rotate server key (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    propose_rotate_server_key_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/trust/rotate-server-key/propose",
    |c| c.propose_rotate_server_key(ORG),
    "Failed to propose server key rotation (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    commit_rotate_server_key_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/trust/rotate-server-key/commit",
    |c| c.commit_rotate_server_key(ORG, &json!({})),
    "Failed to commit server key rotation (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    list_runtimes_failure_includes_status_and_body,
    "GET",
    "/api/orgs/org-1/projects/p1/runtimes",
    |c| c.list_runtimes(ORG, "p1", None),
    "Failed to list runtimes (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    create_deployment_failure_includes_status_and_body,
    "POST",
    "/api/orgs/org-1/projects/p1/deployments",
    |c| c.create_deployment(ORG, "p1", &deployment_req()),
    "Failed to create deployment (HTTP 500 Internal Server Error): boom"
);
fails_with!(
    activate_deployment_failure_includes_status_and_body,
    "PUT",
    "/api/orgs/org-1/projects/p1/deployments/dep1",
    |c| c.activate_deployment(ORG, "p1", "dep1"),
    "Failed to activate deployment (HTTP 500 Internal Server Error): boom"
);

// ---------------------------------------------------------------------------
// Resource listing and CRUD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_projects_returns_each_project_with_get_and_bearer() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([{"id": "p1", "name": "alpha"}, {"id": "p2", "name": "beta"}])),
    );
    let ps = client(&api).list_projects(ORG).await.unwrap();
    let got: Vec<_> = ps
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    assert_eq!(got, vec![("p1", "alpha"), ("p2", "beta")]);
    bearer(&api.only_request("GET", "/api/orgs/org-1/projects"));
}

#[tokio::test]
async fn list_projects_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        Reply::json(200, json!({})),
    );
    assert!(client(&api).list_projects(ORG).await.unwrap().is_empty());
}

#[tokio::test]
async fn list_devices_returns_fields_with_optional_ones_defaulted() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/devices",
        data(json!([
            {"id": "d1", "identifier": "ident-1", "name": "dev", "status": "claimed", "cohort_id": "c1"},
            {"id": "d2", "identifier": "ident-2"},
        ])),
    );
    let ds = client(&api).list_devices(ORG).await.unwrap();
    assert_eq!(ds[0].name.as_deref(), Some("dev"));
    assert_eq!(ds[0].status.as_deref(), Some("claimed"));
    assert_eq!(ds[0].cohort_id.as_deref(), Some("c1"));
    assert_eq!(
        (ds[1].identifier.as_str(), ds[1].name.clone()),
        ("ident-2", None)
    );
    bearer(&api.only_request("GET", "/api/orgs/org-1/devices"));
}

#[tokio::test]
async fn list_devices_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/devices",
        Reply::json(200, json!({})),
    );
    assert!(client(&api).list_devices(ORG).await.unwrap().is_empty());
}

#[tokio::test]
async fn list_cohorts_uses_the_project_path() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p9/cohorts",
        data(json!([{"id": "c1", "name": "stable"}])),
    );
    let cs = client(&api).list_cohorts(ORG, "p9").await.unwrap();
    assert_eq!((cs[0].id.as_str(), cs[0].name.as_str()), ("c1", "stable"));
    bearer(&api.only_request("GET", "/api/orgs/org-1/projects/p9/cohorts"));
}

#[tokio::test]
async fn list_cohorts_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p9/cohorts",
        Reply::json(200, json!({})),
    );
    assert!(client(&api)
        .list_cohorts(ORG, "p9")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn list_claim_tokens_parses_optional_fields_and_kind() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/claim_tokens",
        data(json!([
            {"id": "t1", "name": "n", "token": "secret", "cohort_id": "c1", "max_uses": 5,
             "expires_at": "2027-01-01T00:00:00Z", "kind": "vm"},
            {"id": "t2"},
        ])),
    );
    let ts = client(&api).list_claim_tokens(ORG).await.unwrap();
    assert_eq!(ts[0].max_uses, Some(5));
    assert_eq!(ts[0].kind.as_deref(), Some("vm"));
    assert_eq!(ts[0].token.as_deref(), Some("secret"));
    assert_eq!((ts[1].id.as_str(), ts[1].kind.clone()), ("t2", None));
    bearer(&api.only_request("GET", "/api/orgs/org-1/claim_tokens"));
}

#[tokio::test]
async fn list_claim_tokens_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/claim_tokens",
        Reply::json(200, json!({})),
    );
    assert!(client(&api)
        .list_claim_tokens(ORG)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn create_project_posts_the_request_and_omits_a_missing_description() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects",
        Reply::json(201, json!({"data": {"id": "p1", "name": "alpha"}})),
    );
    let p = client(&api)
        .create_project(ORG, &project_req())
        .await
        .unwrap();
    assert_eq!((p.id.as_str(), p.name.as_str()), ("p1", "alpha"));
    let r = api.only_request("POST", "/api/orgs/org-1/projects");
    bearer(&r);
    assert_eq!(r.json(), json!({"project": {"name": "p"}}));
}

#[tokio::test]
async fn create_project_with_a_description_sends_it() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects",
        Reply::json(201, json!({"data": {"id": "p1", "name": "alpha"}})),
    );
    let req = CreateProjectRequest {
        project: CreateProjectParams {
            name: "p".into(),
            description: Some("about".into()),
        },
    };
    client(&api).create_project(ORG, &req).await.unwrap();
    let r = api
        .requests_to("POST", "/api/orgs/org-1/projects")
        .remove(0);
    assert_eq!(
        r.json(),
        json!({"project": {"name": "p", "description": "about"}})
    );
}

#[tokio::test]
async fn create_project_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects",
        Reply::json(201, json!({})),
    );
    let err = client(&api)
        .create_project(ORG, &project_req())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn delete_project_sends_delete_to_the_project_path() {
    let api = FakeConnect::start();
    api.on("DELETE", "/api/orgs/org-1/projects/p1", Reply::empty(204));
    client(&api).delete_project(ORG, "p1").await.unwrap();
    let r = api.only_request("DELETE", "/api/orgs/org-1/projects/p1");
    bearer(&r);
    assert!(r.body.is_empty());
}

#[tokio::test]
async fn create_device_posts_name_and_identifier() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/devices",
        Reply::json(
            201,
            json!({"data": {"id": "d1", "identifier": "id-1", "name": "d"}}),
        ),
    );
    let d = client(&api)
        .create_device(ORG, &device_req())
        .await
        .unwrap();
    assert_eq!((d.id.as_str(), d.identifier.as_str()), ("d1", "id-1"));
    let r = api.only_request("POST", "/api/orgs/org-1/devices");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"device": {"name": "d", "identifier": "id-1"}})
    );
}

#[tokio::test]
async fn create_device_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/devices",
        Reply::json(201, json!({})),
    );
    let err = client(&api)
        .create_device(ORG, &device_req())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn delete_device_sends_delete_to_the_device_path() {
    let api = FakeConnect::start();
    api.on("DELETE", "/api/orgs/org-1/devices/d1", Reply::empty(204));
    client(&api).delete_device(ORG, "d1").await.unwrap();
    bearer(&api.only_request("DELETE", "/api/orgs/org-1/devices/d1"));
}

#[tokio::test]
async fn create_cohort_posts_to_the_project_cohorts_path() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/cohorts",
        Reply::json(201, json!({"data": {"id": "c1", "name": "c"}})),
    );
    let c = client(&api)
        .create_cohort(ORG, "p1", &cohort_req())
        .await
        .unwrap();
    assert_eq!((c.id.as_str(), c.name.as_str()), ("c1", "c"));
    let r = api.only_request("POST", "/api/orgs/org-1/projects/p1/cohorts");
    bearer(&r);
    assert_eq!(r.json(), json!({"cohort": {"name": "c"}}));
}

#[tokio::test]
async fn create_cohort_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/cohorts",
        Reply::json(201, json!({})),
    );
    let err = client(&api)
        .create_cohort(ORG, "p1", &cohort_req())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn delete_cohort_sends_delete_to_the_cohort_path() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        "/api/orgs/org-1/projects/p1/cohorts/c1",
        Reply::empty(204),
    );
    client(&api).delete_cohort(ORG, "p1", "c1").await.unwrap();
    bearer(&api.only_request("DELETE", "/api/orgs/org-1/projects/p1/cohorts/c1"));
}

#[tokio::test]
async fn create_claim_token_posts_all_set_fields() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/claim_tokens",
        Reply::json(201, json!({"data": {"id": "t1", "token": "secret"}})),
    );
    let req = CreateClaimTokenRequest {
        claim_token: CreateClaimTokenParams {
            name: "t".into(),
            cohort_id: Some("c1".into()),
            max_uses: Some(3),
            expires_at: Some("2099-01-01T00:00:00Z".into()),
            tags: vec!["a".into(), "b".into()],
            kind: Some("vm".into()),
        },
    };
    let t = client(&api).create_claim_token(ORG, &req).await.unwrap();
    assert_eq!(t.token.as_deref(), Some("secret"));
    let r = api.only_request("POST", "/api/orgs/org-1/claim_tokens");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"claim_token": {"name": "t", "cohort_id": "c1", "max_uses": 3,
            "expires_at": "2099-01-01T00:00:00Z", "tags": ["a", "b"], "kind": "vm"}})
    );
}

#[tokio::test]
async fn create_claim_token_omits_unset_optional_fields() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/claim_tokens",
        Reply::json(201, json!({"data": {"id": "t1"}})),
    );
    client(&api)
        .create_claim_token(ORG, &claim_req())
        .await
        .unwrap();
    let r = api
        .requests_to("POST", "/api/orgs/org-1/claim_tokens")
        .remove(0);
    assert_eq!(r.json(), json!({"claim_token": {"name": "t"}}));
}

#[tokio::test]
async fn create_claim_token_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/claim_tokens",
        Reply::json(201, json!({})),
    );
    let err = client(&api)
        .create_claim_token(ORG, &claim_req())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn delete_claim_token_sends_delete_to_the_token_path() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        "/api/orgs/org-1/claim_tokens/t1",
        Reply::empty(204),
    );
    client(&api).delete_claim_token(ORG, "t1").await.unwrap();
    bearer(&api.only_request("DELETE", "/api/orgs/org-1/claim_tokens/t1"));
}

// ---------------------------------------------------------------------------
// Reclaim requests
// ---------------------------------------------------------------------------

fn reclaim_json(status: &str) -> serde_json::Value {
    json!({"id": "rr1", "device_id": "dev-1", "status": status,
           "device": {"id": "dev-1", "identifier": "ident"}, "denied_reason": "no"})
}

#[tokio::test]
async fn list_reclaim_requests_without_filters_has_no_query() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/reclaim-requests",
        data(json!([reclaim_json("pending")])),
    );
    let rs = client(&api)
        .list_reclaim_requests(ORG, None, None)
        .await
        .unwrap();
    assert_eq!(rs[0].status, "pending");
    assert_eq!(rs[0].device.as_ref().unwrap().identifier, "ident");
    assert_eq!(rs[0].denied_reason.as_deref(), Some("no"));
    let r = api.only_request("GET", "/api/orgs/org-1/reclaim-requests");
    bearer(&r);
    assert_eq!(r.query, "");
}

#[tokio::test]
async fn list_reclaim_requests_with_both_filters_sends_status_then_device_id() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/org-1/reclaim-requests", data(json!([])));
    client(&api)
        .list_reclaim_requests(
            ORG,
            Some("pending"),
            Some("0b0c9b6e-0000-4000-8000-000000000001"),
        )
        .await
        .unwrap();
    let r = api.only_request("GET", "/api/orgs/org-1/reclaim-requests");
    assert_eq!(
        r.query,
        "status=pending&device_id=0b0c9b6e-0000-4000-8000-000000000001"
    );
}

#[tokio::test]
async fn list_reclaim_requests_with_only_a_device_filter_starts_the_query_with_it() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/org-1/reclaim-requests", data(json!([])));
    client(&api)
        .list_reclaim_requests(ORG, None, Some("dev-1"))
        .await
        .unwrap();
    let r = api.only_request("GET", "/api/orgs/org-1/reclaim-requests");
    assert_eq!(r.query, "device_id=dev-1");
}

#[tokio::test]
async fn list_reclaim_requests_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/reclaim-requests",
        Reply::json(200, json!({})),
    );
    let rs = client(&api)
        .list_reclaim_requests(ORG, None, None)
        .await
        .unwrap();
    assert!(rs.is_empty());
}

#[tokio::test]
async fn list_reclaim_requests_maps_401_to_a_login_hint() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/reclaim-requests",
        Reply::raw(401, "x"),
    );
    let err = client(&api)
        .list_reclaim_requests(ORG, None, None)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to list reclaim requests: not authenticated (run 'avocado connect auth login')"
    );
}

#[tokio::test]
async fn list_reclaim_requests_maps_403_to_a_scope_hint() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/reclaim-requests",
        Reply::raw(403, "x"),
    );
    let err = client(&api)
        .list_reclaim_requests(ORG, None, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().starts_with(
            "Failed to list reclaim requests: not authorized for this organization (your CLI token is scoped to a different org"
        ),
        "{err}"
    );
}

#[tokio::test]
async fn list_reclaim_requests_falls_back_to_status_and_body_for_unknown_errors() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/reclaim-requests",
        Reply::raw(500, "kaput"),
    );
    let err = client(&api)
        .list_reclaim_requests(ORG, None, None)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to list reclaim requests: HTTP 500 Internal Server Error: kaput"
    );
}

#[tokio::test]
async fn approve_reclaim_request_posts_with_no_body_and_returns_the_request() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/approve",
        data(reclaim_json("approved")),
    );
    let r = client(&api)
        .approve_reclaim_request(ORG, "rr1")
        .await
        .unwrap();
    assert_eq!((r.id.as_str(), r.status.as_str()), ("rr1", "approved"));
    let rec = api.only_request("POST", "/api/orgs/org-1/reclaim-requests/rr1/approve");
    bearer(&rec);
    assert!(rec.body.is_empty());
}

#[tokio::test]
async fn approve_reclaim_request_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/approve",
        Reply::json(200, json!({})),
    );
    let err = client(&api)
        .approve_reclaim_request(ORG, "rr1")
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

async fn approve_error(code: &str, status: u16) -> String {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/approve",
        Reply::json(status, json!({"error": code})),
    );
    client(&api)
        .approve_reclaim_request(ORG, "rr1")
        .await
        .unwrap_err()
        .to_string()
}

#[tokio::test]
async fn approve_reclaim_request_maps_known_422_codes_to_readable_messages() {
    let cases = [
        (
            "not_pending",
            "request is not pending (already approved, denied, completed, or expired)",
        ),
        ("not_denied", "only denied reclaim requests can be deleted"),
        (
            "claim_token_unavailable",
            "the originating claim token is no longer available",
        ),
        ("expired_token", "the originating claim token has expired"),
        (
            "invalid_token",
            "the originating claim token is no longer valid",
        ),
        ("invalid_device_id", "--device-id must be a valid UUID"),
    ];
    for (code, msg) in cases {
        assert_eq!(
            approve_error(code, 422).await,
            format!("Failed to approve reclaim request: {msg}"),
            "code {code}"
        );
    }
}

#[tokio::test]
async fn approve_reclaim_request_maps_404_and_leaves_unknown_422_raw() {
    assert_eq!(
        approve_error("anything", 404).await,
        "Failed to approve reclaim request: reclaim request not found"
    );
    let unknown = approve_error("weird", 422).await;
    assert_eq!(
        unknown,
        "Failed to approve reclaim request: HTTP 422 Unprocessable Entity: {\"error\":\"weird\"}"
    );
}

#[tokio::test]
async fn deny_reclaim_request_with_a_reason_posts_it_as_json() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/deny",
        data(reclaim_json("denied")),
    );
    let r = client(&api)
        .deny_reclaim_request(ORG, "rr1", Some("not ours"))
        .await
        .unwrap();
    assert_eq!(r.status, "denied");
    let rec = api.only_request("POST", "/api/orgs/org-1/reclaim-requests/rr1/deny");
    bearer(&rec);
    assert_eq!(rec.json(), json!({"reason": "not ours"}));
}

#[tokio::test]
async fn deny_reclaim_request_without_a_reason_sends_no_body() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/deny",
        data(reclaim_json("denied")),
    );
    client(&api)
        .deny_reclaim_request(ORG, "rr1", None)
        .await
        .unwrap();
    let rec = api.only_request("POST", "/api/orgs/org-1/reclaim-requests/rr1/deny");
    assert!(rec.body.is_empty());
    assert_eq!(rec.header("content-type"), None);
}

#[tokio::test]
async fn deny_reclaim_request_failure_names_the_deny_action() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/reclaim-requests/rr1/deny",
        Reply::json(422, json!({"error": "not_pending"})),
    );
    let err = client(&api)
        .deny_reclaim_request(ORG, "rr1", None)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Failed to deny reclaim request: request is not pending (already approved, denied, completed, or expired)"
    );
}

#[tokio::test]
async fn delete_reclaim_request_sends_delete_and_succeeds_on_204() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        "/api/orgs/org-1/reclaim-requests/rr1",
        Reply::empty(204),
    );
    client(&api)
        .delete_reclaim_request(ORG, "rr1")
        .await
        .unwrap();
    bearer(&api.only_request("DELETE", "/api/orgs/org-1/reclaim-requests/rr1"));
}

#[tokio::test]
async fn delete_reclaim_request_failure_is_the_bare_mapped_message() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        "/api/orgs/org-1/reclaim-requests/rr1",
        Reply::json(422, json!({"error": "not_denied"})),
    );
    let err = client(&api)
        .delete_reclaim_request(ORG, "rr1")
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "only denied reclaim requests can be deleted"
    );
}

// ---------------------------------------------------------------------------
// Runtimes: create / upload / complete / publish
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_runtime_posts_the_artifacts_and_parses_upload_specs() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/runtimes",
        Reply::json(
            201,
            json!({"data": {"id": "r1", "version": "1.0.0", "status": "draft",
                "artifacts": [{"image_id": "img", "upload_id": "up1",
                    "parts": [{"part_number": 1, "upload_url": "http://s3/1"}],
                    "sbom_upload_url": "http://s3/sbom"}]}}),
        ),
    );
    let req = CreateRuntimeRequest {
        runtime: RuntimeParams {
            version: "1.0.0".into(),
            build_id: Some("b1".into()),
            description: None,
            manifest: Some(json!({"k": "v"})),
            artifacts: vec![ArtifactParam {
                image_id: "img".into(),
                size_bytes: 10,
                sha256: "abc".into(),
                part_size: 5,
                part_checksums: vec!["x".into(), "y".into()],
                sbom: Some(SbomDeclaration {
                    digest: "dd".into(),
                    size_bytes: 3,
                }),
            }],
            delegated_targets_json: Some("{}".into()),
            content_key_hex: Some("ck".into()),
            content_keyid: Some("kid".into()),
            config: Some(json!({"c": 1})),
            lockfile: Some(json!({"l": 2})),
        },
    };
    let d = client(&api).create_runtime(ORG, "p1", &req).await.unwrap();
    assert_eq!((d.id.as_str(), d.status.as_str()), ("r1", "draft"));
    assert_eq!(d.artifacts[0].upload_id.as_deref(), Some("up1"));
    assert_eq!(d.artifacts[0].parts[0].upload_url, "http://s3/1");
    assert_eq!(
        d.artifacts[0].sbom_upload_url.as_deref(),
        Some("http://s3/sbom")
    );
    let r = api.only_request("POST", "/api/orgs/org-1/projects/p1/runtimes");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"runtime": {
            "version": "1.0.0", "build_id": "b1", "manifest": {"k": "v"},
            "artifacts": [{"image_id": "img", "size_bytes": 10, "sha256": "abc",
                "part_size": 5, "part_checksums": ["x", "y"],
                "sbom": {"digest": "dd", "size_bytes": 3}}],
            "delegated_targets_json": "{}", "content_key_hex": "ck",
            "content_keyid": "kid", "config": {"c": 1}, "lockfile": {"l": 2}}})
    );
}

#[tokio::test]
async fn create_runtime_omits_unset_optionals_from_the_request() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/runtimes",
        data(json!({"id": "r1", "version": "1.0.0", "status": "draft"})),
    );
    let d = client(&api)
        .create_runtime(ORG, "p1", &runtime_req())
        .await
        .unwrap();
    assert!(d.artifacts.is_empty());
    let r = api.only_request("POST", "/api/orgs/org-1/projects/p1/runtimes");
    assert_eq!(
        r.json(),
        json!({"runtime": {"version": "1.0.0", "artifacts": []}})
    );
}

#[tokio::test]
async fn upload_part_puts_the_bytes_with_the_checksum_header_and_returns_the_etag() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/s3/part1",
        Reply::empty(200).header("etag", "\"etag-1\""),
    );
    let etag = client(&api)
        .upload_part(&api.url("/s3/part1"), b"hello".to_vec(), "sum==")
        .await
        .unwrap();
    assert_eq!(etag, "\"etag-1\"");
    let r = api.only_request("PUT", "/s3/part1");
    assert_eq!(r.body, b"hello");
    assert_eq!(r.header("x-amz-checksum-sha256"), Some("sum=="));
    // Presigned URLs carry their own auth: the bearer token must not leak to them.
    assert_eq!(r.header("authorization"), None);
}

#[tokio::test]
async fn upload_part_with_progress_streams_the_body_and_advances_the_bar() {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/part2", Reply::empty(200).header("etag", "e2"));
    let pb = indicatif::ProgressBar::hidden();
    pb.set_length(100_000);
    let body = vec![7u8; 100_000];
    let etag = client(&api)
        .upload_part_with_progress(&api.url("/s3/part2"), body.clone(), "s2", Some(&pb))
        .await
        .unwrap();
    assert_eq!(etag, "e2");
    assert_eq!(pb.position(), 100_000);
    let r = api.only_request("PUT", "/s3/part2");
    assert_eq!(r.body, body);
    assert_eq!(r.header("content-length"), Some("100000"));
    assert_eq!(r.header("x-amz-checksum-sha256"), Some("s2"));
}

#[tokio::test]
async fn upload_part_without_an_etag_header_is_an_error() {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/p", Reply::empty(200));
    let err = client(&api)
        .upload_part(&api.url("/s3/p"), vec![1], "s")
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "S3 response missing ETag header");
}

#[tokio::test]
async fn upload_part_with_a_non_text_etag_is_an_error() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/s3/p",
        Reply::empty(200).header("etag", "caf\u{e9}"),
    );
    let err = client(&api)
        .upload_part(&api.url("/s3/p"), vec![1], "s")
        .await
        .unwrap_err();
    assert!(
        err.to_string().starts_with("Invalid ETag header: "),
        "{err}"
    );
}

#[tokio::test]
async fn upload_part_expired_token_is_classified_as_url_expired() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/s3/p",
        Reply::raw(400, "<Error><Code>ExpiredToken</Code></Error>"),
    );
    let err = client(&api)
        .upload_part(&api.url("/s3/p"), vec![1], "s")
        .await
        .unwrap_err();
    match err {
        UploadPartError::UrlExpired { status, body } => {
            assert_eq!(status, 400);
            assert!(body.contains("ExpiredToken"));
        }
        other => panic!("expected UrlExpired, got {other:?}"),
    }
}

#[tokio::test]
async fn upload_part_signature_mismatch_is_a_plain_http_error() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/s3/p",
        Reply::raw(403, "<Code>SignatureDoesNotMatch</Code>"),
    );
    let err = client(&api)
        .upload_part(&api.url("/s3/p"), vec![1], "s")
        .await
        .unwrap_err();
    match err {
        UploadPartError::HttpError { status, body } => {
            assert_eq!(status, 403);
            assert!(body.contains("SignatureDoesNotMatch"));
        }
        other => panic!("expected HttpError, got {other:?}"),
    }
}

#[tokio::test]
async fn upload_part_to_a_closed_port_is_an_other_error_naming_the_upload() {
    let c = ConnectClient::from_profile(&profile("http://unused")).unwrap();
    let err = c
        .upload_part(&format!("{}/x", closed_url()), vec![1], "s")
        .await
        .unwrap_err();
    match err {
        UploadPartError::Other(e) => {
            assert!(e.to_string().starts_with("Failed to upload part: "), "{e}")
        }
        other => panic!("expected Other, got {other:?}"),
    }
}

#[tokio::test]
async fn upload_part_with_progress_to_a_closed_port_is_an_other_error() {
    let c = ConnectClient::from_profile(&profile("http://unused")).unwrap();
    let pb = indicatif::ProgressBar::hidden();
    let err = c
        .upload_part_with_progress(&format!("{}/x", closed_url()), vec![1], "s", Some(&pb))
        .await
        .unwrap_err();
    assert!(matches!(err, UploadPartError::Other(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("Failed to upload part: "),
        "{err}"
    );
}

#[tokio::test]
async fn upload_sbom_fragment_puts_json_content_type_without_bearer() {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/sbom", Reply::empty(200));
    client(&api)
        .upload_sbom_fragment(&api.url("/s3/sbom"), b"{\"a\":1}".to_vec())
        .await
        .unwrap();
    let r = api.only_request("PUT", "/s3/sbom");
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.body, b"{\"a\":1}");
    assert_eq!(r.header("authorization"), None);
}

#[tokio::test]
async fn upload_sbom_fragment_expired_url_is_classified_for_refresh() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/s3/sbom",
        Reply::raw(403, "<Code>RequestExpired</Code>"),
    );
    let err = client(&api)
        .upload_sbom_fragment(&api.url("/s3/sbom"), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(err, UploadPartError::UrlExpired { status: 403, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn upload_sbom_fragment_other_failure_is_an_http_error() {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/sbom", Reply::raw(500, "bad"));
    let err = client(&api)
        .upload_sbom_fragment(&api.url("/s3/sbom"), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(err, UploadPartError::HttpError { status: 500, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn upload_sbom_fragment_to_a_closed_port_is_an_other_error() {
    let c = ConnectClient::from_profile(&profile("http://unused")).unwrap();
    let err = c
        .upload_sbom_fragment(&format!("{}/x", closed_url()), vec![])
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("Failed to upload SBOM fragment: "),
        "{err}"
    );
}

#[tokio::test]
async fn upload_part_retry_sequence_fails_then_succeeds() {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/r", Reply::raw(500, "try again"));
    api.on("PUT", "/s3/r", Reply::empty(200).header("etag", "ok"));
    let c = client(&api);
    let first = c
        .upload_part(&api.url("/s3/r"), vec![1], "s")
        .await
        .unwrap_err();
    assert!(matches!(
        first,
        UploadPartError::HttpError { status: 500, .. }
    ));
    assert_eq!(
        c.upload_part(&api.url("/s3/r"), vec![1], "s")
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(api.requests_to("PUT", "/s3/r").len(), 2);
}

#[tokio::test]
async fn a_delayed_reply_is_still_delivered_to_the_client() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects",
        data(json!([])).delay(Duration::from_millis(150)),
    );
    let t = std::time::Instant::now();
    client(&api).list_projects(ORG).await.unwrap();
    assert!(t.elapsed() >= Duration::from_millis(150));
}

#[tokio::test]
async fn json_helper_sends_method_path_bearer_and_body_and_returns_the_parsed_reply() {
    let api = FakeConnect::start();
    api.on(
        "PATCH",
        "/api/custom",
        Reply::json(200, json!({"ok": true})),
    );
    let v = client(&api)
        .json(
            reqwest::Method::PATCH,
            "/api/custom",
            Some(&json!({"a": 1})),
        )
        .await
        .unwrap();
    assert_eq!(v, json!({"ok": true}));
    let r = api.only_request("PATCH", "/api/custom");
    bearer(&r);
    assert_eq!(r.json(), json!({"a": 1}));
}

#[tokio::test]
async fn json_helper_without_a_body_sends_none_and_non_json_reply_is_null() {
    let api = FakeConnect::start();
    api.on("DELETE", "/api/custom", Reply::empty(204));
    let v = client(&api)
        .json(reqwest::Method::DELETE, "/api/custom", None)
        .await
        .unwrap();
    assert_eq!(v, serde_json::Value::Null);
    assert!(api.only_request("DELETE", "/api/custom").body.is_empty());
}

#[tokio::test]
async fn json_helper_failure_names_method_path_status_and_body() {
    let api = FakeConnect::start();
    api.on("GET", "/api/custom", Reply::raw(409, "conflict!"));
    let err = client(&api)
        .json(reqwest::Method::GET, "/api/custom", None)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "GET /api/custom failed (HTTP 409 Conflict): conflict!"
    );
}

#[tokio::test]
async fn json_helper_connection_failure_names_method_and_path() {
    let c = ConnectClient::from_profile(&profile(&closed_url())).unwrap();
    let err = c
        .json(reqwest::Method::POST, "/api/custom", None)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "POST /api/custom");
}

#[tokio::test]
async fn complete_runtime_posts_the_parts_and_returns_the_summary() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/runtimes/r1/complete",
        data(json!({"id": "r1", "version": "1.0.0", "status": "draft"})),
    );
    let req = CompleteRuntimeRequest {
        parts: vec![BlobParts {
            image_id: "img".into(),
            parts: vec![CompletedPart {
                part_number: 1,
                etag: "e".into(),
                checksum_sha256: "c".into(),
            }],
        }],
    };
    let s = client(&api)
        .complete_runtime(ORG, "p1", "r1", &req)
        .await
        .unwrap();
    assert_eq!((s.id.as_str(), s.status.as_str()), ("r1", "draft"));
    let r = api.only_request("POST", "/api/orgs/org-1/projects/p1/runtimes/r1/complete");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"parts": [{"image_id": "img",
            "parts": [{"part_number": 1, "etag": "e", "checksum_sha256": "c"}]}]})
    );
}

#[tokio::test]
async fn publish_runtime_puts_the_published_status() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/api/orgs/org-1/projects/p1/runtimes/r1",
        data(json!({"id": "r1", "version": "1.0.0", "status": "published"})),
    );
    let s = client(&api).publish_runtime(ORG, "p1", "r1").await.unwrap();
    assert_eq!(s.status, "published");
    let r = api.only_request("PUT", "/api/orgs/org-1/projects/p1/runtimes/r1");
    bearer(&r);
    assert_eq!(r.json(), json!({"runtime": {"status": "published"}}));
}

#[tokio::test]
async fn get_upload_urls_returns_parts_and_sbom_url() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/runtimes/r1/artifacts/img/upload-urls",
        data(json!({"image_id": "img",
            "parts": [{"part_number": 2, "upload_url": "http://s3/2"}],
            "sbom_upload_url": "http://s3/sbom"})),
    );
    let u = client(&api)
        .get_upload_urls(ORG, "p1", "r1", "img")
        .await
        .unwrap();
    assert_eq!(u.image_id, "img");
    assert_eq!(
        (u.parts[0].part_number, u.parts[0].upload_url.as_str()),
        (2, "http://s3/2")
    );
    assert_eq!(u.sbom_upload_url.as_deref(), Some("http://s3/sbom"));
    bearer(&api.only_request(
        "GET",
        "/api/orgs/org-1/projects/p1/runtimes/r1/artifacts/img/upload-urls",
    ));
}

// ---------------------------------------------------------------------------
// Signing and trust
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_tuf_server_key_returns_key_and_id() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/signing/server-key",
        data(json!({"public_key_hex": "abcd", "keyid": "kid1"})),
    );
    let k = client(&api).get_tuf_server_key(ORG).await.unwrap();
    assert_eq!(
        (k.public_key_hex.as_str(), k.keyid.as_str()),
        ("abcd", "kid1")
    );
    bearer(&api.only_request("GET", "/api/orgs/org-1/signing/server-key"));
}

#[tokio::test]
async fn sign_for_deploy_posts_targets_and_runtime_uuid() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/signing/sign-for-deploy",
        data(json!({"targets_json": "T", "snapshot_json": "S",
            "timestamp_json": "TS", "delegated_targets_json": "D"})),
    );
    let targets = vec![TargetFileInfo {
        name: "a.img".into(),
        sha256: "ff".into(),
        size: 9,
    }];
    let s = client(&api)
        .sign_for_deploy(ORG, &targets, "uuid-1")
        .await
        .unwrap();
    assert_eq!(
        (
            s.targets_json.as_str(),
            s.snapshot_json.as_str(),
            s.timestamp_json.as_str(),
            s.delegated_targets_json.as_str()
        ),
        ("T", "S", "TS", "D")
    );
    let r = api.only_request("POST", "/api/orgs/org-1/signing/sign-for-deploy");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"targets": [{"name": "a.img", "sha256": "ff", "size": 9}], "runtime_uuid": "uuid-1"})
    );
}

fn key_json(status: &str) -> serde_json::Value {
    json!({"keyid": "k1", "status": status, "key_type": "ed25519"})
}

#[tokio::test]
async fn register_delegate_key_posts_hex_and_optional_type() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/signing/keys",
        data(key_json("staged")),
    );
    let req = RegisterDelegateKeyRequest {
        public_key_hex: "ab12".into(),
        key_type: Some("ed25519".into()),
    };
    let k = client(&api).register_delegate_key(ORG, &req).await.unwrap();
    assert_eq!(
        (k.keyid.as_str(), k.status.as_str(), k.key_type.as_str()),
        ("k1", "staged", "ed25519")
    );
    let r = api.only_request("POST", "/api/orgs/org-1/signing/keys");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"public_key_hex": "ab12", "key_type": "ed25519"})
    );
}

#[tokio::test]
async fn register_delegate_key_omits_an_unset_key_type() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/signing/keys",
        data(key_json("staged")),
    );
    let req = RegisterDelegateKeyRequest {
        public_key_hex: "ab12".into(),
        key_type: None,
    };
    client(&api).register_delegate_key(ORG, &req).await.unwrap();
    let r = api
        .requests_to("POST", "/api/orgs/org-1/signing/keys")
        .remove(0);
    assert_eq!(r.json(), json!({"public_key_hex": "ab12"}));
}

#[tokio::test]
async fn approve_delegate_key_posts_the_keyid() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/signing/keys/approve",
        data(key_json("active")),
    );
    let k = client(&api)
        .approve_delegate_key(ORG, &ApproveDelegateKeyRequest { keyid: "k1".into() })
        .await
        .unwrap();
    assert_eq!(k.status, "active");
    let r = api.only_request("POST", "/api/orgs/org-1/signing/keys/approve");
    bearer(&r);
    assert_eq!(r.json(), json!({"keyid": "k1"}));
}

#[tokio::test]
async fn list_delegate_keys_without_a_filter_has_no_query() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/signing/keys",
        data(json!([key_json("active"),
            {"keyid": "k2", "status": "staged", "key_type": "ed25519",
             "user_id": "u1", "activated_at": "2026-02-02T00:00:00Z"}])),
    );
    let ks = client(&api).list_delegate_keys(ORG, None).await.unwrap();
    assert_eq!(ks.len(), 2);
    assert_eq!(ks[1].user_id.as_deref(), Some("u1"));
    assert_eq!(ks[1].activated_at.as_deref(), Some("2026-02-02T00:00:00Z"));
    let r = api.only_request("GET", "/api/orgs/org-1/signing/keys");
    bearer(&r);
    assert_eq!(r.query, "");
}

#[tokio::test]
async fn list_delegate_keys_with_a_type_filters_by_key_type() {
    let api = FakeConnect::start();
    api.on("GET", "/api/orgs/org-1/signing/keys", data(json!([])));
    client(&api)
        .list_delegate_keys(ORG, Some("ed25519"))
        .await
        .unwrap();
    let r = api.only_request("GET", "/api/orgs/org-1/signing/keys");
    assert_eq!(r.query, "key_type=ed25519");
}

#[tokio::test]
async fn discard_staged_key_deletes_with_the_keyid_in_the_query() {
    let api = FakeConnect::start();
    api.on(
        "DELETE",
        "/api/orgs/org-1/signing/keys/staged",
        Reply::empty(204),
    );
    client(&api).discard_staged_key(ORG, "k9").await.unwrap();
    let r = api.only_request("DELETE", "/api/orgs/org-1/signing/keys/staged");
    bearer(&r);
    assert_eq!(r.query, "keyid=k9");
}

#[tokio::test]
async fn get_trust_status_parses_the_unwrapped_body() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/trust/status",
        Reply::json(
            200,
            json!({"current_root_version": 3, "setup_complete": true, "root_rotated": false,
                "security_level": 2, "has_pending_promotion": true,
                "root_version_distribution": [{"root_version": 3, "count": 7}],
                "total_tracked_devices": 9, "stale_device_count": 2}),
        ),
    );
    let t = client(&api).get_trust_status(ORG).await.unwrap();
    assert_eq!((t.current_root_version, t.security_level), (3, 2));
    assert!(t.setup_complete && !t.root_rotated && t.has_pending_promotion);
    assert_eq!(
        (
            t.root_version_distribution[0].root_version,
            t.root_version_distribution[0].count
        ),
        (3, 7)
    );
    assert_eq!((t.total_tracked_devices, t.stale_device_count), (9, 2));
    bearer(&api.only_request("GET", "/api/orgs/org-1/trust/status"));
}

#[tokio::test]
async fn propose_promote_root_posts_and_returns_the_pending_root() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/propose",
        data(json!({"pending_root_json": "{root}", "version": 4})),
    );
    let p = client(&api).propose_promote_root(ORG).await.unwrap();
    assert_eq!((p.pending_root_json.as_str(), p.version), ("{root}", 4));
    let r = api.only_request("POST", "/api/orgs/org-1/trust/promote-root/propose");
    bearer(&r);
    assert!(r.body.is_empty());
}

#[tokio::test]
async fn commit_promote_root_wraps_the_signature() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/trust/promote-root/commit",
        data(json!({"version": 4, "security_level": 2})),
    );
    let c = client(&api)
        .commit_promote_root(ORG, &json!({"keyid": "k", "sig": "s"}))
        .await
        .unwrap();
    assert_eq!((c.version, c.security_level), (4, 2));
    let r = api.only_request("POST", "/api/orgs/org-1/trust/promote-root/commit");
    bearer(&r);
    assert_eq!(r.json(), json!({"signature": {"keyid": "k", "sig": "s"}}));
}

#[tokio::test]
async fn rotate_server_key_posts_and_returns_the_new_version() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key",
        data(json!({"version": 8})),
    );
    let r = client(&api).rotate_server_key(ORG).await.unwrap();
    assert_eq!(r.version, 8);
    let rec = api.only_request("POST", "/api/orgs/org-1/trust/rotate-server-key");
    bearer(&rec);
    assert!(rec.body.is_empty());
}

#[tokio::test]
async fn propose_rotate_server_key_posts_to_the_propose_path() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/propose",
        data(json!({"pending_root_json": "{r2}", "version": 5})),
    );
    let p = client(&api).propose_rotate_server_key(ORG).await.unwrap();
    assert_eq!((p.pending_root_json.as_str(), p.version), ("{r2}", 5));
    bearer(&api.only_request("POST", "/api/orgs/org-1/trust/rotate-server-key/propose"));
}

#[tokio::test]
async fn commit_rotate_server_key_wraps_the_signature() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/trust/rotate-server-key/commit",
        data(json!({"version": 6, "security_level": 2})),
    );
    let c = client(&api)
        .commit_rotate_server_key(ORG, &json!("sig-value"))
        .await
        .unwrap();
    assert_eq!((c.version, c.security_level), (6, 2));
    let r = api.only_request("POST", "/api/orgs/org-1/trust/rotate-server-key/commit");
    bearer(&r);
    assert_eq!(r.json(), json!({"signature": "sig-value"}));
}

// ---------------------------------------------------------------------------
// Runtimes listing and deployments
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_runtimes_without_a_status_has_no_query() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/runtimes",
        data(
            json!([{"id": "r1", "version": "1.0.0", "status": "published",
            "build_id": "b", "display_version": "1.0.0-b", "sbom_state": "ready"}]),
        ),
    );
    let rs = client(&api).list_runtimes(ORG, "p1", None).await.unwrap();
    assert_eq!(
        (rs[0].id.as_str(), rs[0].status.as_str()),
        ("r1", "published")
    );
    assert_eq!(rs[0].build_id.as_deref(), Some("b"));
    assert_eq!(rs[0].display_version.as_deref(), Some("1.0.0-b"));
    assert_eq!(rs[0].sbom_state.as_deref(), Some("ready"));
    let r = api.only_request("GET", "/api/orgs/org-1/projects/p1/runtimes");
    bearer(&r);
    assert_eq!(r.query, "");
}

#[tokio::test]
async fn list_runtimes_with_a_status_filters_by_it() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/runtimes",
        data(json!([])),
    );
    client(&api)
        .list_runtimes(ORG, "p1", Some("draft"))
        .await
        .unwrap();
    let r = api.only_request("GET", "/api/orgs/org-1/projects/p1/runtimes");
    assert_eq!(r.query, "status=draft");
}

#[tokio::test]
async fn list_runtimes_without_data_is_an_empty_list() {
    let api = FakeConnect::start();
    api.on(
        "GET",
        "/api/orgs/org-1/projects/p1/runtimes",
        Reply::json(200, json!({})),
    );
    assert!(client(&api)
        .list_runtimes(ORG, "p1", None)
        .await
        .unwrap()
        .is_empty());
}

fn deployment_json(status: &str) -> serde_json::Value {
    json!({"id": "dep1", "name": "dep", "status": status, "cohort_id": "c1",
           "runtime_id": "r1", "filter_tags": ["x"], "is_targeted": true})
}

#[tokio::test]
async fn create_deployment_posts_the_deployment_and_returns_it() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/deployments",
        Reply::json(201, json!({"data": deployment_json("draft")})),
    );
    let req = CreateDeploymentRequest {
        deployment: CreateDeploymentParams {
            name: "dep".into(),
            cohort_id: "c1".into(),
            runtime_id: "r1".into(),
            description: Some("why".into()),
            filter_tags: vec!["x".into()],
            max_failures: None,
        },
    };
    let d = client(&api)
        .create_deployment(ORG, "p1", &req)
        .await
        .unwrap();
    assert_eq!((d.id.as_str(), d.status.as_str()), ("dep1", "draft"));
    assert_eq!(d.filter_tags, Some(vec!["x".to_string()]));
    assert!(d.is_targeted);
    let r = api.only_request("POST", "/api/orgs/org-1/projects/p1/deployments");
    bearer(&r);
    assert_eq!(
        r.json(),
        json!({"deployment": {"name": "dep", "cohort_id": "c1", "runtime_id": "r1",
            "description": "why", "filter_tags": ["x"]}})
    );
}

#[tokio::test]
async fn create_deployment_omits_unset_optionals() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/deployments",
        Reply::json(201, json!({"data": deployment_json("draft")})),
    );
    client(&api)
        .create_deployment(ORG, "p1", &deployment_req())
        .await
        .unwrap();
    let r = api
        .requests_to("POST", "/api/orgs/org-1/projects/p1/deployments")
        .remove(0);
    assert_eq!(
        r.json(),
        json!({"deployment": {"name": "dep", "cohort_id": "c1", "runtime_id": "r1"}})
    );
}

#[tokio::test]
async fn create_deployment_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "POST",
        "/api/orgs/org-1/projects/p1/deployments",
        Reply::json(201, json!({})),
    );
    let err = client(&api)
        .create_deployment(ORG, "p1", &deployment_req())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

#[tokio::test]
async fn activate_deployment_puts_the_active_status() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/api/orgs/org-1/projects/p1/deployments/dep1",
        data(deployment_json("active")),
    );
    let d = client(&api)
        .activate_deployment(ORG, "p1", "dep1")
        .await
        .unwrap();
    assert_eq!(d.status, "active");
    let r = api.only_request("PUT", "/api/orgs/org-1/projects/p1/deployments/dep1");
    bearer(&r);
    assert_eq!(r.json(), json!({"deployment": {"status": "active"}}));
}

#[tokio::test]
async fn activate_deployment_errors_when_the_response_has_no_data() {
    let api = FakeConnect::start();
    api.on(
        "PUT",
        "/api/orgs/org-1/projects/p1/deployments/dep1",
        Reply::json(200, json!({})),
    );
    let err = client(&api)
        .activate_deployment(ORG, "p1", "dep1")
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Response missing data");
}

// ---------------------------------------------------------------------------
// Upload error classification (pure)
// ---------------------------------------------------------------------------

#[test]
fn upload_error_classification_matches_each_s3_expiry_signal() {
    let expired = [
        (400, "<Code>ExpiredToken</Code>"),
        (403, "<Code>RequestExpired</Code>"),
        (403, "Request has expired"),
    ];
    for (status, body) in expired {
        assert!(
            matches!(
                classify_upload_part_error_pub(status, body),
                UploadPartError::UrlExpired { .. }
            ),
            "{status} {body}"
        );
    }
    let not_expired = [
        (403, "<Code>SignatureDoesNotMatch</Code>"),
        (400, "<Code>RequestExpired</Code>"),
        (500, "<Code>ExpiredToken</Code>"),
    ];
    for (status, body) in not_expired {
        assert!(
            matches!(
                classify_upload_part_error_pub(status, body),
                UploadPartError::HttpError { .. }
            ),
            "{status} {body}"
        );
    }
}

/// `classify_upload_part_error` is `pub(crate)`; the same classification is
/// observable through `upload_sbom_fragment`, so drive it through a fake.
fn classify_upload_part_error_pub(status: u16, body: &str) -> UploadPartError {
    let api = FakeConnect::start();
    api.on("PUT", "/s3/x", Reply::raw(status, body.as_bytes().to_vec()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let c = client(&api);
    rt.block_on(c.upload_sbom_fragment(&api.url("/s3/x"), vec![]))
        .unwrap_err()
}

// ---------------------------------------------------------------------------
// Config: profiles and credentials file
// ---------------------------------------------------------------------------

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Confine HOME and XDG_CONFIG_HOME to a tempdir and clear the Connect env
/// overrides; restores nothing because every test using it sets them first
/// and runs under the lock.
struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    dir: tempfile::TempDir,
}

fn env_guard() -> EnvGuard {
    let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", dir.path());
    std::env::set_var("XDG_CONFIG_HOME", dir.path().join("config"));
    std::env::remove_var("AVOCADO_CONNECT_TOKEN");
    std::env::remove_var("AVOCADO_CONNECT_URL");
    EnvGuard { _lock: lock, dir }
}

impl EnvGuard {
    fn config_home(&self) -> std::path::PathBuf {
        self.dir.path().join("config")
    }
    fn credentials(&self) -> std::path::PathBuf {
        self.config_home().join("avocado-connect/credentials.json")
    }
}

fn named_profile(url: &str, token: &str, org: Option<&str>) -> Profile {
    let mut p = profile(url);
    p.token = token.to_string();
    p.organization_id = org.map(str::to_string);
    p
}

#[test]
fn load_config_without_a_saved_login_or_env_is_none() {
    let _g = env_guard();
    assert!(load_config().unwrap().is_none());
    assert!(load_stored_config().unwrap().is_none());
}

#[test]
fn load_stored_config_reads_the_saved_profile() {
    let g = env_guard();
    write_credentials(
        &g.config_home(),
        "https://api.example.test",
        "saved-tok",
        Some("org-9"),
    );
    let cfg = load_stored_config().unwrap().unwrap();
    assert_eq!(cfg.default_profile, "default");
    let (name, p) = cfg.resolve_profile(None, None).unwrap();
    assert_eq!(name, "default");
    assert_eq!(p.api_url, "https://api.example.test");
    assert_eq!(p.token, "saved-tok");
    assert_eq!(p.organization_id.as_deref(), Some("org-9"));
    // load_config falls through to the stored file when no env override is set.
    assert_eq!(load_config().unwrap().unwrap().profiles.len(), 1);
}

#[test]
fn load_stored_config_rejects_a_malformed_file() {
    let g = env_guard();
    std::fs::create_dir_all(g.credentials().parent().unwrap()).unwrap();
    std::fs::write(g.credentials(), "{not json").unwrap();
    let err = load_stored_config().unwrap_err();
    assert_eq!(err.to_string(), "Failed to parse config file");
}

#[test]
fn env_token_replaces_stored_profiles_and_defaults_the_url() {
    let g = env_guard();
    write_credentials(
        &g.config_home(),
        "https://stored.example.test",
        "saved-tok",
        None,
    );
    std::env::set_var("AVOCADO_CONNECT_TOKEN", "env-tok");
    let cfg = load_config().unwrap().unwrap();
    std::env::remove_var("AVOCADO_CONNECT_TOKEN");
    assert_eq!(cfg.default_profile, ENV_PROFILE);
    assert_eq!(cfg.profiles.len(), 1);
    let p = &cfg.profiles[ENV_PROFILE];
    assert_eq!(p.token, "env-tok");
    assert_eq!(p.api_url, "https://connect.peridio.com");
    assert_eq!(p.user.name, ENV_PROFILE);
    assert_eq!(p.organization_id, None);
}

#[test]
fn env_token_with_env_url_targets_that_server() {
    let _g = env_guard();
    std::env::set_var("AVOCADO_CONNECT_TOKEN", "env-tok");
    std::env::set_var("AVOCADO_CONNECT_URL", "http://127.0.0.1:1");
    let cfg = load_config().unwrap().unwrap();
    std::env::remove_var("AVOCADO_CONNECT_TOKEN");
    std::env::remove_var("AVOCADO_CONNECT_URL");
    assert_eq!(cfg.profiles[ENV_PROFILE].api_url, "http://127.0.0.1:1");
}

#[test]
fn an_empty_env_token_is_ignored() {
    let g = env_guard();
    write_credentials(
        &g.config_home(),
        "https://stored.example.test",
        "saved-tok",
        None,
    );
    std::env::set_var("AVOCADO_CONNECT_TOKEN", "");
    let cfg = load_config().unwrap().unwrap();
    std::env::remove_var("AVOCADO_CONNECT_TOKEN");
    assert_eq!(cfg.default_profile, "default");
}

#[test]
fn env_url_alone_keeps_only_stored_profiles_for_that_server() {
    let g = env_guard();
    write_credentials(
        &g.config_home(),
        "https://stored.example.test/",
        "saved-tok",
        None,
    );
    std::env::set_var("AVOCADO_CONNECT_URL", "https://stored.example.test");
    let cfg = load_config().unwrap().unwrap();
    assert_eq!(cfg.profiles["default"].token, "saved-tok");
    // A different server: no profile may be borrowed from the stored one.
    std::env::set_var("AVOCADO_CONNECT_URL", "https://other.example.test");
    let err = load_config().unwrap_err();
    std::env::remove_var("AVOCADO_CONNECT_URL");
    assert_eq!(
        err.to_string(),
        "AVOCADO_CONNECT_URL is https://other.example.test, but no saved profile is for that server \
         (the default profile is for https://stored.example.test/). \
         Set AVOCADO_CONNECT_TOKEN too, or run 'avocado connect auth login' to log in there."
    );
}

#[test]
fn env_url_alone_without_a_stored_login_is_none() {
    let _g = env_guard();
    std::env::set_var("AVOCADO_CONNECT_URL", "https://x.example.test");
    let cfg = load_config().unwrap();
    std::env::remove_var("AVOCADO_CONNECT_URL");
    assert!(cfg.is_none());
}

#[test]
fn for_url_picks_the_alphabetically_first_match_when_the_default_is_elsewhere() {
    let mut cfg =
        ConnectConfig::new_with_profile("dflt", named_profile("https://a.test", "t0", None));
    cfg.upsert_profile("zeta", named_profile("https://b.test", "t1", None));
    cfg.upsert_profile("beta", named_profile("https://b.test/", "t2", None));
    let cfg = cfg.for_url("https://b.test").unwrap();
    assert_eq!(cfg.default_profile, "beta");
    let mut names: Vec<_> = cfg.profiles.keys().cloned().collect();
    names.sort();
    assert_eq!(names, vec!["beta", "zeta"]);
}

#[test]
fn for_url_error_without_a_default_profile_omits_the_default_hint() {
    let cfg = ConnectConfig {
        default_profile: "gone".into(),
        profiles: Default::default(),
    };
    let err = cfg.for_url("https://x.test").unwrap_err();
    assert_eq!(
        err.to_string(),
        "AVOCADO_CONNECT_URL is https://x.test, but no saved profile is for that server. \
         Set AVOCADO_CONNECT_TOKEN too, or run 'avocado connect auth login' to log in there."
    );
}

#[test]
fn resolve_profile_by_name_wins_over_org_and_default() {
    let mut cfg =
        ConnectConfig::new_with_profile("one", named_profile("https://a.test", "t1", Some("o1")));
    cfg.upsert_profile("two", named_profile("https://b.test", "t2", Some("o2")));
    let (n, p) = cfg.resolve_profile(Some("two"), Some("o1")).unwrap();
    assert_eq!((n, p.token.as_str()), ("two", "t2"));
}

#[test]
fn resolve_profile_with_an_unknown_name_lists_available_profiles() {
    let cfg = ConnectConfig::new_with_profile("one", named_profile("https://a.test", "t1", None));
    let err = cfg.resolve_profile(Some("nope"), None).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Profile 'nope' not found. Available profiles: one"
    );
}

#[test]
fn resolve_profile_with_an_unknown_name_and_no_profiles_says_to_log_in() {
    let cfg = ConnectConfig {
        default_profile: "x".into(),
        profiles: Default::default(),
    };
    let msg = "No profiles configured. Run 'avocado connect auth login' to authenticate.";
    assert_eq!(
        cfg.resolve_profile(Some("nope"), None)
            .unwrap_err()
            .to_string(),
        msg
    );
    assert_eq!(
        cfg.resolve_profile(None, None).unwrap_err().to_string(),
        msg
    );
}

#[test]
fn resolve_profile_by_org_finds_the_matching_profile_else_the_default() {
    let mut cfg =
        ConnectConfig::new_with_profile("one", named_profile("https://a.test", "t1", Some("o1")));
    cfg.upsert_profile("two", named_profile("https://b.test", "t2", Some("o2")));
    let (n, _) = cfg.resolve_profile(None, Some("o2")).unwrap();
    assert_eq!(n, "two");
    let (n, _) = cfg.resolve_profile(None, Some("unknown-org")).unwrap();
    assert_eq!(n, "one");
    assert_eq!(cfg.find_profile_by_org("o2").unwrap().0, "two");
    assert!(cfg.find_profile_by_org("zzz").is_none());
}

#[test]
fn resolve_profile_with_a_dangling_default_lists_available_profiles() {
    let mut cfg =
        ConnectConfig::new_with_profile("one", named_profile("https://a.test", "t1", None));
    cfg.default_profile = "missing".into();
    let err = cfg.resolve_profile(None, None).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Profile 'missing' not found. Available profiles: one"
    );
}

#[test]
fn remove_profile_reports_whether_it_existed() {
    let mut cfg =
        ConnectConfig::new_with_profile("one", named_profile("https://a.test", "t1", None));
    assert!(cfg.remove_profile("one"));
    assert!(!cfg.remove_profile("one"));
    assert!(cfg.profiles.is_empty());
}

#[cfg(unix)]
#[test]
fn save_config_writes_the_file_owner_only_and_round_trips() {
    use std::os::unix::fs::PermissionsExt;
    let g = env_guard();
    let cfg = ConnectConfig::new_with_profile(
        "one",
        named_profile("https://a.test", "secret-tok", Some("o1")),
    );
    save_config(&cfg).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&g.credentials()), 0o600);
    assert_eq!(mode(g.credentials().parent().unwrap()), 0o700);
    let back = load_stored_config().unwrap().unwrap();
    assert_eq!(back.default_profile, "one");
    assert_eq!(back.profiles["one"].token, "secret-tok");
    assert_eq!(back.profiles["one"].organization_id.as_deref(), Some("o1"));
}

#[cfg(unix)]
#[test]
fn save_config_tightens_a_file_and_directory_left_loose_by_an_older_cli() {
    use std::os::unix::fs::PermissionsExt;
    let g = env_guard();
    write_credentials(&g.config_home(), "https://old.test", "old-tok", None);
    let dir = g.credentials().parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(g.credentials(), std::fs::Permissions::from_mode(0o644)).unwrap();
    let cfg =
        ConnectConfig::new_with_profile("one", named_profile("https://a.test", "new-tok", None));
    save_config(&cfg).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&g.credentials()), 0o600);
    assert_eq!(mode(&dir), 0o700);
    // The old token is gone: the file was truncated, not appended to.
    let text = std::fs::read_to_string(g.credentials()).unwrap();
    assert!(!text.contains("old-tok"), "{text}");
    assert!(text.contains("new-tok"));
}

#[test]
fn delete_config_file_reports_whether_a_file_was_removed() {
    let g = env_guard();
    assert!(!delete_config_file().unwrap());
    write_credentials(&g.config_home(), "https://a.test", "t", None);
    assert!(delete_config_file().unwrap());
    assert!(!g.credentials().exists());
    assert!(!delete_config_file().unwrap());
}

#[test]
fn credentials_helper_json_is_what_load_stored_config_parses() {
    let json = credentials_json("https://a.test", "t", None);
    let cfg: ConnectConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg.profiles["default"].api_url, "https://a.test");
}
