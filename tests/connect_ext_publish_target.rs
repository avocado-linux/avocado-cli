//! `avocado connect ext publish` target selection: which organization and
//! channel a publish names, and which combinations it refuses before any
//! request. Each test runs the real binary against a local stand-in for
//! Connect and asserts on what that server received.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const ORG: &str = "11111111-1111-1111-1111-111111111111";
const OTHER_ORG: &str = "22222222-2222-2222-2222-222222222222";
const PUBLISH_PATH: &str = "/api/admin/extensions/publish";

/// A project config: release 2026, `channel` as the distro channel, one target,
/// plus whatever extra top-level YAML the test needs (`distro.org`, `connect`).
fn config(channel: &str, distro_org: Option<&str>, connect_org: Option<&str>) -> String {
    let mut yaml = format!("distro:\n  release: \"2026\"\n  channel: {channel}\n");
    if let Some(org) = distro_org {
        yaml.push_str(&format!("  org: {org}\n"));
    }
    if let Some(org) = connect_org {
        yaml.push_str(&format!("connect:\n  org: {org}\n"));
    }
    yaml.push_str("supported_targets:\n  - qemux86-64\n");
    yaml
}

fn write_rpm(dir: &Path, machines: &[&str]) {
    let mut package = rpm::PackageBuilder::new("acme-ext", "1.0.0", "MIT", "noarch", "test");
    for machine in machines {
        package.provides(rpm::Dependency::any(format!("avocado-target({machine})")));
    }
    package
        .build()
        .unwrap()
        .write_file(dir.join("acme-ext-1.0.0-r0.noarch.rpm"))
        .unwrap();
}

fn project(yaml: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_rpm(dir.path(), &["qemux86-64"]);
    if let Some(yaml) = yaml {
        fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    }
    dir
}

struct Request {
    method: String,
    path: String,
    body: String,
}

/// Stands in for Connect: records every request and answers the publish,
/// staging upload and confirm routes the way a healthy server does.
struct FakeConnect {
    url: String,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl FakeConnect {
    fn start() -> FakeConnect {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let base = url.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, &base, &log);
            }
        });
        FakeConnect { url, seen }
    }

    fn total(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The JSON bodies of every request to the publish endpoint.
    fn publishes(&self) -> Vec<serde_json::Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == "POST" && r.path == PUBLISH_PATH)
            .map(|r| serde_json::from_str(&r.body).expect("publish body is JSON"))
            .collect()
    }
}

fn serve(mut stream: TcpStream, base: &str, log: &Mutex<Vec<Request>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_string();
    let path = request_line.next().unwrap_or_default().to_string();
    let length = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
    let reply = match (method.as_str(), path.as_str()) {
        ("POST", PUBLISH_PATH) => {
            format!(r#"{{"data":{{"id":"v1","upload_url":"{base}/staging/v1"}}}}"#)
        }
        _ => r#"{"data":{}}"#.to_string(),
    };
    log.lock().unwrap().push(Request { method, path, body });
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    );
}

/// Runs `avocado connect ext publish` in `dir` with an emptied environment:
/// HOME and XDG_CONFIG_HOME point at the project so a stored login on the
/// machine is never read, and credentials exist only when `connect` is given.
fn publish(
    dir: &Path,
    connect: Option<&FakeConnect>,
    args: &[&str],
    env: &[(&str, &str)],
) -> Output {
    publish_rpm(dir, "acme-ext-1.0.0-r0.noarch.rpm", connect, args, env)
}

/// `publish` for an RPM file other than the default.
fn publish_rpm(
    dir: &Path,
    file: &str,
    connect: Option<&FakeConnect>,
    args: &[&str],
    env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_avocado"));
    cmd.args(["connect", "ext", "publish", file])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir)
        .envs(env.iter().copied());
    if let Some(server) = connect {
        cmd.env("AVOCADO_CONNECT_TOKEN", "test-token")
            .env("AVOCADO_CONNECT_URL", &server.url);
    }
    cmd.output()
        .expect("failed to run `avocado connect ext publish`")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

#[test]
fn distro_org_with_plain_channel_is_refused_before_any_request() {
    let server = FakeConnect::start();
    let dir = project(Some(&config("next", Some(ORG), Some(ORG))));

    let out = publish(dir.path(), Some(&server), &[], &[]);

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("distro.org"), "{err}");
    assert!(err.contains("--private-channel"), "{err}");
    assert_eq!(server.total(), 0, "a refused publish must send nothing");
}

#[test]
fn publish_org_differing_from_distro_org_is_refused_naming_both() {
    // distro.org in the config, a different --org, credentials present.
    let server = FakeConnect::start();
    let dir = project(Some(&config("next", Some(ORG), None)));
    let out = publish(dir.path(), Some(&server), &["--org", OTHER_ORG], &[]);
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert_eq!(server.total(), 0);

    // AVOCADO_DISTRO_ORG with no config key, and no credentials at all: the
    // refusal is decided before login, so it is the error the user sees.
    let dir = project(Some(&config("next", None, None)));
    let out = publish(
        dir.path(),
        None,
        &["--org", OTHER_ORG],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert!(!err.contains("Not logged in"), "{err}");
}

#[test]
fn public_publish_without_org_context_is_unchanged() {
    // No organization and no distro.org: the first-party flow.
    let server = FakeConnect::start();
    let dir = project(Some(&config("edge", None, None)));
    let out = publish(dir.path(), Some(&server), &[], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["organization_id"], serde_json::Value::Null);
    assert_eq!(sent[0]["target_channel"], "edge");
    assert_eq!(sent[0]["target_release"], "2026");
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64"])
    );
    let text = stdout(&out);
    assert!(text.contains("to public channel 2026/edge via"), "{text}");
    assert!(
        text.contains("Published acme-ext-1.0.0 to public channel 2026/edge; ingest queued."),
        "{text}"
    );

    // An organization with a plain channel and no distro.org is not refused
    // (the server owns that guard); the body is as before and the output says
    // the channel is public.
    let server = FakeConnect::start();
    let dir = project(Some(&config("edge", None, None)));
    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["organization_id"], ORG);
    assert_eq!(sent[0]["target_channel"], "edge");
    assert!(stdout(&out).contains("public channel 2026/edge"));
}

#[test]
fn private_channel_in_the_env_still_publishes() {
    let server = FakeConnect::start();
    let dir = project(Some(&config("edge", None, None)));
    let channel = format!("orgs/{ORG}/main");

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG],
        &[("AVOCADO_DISTRO_CHANNEL", &channel)],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_channel"], channel.as_str());
    assert_eq!(sent[0]["organization_id"], ORG);
    let text = stdout(&out);
    assert!(
        text.contains(&format!("private channel 2026/orgs/{ORG}/main")),
        "{text}"
    );
}

#[test]
fn private_channel_flag_sends_the_org_channel() {
    let server = FakeConnect::start();
    // distro.channel is a plain channel the flag must not use.
    let dir = project(Some(&config("edge", None, None)));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/main").as_str()
    );
    assert_eq!(sent[0]["organization_id"], ORG);
    assert_eq!(sent[0]["target_release"], "2026");
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64"])
    );
    let label = format!("private channel 2026/orgs/{ORG}/main");
    let text = stdout(&out);
    assert!(text.contains(&format!("to {label} via")), "{text}");
    assert!(
        text.contains(&format!(
            "Published acme-ext-1.0.0 to {label}; ingest queued."
        )),
        "{text}"
    );
}

#[test]
fn private_channel_flag_takes_the_org_from_connect_org() {
    let server = FakeConnect::start();
    let dir = project(Some(&config("edge", None, Some(ORG))));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--private-channel", "dev"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/dev").as_str()
    );
    assert_eq!(sent[0]["organization_id"], ORG);
}

#[test]
fn private_channel_flag_needs_no_plain_channel() {
    let server = FakeConnect::start();
    let dir = project(Some(
        "distro:\n  release: \"2026\"\nsupported_targets:\n  - qemux86-64\n",
    ));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/main").as_str()
    );
}

#[test]
fn private_channel_without_an_org_is_refused() {
    let dir = project(Some(&config("edge", None, None)));

    // With credentials, so a request would be sent if the refusal did not fire.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--private-channel", "main"],
        &[],
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("--org") && err.contains("connect.org"),
        "{err}"
    );
    assert_eq!(server.total(), 0);

    // Without credentials: the refusal is decided before login.
    let out = publish(dir.path(), None, &["--private-channel", "main"], &[]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("--org") && err.contains("connect.org"),
        "{err}"
    );
    assert!(!err.contains("Not logged in"), "{err}");
}

/// YAML that does not parse, so loading avocado.yaml fails.
const GARBAGE_YAML: &str = "distro: {release: [\n";

#[test]
fn unreadable_config_error_comes_before_the_distro_org_refusal() {
    let dir = project(Some(GARBAGE_YAML));

    // The config error blocks every publish, so it is what the user sees first,
    // not advice to add flags that cannot fix it. It needs no login.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("Failed to parse"), "{err}");
    assert!(!err.contains("--private-channel"), "{err}");
    assert!(!err.contains("distro.org"), "{err}");
    assert_eq!(server.total(), 0);
    let out = publish(
        dir.path(),
        None,
        &["--org", ORG],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );
    assert!(!stderr(&out).contains("Not logged in"), "{}", stderr(&out));
    assert!(stderr(&out).contains("Failed to parse"), "{}", stderr(&out));

    // With a private target named the guard passes and the config error is
    // what the user sees.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("Failed to parse"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);

    // With no --org the flag has no organization to check against (connect.org is
    // inside the broken file), and the config error must not be replaced by advice
    // to set a key the file may already hold.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--private-channel", "main"],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("Failed to parse"), "{err}");
    assert!(!err.contains("needs an organization"), "{err}");
    assert_eq!(server.total(), 0);
}

#[test]
fn unreadable_config_is_an_error_naming_the_file() {
    let dir = project(Some(GARBAGE_YAML));
    let server = FakeConnect::start();

    let out = publish(dir.path(), Some(&server), &[], &[]);

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("avocado.yaml"), "{err}");
    assert!(err.contains("Failed to parse"), "{err}");
    assert_eq!(server.total(), 0);

    // An empty AVOCADO_DISTRO_ORG counts as none: the parse error alone.
    let out = publish(
        dir.path(),
        Some(&server),
        &[],
        &[("AVOCADO_DISTRO_ORG", "")],
    );
    let err = stderr(&out);
    assert!(err.contains("Failed to parse"), "{err}");
    assert!(!err.contains("distro.org"), "{err}");
    assert_eq!(server.total(), 0);
}

#[test]
fn absent_config_stays_silent() {
    let server = FakeConnect::start();
    let dir = project(None);

    let out = publish(
        dir.path(),
        Some(&server),
        &[],
        &[
            ("AVOCADO_DISTRO_RELEASE", "2026"),
            ("AVOCADO_DISTRO_CHANNEL", "edge"),
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_channel"], "edge");
    assert_eq!(sent[0]["organization_id"], serde_json::Value::Null);
    assert!(!stderr(&out).contains("config"), "{}", stderr(&out));
}

#[test]
fn distro_org_from_env_applies_without_a_config_file() {
    let server = FakeConnect::start();
    let dir = project(None);

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG],
        &[
            ("AVOCADO_DISTRO_RELEASE", "2026"),
            ("AVOCADO_DISTRO_CHANNEL", "next"),
            ("AVOCADO_DISTRO_ORG", ORG),
        ],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains(&format!("distro.org (or AVOCADO_DISTRO_ORG) is {ORG}")),
        "{err}"
    );
    assert!(
        err.contains("or clear distro.org / AVOCADO_DISTRO_ORG"),
        "{err}"
    );
    assert_eq!(server.total(), 0);
}

#[cfg(unix)]
#[test]
fn config_that_cannot_be_checked_is_an_error_not_an_absent_file() {
    use std::os::unix::fs::PermissionsExt;
    let server = FakeConnect::start();
    let dir = project(None);
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("avocado.yaml"), config("next", Some(ORG), None)).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // As root the directory stays readable and there is nothing to test.
    let enforced = fs::read_dir(&locked).is_err();

    let out = publish(
        dir.path(),
        Some(&server),
        &["-C", "locked/avocado.yaml"],
        &[
            ("AVOCADO_DISTRO_RELEASE", "2026"),
            ("AVOCADO_DISTRO_CHANNEL", "next"),
        ],
    );

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if enforced {
        assert!(!out.status.success(), "stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("locked/avocado.yaml"), "{err}");
        // The real cause, not the loader's "not found" for a file that exists.
        assert!(err.contains("Permission denied"), "{err}");
        assert!(!err.contains("not found"), "{err}");
        // Not the explicit-path error either: the file may exist.
        assert!(!err.contains("must exist"), "{err}");
        assert_eq!(server.total(), 0, "an unreadable config must not publish");
    }
}

#[test]
fn distro_org_with_its_own_orgs_channel_is_published_as_given() {
    // The hand-written private form is not the leak the distro.org guard refuses.
    let server = FakeConnect::start();
    let channel = format!("orgs/{ORG}/main");
    let dir = project(Some(&config(&channel, Some(ORG), None)));

    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_channel"], channel.as_str());
    assert!(
        stdout(&out).contains(&format!("private channel 2026/{channel}")),
        "{}",
        stdout(&out)
    );
}

/// Stored profiles carry the lowercase organization id and the lookup is an
/// exact match, so the same UUID typed in uppercase must still reach the
/// organization's profile (its token and server), not the default one.
#[cfg(target_os = "linux")]
#[test]
fn private_channel_flag_picks_the_profile_of_the_normalized_org() {
    let lower = "abcdefab-abcd-abcd-abcd-abcdefabcdef";
    let tenant = FakeConnect::start();
    let other = FakeConnect::start();
    let dir = project(Some(&config("edge", None, None)));
    let profile = |url: &str, name: &str, org: Option<&str>| {
        serde_json::json!({
            "api_url": url,
            "token": format!("token-{name}"),
            "user": {"email": "", "name": name},
            "created_at": "",
            "organization_id": org,
        })
    };
    let stored = serde_json::json!({
        "default_profile": "other",
        "profiles": {
            "other": profile(&other.url, "other", None),
            "tenant": profile(&tenant.url, "tenant", Some(lower)),
        },
    });
    let store = dir.path().join("avocado-connect");
    fs::create_dir(&store).unwrap();
    fs::write(store.join("credentials.json"), stored.to_string()).unwrap();

    let out = publish(
        dir.path(),
        None,
        &["--org", &lower.to_uppercase(), "--private-channel", "main"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        tenant.publishes().len(),
        1,
        "the organization's profile publishes"
    );
    assert_eq!(other.total(), 0, "the default profile must not be used");
}

/// What a publish needs from the environment when no config file supplies the
/// target feed.
const FEED_ENV: [(&str, &str); 2] = [
    ("AVOCADO_DISTRO_RELEASE", "2026"),
    ("AVOCADO_DISTRO_CHANNEL", "edge"),
];

#[test]
fn explicit_config_path_that_does_not_exist_is_an_error_naming_it() {
    // Every spelling of the option is explicit, and so is the default path
    // typed by hand.
    let cases: [(&[&str], &str); 5] = [
        (&["-C", "missing.yaml"], "missing.yaml"),
        (&["--config", "missing.yaml"], "missing.yaml"),
        (&["--config=missing.yaml"], "missing.yaml"),
        (&["-Cmissing.yaml"], "missing.yaml"),
        (&["-C", "avocado.yaml"], "avocado.yaml"),
    ];
    for (args, path) in cases {
        let server = FakeConnect::start();
        let dir = project(None);

        let out = publish(dir.path(), Some(&server), args, &FEED_ENV);

        assert!(
            !out.status.success(),
            "{args:?} must fail, stdout: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(err.contains(path), "{args:?}: {err}");
        assert_eq!(
            server.total(),
            0,
            "{args:?}: a refused publish sends nothing"
        );
    }
}

#[test]
fn mistyped_config_path_does_not_publish_past_the_distro_org_guard() {
    // avocado.yaml holds the distro.org the guard needs; the typo hides it.
    let server = FakeConnect::start();
    let dir = project(Some(&config("next", Some(ORG), None)));

    let out = publish(
        dir.path(),
        Some(&server),
        &["-C", "avocado.yml", "--org", ORG],
        &[
            ("AVOCADO_DISTRO_RELEASE", "2026"),
            ("AVOCADO_DISTRO_CHANNEL", "next"),
        ],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("avocado.yml"), "{err}");
    assert_eq!(server.total(), 0, "the typo must not publish publicly");
}

#[cfg(unix)]
#[test]
fn dangling_symlink_config_path_is_an_error() {
    let server = FakeConnect::start();
    let dir = project(None);
    std::os::unix::fs::symlink("no-such-target.yaml", dir.path().join("dangling.yaml")).unwrap();

    let out = publish(
        dir.path(),
        Some(&server),
        &["-C", "dangling.yaml"],
        &FEED_ENV,
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("dangling.yaml"), "{err}");
    assert_eq!(server.total(), 0);
}

/// Characterization: the default path may be absent even with the guard
/// environment set, so a project-less publish driven by variables keeps working.
#[test]
fn default_config_path_may_be_absent_with_the_guard_env() {
    let server = FakeConnect::start();
    let dir = project(None);

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[
            ("AVOCADO_DISTRO_RELEASE", "2026"),
            ("AVOCADO_DISTRO_ORG", ORG),
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/main").as_str()
    );
    assert!(!stderr(&out).contains("config"), "{}", stderr(&out));
}

/// A project config for a multi-machine publish: release 2026, channel next, an
/// optional base `distro.org`, a `distro.target-<machine>` block per
/// `(machine, org)` pair, and `machines` as `supported_targets`.
fn machine_config(base_org: Option<&str>, blocks: &[(&str, &str)], machines: &[&str]) -> String {
    let mut yaml = String::from("distro:\n  release: \"2026\"\n  channel: next\n");
    if let Some(org) = base_org {
        yaml.push_str(&format!("  org: {org}\n"));
    }
    for (machine, org) in blocks {
        yaml.push_str(&format!("  target-{machine}:\n    org: {org}\n"));
    }
    yaml.push_str("supported_targets:\n");
    for machine in machines {
        yaml.push_str(&format!("  - {machine}\n"));
    }
    yaml
}

/// The machine carrying a block is listed second, so a check that only looks at
/// the first machine would miss it.
const MACHINES: [&str; 2] = ["qemux86-64", "imx93"];

/// Another UUID in both cases, for the case-insensitive comparisons.
const HEX_ORG: &str = "abcdefab-abcd-abcd-abcd-abcdefabcdef";

#[test]
fn distro_org_set_for_one_machine_is_refused_before_any_request() {
    let server = FakeConnect::start();
    let dir = project(Some(&machine_config(None, &[("imx93", ORG)], &MACHINES)));

    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("imx93"), "{err}");
    assert!(err.contains("distro.org"), "{err}");
    assert!(err.contains("--private-channel"), "{err}");
    assert_eq!(server.total(), 0, "a refused publish must send nothing");
}

#[test]
fn a_per_machine_org_differing_from_the_publish_org_is_refused() {
    let server = FakeConnect::start();
    let dir = project(Some(&machine_config(
        None,
        &[("imx93", OTHER_ORG)],
        &MACHINES,
    )));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("imx93"), "{err}");
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert_eq!(server.total(), 0);
}

#[test]
fn only_the_published_machines_count() {
    let yaml = machine_config(None, &[("imx93", ORG)], &MACHINES);

    // A machine that resolves no org publishes as before, alone.
    let server = FakeConnect::start();
    let dir = project(Some(&yaml));
    let out = publish(
        dir.path(),
        Some(&server),
        &["--targets", "qemux86-64", "--org", ORG],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["organization_id"], ORG);
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64"])
    );

    // The machine with the block, named by --targets, is refused.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--targets", "imx93", "--org", ORG],
        &[],
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("imx93"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);
}

#[test]
fn machines_with_different_orgs_are_refused_naming_both() {
    let yaml = machine_config(
        None,
        &[("imx93", ORG), ("rpi4", OTHER_ORG)],
        &["imx93", "rpi4"],
    );
    let dir = project(Some(&yaml));

    // With the flag, and without it (and without --org): the disagreement is the
    // refusal either way, not only a missing private target.
    for args in [&["--org", ORG, "--private-channel", "main"][..], &[][..]] {
        let server = FakeConnect::start();
        let out = publish(dir.path(), Some(&server), args, &[]);
        assert!(!out.status.success(), "{args:?}: stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains("imx93") && err.contains("rpi4"),
            "{args:?}: {err}"
        );
        assert!(
            err.contains(ORG) && err.contains(OTHER_ORG),
            "{args:?}: {err}"
        );
        assert_eq!(server.total(), 0, "{args:?}");
    }
}

/// Characterization: the same organization in another case agrees, so the whole
/// publish goes into that organization's channel.
#[test]
fn machines_that_agree_publish_together_under_the_flag() {
    let server = FakeConnect::start();
    let upper = HEX_ORG.to_uppercase();
    let dir = project(Some(&machine_config(
        Some(HEX_ORG),
        &[("imx93", upper.as_str())],
        &MACHINES,
    )));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", HEX_ORG, "--private-channel", "main"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{HEX_ORG}/main").as_str()
    );
    assert_eq!(sent[0]["organization_id"], HEX_ORG);
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64", "imx93"])
    );
}

#[test]
fn a_machine_without_an_org_does_not_block_one_with_one() {
    let dir = project(Some(&machine_config(None, &[("imx93", ORG)], &MACHINES)));

    // Without the flag the refusal names the machine that carries the org only.
    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("imx93"), "{err}");
    assert!(!err.contains("qemux86-64"), "{err}");
    assert_eq!(server.total(), 0);

    // With the flag, both machines go into the organization's channel.
    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/main").as_str()
    );
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64", "imx93"])
    );
}

/// Characterization: with a `distro.org` at the base only and no per-machine
/// block, the refusal and the private publish are what they were.
#[test]
fn a_project_without_per_machine_blocks_is_unchanged() {
    let dir = project(Some(&machine_config(Some(ORG), &[], &MACHINES)));

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "distro.org (or AVOCADO_DISTRO_ORG) is {ORG} but no private target was named"
        )),
        "{err}"
    );
    assert_eq!(server.total(), 0);

    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64", "imx93"])
    );
}

/// Characterization: a publish that lists no machines and has no
/// `distro.target-<machine>` org block resolves the default target's
/// organization, as before.
#[test]
fn a_publish_that_lists_no_machines_uses_the_default_target() {
    let yaml = format!("distro:\n  release: \"2026\"\n  channel: next\n  org: {ORG}\n");
    let dir = project(Some(&yaml));

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(&format!("distro.org (or AVOCADO_DISTRO_ORG) is {ORG}")),
        "{}",
        stderr(&out)
    );
    assert_eq!(server.total(), 0);

    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_machines"], serde_json::json!([]));
}

/// A publish for every target covers machines it does not name, so a
/// `distro.target-<machine>` block that sets an organization governs it even
/// when the default target has none.
fn all_targets_config(supported: Option<&str>, blocks: &[(&str, &str)]) -> String {
    let mut yaml = String::from("distro:\n  release: \"2026\"\n  channel: next\n");
    for (machine, org) in blocks {
        yaml.push_str(&format!("  target-{machine}:\n    org: {org}\n"));
    }
    if let Some(supported) = supported {
        yaml.push_str(&format!("supported_targets: {supported}\n"));
    }
    yaml
}

#[test]
fn an_all_targets_publish_is_refused_for_a_non_default_machine_org() {
    for supported in [None, Some("[\"*\"]"), Some("\"*\"")] {
        let server = FakeConnect::start();
        let dir = project(Some(&all_targets_config(supported, &[("imx93", ORG)])));

        let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

        assert!(
            !out.status.success(),
            "{supported:?} stdout: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(err.contains("imx93"), "{supported:?}: {err}");
        assert!(err.contains("--private-channel"), "{supported:?}: {err}");
        assert_eq!(server.total(), 0, "{supported:?}: nothing may be sent");
    }
}

#[test]
fn an_all_targets_publish_under_the_flag_goes_to_the_private_channel() {
    let server = FakeConnect::start();
    let dir = project(Some(&all_targets_config(None, &[("imx93", ORG)])));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

#[test]
fn an_all_targets_publish_with_blocks_that_disagree_is_refused_naming_both() {
    let server = FakeConnect::start();
    let dir = project(Some(&all_targets_config(
        None,
        &[("imx93", ORG), ("rpi5", OTHER_ORG)],
    )));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("imx93") && err.contains("rpi5"), "{err}");
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert_eq!(server.total(), 0);
}

#[test]
fn an_all_targets_publish_compares_the_default_org_with_each_block() {
    let server = FakeConnect::start();
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  org: {ORG}\n  target-imx93:\n    org: {OTHER_ORG}\n"
    );
    let dir = project(Some(&yaml));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("imx93") && err.contains("default target"),
        "{err}"
    );
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert_eq!(server.total(), 0);
}

#[test]
fn avocado_distro_org_wins_over_a_block_in_an_all_targets_publish() {
    let server = FakeConnect::start();
    let dir = project(Some(&all_targets_config(None, &[("imx93", OTHER_ORG)])));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

/// Characterization: target blocks that set no organization change nothing.
#[test]
fn an_all_targets_publish_with_target_blocks_but_no_org_is_unchanged() {
    let server = FakeConnect::start();
    let yaml =
        "distro:\n  release: \"2026\"\n  channel: next\n  target-imx93:\n    channel: edge\n";
    let dir = project(Some(yaml));

    let out = publish(dir.path(), Some(&server), &[], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

/// Characterization: AVOCADO_DISTRO_ORG is read first for every machine, so it
/// wins over a machine's own block and the machines agree.
#[test]
fn avocado_distro_org_wins_over_a_machine_block() {
    let server = FakeConnect::start();
    let dir = project(Some(&machine_config(
        None,
        &[("imx93", OTHER_ORG)],
        &MACHINES,
    )));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[("AVOCADO_DISTRO_ORG", ORG)],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_channel"],
        format!("orgs/{ORG}/main").as_str()
    );
}

#[test]
fn a_config_that_fails_for_one_machine_is_an_error_naming_it() {
    // The block loads for the default target (which never reads it) and fails
    // for the machine it names; the machine must be listed to be loaded.
    let yaml = "distro:\n  release: \"2026\"\n  channel: next\n  target-bad:\n    org: [1, 2]\nsupported_targets:\n  - qemux86-64\n  - bad\n";
    let server = FakeConnect::start();
    let dir = project(Some(yaml));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("bad"), "{err}");
    assert_eq!(server.total(), 0, "no machine may be skipped");
}

/// Characterization: a `repos:` entry with `org:` names a feed the project reads,
/// not where it publishes, so it is no signal for the guard.
#[test]
fn repos_entry_with_org_is_not_a_private_feed_signal() {
    let server = FakeConnect::start();
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: edge\nrepos:\n  private:\n    org: {ORG}\n    release: \"2026\"\n    channel: next\nsupported_targets:\n  - qemux86-64\n"
    );
    let dir = project(Some(&yaml));

    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["organization_id"], ORG);
    assert_eq!(sent[0]["target_channel"], "edge");
    assert!(
        stdout(&out).contains("public channel 2026/edge"),
        "{}",
        stdout(&out)
    );
}

/// An explicit `--targets` that names no machine used to discard `supported_targets`
/// and publish for all targets, skipping the per-machine guard (an unset CI variable
/// in `--targets "$TARGETS"` reaches it).
#[test]
fn targets_that_name_no_machine_are_refused() {
    let dir = project(Some(&machine_config(None, &[("imx93", ORG)], &MACHINES)));
    let cases: [&[&str]; 3] = [&["--targets", ""], &["--targets", ","], &["--targets="]];
    for extra in cases {
        let server = FakeConnect::start();
        let mut args = vec!["--org", ORG];
        args.extend_from_slice(extra);

        let out = publish(dir.path(), Some(&server), &args, &[]);

        assert!(
            !out.status.success(),
            "{extra:?} must fail, stdout: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(err.contains("--targets"), "{extra:?}: {err}");
        assert_eq!(
            server.total(),
            0,
            "{extra:?}: a refused publish sends nothing"
        );
    }
}

/// An explicit path that cannot exist for a reason other than a missing entry (a
/// parent that is a regular file, a symlink loop) is the same mistake as a missing
/// path: the error names it instead of the distro.org refusal from the environment.
#[cfg(unix)]
#[test]
fn explicit_config_path_that_cannot_exist_is_an_error_naming_it() {
    let dir = project(None);
    fs::write(dir.path().join("notadir"), "x").unwrap();
    std::os::unix::fs::symlink("loop.yaml", dir.path().join("loop.yaml")).unwrap();
    for path in ["notadir/avocado.yaml", "loop.yaml"] {
        let server = FakeConnect::start();

        let out = publish(
            dir.path(),
            Some(&server),
            &["--org", ORG, "-C", path],
            &[
                ("AVOCADO_DISTRO_RELEASE", "2026"),
                ("AVOCADO_DISTRO_CHANNEL", "edge"),
                ("AVOCADO_DISTRO_ORG", ORG),
            ],
        );

        assert!(!out.status.success(), "{path}: stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains(path), "{path}: {err}");
        assert!(
            !err.contains("no private target was named"),
            "{path}: the path error must come first: {err}"
        );
        assert_eq!(server.total(), 0, "{path}");
    }
}

/// The second machine must see the same YAML even when the input is exhausted.
#[cfg(unix)]
#[test]
fn piped_config_checks_both_machines_from_one_read() {
    let yaml = machine_config(None, &[("imx93", ORG)], &MACHINES);
    assert_piped_refusal(&yaml, "imx93");
}

#[cfg(unix)]
fn assert_piped_refusal(yaml: &str, expected: &str) {
    let server = FakeConnect::start();
    let dir = project(None);
    let mut child = Command::new(env!("CARGO_BIN_EXE_avocado"))
        .args(["connect", "ext", "publish", "acme-ext-1.0.0-r0.noarch.rpm"])
        .args(["--org", ORG, "-C", "/dev/stdin"])
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("AVOCADO_CONNECT_TOKEN", "test-token")
        .env("AVOCADO_CONNECT_URL", &server.url)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();

    let out = child.wait_with_output().unwrap();

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains(expected) && err.contains("--private-channel"),
        "{err}"
    );
    assert_eq!(server.total(), 0);
}

/// A `supported_targets` that lists no machine (an empty list, or a string other than
/// the `*` wildcard) is read as an explicit empty list, not as "all targets": it used
/// to leave the machine list empty and skip the per-machine guard.
#[test]
fn supported_targets_that_name_no_machine_are_refused() {
    for value in ["[]", "bogus"] {
        let server = FakeConnect::start();
        // The organization sits in a block of a machine that is not the default target.
        let yaml = format!(
            "distro:\n  release: \"2026\"\n  channel: next\n  target-imx93:\n    org: {ORG}\nsupported_targets: {value}\n"
        );
        let dir = project(Some(&yaml));

        let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

        assert!(
            !out.status.success(),
            "supported_targets: {value} must fail, stdout: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(err.contains("supported_targets"), "{value}: {err}");
        assert_eq!(server.total(), 0, "{value}");
    }
}

/// `*` is the wildcard spelling of `supported_targets`; as a `--targets` entry it would
/// be one machine named `*` that matches no per-machine block.
#[test]
fn targets_wildcard_is_refused() {
    let server = FakeConnect::start();
    let dir = project(Some(&machine_config(None, &[("imx93", ORG)], &MACHINES)));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--targets", "*"],
        &[],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("--targets"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);
}

/// A project config for an all-targets publish whose base `distro.org` is `ORG`,
/// whose `target-imx93` block sets `block_org` (a YAML scalar: `''`, `~` or a UUID),
/// and whose `default_target` is `default_target` when given.
fn base_org_config(block_org: &str, default_target: Option<&str>) -> String {
    let mut yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  org: {ORG}\n  target-imx93:\n    org: {block_org}\n"
    );
    if let Some(target) = default_target {
        yaml.push_str(&format!("default_target: {target}\n"));
    }
    yaml
}

/// A default-target block that clears the organization leaves the base `distro.org`
/// to every machine without a block, so the all-targets publish still carries it.
#[test]
fn an_all_targets_publish_keeps_the_base_org_when_the_default_target_block_clears_it() {
    for cleared in ["''", "~"] {
        let server = FakeConnect::start();
        let dir = project(Some(&base_org_config(cleared, Some("imx93"))));

        let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

        assert!(!out.status.success(), "{cleared}: stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(err.contains("--private-channel"), "{cleared}: {err}");
        assert_eq!(server.total(), 0, "{cleared}: nothing may be sent");

        let server = FakeConnect::start();
        let out = publish(
            dir.path(),
            Some(&server),
            &["--org", ORG, "--private-channel", "main"],
            &[],
        );
        assert!(out.status.success(), "{cleared}: stderr: {}", stderr(&out));
        let sent = server.publishes();
        assert_eq!(sent.len(), 1, "{cleared}");
        assert_eq!(
            sent[0]["target_channel"],
            format!("orgs/{ORG}/main").as_str(),
            "{cleared}"
        );
    }
}

/// The same, with the default target chosen by AVOCADO_TARGET instead of `default_target`.
#[test]
fn an_all_targets_publish_keeps_the_base_org_when_avocado_target_selects_a_clearing_block() {
    for cleared in ["''", "~"] {
        let server = FakeConnect::start();
        let dir = project(Some(&base_org_config(cleared, None)));

        let out = publish(
            dir.path(),
            Some(&server),
            &["--org", ORG],
            &[("AVOCADO_TARGET", "imx93")],
        );

        assert!(!out.status.success(), "{cleared}: stdout: {}", stdout(&out));
        assert!(
            stderr(&out).contains("--private-channel"),
            "{cleared}: {}",
            stderr(&out)
        );
        assert_eq!(server.total(), 0, "{cleared}: nothing may be sent");
    }
}

/// A block of a machine other than the default one governs the publish whichever
/// target AVOCADO_TARGET or `default_target` selects.
#[test]
fn an_all_targets_publish_scans_blocks_whichever_target_is_the_default() {
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  target-rpi5:\n    org: {ORG}\ndefault_target: imx93\n"
    );
    let dir = project(Some(&yaml));
    for env in [&[][..], &[("AVOCADO_TARGET", "qemux86-64")][..]] {
        let server = FakeConnect::start();

        let out = publish(dir.path(), Some(&server), &["--org", ORG], env);

        assert!(!out.status.success(), "{env:?}: stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains("rpi5") && err.contains("--private-channel"),
            "{env:?}: {err}"
        );
        assert_eq!(server.total(), 0, "{env:?}");
    }
}

/// AVOCADO_TARGET wins over `default_target`, so the default target's own block is the
/// one it names, and that organization is compared with every other block.
#[test]
fn an_all_targets_publish_compares_the_avocado_target_block_with_the_others() {
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  target-imx93:\n    org: {ORG}\n  target-rpi5:\n    org: {OTHER_ORG}\ndefault_target: imx93\n"
    );
    let server = FakeConnect::start();
    let dir = project(Some(&yaml));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[("AVOCADO_TARGET", "rpi5")],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("the default target") && err.contains("imx93"),
        "{err}"
    );
    assert!(err.contains(ORG) && err.contains(OTHER_ORG), "{err}");
    assert_eq!(server.total(), 0);
}

/// Only a `supported_targets` entry that is exactly `*` means all targets. The rest of
/// the CLI matches entries literally (`Config::is_target_supported`), so `imx*` is one
/// literal request entry. The RPM in this test provides only qemux86-64.
#[test]
fn a_supported_targets_glob_entry_is_a_machine_name_not_all_targets() {
    let server = FakeConnect::start();
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  target-imx93:\n    org: {ORG}\nsupported_targets: [\"imx*\"]\n"
    );
    let dir = project(Some(&yaml));

    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_machines"], serde_json::json!(["imx*"]));
}

/// A list that holds an entry of exactly `*` is all targets, as `package` records it
/// (`avocado-target(*)`), so the block scan runs whatever else the list names.
#[test]
fn a_supported_targets_list_holding_a_bare_wildcard_is_all_targets() {
    let server = FakeConnect::start();
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  target-rpi5:\n    org: {ORG}\nsupported_targets: [\"qemux86-64\", \"*\"]\n"
    );
    let dir = project(Some(&yaml));

    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("rpi5"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);

    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--private-channel", "main"],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        server.publishes()[0]["target_machines"],
        serde_json::json!([])
    );
}

/// Machine names match `distro.target-<machine>` exactly, as the config loader does: a
/// differently cased name takes the base organization, a block that clears it applies
/// only to the exact name.
#[test]
fn a_machine_name_matches_its_block_in_the_same_case_only() {
    let dir = project(Some(&base_org_config("''", None)));
    write_rpm(dir.path(), &["imx93"]);

    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--targets", "IMX93"],
        &[],
    );
    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("IMX93"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);

    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--org", ORG, "--targets", "imx93"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

#[cfg(unix)]
#[test]
fn piped_config_checks_the_inherited_org_on_an_all_targets_publish() {
    assert_piped_refusal(
        &base_org_config("''", Some("imx93")),
        "machines without a block",
    );
}

#[test]
fn request_cannot_hide_a_private_rpm_target() {
    let dir = project(Some(&machine_config(
        None,
        &[("imx93", ORG)],
        &["qemux86-64"],
    )));
    // `imx*` is a literal machine, and an RPM with no provide is refused earlier; both have
    // their own tests.
    for targets in [&MACHINES[..], &["*"]] {
        write_rpm(dir.path(), targets);
        for args in [&["--org", ORG][..], &["--org", ORG, "--targets", "IMX93"]] {
            let server = FakeConnect::start();
            let out = publish(dir.path(), Some(&server), args, &[]);
            assert!(!out.status.success(), "{targets:?} {args:?}");
            assert!(stderr(&out).contains("imx93"), "{}", stderr(&out));
            assert_eq!(server.total(), 0);
        }
    }
}

#[test]
fn unreadable_rpm_header_cannot_skip_a_private_target() {
    let dir = project(Some(&machine_config(
        None,
        &[("imx93", ORG)],
        &["qemux86-64"],
    )));
    fs::write(dir.path().join("acme-ext-1.0.0-r0.noarch.rpm"), b"broken").unwrap();
    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--org", ORG], &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("RPM header"), "{}", stderr(&out));
    assert_eq!(server.total(), 0);
}

/// An empty AVOCADO_DISTRO_ORG clears the organization for every machine, a machine's
/// block included, whether the machines are named or not.
#[test]
fn an_empty_avocado_distro_org_clears_the_org_on_both_paths() {
    let dir = project(Some(&all_targets_config(None, &[("imx93", ORG)])));
    write_rpm(dir.path(), &["imx93"]);
    for args in [
        &["--org", ORG][..],
        &["--org", ORG, "--targets", "imx93"][..],
    ] {
        let server = FakeConnect::start();

        let out = publish(
            dir.path(),
            Some(&server),
            args,
            &[("AVOCADO_DISTRO_ORG", "")],
        );

        assert!(out.status.success(), "{args:?}: stderr: {}", stderr(&out));
        assert_eq!(server.publishes().len(), 1, "{args:?}");
    }
}

/// A block's organization can be a template. It is resolved by the loader, as on the
/// per-machine path, so the same value as the base `distro.org` is no disagreement.
#[test]
fn a_templated_block_org_is_resolved_on_an_all_targets_publish() {
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  org: {ORG}\n  target-imx93:\n    org: \"{{{{ env.BLOCK_ORG }}}}\"\n"
    );
    let dir = project(Some(&yaml));
    write_rpm(dir.path(), &["imx93"]);
    for args in [
        &["--org", ORG, "--private-channel", "main"][..],
        &[
            "--org",
            ORG,
            "--private-channel",
            "main",
            "--targets",
            "imx93",
        ][..],
    ] {
        let server = FakeConnect::start();

        let out = publish(dir.path(), Some(&server), args, &[("BLOCK_ORG", ORG)]);

        assert!(out.status.success(), "{args:?}: stderr: {}", stderr(&out));
        assert_eq!(server.publishes().len(), 1, "{args:?}");
    }
}

/// A default-target block that sets org B over base org A leaves A to the machines
/// without a block, so the all-targets publish is refused for disagreeing orgs.
#[test]
fn a_default_target_block_org_over_a_different_base_is_refused() {
    let yaml = format!(
        "distro:\n  release: \"2026\"\n  channel: next\n  org: {ORG}\n  target-imx93:\n    org: {OTHER_ORG}\n"
    );
    for (default_yaml, env) in [
        ("default_target: imx93\n", &[][..]),
        ("", &[("AVOCADO_TARGET", "imx93")][..]),
    ] {
        let server = FakeConnect::start();
        let dir = project(Some(&format!("{yaml}{default_yaml}")));

        let out = publish(
            dir.path(),
            Some(&server),
            &["--org", OTHER_ORG, "--private-channel", "main"],
            env,
        );

        assert!(!out.status.success(), "{env:?}: stdout: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains(ORG) && err.contains(OTHER_ORG),
            "{env:?}: {err}"
        );
        assert!(err.contains("different distro.org"), "{env:?}: {err}");
        assert_eq!(server.total(), 0, "{env:?}");
    }
}

#[test]
fn a_target_can_change_an_inherited_org_through_interpolation() {
    let yaml = format!(
        "distro:\n  release: '2026'\n  channel: {ORG}\n  org: '{{{{ config.distro.channel }}}}'\n  target-imx93:\n    channel: {OTHER_ORG}\n"
    );
    let dir = project(Some(&yaml));
    write_rpm(dir.path(), &MACHINES);
    for extra in [&[][..], &["--targets", "qemux86-64,imx93"]] {
        let server = FakeConnect::start();
        let mut args = vec!["--org", ORG, "--private-channel", "main"];
        args.extend_from_slice(extra);
        let out = publish(dir.path(), Some(&server), &args, &[]);
        assert!(!out.status.success(), "{args:?}: {}", stdout(&out));
        let err = stderr(&out);
        assert!(
            err.contains("imx93") && err.contains(OTHER_ORG) && err.contains(ORG),
            "{err}"
        );
        assert_eq!(server.total(), 0);
    }
}

const RPM_FILE: &str = "acme-ext-1.0.0-r0.noarch.rpm";

/// A real RPM from `rpmbuild` (see the spec beside it) providing
/// `avocado-target(qemux86-64)` and `avocado-target(imx93)`. It is stored as base64
/// text: every RPM header starts with a 0x01 byte, which the public-names push check
/// cannot scan in a patch.
const REAL_RPM_B64: &str = include_str!("fixtures/rpm-two-targets.rpm.b64");

fn real_rpm() -> Vec<u8> {
    use base64::Engine;
    let joined: String = REAL_RPM_B64.split_whitespace().collect();
    base64::engine::general_purpose::STANDARD
        .decode(joined)
        .expect("fixture is valid base64")
}

fn publish_config() -> String {
    config("edge", None, None)
}

fn assert_refused_without_request(out: &Output, server: &FakeConnect) {
    assert!(!out.status.success(), "stdout: {}", stdout(out));
    assert_eq!(server.total(), 0, "a refused publish must send nothing");
}

#[test]
fn targets_narrower_than_the_rpm_provides_warns_naming_both_lists_and_publishes() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["qemux86-64", "imx93"]);

    let out = publish(dir.path(), Some(&server), &["--targets", "qemux86-64"], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("[WARNING]"), "{text}");
    assert!(text.contains("RPM provides [imx93, qemux86-64]"), "{text}");
    assert!(text.contains("--targets asked for [qemux86-64]"), "{text}");
    assert!(
        text.contains("still routed to every machine the RPM provides"),
        "{text}"
    );
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["target_machines"],
        serde_json::json!(["qemux86-64"])
    );
}

#[test]
fn targets_that_are_narrower_and_name_an_unknown_machine_are_refused() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["qemux86-64", "imx93"]);

    let out = publish(dir.path(), Some(&server), &["--targets", "rpi5"], &[]);

    assert_refused_without_request(&out, &server);
    assert!(
        stderr(&out).contains("does not provide: rpi5"),
        "{}",
        stderr(&out)
    );
}

/// Ingest takes only an exact `avocado-target(*)` as the wildcard; `imx*` is a literal
/// machine name that no feed matches.
#[test]
fn a_star_inside_a_machine_name_is_a_literal_machine_not_the_wildcard() {
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["imx*"]);

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--targets", "imx93"], &[]);
    assert_refused_without_request(&out, &server);
    let err = stderr(&out);
    assert!(err.contains("RPM provides [imx*]"), "{err}");
    assert!(err.contains("does not provide: imx93"), "{err}");

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--targets", "imx*"], &[]);
    // --targets takes no wildcard, so the literal name is refused there first.
    assert!(!out.status.success());
    assert_eq!(server.total(), 0);

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &[], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("wildcard"), "{}", stdout(&out));
}

#[test]
fn targets_naming_a_machine_the_rpm_lacks_is_refused_naming_both_lists() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));

    let out = publish(
        dir.path(),
        Some(&server),
        &["--targets", "qemux86-64,imx93"],
        &[],
    );

    assert_refused_without_request(&out, &server);
    let err = stderr(&out);
    assert!(err.contains("RPM provides [qemux86-64]"), "{err}");
    assert!(
        err.contains("--targets asked for [qemux86-64, imx93]"),
        "{err}"
    );
    assert!(err.contains("does not provide: imx93"), "{err}");
}

#[test]
fn targets_equal_to_the_rpm_provides_publish() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["qemux86-64", "imx93"]);

    let out = publish(
        dir.path(),
        Some(&server),
        &["--targets", "imx93,qemux86-64"],
        &[],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

#[test]
fn a_wildcard_rpm_is_accepted_for_any_targets_and_says_so() {
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["*"]);
    for args in [&["--targets", "imx93"][..], &[]] {
        let server = FakeConnect::start();

        let out = publish(dir.path(), Some(&server), args, &[]);

        assert!(out.status.success(), "{args:?}: stderr: {}", stderr(&out));
        assert_eq!(server.publishes().len(), 1, "{args:?}");
        let text = stdout(&out);
        assert!(
            text.contains("avocado-target(*) (wildcard)"),
            "{args:?}: {text}"
        );
    }
    // An all-targets config yields an empty list, as before.
    let server = FakeConnect::start();
    let yaml = "distro:\n  release: \"2026\"\n  channel: edge\nsupported_targets: '*'\n";
    fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    let out = publish(dir.path(), Some(&server), &[], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.publishes()[0]["target_machines"],
        serde_json::json!([])
    );
}

#[test]
fn the_real_rpm_fixture_is_read_by_the_guard() {
    let dir = project(Some(&publish_config()));
    fs::write(dir.path().join(RPM_FILE), real_rpm()).unwrap();

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--targets", "qemux86-64"], &[]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("RPM provides [imx93, qemux86-64]"), "{text}");

    let server = FakeConnect::start();
    let out = publish(dir.path(), Some(&server), &["--targets", "rpi5"], &[]);
    assert_refused_without_request(&out, &server);
    let err = stderr(&out);
    assert!(err.contains("RPM provides [imx93, qemux86-64]"), "{err}");

    let server = FakeConnect::start();
    let out = publish(
        dir.path(),
        Some(&server),
        &["--targets", "qemux86-64,imx93"],
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.publishes().len(), 1);
}

/// Byte offset of the main header in an RPM: the 96-byte lead, then the signature header
/// padded to 8 bytes.
fn main_header_at(rpm: &[u8]) -> usize {
    let entries = u32::from_be_bytes(rpm[96 + 8..96 + 12].try_into().unwrap()) as usize;
    let data = u32::from_be_bytes(rpm[96 + 12..96 + 16].try_into().unwrap()) as usize;
    (96 + 16 + entries * 16 + data).next_multiple_of(8)
}

/// Each corruption of a valid RPM, named for the failure it stands for.
fn corrupt_rpms() -> Vec<(&'static str, Vec<u8>)> {
    let good = real_rpm();
    let main = main_header_at(&good);
    let mut cases = Vec::new();
    cases.push((
        "truncated inside the main header",
        good[..main + 40].to_vec(),
    ));
    cases.push(("truncated inside the lead", good[..50].to_vec()));
    let mut bad = good.clone();
    bad[main] = 0;
    cases.push(("bad header magic", bad));
    let mut bad = good.clone();
    bad[main + 8..main + 12].copy_from_slice(&0x00ff_ffffu32.to_be_bytes());
    cases.push(("index count past the end", bad));
    let mut bad = good.clone();
    // The first index entry's offset field.
    bad[main + 16 + 8..main + 16 + 12].copy_from_slice(&0x00ff_ffffu32.to_be_bytes());
    cases.push(("tag offset past the end", bad));
    let mut bad = good.clone();
    // PROVIDENAME claims far more strings than the store holds, so the last one has no
    // terminator. Find its index entry by tag (1047) and set the count field.
    let entries = u32::from_be_bytes(good[main + 8..main + 12].try_into().unwrap()) as usize;
    let entry = (0..entries)
        .map(|i| main + 16 + i * 16)
        .find(|&at| bad[at..at + 4] == 1047u32.to_be_bytes())
        .expect("fixture has PROVIDENAME");
    bad[entry + 12..entry + 16].copy_from_slice(&1000u32.to_be_bytes());
    cases.push(("unterminated provide string", bad));
    cases
}

#[test]
fn a_corrupt_rpm_header_is_refused_before_any_request() {
    let dir = project(Some(&publish_config()));
    for (what, bytes) in corrupt_rpms() {
        fs::write(dir.path().join(RPM_FILE), bytes).unwrap();
        for args in [&[][..], &["--targets", "qemux86-64,imx93"]] {
            let server = FakeConnect::start();

            let out = publish(dir.path(), Some(&server), args, &[]);

            assert!(!out.status.success(), "{what} {args:?}: {}", stdout(&out));
            assert!(
                stderr(&out).contains("cannot read RPM"),
                "{what}: {}",
                stderr(&out)
            );
            assert_eq!(server.total(), 0, "{what} {args:?}");
        }
    }
}

#[test]
fn rpm_file_names_with_an_r0_release_publish_their_arch() {
    for arch in ["noarch", "aarch64"] {
        let server = FakeConnect::start();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("avocado.yaml"), publish_config()).unwrap();
        let file = format!("acme-ext-1.0.0-r0.{arch}.rpm");
        let mut package = rpm::PackageBuilder::new("acme-ext", "1.0.0", "MIT", arch, "test");
        package.provides(rpm::Dependency::any("avocado-target(qemux86-64)"));
        package
            .build()
            .unwrap()
            .write_file(dir.path().join(&file))
            .unwrap();

        let out = publish_rpm(dir.path(), &file, Some(&server), &[], &[]);

        assert!(out.status.success(), "{arch}: stderr: {}", stderr(&out));
        let sent = server.publishes();
        assert_eq!(sent.len(), 1, "{arch}");
        assert_eq!(sent[0]["arch"], arch);
        assert_eq!(sent[0]["release"], "r0");
        assert_eq!(sent[0]["name"], "acme-ext");
    }
}

#[test]
fn a_corrupt_rpm_header_prints_no_panic_text() {
    let dir = project(Some(&publish_config()));
    for (what, bytes) in corrupt_rpms() {
        fs::write(dir.path().join(RPM_FILE), bytes).unwrap();
        let server = FakeConnect::start();

        let out = publish(dir.path(), Some(&server), &[], &[]);

        let err = stderr(&out);
        assert!(!out.status.success(), "{what}");
        assert!(!err.contains("panicked"), "{what}: {err}");
        assert!(err.contains("cannot read RPM"), "{what}: {err}");
    }
}

#[test]
fn a_wildcard_rpm_with_targets_warns_and_still_sends_the_list() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["*"]);

    let out = publish(dir.path(), Some(&server), &["--targets", "imx93"], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("[WARNING]"), "{text}");
    assert!(
        text.contains("--targets imx93 is sent as target_machines"),
        "{text}"
    );
    let sent = server.publishes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["target_machines"], serde_json::json!(["imx93"]));
}

#[test]
fn a_wildcard_rpm_without_targets_prints_no_warning() {
    let server = FakeConnect::start();
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &["*"]);

    let out = publish(dir.path(), Some(&server), &[], &[]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("[WARNING]"), "{}", stdout(&out));
}

/// Ingest rejects an RPM with no `avocado-target` provide after the upload, so the CLI
/// refuses it before any request, with or without `--targets`.
#[test]
fn an_rpm_with_no_target_provide_is_refused_before_any_request() {
    let dir = project(Some(&publish_config()));
    write_rpm(dir.path(), &[]);
    for args in [&[][..], &["--targets", "qemux86-64"]] {
        let server = FakeConnect::start();

        let out = publish(dir.path(), Some(&server), args, &[]);

        assert_refused_without_request(&out, &server);
        let err = stderr(&out);
        assert!(err.contains("no avocado-target provide"), "{args:?}: {err}");
        assert!(err.contains("ingest rejects"), "{args:?}: {err}");
    }
    // An empty supported_targets list (all targets) does not change that.
    let server = FakeConnect::start();
    let yaml = "distro:\n  release: \"2026\"\n  channel: edge\nsupported_targets: '*'\n";
    fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    let out = publish(dir.path(), Some(&server), &[], &[]);
    assert_refused_without_request(&out, &server);
    assert!(
        stderr(&out).contains("no avocado-target provide"),
        "{}",
        stderr(&out)
    );
}
