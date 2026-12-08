//! Behavior: which commands run the feed preflight, and before what.
//!
//! The preflight probes the configured feeds before the first download so a
//! dead feed fails fast with one clear error instead of mid-fetch. Each command
//! below runs for real, through the recording fake `docker`, against a project
//! whose plain feed points at a refused loopback port, beside a Connect feed
//! (`org:`) with no credentials. The probe names the unreachable feed; a
//! command that minted the Connect token first would fail with a feed-token
//! error naming `repos.conn` instead. The recorded engine calls must be empty:
//! the command stopped before any container started.
//!
//! Passthrough commands (dnf, run) and `update` must stay free of the probe:
//! they run against the same dead feed and must never print the probe error.
//!
//! `feed_preflight_behavior.rs` covers the same ordering with no engine on
//! `PATH` at all; this file adds the engine-call and no-probe assertions.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;

const CONFIG: &str = "default_target: qemux86-64
distro:
  release: 2026
  feeds: [conn, local]
repos:
  conn:
    org: acme
  local:
    url: http://127.0.0.1:9/feed
sdk:
  image: test-image
runtimes:
  default:
    target: qemux86-64
extensions:
  app:
    version: '1.0.0'
    source:
      type: package
      version: '*'
";

const PROBE_ERROR: &str = "feed 'local': cannot connect to http://127.0.0.1:9/feed";

/// Run `avocado --offline --no-stamps <args>` in a fresh project; return the
/// exit success flag, combined output and the number of recorded engine calls.
fn run(args: &[&str]) -> (bool, String, usize) {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), CONFIG).unwrap();
    let mut argv = vec!["--no-stamps"];
    argv.extend_from_slice(args);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text, engine.calls().len())
}

#[test]
fn installing_and_fetching_commands_stop_at_the_probe() {
    let commands: &[&[&str]] = &[
        &["ext", "fetch"],
        &["fetch"],
        &["ext", "install"],
        &["install"],
        &["sdk", "install"],
        &["runtime", "install"],
        &["rootfs", "install"],
        &["initramfs", "install"],
    ];
    for args in commands {
        let name = args.join(" ");
        let (ok, text, calls) = run(args);
        assert!(
            !ok,
            "`avocado {name}` succeeded against a dead feed:\n{text}"
        );
        assert!(
            text.contains(PROBE_ERROR),
            "`avocado {name}` did not stop at the probe:\n{text}"
        );
        assert!(
            !text.contains("repos.conn") && !text.contains("feed-token"),
            "`avocado {name}` minted the Connect token before the probe:\n{text}"
        );
        assert_eq!(
            calls, 0,
            "`avocado {name}` started a container before the probe:\n{text}"
        );
    }
}

#[test]
fn passthrough_commands_and_update_do_not_probe() {
    // dnf and run reach the Connect mint (the private feed has no login) and
    // never the probe; `update` rewrites the lock and touches no feed at all.
    let minting: &[&[&str]] = &[
        &["sdk", "dnf", "--", "--version"],
        &["runtime", "dnf", "-r", "default", "--", "--version"],
        &["ext", "dnf", "-e", "app", "--", "--version"],
        &["sdk", "run", "--", "true"],
    ];
    for args in minting {
        let name = args.join(" ");
        let (ok, text, _) = run(args);
        assert!(!ok, "`avocado {name}` succeeded without a login:\n{text}");
        assert!(
            text.contains("repos.conn"),
            "`avocado {name}` did not reach the feed mint:\n{text}"
        );
        assert!(
            !text.contains("cannot connect to"),
            "`avocado {name}` ran the feed probe:\n{text}"
        );
    }
    let (_, text, _) = run(&["update"]);
    assert!(
        !text.contains("cannot connect to"),
        "`avocado update` ran the feed probe:\n{text}"
    );
}
