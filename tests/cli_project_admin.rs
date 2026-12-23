//! The project-administration commands, run as the built `avocado` binary:
//! `config show`, `provision --list` (the profiles reader), `prune`, `clean`,
//! `unlock` and the dynamic shell-completion candidates.
//!
//! Every container call goes to the recording fake `docker` in tests/support,
//! so a test reads what the command asked the engine to do (argv, order) as
//! well as what it printed and wrote. Output assertions strip ANSI colors.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::lockfile::{LockFile, SysrootType};
use fake_engine::{Call, FakeEngine};
use std::path::Path;
use std::process::Output;

const TARGET: &str = "qemux86-64";

const BASE: &str = "default_target: qemux86-64
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
";

fn project(yaml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    dir
}

fn avocado(engine: &FakeEngine, dir: &Path, args: &[&str]) -> Output {
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), args)
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_TARGET")
        .current_dir(dir)
        .output()
        .expect("run avocado")
}

/// `text` without ANSI color sequences.
fn plain(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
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

fn stdout(out: &Output) -> String {
    plain(&out.stdout)
}

fn stderr(out: &Output) -> String {
    plain(&out.stderr)
}

fn ok(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(out));
    stdout(out)
}

fn calls_of(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..50 {
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()));
        if let Ok(calls) = read {
            return calls;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the recorded calls stayed unreadable");
}

/// The recorded calls whose arguments start with `prefix` (space separated).
fn calls_starting(engine: &FakeEngine, prefix: &str) -> Vec<Vec<String>> {
    let want: Vec<&str> = prefix.split(' ').collect();
    calls_of(engine)
        .into_iter()
        .map(|c| c.argv)
        .filter(|a| a.len() >= want.len() && a.iter().zip(&want).all(|(x, y)| x == y))
        .collect()
}

fn write_state(dir: &Path, volume: &str) {
    std::fs::write(
        dir.join(".avocado-state"),
        format!(
            "{{\"volume_name\":\"{volume}\",\"source_path\":\"{}\",\"container_tool\":\"docker\"}}",
            dir.display()
        ),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// config show
// ---------------------------------------------------------------------------

const SHOW_YAML: &str = "default_target: qemux86-64
distro:
  channel: apollo-edge
  version: 0.1.0
supported_targets: [qemux86-64, raspberrypi4]
connect:
  org: acme-org
  project: acme-proj
provision_profiles:
  usb: {}
  emmc: {}
runtimes:
  zeta:
    target: qemux86-64
  alpha:
    targets: [qemux86-64, raspberrypi4]
  mid: {}
";

#[test]
fn config_show_human_lists_distro_targets_sorted_runtimes_profiles_and_connect() {
    let engine = FakeEngine::new();
    let dir = project(SHOW_YAML);
    let out = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml"],
    );
    assert_eq!(
        ok(&out),
        "Config: avocado.yaml
  distro: 0.1.0/apollo-edge
  default_target: qemux86-64
  supported_targets: [qemux86-64, raspberrypi4]
  runtimes:
    - alpha → qemux86-64, raspberrypi4
    - mid → (all targets)
    - zeta → qemux86-64
  provision_profiles: [emmc, usb]
  connect: org=acme-org project=acme-proj
"
    );
}

#[test]
fn config_show_json_is_the_exact_stable_payload_without_detail() {
    let engine = FakeEngine::new();
    let dir = project(SHOW_YAML);
    let out = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--output", "json"],
    );
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).expect("one JSON object");
    assert_eq!(
        payload,
        serde_json::json!({
            "config_path": "avocado.yaml",
            "distro": {"release": "0.1.0", "channel": "apollo-edge"},
            "default_target": "qemux86-64",
            "default_target_board": null,
            "default_runtime": null,
            "supported_targets": ["qemux86-64", "raspberrypi4"],
            "src_dir": null,
            "runtimes": [
                {"name": "alpha", "target": null, "target_board": null, "version": null,
                 "signing_enabled": false, "targets": ["qemux86-64", "raspberrypi4"]},
                {"name": "mid", "target": null, "target_board": null, "version": null,
                 "signing_enabled": false},
                {"name": "zeta", "target": "qemux86-64", "target_board": null, "version": null,
                 "signing_enabled": false},
            ],
            "provision_profiles": ["emmc", "usb"],
            "connect": {"org": "acme-org", "project": "acme-proj"},
        })
    );
}

#[test]
fn config_show_json_marks_runtimes_signing_enabled_when_connect_has_a_server_key() {
    let engine = FakeEngine::new();
    let dir = project(
        "default_target: qemux86-64
connect:
  org: o
  project: p
  server_key: 00ff
runtimes:
  dev: {}
",
    );
    let out = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--output", "json"],
    );
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).unwrap();
    assert_eq!(payload["runtimes"][0]["name"], "dev");
    assert_eq!(payload["runtimes"][0]["signing_enabled"], true);
}

#[test]
fn config_show_json_reports_ignored_keys_as_warnings_and_human_mode_does_not() {
    let engine = FakeEngine::new();
    let dir = project("default_target: qemux86-64\nbogus_top_level_key: 1\n");
    let out = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--output", "json"],
    );
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).unwrap();
    let warnings = payload["warnings"].as_array().expect("warnings array");
    assert_eq!(warnings.len(), 1, "{payload}");
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .contains("bogus_top_level_key"),
        "{payload}"
    );

    let human = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml"],
    );
    assert!(!stdout(&human).contains("bogus_top_level_key"));
}

#[test]
fn config_show_prints_a_wildcard_supported_targets_as_the_star() {
    let engine = FakeEngine::new();
    let dir = project("default_target: qemux86-64\nsupported_targets: \"*\"\n");
    let human = ok(&avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml"],
    ));
    assert!(human.contains("  supported_targets: *\n"), "{human}");
    let json = ok(&avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--output", "json"],
    ));
    let payload: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(payload["supported_targets"], "*");
}

const DETAIL_YAML: &str = "default_target: qemux86-64
sdk:
  image: img:latest
  packages:
    zlib: '*'
    curl: '*'
runtimes:
  dev:
    extensions:
      - web
      - ghost
      - cache:
          enabled: false
    packages:
      nginx: '*'
extensions:
  web:
    version: 1.2.3
    types: [sysext]
    packages: [nginx, curl]
    enable_services: [web.service]
  cache:
    types: [confext]
  orphan:
    packages:
      a: '1'
      b: '2'
";

#[test]
fn config_show_detail_json_cross_references_runtimes_and_extensions() {
    let engine = FakeEngine::new();
    let dir = project(DETAIL_YAML);
    let out = avocado(
        &engine,
        dir.path(),
        &[
            "config",
            "show",
            "-c",
            "avocado.yaml",
            "--output",
            "json",
            "--detail",
        ],
    );
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).unwrap();
    assert_eq!(
        payload["detail"],
        serde_json::json!({
            "runtimes": [{
                "name": "dev",
                "node_path": "/runtimes/dev",
                "extensions": [
                    {"name": "web", "enabled": true, "defined": true, "node_path": "/extensions/web"},
                    {"name": "ghost", "enabled": true, "defined": false, "node_path": null},
                    {"name": "cache", "enabled": false, "defined": true, "node_path": "/extensions/cache"},
                ],
                "packages": ["nginx"],
            }],
            "extensions": [
                {"name": "cache", "node_path": "/extensions/cache", "version": null,
                 "types": ["confext"], "packages": [], "enable_services": [],
                 "used_by_runtimes": ["dev"]},
                {"name": "orphan", "node_path": "/extensions/orphan", "version": null,
                 "types": [], "packages": ["a", "b"], "enable_services": [],
                 "used_by_runtimes": []},
                {"name": "web", "node_path": "/extensions/web", "version": "1.2.3",
                 "types": ["sysext"], "packages": ["curl", "nginx"],
                 "enable_services": ["web.service"], "used_by_runtimes": ["dev"]},
            ],
            "sdk": {"image": "img:latest", "packages": ["curl", "zlib"]},
        })
    );
}

#[test]
fn config_show_detail_human_summarizes_runtimes_extensions_and_sdk() {
    let engine = FakeEngine::new();
    let dir = project(DETAIL_YAML);
    let out = avocado(
        &engine,
        dir.path(),
        &["config", "show", "-c", "avocado.yaml", "--detail"],
    );
    let text = ok(&out);
    let detail = text
        .split_once("  detail.runtimes:\n")
        .expect("detail section")
        .1;
    assert_eq!(
        detail,
        "    - dev:
        extensions: [web, ghost!, cache]
        packages:   [nginx]
  detail.extensions:
    - cache: 0 packages, used by [dev]
    - orphan: 2 packages, (unused)
    - web: 2 packages, used by [dev]
  detail.sdk: image=img:latest, 2 packages
"
    );
}

#[test]
fn config_show_detail_reads_the_deprecated_sdk_dependencies_alias() {
    let engine = FakeEngine::new();
    let dir = project(
        "default_target: qemux86-64
sdk:
  image: img:latest
  dependencies:
    old-pkg: '*'
",
    );
    let out = avocado(
        &engine,
        dir.path(),
        &[
            "config",
            "show",
            "-c",
            "avocado.yaml",
            "--output",
            "json",
            "--detail",
        ],
    );
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).unwrap();
    assert_eq!(
        payload["detail"]["sdk"],
        serde_json::json!({"image": "img:latest", "packages": ["old-pkg"]})
    );
}

#[test]
fn config_show_fails_naming_the_path_when_the_config_is_missing() {
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    let out = avocado(&engine, dir.path(), &["config", "show", "-c", "nope.yaml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to load config at 'nope.yaml'"),
        "{}",
        stderr(&out)
    );
    assert_eq!(stdout(&out), "");
}

// ---------------------------------------------------------------------------
// provision --list (profiles)
// ---------------------------------------------------------------------------

const STONE: &str = r#"{
  "runtime": {"provision_default": "ufs"},
  "provision": {
    "profiles": {
      "noop": {"script": "stone-provision-noop.sh"},
      "ufs": {"script": "stone-provision-ufs.sh", "envs": ["common", "flash", {"INLINE": "${IGNORED}"}]},
      "zz": {"envs": ["missing-block"]}
    },
    "envs": {
      "common": {"BOTH": "${SERIAL}-${HOST}", "SERIAL": "${SERIAL}"},
      "flash": {"DEV": "${DEVICE}", "PLAIN": "$NOBRACE ${} ${UNDECLARED}"}
    },
    "fields": {
      "SERIAL": {"type": "string", "label": "Serial", "description": "Board serial", "required": true},
      "HOST": {"type": "string"},
      "DEVICE": {"type": "bool", "label": "Device", "default": false}
    }
  }
}"#;

/// A project with an installed SDK volume whose stone manifest read prints
/// `manifest`.
fn profiles_setup(yaml: &str, manifest: &str) -> (FakeEngine, tempfile::TempDir) {
    let mut engine = FakeEngine::new();
    engine.rule("exec", 0, manifest, "");
    let dir = project(yaml);
    write_state(dir.path(), "avo-profiles");
    (engine, dir)
}

fn list(engine: &FakeEngine, dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["--offline", "provision", "--list", "-C", "avocado.yaml"];
    args.extend_from_slice(extra);
    avocado(engine, dir, &args)
}

#[test]
fn provision_list_json_puts_the_default_first_and_resolves_each_profiles_fields() {
    let (engine, dir) = profiles_setup(BASE, STONE);
    let out = list(&engine, dir.path(), &["--output", "json"]);
    let payload: serde_json::Value = serde_json::from_str(&ok(&out)).expect("one JSON object");
    let field = |name: &str,
                 ty: &str,
                 label: serde_json::Value,
                 desc: serde_json::Value,
                 req: bool,
                 default: serde_json::Value| {
        serde_json::json!({"name": name, "type": ty, "label": label, "description": desc,
                           "required": req, "default": default})
    };
    assert_eq!(
        payload,
        serde_json::json!({
            "available": true,
            "target": TARGET,
            "default": "ufs",
            "rubicon": {},
            "profiles": [
                {"name": "ufs", "script": "stone-provision-ufs.sh", "fields": [
                    field("SERIAL", "string", "Serial".into(), "Board serial".into(), true, serde_json::Value::Null),
                    field("HOST", "string", serde_json::Value::Null, serde_json::Value::Null, false, serde_json::Value::Null),
                    field("DEVICE", "bool", "Device".into(), serde_json::Value::Null, false, false.into()),
                ]},
                {"name": "noop", "script": "stone-provision-noop.sh", "fields": []},
                {"name": "zz", "script": null, "fields": []},
            ],
        })
    );

    // The read is a one-shot exec on the SDK volume, mounted read-only, for
    // this target's stone manifest.
    let runs = calls_starting(&engine, "run -d");
    assert!(
        runs.iter().any(|a| a
            .windows(2)
            .any(|w| w[0] == "-v" && w[1] == "avo-profiles:/opt/_avocado:ro")),
        "{runs:?}"
    );
    let execs = calls_starting(&engine, "exec");
    assert_eq!(execs.len(), 1, "{execs:?}");
    assert!(
        execs[0]
            .last()
            .unwrap()
            .contains("/opt/_avocado/qemux86-64/sdk/*/stone/stone-qemux86-64.json"),
        "{:?}",
        execs[0]
    );
}

#[test]
fn provision_list_human_prints_each_profile_with_its_field_lines() {
    let (engine, dir) = profiles_setup(BASE, STONE);
    let out = list(&engine, dir.path(), &[]);
    assert_eq!(
        ok(&out),
        "Target: qemux86-64
Default profile: ufs
Available profiles:
  ufs → stone-provision-ufs.sh
      SERIAL (string, required): Serial
        Board serial
        supply with: --env SERIAL=<value>
      HOST (string, optional)
        supply with: --env HOST=<value>
      DEVICE (bool, optional): Device
        supply with: --env DEVICE=<value>
  noop → stone-provision-noop.sh
  zz → (no script)
"
    );
}

#[test]
fn provision_list_human_prints_a_field_with_only_a_description() {
    let manifest = r#"{"provision": {
        "profiles": {"p": {"script": "s.sh", "envs": ["e"]}},
        "envs": {"e": {"A": "${ONLY_DESC}"}},
        "fields": {"ONLY_DESC": {"type": "string", "description": "just words"}}}}"#;
    let (engine, dir) = profiles_setup(BASE, manifest);
    let text = ok(&list(&engine, dir.path(), &[]));
    assert_eq!(
        text,
        "Target: qemux86-64
Available profiles:
  p → s.sh
      ONLY_DESC (string, optional): just words
        supply with: --env ONLY_DESC=<value>
"
    );
}

#[test]
fn provision_list_human_says_when_the_manifest_declares_no_profiles() {
    let (engine, dir) = profiles_setup(BASE, r#"{"runtime": {"provision_default": "x"}}"#);
    let text = ok(&list(&engine, dir.path(), &[]));
    assert_eq!(
        text,
        "Target: qemux86-64
Default profile: x
No provisioning profiles declared in stone manifest.
"
    );
}

#[test]
fn provision_list_reports_a_missing_manifest_naming_the_target_in_json_and_human() {
    let (engine, dir) = profiles_setup(BASE, "__AVOCADO_NO_STONE__\n");
    let json: serde_json::Value =
        serde_json::from_str(&ok(&list(&engine, dir.path(), &["--output", "json"]))).unwrap();
    assert_eq!(json["available"], false);
    assert_eq!(json["target"], TARGET);
    let reason = json["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("No stone manifest for target 'qemux86-64' in the SDK volume."),
        "{reason}"
    );
    let human = ok(&list(&engine, dir.path(), &[]));
    assert!(human.contains(reason), "{human}");
}

#[test]
fn provision_list_exits_zero_with_the_container_error_when_the_exec_fails() {
    let mut engine = FakeEngine::new();
    engine.rule("exec", 7, "", "no such image\n");
    let dir = project(BASE);
    write_state(dir.path(), "avo-profiles");
    let json: serde_json::Value =
        serde_json::from_str(&ok(&list(&engine, dir.path(), &["--output", "json"]))).unwrap();
    assert_eq!(json["available"], false);
    let reason = json["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("Could not read stone manifest from the SDK volume: docker exited"),
        "{reason}"
    );
    assert!(reason.contains("no such image"), "{reason}");
}

#[test]
fn provision_list_fails_on_a_manifest_that_is_not_json() {
    let (engine, dir) = profiles_setup(BASE, "this is not json");
    let out = list(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to parse stone manifest JSON"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn provision_list_without_a_target_says_how_to_set_one() {
    let (engine, dir) = profiles_setup("sdk:\n  image: img:latest\n", STONE);
    let json: serde_json::Value =
        serde_json::from_str(&ok(&list(&engine, dir.path(), &["--output", "json"]))).unwrap();
    assert_eq!(json["available"], false);
    assert_eq!(json["target"], serde_json::Value::Null);
    assert!(
        json["reason"]
            .as_str()
            .unwrap()
            .starts_with("No target specified. Use --target, set AVOCADO_TARGET"),
        "{json}"
    );
    assert!(calls_starting(&engine, "exec").is_empty());
}

#[test]
fn provision_list_without_an_sdk_image_names_the_missing_key() {
    let (engine, dir) = profiles_setup("default_target: qemux86-64\n", STONE);
    let json: serde_json::Value =
        serde_json::from_str(&ok(&list(&engine, dir.path(), &["--output", "json"]))).unwrap();
    assert_eq!(json["available"], false);
    assert_eq!(json["target"], TARGET);
    assert_eq!(json["reason"], "avocado.yaml has no `sdk.image` set.");
}

#[test]
fn provision_list_before_an_install_says_the_sdk_is_not_installed() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    let json: serde_json::Value =
        serde_json::from_str(&ok(&list(&engine, dir.path(), &["--output", "json"]))).unwrap();
    assert_eq!(json["available"], false);
    assert_eq!(
        json["reason"],
        "SDK not yet installed for this project. Run `avocado install` first."
    );
    assert!(calls_starting(&engine, "exec").is_empty());
}

#[test]
fn provision_list_reads_the_manifest_of_the_avocado_target_env_not_default_target() {
    let (engine, dir) = profiles_setup(BASE, STONE);
    let mut cmd = engine.command(
        env!("CARGO_BIN_EXE_avocado"),
        &[
            "--offline",
            "provision",
            "--list",
            "-C",
            "avocado.yaml",
            "--output",
            "json",
        ],
    );
    let out = cmd
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .env("AVOCADO_TARGET", "raspberrypi4")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&ok(&out)).unwrap();
    assert_eq!(json["target"], "raspberrypi4");
    let execs = calls_starting(&engine, "exec");
    assert!(
        execs[0].last().unwrap().contains("stone-raspberrypi4.json"),
        "{:?}",
        execs[0]
    );
}

const RUBICON_YAML: &str = "default_target: qemux86-64
sdk:
  image: img:latest
provision_profiles:
  usb:
    rubicon:
      before: \"boot-check-{{ avocado.target }}\"
      after: ext-check
  plain: {}
rubicon:
  run:
    boot-check-qemux86-64:
      - power: \"off\"
";

#[test]
fn provision_list_human_lists_rubicon_run_profiles_with_their_origin() {
    let (engine, dir) = profiles_setup(RUBICON_YAML, STONE);
    let text = ok(&list(&engine, dir.path(), &["--target", TARGET]));
    assert!(
        text.ends_with(
            "Rubicon run profiles (provision --rubicon):\n  usb: before boot-check-qemux86-64 (project), after ext-check (extension)\n"
        ),
        "{text}"
    );
}

#[test]
#[ignore = "bug: provision --list --output json prints the Rubicon prose block after the JSON object, so stdout is not one JSON document"]
fn provision_list_json_keeps_rubicon_prose_off_stdout() {
    let (engine, dir) = profiles_setup(RUBICON_YAML, STONE);
    let text = ok(&list(
        &engine,
        dir.path(),
        &["--target", TARGET, "--output", "json"],
    ));
    let payload: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("stdout is not one JSON object ({e}): {text}"));
    assert_eq!(
        payload["rubicon"]["usb"],
        serde_json::json!({
            "before": {"name": "boot-check-qemux86-64", "from": "project"},
            "after": {"name": "ext-check", "from": "extension"},
        })
    );
}

#[test]
fn provision_list_json_carries_rubicon_refs_on_its_first_line() {
    let (engine, dir) = profiles_setup(RUBICON_YAML, STONE);
    let text = ok(&list(
        &engine,
        dir.path(),
        &["--target", TARGET, "--output", "json"],
    ));
    let first = text.lines().next().unwrap();
    let payload: serde_json::Value = serde_json::from_str(first).unwrap();
    assert_eq!(
        payload["rubicon"],
        serde_json::json!({
            "usb": {
                "before": {"name": "boot-check-qemux86-64", "from": "project"},
                "after": {"name": "ext-check", "from": "extension"},
            },
        })
    );
}

// ---------------------------------------------------------------------------
// prune
// ---------------------------------------------------------------------------

fn prune(engine: &FakeEngine, extra: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec!["--offline", "prune"];
    args.extend_from_slice(extra);
    avocado(engine, dir.path(), &args)
}

fn inspect_json(volume: &str, source_path: Option<&str>) -> String {
    match source_path {
        Some(p) => {
            format!("[{{\"Name\":\"{volume}\",\"Labels\":{{\"avocado.source_path\":\"{p}\"}}}}]")
        }
        None => format!("[{{\"Name\":\"{volume}\",\"Labels\":null}}]"),
    }
}

#[test]
fn prune_with_no_avocado_volumes_says_so_and_touches_nothing() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "postgres-data\nnode_modules\n", "");
    let text = ok(&prune(&engine, &[]));
    assert!(
        text.contains("[INFO] Scanning for abandoned Docker volumes..."),
        "{text}"
    );
    assert!(
        text.contains("[INFO] No Avocado-related volumes found."),
        "{text}"
    );
    assert!(calls_starting(&engine, "volume rm").is_empty());
}

#[test]
fn prune_dry_run_names_each_abandoned_volume_and_removes_nothing() {
    let mut engine = FakeEngine::new();
    engine.rule(
        "volume ls",
        0,
        "postgres-data\navo-gone\navocado-src-old\n",
        "",
    );
    engine.rule(
        "volume inspect",
        0,
        &inspect_json("avo-gone", Some("/nonexistent/avocado/project")),
        "",
    );
    let text = ok(&prune(&engine, &["--dry-run"]));
    assert!(
        text.contains(
            "[WARNING] [DRY RUN] Would remove 'avo-gone': source directory '/nonexistent/avocado/project' does not exist"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "[WARNING] [DRY RUN] Would remove 'avocado-src-old': not associated with any containers"
        ),
        "{text}"
    );
    assert!(
        text.contains("[INFO] Dry run complete: 0 active, 2 would be removed"),
        "{text}"
    );
    assert!(!text.contains("postgres-data"));
    for destructive in ["volume rm", "kill", "rm"] {
        assert!(
            calls_starting(&engine, destructive).is_empty(),
            "dry run must not run `{destructive}`"
        );
    }
}

#[test]
fn prune_removes_an_abandoned_volume_after_removing_its_stopped_container() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avocado-state-x\n", "");
    engine.rule("ps", 0, "0123456789abcdef\n", "");
    engine.rule("inspect", 0, "false\n", "");
    let text = ok(&prune(&engine, &["-v"]));
    assert!(text.contains("Found 1 Avocado-related volume(s)"), "{text}");
    assert!(
        text.contains("Removing 'avocado-state-x': only associated with 1 stopped container(s)"),
        "{text}"
    );
    assert!(text.contains("Removed container: 0123456789ab"), "{text}");
    assert!(
        text.contains("[SUCCESS] Removed volume 'avocado-state-x'"),
        "{text}"
    );
    assert!(
        text.contains("[SUCCESS] Prune complete: 0 active, 1 removed"),
        "{text}"
    );

    let mutating: Vec<Vec<String>> = calls_of(&engine)
        .into_iter()
        .map(|c| c.argv)
        .filter(|a| matches!(a[0].as_str(), "kill" | "rm") || a[..2] == ["volume", "rm"])
        .collect();
    assert_eq!(
        mutating,
        vec![
            vec!["kill", "0123456789abcdef"],
            vec!["rm", "-f", "0123456789abcdef"],
            vec!["volume", "rm", "avocado-state-x"],
        ]
    );
}

#[test]
fn prune_keeps_a_volume_with_a_running_container() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avocado-src-live\n", "");
    engine.rule("ps", 0, "cafebabe\n", "");
    engine.rule("inspect", 0, "true\n", "");
    let text = ok(&prune(&engine, &["--verbose"]));
    assert!(
        text.contains("Volume 'avocado-src-live' is active, skipping"),
        "{text}"
    );
    assert!(
        text.contains("[SUCCESS] Prune complete: 1 active, 0 removed"),
        "{text}"
    );
    assert!(calls_starting(&engine, "volume rm").is_empty());
}

#[test]
fn prune_classifies_avo_volumes_by_their_source_path_and_state_file() {
    let live = tempfile::tempdir().unwrap();
    write_state(live.path(), "avo-live");
    let elsewhere = tempfile::tempdir().unwrap();
    write_state(elsewhere.path(), "avo-other");
    let bare = tempfile::tempdir().unwrap();

    let run = |volume: &str, source: Option<&Path>| {
        let mut engine = FakeEngine::new();
        engine.rule("volume ls", 0, &format!("{volume}\n"), "");
        engine.rule(
            "volume inspect",
            0,
            &inspect_json(volume, source.map(|p| p.to_str().unwrap())),
            "",
        );
        plain(&prune(&engine, &["--dry-run"]).stdout)
    };

    assert!(run("avo-live", Some(live.path()))
        .contains("Dry run complete: 1 active, 0 would be removed"),);
    assert!(
        run("avo-nolabel", None).contains("Would remove 'avo-nolabel': no source_path label found")
    );
    assert!(run("avo-bare", Some(bare.path())).contains(&format!(
        "Would remove 'avo-bare': no .avocado-state file in '{}'",
        bare.path().display()
    )));
    // The state file names another volume that exists on this daemon (the
    // inspect rule answers for every name): this one is stale.
    assert!(run("avo-live", Some(elsewhere.path()))
        .contains("Would remove 'avo-live': .avocado-state links to 'avo-other', not this volume"));
}

#[test]
fn prune_counts_a_failed_volume_removal_and_still_exits_zero() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avocado-src-x\n", "");
    engine.rule("volume rm", 1, "", "volume is in use\n");
    let out = prune(&engine, &[]);
    let text = ok(&out);
    assert!(
        text.contains(
            "Failed to remove 'avocado-src-x': Failed to remove volume avocado-src-x: volume is in use"
        ) || stderr(&out).contains(
            "Failed to remove 'avocado-src-x': Failed to remove volume avocado-src-x: volume is in use"
        ),
        "{text}\n{}",
        stderr(&out)
    );
    assert!(
        text.contains("[SUCCESS] Prune complete: 0 active, 0 removed, 1 failed"),
        "{text}"
    );
}

#[test]
fn prune_warns_and_carries_on_when_a_container_cannot_be_removed() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avocado-src-x\n", "");
    engine.rule("ps", 0, "deadbeefdeadbeef\n", "");
    engine.rule("inspect", 0, "false\n", "");
    engine.rule("rm", 1, "", "container busy\n");
    let text = ok(&prune(&engine, &[]));
    assert!(
        text.contains("Warning: could not remove container deadbeefdead: container busy"),
        "{text}"
    );
    assert!(
        text.contains("Prune complete: 0 active, 1 removed"),
        "{text}"
    );
}

#[test]
fn prune_fails_with_the_daemon_error_when_volumes_cannot_be_listed() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 1, "", "Cannot connect to the Docker daemon\n");
    let out = prune(&engine, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to list volumes: Cannot connect to the Docker daemon"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn prune_fails_when_a_volume_cannot_be_inspected() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avo-x\n", "");
    engine.rule("volume inspect", 1, "", "daemon exploded\n");
    let out = prune(&engine, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to inspect volume avo-x: daemon exploded"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// clean
// ---------------------------------------------------------------------------

fn clean(engine: &FakeEngine, dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["--offline", "clean"];
    args.extend_from_slice(extra);
    avocado(engine, dir, &args)
}

#[test]
fn clean_removes_the_volume_and_the_state_file_that_names_it() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    write_state(dir.path(), "avo-clean-me");
    let text = ok(&clean(&engine, dir.path(), &["-v"]));
    assert!(
        text.contains("Removing docker volume: avo-clean-me"),
        "{text}"
    );
    assert!(
        text.contains("[SUCCESS] Removed docker volume: avo-clean-me"),
        "{text}"
    );
    assert!(text.contains("[SUCCESS] Removed state file:"), "{text}");
    assert!(!dir.path().join(".avocado-state").exists());
    assert_eq!(
        calls_starting(&engine, "volume rm"),
        vec![vec!["volume", "rm", "avo-clean-me"]]
    );
}

#[test]
fn clean_skip_volumes_leaves_both_the_volume_and_its_state_file() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    write_state(dir.path(), "avo-keep");
    ok(&clean(&engine, dir.path(), &["--skip-volumes"]));
    assert!(dir.path().join(".avocado-state").exists());
    assert!(calls_starting(&engine, "volume rm").is_empty());
}

#[test]
fn clean_without_state_says_so_when_verbose_and_removes_nothing() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    let text = ok(&clean(&engine, dir.path(), &["-v"]));
    assert!(
        text.contains("No volume state found, skipping volume cleanup."),
        "{text}"
    );
    assert!(text.contains("No .avocado-state file found."), "{text}");
    assert!(calls_starting(&engine, "volume rm").is_empty());
}

#[test]
fn clean_fails_and_keeps_the_state_file_when_the_volume_is_held() {
    let mut engine = FakeEngine::new();
    engine.rule("volume rm", 1, "", "volume is in use - [abc]\n");
    let dir = project(BASE);
    write_state(dir.path(), "avo-held");
    let out = clean(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to remove volume: avo-held. If other containers are using this volume, try using --force"),
        "{}",
        stderr(&out)
    );
    assert!(
        dir.path().join(".avocado-state").exists(),
        "the state file is the only pointer to the volume"
    );
}

#[test]
fn clean_force_kills_and_removes_the_containers_holding_the_volume_first() {
    let holder = "c0ffee00c0ffee00";
    let volume = "avo-forced";
    let mut engine = FakeEngine::new();
    engine.rule("ps", 0, &format!("{holder}\n"), "");
    let dir = project(BASE);
    write_state(dir.path(), volume);
    let text = ok(&clean(&engine, dir.path(), &["--force"]));
    assert!(text.contains("Removed docker volume: avo-forced"), "{text}");
    // The fake daemon uses a non-default socket. Its mount probe must release
    // the volume after the original holder is gone and before volume removal.
    let order: Vec<_> = calls_of(&engine)
        .into_iter()
        .map(|c| c.argv)
        .filter(|a| {
            matches!(a[0].as_str(), "kill" | "rm" | "run")
                || a.get(..2).is_some_and(|args| args == ["volume", "rm"])
        })
        .collect();
    assert_eq!(order.len(), 5, "{order:?}");
    assert_eq!(order[0], ["kill", holder]);
    assert_eq!(order[1], ["rm", "-f", holder]);
    assert_eq!(order[2][..2], ["run", "--name"]);
    assert!(order[2].iter().any(|arg| arg == "--rm"));
    let probe = order[2][2].as_str();
    assert!(probe.starts_with("avocado-mountcheck-"));
    assert!(order[2].contains(&format!("{volume}:/avocado-volume:ro")));
    assert_eq!(order[3], ["rm", "-f", probe]);
    assert_eq!(order[4], ["volume", "rm", volume]);
}

#[test]
fn clean_stops_explorer_containers_before_removing_the_volume() {
    let mut engine = FakeEngine::new();
    engine.rule("ps", 0, "abcdef012345678\tavocado-explorer-1\n", "");
    let dir = project(BASE);
    write_state(dir.path(), "avo-explored");
    let text = ok(&clean(&engine, dir.path(), &["-v"]));
    assert!(
        text.contains("Stopped 1 VS Code explorer container(s) before volume removal"),
        "{text}"
    );
    let stops = calls_starting(&engine, "stop -t 1");
    assert_eq!(stops, vec![vec!["stop", "-t", "1", "abcdef012345678"]]);
    assert_eq!(calls_starting(&engine, "volume rm").len(), 1);
}

#[test]
fn clean_removes_staged_overlays_in_the_directory_and_the_configured_src_dir() {
    let engine = FakeEngine::new();
    let dir = project("default_target: qemux86-64\nsrc_dir: sub\n");
    for root in [dir.path().to_path_buf(), dir.path().join("sub")] {
        let staged = root.join(".avocado/overlay-staging/rt");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(staged.join("secret.conf"), "rendered").unwrap();
    }
    let text = ok(&clean(&engine, dir.path(), &["--skip-volumes"]));
    assert_eq!(
        text.matches("Removed staged overlays in").count(),
        2,
        "{text}"
    );
    assert!(!dir.path().join(".avocado/overlay-staging").exists());
    assert!(!dir.path().join("sub/.avocado/overlay-staging").exists());
    // Only the staging dir goes; the rest of .avocado stays.
    assert!(dir.path().join(".avocado").exists());
}

#[test]
fn clean_refuses_a_symlinked_staging_dir() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    let target = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".avocado")).unwrap();
    std::os::unix::fs::symlink(target.path(), dir.path().join(".avocado/overlay-staging")).unwrap();
    let out = clean(&engine, dir.path(), &["--skip-volumes"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("is a symlink; staged overlays were written through it"));
    assert!(target.path().exists());
}

#[test]
fn clean_warns_but_goes_on_when_the_config_cannot_be_read() {
    let engine = FakeEngine::new();
    let dir = project("this: is: not: yaml: [\n");
    let text = ok(&clean(&engine, dir.path(), &["--skip-volumes"]));
    assert!(text.contains("Could not read"), "{text}");
    assert!(
        text.contains(
            "staged overlays under its src_dir, if it moves the project root, were not removed"
        ),
        "{text}"
    );
}

#[test]
fn clean_of_a_missing_directory_fails_naming_it() {
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    let out = clean(&engine, dir.path(), &["no-such-dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Directory '")
            && stderr(&out).contains("no-such-dir' does not exist"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn clean_stamps_removes_the_stamp_directory_inside_the_sdk_container() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    write_state(dir.path(), "avo-stamps");
    let text = ok(&clean(
        &engine,
        dir.path(),
        &["--skip-volumes", "--stamps", "-C", "avocado.yaml", "-v"],
    ));
    assert!(text.contains("Removed stamp files."), "{text}");
    let execs = calls_starting(&engine, "exec");
    assert!(
        execs.iter().any(|a| a
            .last()
            .unwrap()
            .contains("rm -rf \"$AVOCADO_PREFIX/.stamps\"")),
        "{execs:?}"
    );
    assert!(dir.path().join(".avocado-state").exists());
}

#[test]
fn clean_stamps_without_a_config_asks_for_one() {
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    let out = clean(&engine, dir.path(), &["--skip-volumes", "--stamps"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("--stamps requires a config file to be specified with -c/--config"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn clean_stamps_without_an_sdk_image_fails_naming_it() {
    let engine = FakeEngine::new();
    let dir = project("default_target: qemux86-64\n");
    let out = clean(
        &engine,
        dir.path(),
        &["--skip-volumes", "--stamps", "-C", "avocado.yaml"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("No SDK container image specified in configuration"),
        "{}",
        stderr(&out)
    );
}

fn seeded_lock(dir: &Path) {
    let mut lock = LockFile::new();
    lock.set_locked_version(TARGET, &SysrootType::Sdk("x86_64".into()), "sdk-pkg", "1.0");
    lock.set_locked_version(TARGET, &SysrootType::Rootfs, "rootfs-pkg", "1.0");
    lock.set_locked_version(TARGET, &SysrootType::Initramfs, "initramfs-pkg", "1.0");
    lock.set_locked_version(TARGET, &SysrootType::TargetSysroot, "tsys-pkg", "1.0");
    lock.set_locked_version(
        TARGET,
        &SysrootType::Extension("web".into()),
        "web-pkg",
        "1.0",
    );
    lock.set_locked_version(
        TARGET,
        &SysrootType::Runtime("dev".into()),
        "dev-pkg",
        "1.0",
    );
    lock.set_locked_version("raspberrypi4", &SysrootType::Rootfs, "other-pkg", "9.9");
    lock.save(dir).unwrap();
}

/// Which seeded entries the lock in `dir` still holds, in a fixed order.
fn lock_state(dir: &Path) -> Vec<(&'static str, bool)> {
    let lock = LockFile::load(dir).unwrap();
    let has = |target: &str, sysroot: SysrootType, pkg: &str| {
        lock.get_locked_version(target, &sysroot, pkg).is_some()
    };
    vec![
        (
            "sdk",
            has(TARGET, SysrootType::Sdk("x86_64".into()), "sdk-pkg"),
        ),
        ("rootfs", has(TARGET, SysrootType::Rootfs, "rootfs-pkg")),
        (
            "initramfs",
            has(TARGET, SysrootType::Initramfs, "initramfs-pkg"),
        ),
        (
            "target-sysroot",
            has(TARGET, SysrootType::TargetSysroot, "tsys-pkg"),
        ),
        (
            "ext-web",
            has(TARGET, SysrootType::Extension("web".into()), "web-pkg"),
        ),
        (
            "runtime-dev",
            has(TARGET, SysrootType::Runtime("dev".into()), "dev-pkg"),
        ),
        (
            "other-target",
            has("raspberrypi4", SysrootType::Rootfs, "other-pkg"),
        ),
    ]
}

#[test]
fn clean_unlock_clears_every_entry_of_the_target_and_keeps_other_targets() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    seeded_lock(dir.path());
    let text = ok(&clean(
        &engine,
        dir.path(),
        &["--skip-volumes", "--unlock", "-C", "avocado.yaml"],
    ));
    assert!(
        text.contains("Unlocked all entries for target 'qemux86-64'."),
        "{text}"
    );
    assert_eq!(
        lock_state(dir.path()),
        vec![
            ("sdk", false),
            ("rootfs", false),
            ("initramfs", false),
            ("target-sysroot", false),
            ("ext-web", false),
            ("runtime-dev", false),
            ("other-target", true),
        ]
    );
}

#[test]
fn clean_unlock_on_an_empty_lock_only_says_so_when_verbose() {
    let engine = FakeEngine::new();
    let dir = project(BASE);
    let quiet = ok(&clean(
        &engine,
        dir.path(),
        &["--skip-volumes", "--unlock", "-C", "avocado.yaml"],
    ));
    assert!(!quiet.contains("nothing to unlock"), "{quiet}");
    let verbose = ok(&clean(
        &engine,
        dir.path(),
        &["--skip-volumes", "--unlock", "-C", "avocado.yaml", "-v"],
    ));
    assert!(
        verbose.contains("Lock file is empty, nothing to unlock."),
        "{verbose}"
    );
}

#[test]
fn clean_unlock_without_a_config_asks_for_one() {
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    let out = clean(&engine, dir.path(), &["--skip-volumes", "--unlock"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("--unlock requires a config file to be specified with -C/--config"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------
// unlock
// ---------------------------------------------------------------------------

const UNLOCK_YAML: &str = "default_target: qemux86-64
runtimes:
  dev:
    target: qemux86-64
";

fn unlock(engine: &FakeEngine, dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["--offline", "unlock", "-C", "avocado.yaml"];
    args.extend_from_slice(extra);
    avocado(engine, dir, &args)
}

#[test]
fn unlock_without_flags_clears_every_entry_of_the_target() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let text = ok(&unlock(&engine, dir.path(), &["-v"]));
    assert!(
        text.contains("Unlocking all entries for target 'qemux86-64'"),
        "{text}"
    );
    assert!(
        text.contains("[SUCCESS] Unlocked all entries for target 'qemux86-64'."),
        "{text}"
    );
    assert!(text.contains("Lock file updated."), "{text}");
    assert_eq!(
        lock_state(dir.path()),
        vec![
            ("sdk", false),
            ("rootfs", false),
            ("initramfs", false),
            ("target-sysroot", false),
            ("ext-web", false),
            ("runtime-dev", false),
            ("other-target", true),
        ]
    );
}

#[test]
fn unlock_sdk_clears_sdk_rootfs_initramfs_and_target_sysroot_only() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let text = ok(&unlock(&engine, dir.path(), &["--sdk", "-v"]));
    assert!(
        text.contains(
            "Unlocking SDK, rootfs, initramfs, and target-sysroot for target 'qemux86-64'"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Unlocked SDK, rootfs, initramfs, and target-sysroot for target 'qemux86-64'."
        ),
        "{text}"
    );
    assert_eq!(
        lock_state(dir.path()),
        vec![
            ("sdk", false),
            ("rootfs", false),
            ("initramfs", false),
            ("target-sysroot", false),
            ("ext-web", true),
            ("runtime-dev", true),
            ("other-target", true),
        ]
    );
}

#[test]
fn unlock_rootfs_clears_only_the_rootfs() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let text = ok(&unlock(&engine, dir.path(), &["--rootfs", "-v"]));
    assert!(
        text.contains("Unlocking rootfs for target 'qemux86-64'"),
        "{text}"
    );
    assert!(
        text.contains("Unlocked rootfs for target 'qemux86-64'."),
        "{text}"
    );
    let state = lock_state(dir.path());
    assert_eq!(state[1], ("rootfs", false));
    assert!(
        state.iter().filter(|(_, held)| !held).count() == 1,
        "{state:?}"
    );
}

#[test]
fn unlock_initramfs_clears_only_the_initramfs() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let text = ok(&unlock(&engine, dir.path(), &["--initramfs", "-v"]));
    assert!(
        text.contains("Unlocking initramfs for target 'qemux86-64'"),
        "{text}"
    );
    assert!(
        text.contains("Unlocked initramfs for target 'qemux86-64'."),
        "{text}"
    );
    let state = lock_state(dir.path());
    assert_eq!(state[2], ("initramfs", false));
    assert!(
        state.iter().filter(|(_, held)| !held).count() == 1,
        "{state:?}"
    );
}

#[test]
fn unlock_extension_and_runtime_clear_just_the_named_entries() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let text = ok(&unlock(
        &engine,
        dir.path(),
        &["-e", "web", "-r", "dev", "-v"],
    ));
    assert!(
        text.contains("Unlocking extension 'web' for target 'qemux86-64'"),
        "{text}"
    );
    assert!(
        text.contains("Unlocked extension 'web' for target 'qemux86-64'."),
        "{text}"
    );
    assert!(
        text.contains("Unlocking runtime 'dev' for target 'qemux86-64'"),
        "{text}"
    );
    assert!(
        text.contains("Unlocked runtime 'dev' for target 'qemux86-64'."),
        "{text}"
    );
    assert_eq!(
        lock_state(dir.path()),
        vec![
            ("sdk", true),
            ("rootfs", true),
            ("initramfs", true),
            ("target-sysroot", true),
            ("ext-web", false),
            ("runtime-dev", false),
            ("other-target", true),
        ]
    );
}

#[test]
fn unlock_on_an_empty_lock_reports_nothing_to_unlock_and_writes_no_lock() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    let text = ok(&unlock(&engine, dir.path(), &[]));
    assert!(
        text.contains("[INFO] Lock file is empty, nothing to unlock."),
        "{text}"
    );
    assert!(!dir.path().join("avocado.lock").exists());
}

#[test]
fn unlock_of_an_undefined_runtime_fails_before_touching_the_lock() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    let before = std::fs::read(dir.path().join("avocado.lock")).unwrap();
    let out = unlock(&engine, dir.path(), &["-r", "ghost"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("ghost"), "{}", stderr(&out));
    assert_eq!(
        std::fs::read(dir.path().join("avocado.lock")).unwrap(),
        before
    );
}

#[test]
fn unlock_without_a_target_asks_for_one() {
    let engine = FakeEngine::new();
    let dir = project("runtimes: {}\n");
    seeded_lock(dir.path());
    let out = unlock(&engine, dir.path(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("No target architecture specified"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn unlock_with_a_target_flag_clears_that_target_not_the_default() {
    let engine = FakeEngine::new();
    let dir = project(UNLOCK_YAML);
    seeded_lock(dir.path());
    ok(&unlock(&engine, dir.path(), &["-t", "raspberrypi4"]));
    let state = lock_state(dir.path());
    assert_eq!(state.last().unwrap(), &("other-target", false));
    assert!(state[..6].iter().all(|(_, held)| *held), "{state:?}");
}

// ---------------------------------------------------------------------------
// completion
// ---------------------------------------------------------------------------

/// The candidates the bash completion protocol returns for `words` with the
/// last word being completed. `cwd` is where the shell is.
fn complete(engine: &FakeEngine, cwd: &Path, words: &[&str]) -> Vec<String> {
    let mut argv = vec!["--", "avocado"];
    argv.extend_from_slice(words);
    let out = engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("COMPLETE", "bash")
        .env("_CLAP_IFS", "\n")
        .env("_CLAP_COMPLETE_INDEX", words.len().to_string())
        .env("AVOCADO_NO_UPDATE_CHECK", "1")
        .current_dir(cwd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    stdout(&out).lines().map(str::to_string).collect::<Vec<_>>()
}

const COMPLETION_YAML: &str = "supported_targets: [qemux86-64, raspberrypi4]
runtimes:
  dev: {}
  prod: {}
extensions:
  web: {}
  wifi: {}
";

#[test]
fn completion_offers_extension_names_filtered_by_the_typed_prefix() {
    let engine = FakeEngine::new();
    let dir = project(COMPLETION_YAML);
    let mut all = complete(&engine, dir.path(), &["install", "--extension", "w"]);
    all.sort();
    assert_eq!(all, ["web", "wifi"]);
    assert_eq!(
        complete(&engine, dir.path(), &["install", "--extension", "wi"]),
        ["wifi"]
    );
    assert_eq!(
        complete(&engine, dir.path(), &["install", "--extension", "zzz"]),
        Vec::<String>::new()
    );
}

#[test]
fn completion_offers_runtime_names_from_the_runtimes_section() {
    let engine = FakeEngine::new();
    let dir = project(COMPLETION_YAML);
    let mut got = complete(&engine, dir.path(), &["provision", "--runtime", ""]);
    got.sort();
    assert_eq!(got, ["dev", "prod"]);
    assert_eq!(
        complete(&engine, dir.path(), &["provision", "--runtime", "pr"]),
        ["prod"]
    );
}

#[test]
fn completion_falls_back_to_the_legacy_singular_runtime_section() {
    let engine = FakeEngine::new();
    let dir = project("runtime:\n  legacy: {}\n");
    assert_eq!(
        complete(&engine, dir.path(), &["provision", "--runtime", ""]),
        ["legacy"]
    );
}

#[test]
fn completion_offers_the_supported_targets_list() {
    let engine = FakeEngine::new();
    let dir = project(COMPLETION_YAML);
    let mut got = complete(&engine, dir.path(), &["provision", "--target", ""]);
    got.sort();
    assert_eq!(got, ["qemux86-64", "raspberrypi4"]);
    assert_eq!(
        complete(&engine, dir.path(), &["provision", "--target", "rasp"]),
        ["raspberrypi4"]
    );
}

#[test]
fn completion_cannot_enumerate_a_wildcard_or_missing_supported_targets() {
    let engine = FakeEngine::new();
    let star = project("supported_targets: \"*\"\n");
    assert!(complete(&engine, star.path(), &["provision", "--target", ""]).is_empty());
    let none = project("runtimes: {}\n");
    assert!(complete(&engine, none.path(), &["provision", "--target", ""]).is_empty());
}

#[test]
fn completion_walks_up_to_the_enclosing_avocado_yaml() {
    let engine = FakeEngine::new();
    let dir = project(COMPLETION_YAML);
    let nested = dir.path().join("src/deep");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(
        complete(&engine, &nested, &["install", "--extension", "wi"]),
        ["wifi"]
    );
}

#[test]
fn completion_is_silent_without_a_project_or_with_an_unreadable_one() {
    let engine = FakeEngine::new();
    // No avocado.yaml anywhere up the tree (the tempdir lives under the
    // fake engine's own root, which has none).
    let bare = tempfile::tempdir_in(engine.tmp()).unwrap();
    for words in [
        ["install", "--extension", ""],
        ["provision", "--runtime", ""],
        ["provision", "--target", ""],
    ] {
        assert!(
            complete(&engine, bare.path(), &words).is_empty(),
            "{words:?}"
        );
    }
    let broken = project("extensions: [unterminated\n");
    assert!(complete(&engine, broken.path(), &["install", "--extension", ""]).is_empty());
    let not_a_map = project("extensions: 5\nruntimes: 5\n");
    assert!(complete(&engine, not_a_map.path(), &["install", "--extension", ""]).is_empty());
    assert!(complete(&engine, not_a_map.path(), &["provision", "--runtime", ""]).is_empty());
}

#[test]
fn completion_offers_registered_signing_key_names() {
    let engine = FakeEngine::new();
    let keys = engine.home().join(".config/avocado/signing-keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(
        keys.join("keys.json"),
        r#"{"keys": {
            "release-key": {"keyid": "aa", "algorithm": "ed25519", "created_at": "2024-01-01T00:00:00Z", "uri": "file:///k1"},
            "dev-key": {"keyid": "bb", "algorithm": "ed25519", "created_at": "2024-01-01T00:00:00Z", "uri": "file:///k2"}}}"#,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        complete(&engine, dir.path(), &["signing-keys", "remove", "rel"]),
        ["release-key"]
    );
    // An empty word also offers the command's flags; the names are the rest.
    let mut all = complete(&engine, dir.path(), &["signing-keys", "remove", ""]);
    all.retain(|c| !c.starts_with('-'));
    all.sort();
    assert_eq!(all, ["dev-key", "release-key"]);
}

#[test]
fn completion_of_signing_keys_is_empty_when_the_registry_is_corrupt() {
    let engine = FakeEngine::new();
    let keys = engine.home().join(".config/avocado/signing-keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("keys.json"), "{ not json").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut got = complete(&engine, dir.path(), &["signing-keys", "remove", ""]);
    got.retain(|c| !c.starts_with('-'));
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn completion_subcommand_prints_a_bash_registration_that_calls_back_into_avocado() {
    let engine = FakeEngine::new();
    let dir = tempfile::tempdir().unwrap();
    let out = avocado(&engine, dir.path(), &["completion", "bash"]);
    let script = ok(&out);
    assert!(script.contains("COMPLETE=\"bash\""), "{script}");
    assert!(script.contains("complete -o nospace"), "{script}");
    assert!(script.contains("avocado"), "{script}");
}

// ---------------------------------------------------------------------------
// provision --dry-run gate (profiles.rs): pure checks
// ---------------------------------------------------------------------------

mod dry_run_gate {
    use avocado_cli::commands::profiles::{
        dry_run_container_args_preflight, dry_run_preflight, require_dry_run_support,
        staged_stone_manifest_path, stone_default_profile,
    };
    use std::collections::HashMap;

    const MANIFEST: &str = r#"{
      "runtime": {"provision_default": "ufs"},
      "provision": {"profiles": {
        "ufs": {"config": {"dry_run": true}},
        "noop": {"config": {"dry_run": false}},
        "stringy": {"config": {"dry_run": "true"}},
        "bare": {"script": "s.sh"},
        "nullish": {"config": {"dry_run": null}}
      }}
    }"#;

    #[test]
    fn a_profile_that_declares_dry_run_true_passes_by_name_and_as_the_default() {
        require_dry_run_support(MANIFEST, Some("ufs")).unwrap();
        require_dry_run_support(MANIFEST, None).unwrap();
    }

    #[test]
    fn only_a_json_true_counts_as_declaring_dry_run_support() {
        for name in ["noop", "stringy", "bare", "nullish", "undeclared"] {
            let err = require_dry_run_support(MANIFEST, Some(name)).unwrap_err();
            let text = err.to_string();
            assert!(
                text.starts_with(&format!(
                    "--dry-run is not supported by provision profile '{name}': its stone manifest entry does not declare `config.dry_run: true`"
                )),
                "{name}: {text}"
            );
        }
    }

    #[test]
    fn without_a_profile_or_a_manifest_default_the_gate_asks_for_one() {
        let err = require_dry_run_support(r#"{"provision": {"profiles": {}}}"#, None).unwrap_err();
        assert!(
            err.to_string().starts_with(
                "--dry-run needs a provision profile that declares `config.dry_run: true`, but none was given"
            ),
            "{err}"
        );
    }

    #[test]
    fn the_gate_refuses_a_manifest_that_is_not_json() {
        let err = require_dry_run_support("not json", Some("ufs")).unwrap_err();
        assert_eq!(err.to_string(), "Failed to parse stone manifest JSON");
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_profile_env_var_decides_the_profile_before_the_flag_does() {
        let e = env(&[("AVOCADO_PROVISION_PROFILE", "from-env")]);
        assert_eq!(
            dry_run_preflight(Some(&e), Some("from-flag"), None).unwrap(),
            Some("from-env".to_string())
        );
        assert_eq!(
            dry_run_preflight(None, Some("from-flag"), None).unwrap(),
            Some("from-flag".to_string())
        );
        assert_eq!(dry_run_preflight(None, None, None).unwrap(), None);
    }

    #[test]
    fn an_empty_profile_value_counts_as_unset() {
        let e = env(&[("AVOCADO_PROVISION_PROFILE", "")]);
        assert_eq!(dry_run_preflight(Some(&e), Some(""), None).unwrap(), None);
        assert_eq!(
            dry_run_preflight(Some(&e), Some("flag"), None).unwrap(),
            Some("flag".to_string())
        );
    }

    #[test]
    fn stone_include_paths_from_the_config_or_the_env_refuse_the_gate() {
        let from_config = dry_run_preflight(None, None, Some("/extra/stone")).unwrap_err();
        let e = env(&[("AVOCADO_STONE_INCLUDE_PATHS", "/extra/stone")]);
        let from_env = dry_run_preflight(Some(&e), None, None).unwrap_err();
        for err in [from_config, from_env] {
            assert!(
                err.to_string().starts_with(
                    "--dry-run cannot be verified with stone include paths set (AVOCADO_STONE_INCLUDE_PATHS or `stone_include_paths`"
                ),
                "{err}"
            );
        }
    }

    #[test]
    fn empty_stone_include_paths_do_not_refuse_the_gate() {
        let e = env(&[("AVOCADO_STONE_INCLUDE_PATHS", "")]);
        assert_eq!(dry_run_preflight(Some(&e), None, Some("")).unwrap(), None);
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn container_args_that_set_stone_include_paths_or_a_var_file_refuse_the_gate() {
        let paths = dry_run_container_args_preflight(Some(&args(&[
            "-e",
            "AVOCADO_STONE_INCLUDE_PATHS=/x",
        ])))
        .unwrap_err();
        assert!(
            paths.to_string().starts_with(
                "--dry-run cannot be verified with stone include paths set in container args"
            ),
            "{paths}"
        );
        let file = dry_run_container_args_preflight(Some(&args(&["--env-file", "vars.list"])))
            .unwrap_err();
        assert!(
            file.to_string()
                .starts_with("--dry-run cannot be verified with --env-file in container args"),
            "{file}"
        );
    }

    #[test]
    fn harmless_container_args_and_an_emptied_include_path_pass() {
        dry_run_container_args_preflight(None).unwrap();
        dry_run_container_args_preflight(Some(&args(&["-e", "OTHER=1", "--network", "host"])))
            .unwrap();
        dry_run_container_args_preflight(Some(&args(&["-e", "AVOCADO_STONE_INCLUDE_PATHS="])))
            .unwrap();
    }

    #[test]
    fn the_staged_manifest_path_is_the_runtimes_stone_manifest_in_the_target_output() {
        assert_eq!(
            staged_stone_manifest_path("qemux86-64", "dev"),
            "/opt/_avocado/qemux86-64/output/runtimes/dev/stone/manifest.json"
        );
    }

    #[test]
    fn the_default_profile_comes_from_the_manifests_runtime_section() {
        assert_eq!(stone_default_profile(MANIFEST).as_deref(), Some("ufs"));
        assert_eq!(stone_default_profile(r#"{"runtime": {}}"#), None);
        assert_eq!(stone_default_profile("{}"), None);
        assert_eq!(stone_default_profile("not json"), None);
    }
}

// ---------------------------------------------------------------------------
// provision --dry-run gate: through the binary
// ---------------------------------------------------------------------------

const DRY_YAML: &str = "default_target: qemux86-64
sdk:
  image: img:latest
runtimes:
  dev:
    target: qemux86-64
";

const STAGED: &str = "/opt/_avocado/qemux86-64/output/runtimes/dev/stone/manifest.json";

fn dry_run(engine: &FakeEngine, dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "--offline",
        "provision",
        "dev",
        "-C",
        "avocado.yaml",
        "--dry-run",
    ];
    args.extend_from_slice(extra);
    avocado(engine, dir, &args)
}

fn gate_error(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(out));
    stderr(out)
}

/// The staged manifest read, as the one-shot exec that cats `$1`.
fn manifest_reads(engine: &FakeEngine) -> Vec<Vec<String>> {
    calls_starting(engine, "exec")
        .into_iter()
        .filter(|a| a.last().map(String::as_str) == Some(STAGED))
        .collect()
}

#[test]
fn dry_run_refuses_a_profile_whose_staged_manifest_entry_does_not_declare_support() {
    let (engine, dir) = profiles_setup(
        DRY_YAML,
        r#"{"provision": {"profiles": {"ufs": {"script": "s.sh"}}}}"#,
    );
    let out = dry_run(&engine, dir.path(), &["--profile", "ufs"]);
    let err = gate_error(&out);
    assert!(
        err.contains("--dry-run is not supported by provision profile 'ufs'"),
        "{err}"
    );
    let reads = manifest_reads(&engine);
    assert_eq!(reads.len(), 1, "{reads:?}");
    // The path reaches the shell as an argument, never spliced into the script.
    assert!(
        reads[0]
            .iter()
            .all(|a| a == STAGED || !a.contains("manifest.json")),
        "{:?}",
        reads[0]
    );
    assert!(
        calls_of(&engine).iter().all(|c| !c
            .argv
            .iter()
            .any(|a| a.contains("AVOCADO_PROVISION_DRY_RUN"))),
        "the script container must not start when the gate refuses"
    );
}

#[test]
fn dry_run_without_a_profile_checks_the_manifest_default() {
    let (engine, dir) = profiles_setup(
        DRY_YAML,
        r#"{"runtime": {"provision_default": "ufs"}, "provision": {"profiles": {"ufs": {}}}}"#,
    );
    let err = gate_error(&dry_run(&engine, dir.path(), &[]));
    assert!(
        err.contains("--dry-run is not supported by provision profile 'ufs'"),
        "{err}"
    );
}

#[test]
fn dry_run_with_no_profile_and_no_manifest_default_asks_for_one() {
    let (engine, dir) = profiles_setup(DRY_YAML, r#"{"provision": {"profiles": {}}}"#);
    let err = gate_error(&dry_run(&engine, dir.path(), &[]));
    assert!(
        err.contains("--dry-run needs a provision profile that declares `config.dry_run: true`"),
        "{err}"
    );
}

#[test]
fn dry_run_reports_a_runtime_that_was_never_built() {
    let (engine, dir) = profiles_setup(DRY_YAML, "__AVOCADO_NO_STONE__\n");
    let err = gate_error(&dry_run(&engine, dir.path(), &["--profile", "ufs"]));
    assert!(
        err.contains(&format!(
            "--dry-run cannot be verified, stone manifest could not be read: no staged manifest at {STAGED}. Run `avocado build` for runtime 'dev' first."
        )),
        "{err}"
    );
}

#[test]
fn dry_run_reports_a_failed_manifest_read_with_the_engines_error() {
    let mut engine = FakeEngine::new();
    engine.rule("exec", 9, "", "engine on fire\n");
    let dir = project(DRY_YAML);
    write_state(dir.path(), "avo-profiles");
    let err = gate_error(&dry_run(&engine, dir.path(), &["--profile", "ufs"]));
    assert!(
        err.contains(
            "--dry-run cannot be verified, stone manifest could not be read: docker exited"
        ) && err.contains("engine on fire"),
        "{err}"
    );
}

#[test]
fn dry_run_before_an_install_says_the_sdk_is_missing() {
    let engine = FakeEngine::new();
    let dir = project(DRY_YAML);
    let err = gate_error(&dry_run(&engine, dir.path(), &["--profile", "ufs"]));
    assert!(
        err.contains(
            "stone manifest could not be read: SDK not yet installed. Run `avocado install` first."
        ),
        "{err}"
    );
}

#[test]
fn dry_run_without_an_sdk_image_fails_before_any_manifest_read() {
    let (engine, dir) = profiles_setup(
        "default_target: qemux86-64\nruntimes:\n  dev:\n    target: qemux86-64\n",
        "{}",
    );
    let err = gate_error(&dry_run(&engine, dir.path(), &["--profile", "ufs"]));
    assert!(
        err.contains("No SDK container image specified in configuration"),
        "{err}"
    );
    assert!(manifest_reads(&engine).is_empty());
}

#[test]
fn dry_run_refuses_stone_include_paths_before_reading_any_manifest() {
    let (engine, dir) = profiles_setup(DRY_YAML, "{}");
    for extra in [
        vec!["--env", "AVOCADO_STONE_INCLUDE_PATHS=/extra"],
        vec![
            "--container-arg",
            "-e",
            "--container-arg",
            "AVOCADO_STONE_INCLUDE_PATHS=/extra",
        ],
        vec![
            "--container-arg",
            "--env-file",
            "--container-arg",
            "vars.list",
        ],
    ] {
        let err = gate_error(&dry_run(&engine, dir.path(), &extra));
        assert!(
            err.contains("--dry-run cannot be verified with"),
            "{extra:?}: {err}"
        );
    }
    assert!(manifest_reads(&engine).is_empty());
}

#[test]
fn dry_run_refuses_stone_include_paths_set_on_the_runtime() {
    let (engine, dir) = profiles_setup(
        "default_target: qemux86-64
sdk:
  image: img:latest
runtimes:
  dev:
    target: qemux86-64
    stone_include_paths:
      - /extra/stone
",
        "{}",
    );
    let err = gate_error(&dry_run(&engine, dir.path(), &["--profile", "ufs"]));
    assert!(
        err.contains("--dry-run cannot be verified with stone include paths set"),
        "{err}"
    );
    assert!(manifest_reads(&engine).is_empty());
}
