//! The cross-field rules in `schemas/avocado-config.json` must reject what the
//! CLI rejects and accept what it accepts. Editors and the MCP `validate-yaml`
//! check configs against this file, so a rule that is too loose lets a broken
//! config through and a rule that is too strict flags a working one.
//!
//! `config_lint` cannot see these rules: its walker follows a `$ref` and drops
//! the keywords next to it, which is where the var rules live.

use serde_json::Value;

fn validator() -> jsonschema::Validator {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/avocado-config.json")).unwrap();
    jsonschema::validator_for(&schema).expect("schema compiles")
}

fn config(yaml: &str) -> Value {
    serde_yaml::from_str(yaml).unwrap()
}

fn accepts(yaml: &str) -> bool {
    validator().is_valid(&config(yaml))
}

#[test]
fn fit_key_with_fit_unsigned_is_rejected() {
    assert!(!accepts(
        "runtimes:\n  dev:\n    signing:\n      fit_key: a\n      fit_unsigned: true\n"
    ));
}

#[test]
fn fit_key_alone_or_blank_is_accepted() {
    assert!(accepts(
        "runtimes:\n  dev:\n    signing:\n      fit_key: a\n"
    ));
    assert!(accepts(
        "runtimes:\n  dev:\n    signing:\n      fit_key: a\n      fit_unsigned: false\n"
    ));
    // `get_runtime_fit_signing` treats a blank key as absent.
    assert!(accepts(
        "runtimes:\n  dev:\n    signing:\n      fit_key: \"\"\n      fit_unsigned: true\n"
    ));
    assert!(accepts(
        "runtimes:\n  dev:\n    signing:\n      fit_key: \" \"\n      fit_unsigned: true\n"
    ));
}

#[test]
fn recovery_without_encrypt_is_rejected() {
    assert!(!accepts(
        "runtimes:\n  dev:\n    var:\n      recovery: master\n"
    ));
    assert!(!accepts(
        "runtimes:\n  dev:\n    var:\n      encrypt: false\n      recovery: master\n"
    ));
    assert!(accepts(
        "runtimes:\n  dev:\n    var:\n      encrypt: true\n      recovery: master\n"
    ));
}

#[test]
fn hardware_none_needs_a_non_blank_recovery() {
    assert!(!accepts(
        "runtimes:\n  dev:\n    var:\n      encrypt: true\n      hardware: none\n"
    ));
    assert!(!accepts(
        "runtimes:\n  dev:\n    var:\n      encrypt: true\n      hardware: none\n      recovery: \" \"\n"
    ));
}

/// A `target-<name>:` override is merged onto the base runtime by the CLI, so
/// it may leave out fields the base already sets.
#[test]
fn an_override_inherits_recovery_and_encrypt_from_the_base() {
    let base = "runtimes:\n  dev:\n    var:\n      encrypt: true\n      recovery: master\n";
    assert!(accepts(&format!(
        "{base}    target-qemux86-64:\n      var:\n        hardware: none\n"
    )));
    assert!(accepts(&format!(
        "{base}    target-qemux86-64:\n      var:\n        recovery: other\n"
    )));
}

#[test]
fn the_container_block_is_accepted_where_container_args_is() {
    assert!(accepts(
        "sdk:\n  container:\n    privileged: true\n    volumes: ['/dev:/dev']\n    environment:\n      DEBUG: 1\n"
    ));
    assert!(accepts(
        "provision_profiles:\n  usb:\n    container:\n      network_mode: host\n"
    ));
    assert!(accepts(
        "provision_profiles:\n  usb:\n    container:\n      live_devices: true\n"
    ));
    assert!(!accepts("sdk:\n  container:\n    priviledged: true\n"));
    assert!(!accepts("sdk:\n  container:\n    live_devices: true\n"));
}

/// Rootfs install and the image step read every field of the selected named
/// entry, and of `target-<name>:` blocks at either level; initramfs reads
/// neither.
#[test]
fn rootfs_named_entries_and_target_overrides_are_accepted() {
    assert!(accepts(
        "rootfs:\n  default:\n    overlay: o\n    post_install: a.sh\n    image: { type: kab }\n    target-qemux86-64: { packages: {}, overlay: o, post_install: b.sh, image: { args: x } }\n  target-qemux86-64: { packages: {}, overlay: o, image: { type: kab }, filesystem: erofs-zst, permissions: p }\n"
    ));
    assert!(accepts(
        "rootfs:\n  packages: {}\n  target-qemux86-64: { packages: {}, overlay: o }\n"
    ));
    assert!(!accepts(
        "rootfs:\n  default:\n    target-qemux86-64: { source: { type: path, path: p } }\n"
    ));
    assert!(!accepts("initramfs:\n  default: { overlay: o }\n"));
    assert!(!accepts(
        "initramfs:\n  packages: {}\n  target-qemux86-64: { overlay: o }\n"
    ));
}

// `with_usb` and `hold_usb: ["*"]` are run profile steps the CLI accepts
// (`Config::validate_rubicon`).
#[test]
fn rubicon_with_usb_and_a_whole_port_hold_are_accepted() {
    assert!(accepts(
        "rubicon:\n  run:\n    rec:\n      - with_usb: { id: \"0955:7045\", run: [boardctl, recovery], timeout_s: 30 }\n      - hold_usb: [\"*\", \"0955:*\", \"1d6b:0104\"]\n"
    ));
    for bad in [
        "with_usb: { id: \"0955:*\", run: [x] }",
        "with_usb: { id: \"0955:7045\" }",
        "with_usb: { id: \"0955:7045\", run: [] }",
        "with_usb: { id: \"0955:7045\", run: [x], extra: 1 }",
        "hold_usb: [\"**\"]",
    ] {
        assert!(
            !accepts(&format!("rubicon:\n  run:\n    rec:\n      - {bad}\n")),
            "{bad}"
        );
    }
}

// Servo widths match `Config::validate_rubicon`: 0 (off) or 400-2600 us.
#[test]
fn rubicon_servo_width_is_zero_or_400_to_2600() {
    for (us, ok) in [
        (0, true),
        (400, true),
        (2600, true),
        (1, false),
        (399, false),
        (2601, false),
    ] {
        assert_eq!(
            accepts(&format!(
                "rubicon:\n  run:\n    move:\n      - servo: {{ sv1: {us} }}\n"
            )),
            ok,
            "{us}"
        );
    }
}

#[test]
fn distro_org_is_accepted_as_one_url_safe_segment() {
    assert!(accepts(
        "distro:\n  release: 2026\n  channel: next\n  org: 0190a0b1-0000-7000-8000-00000000c0de\n"
    ));
    assert!(!accepts(
        "distro:\n  release: 2026\n  channel: next\n  org: a/b\n"
    ));
    assert!(!accepts("distro:\n  org: 5\n"));
}

const HEALTH_OK: &str = "runtimes:\n  dev:\n    health:\n      units: [peridiod.service]\n      commands:\n        - [/bin/true, --check]\n      network: default-route\n      settle_seconds: 10\n      deadline_seconds: 300\n";

#[test]
fn runtime_health_schema_valid_block_passes() {
    assert!(accepts(HEALTH_OK));
}

#[test]
fn runtime_health_schema_unknown_key_fails_naming_it() {
    let yaml = format!("{HEALTH_OK}      retries: 3\n");
    let cfg = config(&yaml);
    let errors: Vec<String> = validator()
        .iter_errors(&cfg)
        .map(|e| e.to_string())
        .collect();
    assert!(!errors.is_empty());
    assert!(errors.iter().any(|e| e.contains("retries")), "{errors:?}");
}

#[test]
fn runtime_health_schema_absent_passes() {
    assert!(accepts("runtimes:\n  dev:\n    target: x\n"));
}

#[test]
fn runtime_health_schema_bounds() {
    let h = |body: &str| accepts(&format!("runtimes:\n  dev:\n    health:\n{body}"));
    assert!(h("      units: [a.service]\n      deadline_seconds: 30\n"));
    assert!(h(
        "      units: [a.service]\n      deadline_seconds: 3600\n"
    ));
    assert!(!h("      units: [a.service]\n      deadline_seconds: 29\n"));
    assert!(!h(
        "      units: [a.service]\n      deadline_seconds: 3601\n"
    ));
    assert!(!h("      units: [a.service]\n      network: lan\n"));
    assert!(!h("      units: [a.service]\n      settle_seconds: -1\n"));
    let many = (0..17)
        .map(|i| format!("u{i}.service"))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(!h(&format!("      units: [{many}]\n")));
    let cmds = (0..17)
        .map(|_| "[/bin/true]")
        .collect::<Vec<_>>()
        .join(", ");
    assert!(!h(&format!("      commands: [{cmds}]\n")));
}
