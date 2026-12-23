//! Provision bundles (`provision --pack` / `--bundle`), the `provision`
//! shortcut, and the helpers under `utils` they lean on: `volume`,
//! `snapshot`, `overlay_preprocess` and `kernel_version`.
//!
//! Library calls that read process-wide state (cwd, the container engine on
//! PATH, `AVOCADO_*` variables) take one lock and point the process at a
//! throwaway fake engine first. Everything that talks to a feed goes to a
//! loopback listener this file starts; nothing here touches a real device,
//! daemon or network.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::commands::provision_bundle as pb;
use avocado_cli::utils::kernel_version::{
    resolve_kernel_version, rpmvercmp, substitute_kernel_version, KernelVersionSpec, Operator,
};
use avocado_cli::utils::overlay_preprocess as ov;
use avocado_cli::utils::volume::{
    avo_abandonment_reason, source_path_verdict, SourcePathVerdict, VolumeManager, VolumeState,
};
use fake_engine::{Call, FakeEngine};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The recorded calls. A call directory can exist for an instant before its
/// `argv` does, so a read that races it is retried.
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

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The `-e NAME=value` pairs of a call.
fn env_of(call: &Call) -> Vec<(String, String)> {
    call.argv
        .windows(2)
        .filter(|p| p[0] == "-e")
        .filter_map(|p| p[1].split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn call_text(call: &Call) -> String {
    format!("{}\n{}", call.argv.join("\n"), call.stdin_text())
}

// ===========================================================================
// kernel_version
// ===========================================================================

fn parse(input: &str) -> KernelVersionSpec {
    KernelVersionSpec::parse(input).unwrap_or_else(|e| panic!("parse {input:?}: {e}"))
}

fn parse_err(input: &str) -> String {
    KernelVersionSpec::parse(input)
        .expect_err(&format!("{input:?} must not parse"))
        .to_string()
}

#[test]
fn kernel_spec_without_operator_or_star_is_an_exact_match() {
    let spec = parse("  5.15.185-l4t-r36.5-1033.33 ");
    assert_eq!(
        spec,
        KernelVersionSpec::Exact("5.15.185-l4t-r36.5-1033.33".into())
    );
    assert!(spec.matches("5.15.185-l4t-r36.5-1033.33"));
    assert!(!spec.matches("5.15.185-l4t-r36.5-1033.34"));
}

#[test]
fn kernel_spec_exact_compares_with_rpm_ordering_so_leading_zeros_are_equal() {
    assert!(parse("6.06.1").matches("6.6.1"));
}

#[test]
fn kernel_spec_trailing_star_is_a_prefix_glob() {
    let spec = parse("5.15.*");
    assert_eq!(spec, KernelVersionSpec::Glob("5.15.".into()));
    assert!(spec.matches("5.15.7"));
    assert!(!spec.matches("5.16.0"));
    assert!(!spec.matches("15.15.7"));
}

#[test]
fn kernel_spec_lone_star_matches_everything() {
    let spec = parse("*");
    assert_eq!(spec, KernelVersionSpec::Glob(String::new()));
    assert!(spec.matches("anything"));
}

#[test]
fn kernel_spec_embedded_star_is_refused_with_the_input_named() {
    let msg = parse_err("5.*.1");
    assert!(
        msg.contains("kernel version glob must end with `*` (got `5.*.1`)"),
        "{msg}"
    );
}

#[test]
fn kernel_spec_empty_input_is_refused() {
    assert_eq!(parse_err("   "), "kernel version spec is empty");
}

#[test]
fn kernel_spec_bounded_clauses_are_anded_and_each_operator_means_its_own_comparison() {
    let cases: [(&str, Operator, &str, &str, &str); 6] = [
        // (spec, op, below, equal, above)
        (">= 6.6", Operator::Ge, "6.5", "6.6", "6.7"),
        ("<= 6.6", Operator::Le, "6.5", "6.6", "6.7"),
        ("!= 6.6", Operator::Ne, "6.5", "6.6", "6.7"),
        ("> 6.6", Operator::Gt, "6.5", "6.6", "6.7"),
        ("< 6.6", Operator::Lt, "6.5", "6.6", "6.7"),
        ("= 6.6", Operator::Eq, "6.5", "6.6", "6.7"),
    ];
    let want: [(bool, bool, bool); 6] = [
        (false, true, true),
        (true, true, false),
        (true, false, true),
        (false, false, true),
        (true, false, false),
        (false, true, false),
    ];
    for ((input, op, below, equal, above), (b, e, a)) in cases.into_iter().zip(want) {
        let spec = parse(input);
        match &spec {
            KernelVersionSpec::Bounded(clauses) => {
                assert_eq!(clauses.len(), 1, "{input}");
                assert_eq!(clauses[0].op, op, "{input}");
                assert_eq!(clauses[0].version, "6.6", "{input}");
            }
            other => panic!("{input} parsed as {other:?}"),
        }
        assert_eq!(spec.matches(below), b, "{input} vs {below}");
        assert_eq!(spec.matches(equal), e, "{input} vs {equal}");
        assert_eq!(spec.matches(above), a, "{input} vs {above}");
    }
}

#[test]
fn kernel_spec_two_clauses_bound_a_range_on_both_sides() {
    let spec = parse("< 5.16, >= 5.15");
    assert!(spec.matches("5.15.3"));
    assert!(!spec.matches("5.16.0"));
    assert!(!spec.matches("5.14.9"));
}

#[test]
fn kernel_spec_clause_without_operator_after_a_comma_is_named_in_the_error() {
    let msg = parse_err(">= 5.1, 5.2");
    assert!(
        msg.contains("kernel version clause `5.2` is missing an operator"),
        "{msg}"
    );
}

#[test]
fn kernel_spec_operator_without_a_version_is_refused() {
    let msg = parse_err(">= ");
    assert!(
        msg.contains("kernel version clause `>=` has no version after operator"),
        "{msg}"
    );
}

#[test]
fn kernel_spec_only_commas_after_an_operator_has_no_clauses() {
    let msg = parse_err("=,");
    assert!(
        msg.contains("kernel version clause `=` has no version after operator"),
        "{msg}"
    );
    let msg = parse_err(">=,,");
    assert!(msg.contains("has no version"), "{msg}");
}

fn versions(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn kernel_resolution_without_a_spec_picks_the_highest_version() {
    let got = resolve_kernel_version(None, &versions(&["5.9.1", "5.15.2", "5.10.9"])).unwrap();
    assert_eq!(got, "5.15.2");
}

#[test]
fn kernel_resolution_picks_the_highest_version_that_satisfies_the_spec() {
    let spec = parse("5.15.*");
    let got = resolve_kernel_version(
        Some(&spec),
        &versions(&["5.15.2", "5.16.1", "5.15.10", "5.9.0"]),
    )
    .unwrap();
    assert_eq!(got, "5.15.10");
}

#[test]
fn kernel_resolution_with_nothing_available_says_so() {
    let err = resolve_kernel_version(None, &[]).unwrap_err().to_string();
    assert_eq!(
        err,
        "no kernel versions found in the repository to choose from"
    );
}

#[test]
fn kernel_resolution_with_no_match_lists_what_is_available() {
    let spec = parse("7.*");
    let err = resolve_kernel_version(Some(&spec), &versions(&["5.1", "6.2"]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("no kernel version in the repository satisfies"),
        "{err}"
    );
    assert!(err.contains("available: 5.1, 6.2"), "{err}");
}

#[test]
fn kernel_version_template_is_substituted_in_every_spacing_variant() {
    for tpl in [
        "{{ avocado.kernel.version }}",
        "{{avocado.kernel.version}}",
        "{{ avocado.kernel.version}}",
        "{{avocado.kernel.version }}",
    ] {
        let got = substitute_kernel_version(&format!("kernel-module-x-{tpl}"), "6.6.1-yocto");
        assert_eq!(got, "kernel-module-x-6.6.1-yocto", "{tpl}");
    }
    assert_eq!(
        substitute_kernel_version("kernel-module-x", "6.6.1"),
        "kernel-module-x"
    );
}

#[test]
fn rpmvercmp_orders_numeric_segments_by_value_not_text() {
    assert_eq!(rpmvercmp("1.10", "1.9"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.9", "1.10"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0010", "1.10"), Ordering::Equal);
    assert_eq!(rpmvercmp("1.2", "1.2"), Ordering::Equal);
}

#[test]
fn rpmvercmp_ranks_a_number_over_letters_and_a_longer_version_over_its_prefix() {
    assert_eq!(rpmvercmp("1.1", "1.a"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.a", "1.1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.2", "1.2.1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.2.1", "1.2"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.b", "1.a"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.2-", "1.2"), Ordering::Equal);
}

#[test]
fn rpmvercmp_tilde_sorts_before_the_release_and_caret_after_it() {
    assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0", "1.0~rc1"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc2"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0^git1", "1.0"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.0", "1.0^git1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.0.1", "1.0^git1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0^a", "1.0^b"), Ordering::Less);
}

#[test]
#[ignore = "bug: rpmvercmp ranks `1.0~~` above `1.0~`; rpm sorts the extra tilde lower"]
fn rpmvercmp_orders_repeated_tildes_the_way_rpm_does() {
    assert_eq!(rpmvercmp("1.0~~", "1.0~"), Ordering::Less);
}

// ===========================================================================
// overlay_preprocess
// ===========================================================================

fn mapping(yaml: &str) -> serde_yaml::Value {
    serde_yaml::from_str(yaml).unwrap()
}

fn ctx() -> avocado_cli::utils::interpolation::AvocadoContext {
    avocado_cli::utils::interpolation::AvocadoContext {
        target: Some("qemux86-64".into()),
        ..Default::default()
    }
}

#[test]
fn overlay_config_string_is_a_plain_directory_and_not_opaque() {
    assert_eq!(
        ov::parse_overlay_config(&mapping("overlays/base")),
        ("overlays/base".to_string(), false)
    );
}

#[test]
fn overlay_config_mapping_reads_dir_and_opaque_mode() {
    assert_eq!(
        ov::parse_overlay_config(&mapping("{dir: ov, mode: opaque}")),
        ("ov".to_string(), true)
    );
    assert_eq!(
        ov::parse_overlay_config(&mapping("{dir: ov, mode: merge}")),
        ("ov".to_string(), false)
    );
    assert_eq!(
        ov::parse_overlay_config(&mapping("{mode: opaque}")),
        ("overlay".to_string(), true)
    );
}

#[test]
fn overlay_config_of_any_other_shape_defaults_to_the_overlay_directory() {
    assert_eq!(
        ov::parse_overlay_config(&mapping("[a, b]")),
        ("overlay".to_string(), false)
    );
}

#[test]
fn overlay_copy_command_preserves_the_working_tree_mode_only_when_asked() {
    let kept = ov::overlay_copy_command("/opt/src/ov", "/sysroot", true);
    assert!(
        kept.contains(r#"tar -C "/opt/src/ov" -cf - --owner=0 --group=0 --numeric-owner . | tar -C "/sysroot" -xf - --no-overwrite-dir -p"#),
        "{kept}"
    );
    assert!(!kept.contains("--no-same-permissions"), "{kept}");
    let umasked = ov::overlay_copy_command("/opt/src/ov", "/sysroot", false);
    assert!(
        umasked.contains("--no-overwrite-dir --no-same-permissions --touch"),
        "{umasked}"
    );
    assert!(!umasked.contains(" -p\n"), "{umasked}");
    assert!(
        kept.contains("would replace a non-directory in the sysroot"),
        "{kept}"
    );
}

#[test]
fn preprocess_spec_reads_true_a_glob_list_or_nothing() {
    let all = ov::PreprocessSpec::from_overlay_value(&mapping("{dir: o, preprocess: true}"));
    assert_eq!(all, ov::PreprocessSpec::All);
    assert!(all.is_enabled());
    let globs =
        ov::PreprocessSpec::from_overlay_value(&mapping("{dir: o, preprocess: ['*.conf', 3]}"));
    assert_eq!(globs, ov::PreprocessSpec::Globs(vec!["*.conf".into()]));
    for none in [
        "{dir: o, preprocess: false}",
        "{dir: o, preprocess: []}",
        "{dir: o, preprocess: [1, 2]}",
        "{dir: o}",
        "plain/dir",
    ] {
        let spec = ov::PreprocessSpec::from_overlay_value(&mapping(none));
        assert_eq!(spec, ov::PreprocessSpec::None, "{none}");
        assert!(!spec.is_enabled(), "{none}");
    }
}

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

#[test]
fn materialize_is_a_noop_unless_preprocessing_is_on_and_the_overlay_exists() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "ov/a.txt", "{{ avocado.target }}");
    let root = serde_yaml::Value::Null;
    let none = ov::materialize_preprocessed_overlay(
        dir.path(),
        "ov",
        "lbl",
        &ov::PreprocessSpec::None,
        &root,
        &ctx(),
    )
    .unwrap();
    assert_eq!(none, None);
    let missing = ov::materialize_preprocessed_overlay(
        dir.path(),
        "absent",
        "lbl",
        &ov::PreprocessSpec::All,
        &root,
        &ctx(),
    )
    .unwrap();
    assert_eq!(missing, None);
    assert!(!dir.path().join(".avocado").exists(), "nothing staged");
}

#[test]
fn materialize_renders_selected_files_and_leaves_the_source_tree_alone() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "ov/etc/app.conf",
        "board={{ avocado.target }}\n",
    );
    write(
        dir.path(),
        "ov/etc/other.txt",
        "keep {{ avocado.target }}\n",
    );
    write(dir.path(), "ov/bin/blob", [0xff, 0xfe, 0x00, b'{', b'{']);
    let script = dir.path().join("ov/bin/run.sh");
    write(
        dir.path(),
        "ov/bin/run.sh",
        "#!/bin/sh\necho {{ avocado.target }}\n",
    );
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o750)).unwrap();
    std::os::unix::fs::symlink("app.conf", dir.path().join("ov/etc/link")).unwrap();
    fs::create_dir_all(dir.path().join("ov/private")).unwrap();
    fs::set_permissions(
        dir.path().join("ov/private"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let spec = ov::PreprocessSpec::Globs(vec!["etc/*.conf".into(), "bin/**".into()]);
    let rel = ov::materialize_preprocessed_overlay(
        dir.path(),
        "ov",
        "my label/../x",
        &spec,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap()
    .expect("staged");
    assert_eq!(rel, ".avocado/overlay-staging/my_label____x");
    let staged = dir.path().join(&rel);
    assert_eq!(read(&staged, "etc/app.conf"), "board=qemux86-64\n");
    assert_eq!(
        read(&staged, "etc/other.txt"),
        "keep {{ avocado.target }}\n",
        "a file no glob selects is copied verbatim"
    );
    assert_eq!(read(&staged, "bin/run.sh"), "#!/bin/sh\necho qemux86-64\n");
    assert_eq!(
        fs::read(staged.join("bin/blob")).unwrap(),
        vec![0xff, 0xfe, 0x00, b'{', b'{'],
        "a non-UTF-8 file passes through even when selected"
    );
    assert_eq!(
        fs::metadata(staged.join("bin/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(staged.join("private"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_link(staged.join("etc/link")).unwrap(),
        PathBuf::from("app.conf")
    );
    assert_eq!(
        read(dir.path(), "ov/etc/app.conf"),
        "board={{ avocado.target }}\n",
        "the user's working tree is never rewritten"
    );
}

#[test]
fn materialize_replaces_the_previous_staging_instead_of_adding_to_it() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "ov/a.txt", "a");
    write(
        dir.path(),
        ".avocado/overlay-staging/lbl/stale.txt",
        "left by the last build",
    );
    let rel = ov::materialize_preprocessed_overlay(
        dir.path(),
        "ov",
        "lbl",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(rel, ".avocado/overlay-staging/lbl");
    assert!(!dir.path().join(&rel).join("stale.txt").exists());
    assert_eq!(read(&dir.path().join(&rel), "a.txt"), "a");
}

#[test]
fn materialize_names_the_file_whose_template_cannot_be_rendered() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "ov/bad.conf", "{{ config.no.such.key }}");
    let err = ov::materialize_preprocessed_overlay(
        dir.path(),
        "ov",
        "lbl",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Failed to preprocess overlay file 'bad.conf'"),
        "{err:#}"
    );
}

#[test]
fn materialize_refuses_a_non_utf8_filename_when_preprocessing() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("ov")).unwrap();
    fs::write(
        dir.path()
            .join("ov")
            .join(std::ffi::OsStr::from_bytes(b"bad\xffname")),
        "x",
    )
    .unwrap();
    let err = ov::materialize_preprocessed_overlay(
        dir.path(),
        "ov",
        "lbl",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Overlay contains a non-UTF-8 path"),
        "{err:#}"
    );
}

fn digest(dir: &Path, spec: &ov::PreprocessSpec) -> Option<String> {
    ov::overlay_content_digest(dir, "ov", spec, &serde_yaml::Value::Null, &ctx()).unwrap()
}

#[test]
fn overlay_digest_is_none_for_a_missing_overlay_and_a_sha256_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(digest(dir.path(), &ov::PreprocessSpec::None), None);
    write(dir.path(), "ov/a.txt", "a");
    let d = digest(dir.path(), &ov::PreprocessSpec::None).unwrap();
    assert!(d.starts_with("sha256:"), "{d}");
    assert_eq!(d.len(), "sha256:".len() + 64, "{d}");
    assert_eq!(digest(dir.path(), &ov::PreprocessSpec::None).unwrap(), d);
}

#[test]
fn overlay_digest_moves_with_content_mode_symlink_target_and_a_new_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "ov/a.txt", "one");
    std::os::unix::fs::symlink("a.txt", dir.path().join("ov/l")).unwrap();
    let none = ov::PreprocessSpec::None;
    let base = digest(dir.path(), &none).unwrap();

    write(dir.path(), "ov/a.txt", "two");
    let content = digest(dir.path(), &none).unwrap();
    assert_ne!(content, base, "content");

    fs::set_permissions(
        dir.path().join("ov/a.txt"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mode = digest(dir.path(), &none).unwrap();
    assert_ne!(mode, content, "file mode");

    fs::remove_file(dir.path().join("ov/l")).unwrap();
    std::os::unix::fs::symlink("elsewhere", dir.path().join("ov/l")).unwrap();
    let link = digest(dir.path(), &none).unwrap();
    assert_ne!(link, mode, "symlink target");

    fs::create_dir(dir.path().join("ov/sub")).unwrap();
    let sub = digest(dir.path(), &none).unwrap();
    assert_ne!(sub, link, "an added empty directory");
    fs::set_permissions(dir.path().join("ov/sub"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(digest(dir.path(), &none).unwrap(), sub, "directory mode");
}

#[test]
fn overlay_digest_follows_the_rendered_content_when_preprocessing() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "ov/a.conf", "t={{ avocado.target }}");
    let rendered_a = ov::overlay_content_digest(
        dir.path(),
        "ov",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap();
    let other = avocado_cli::utils::interpolation::AvocadoContext {
        target: Some("raspberrypi4".into()),
        ..Default::default()
    };
    let rendered_b = ov::overlay_content_digest(
        dir.path(),
        "ov",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &other,
    )
    .unwrap();
    assert_ne!(
        rendered_a, rendered_b,
        "a new template value moves the digest"
    );
    assert_ne!(
        rendered_a,
        digest(dir.path(), &ov::PreprocessSpec::None),
        "verbatim bytes differ from the rendered ones"
    );
}

#[test]
fn overlay_digest_hashes_a_non_utf8_filename_verbatim_but_not_when_preprocessing() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("ov")).unwrap();
    fs::write(
        dir.path()
            .join("ov")
            .join(std::ffi::OsStr::from_bytes(b"bad\xffname")),
        "x",
    )
    .unwrap();
    assert!(digest(dir.path(), &ov::PreprocessSpec::None).is_some());
    let err = ov::overlay_content_digest(
        dir.path(),
        "ov",
        &ov::PreprocessSpec::All,
        &serde_yaml::Value::Null,
        &ctx(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("non-UTF-8 path"), "{err:#}");
}

#[test]
fn path_digest_is_none_for_a_missing_path_and_distinguishes_file_from_tree() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(ov::path_content_digest(dir.path(), "nope").unwrap(), None);
    write(dir.path(), "script.sh", "echo hi\n");
    write(dir.path(), "tree/script.sh", "echo hi\n");
    let file = ov::path_content_digest(dir.path(), "script.sh")
        .unwrap()
        .unwrap();
    let tree = ov::path_content_digest(dir.path(), "tree")
        .unwrap()
        .unwrap();
    assert!(file.starts_with("sha256:") && tree.starts_with("sha256:"));
    assert_ne!(file, tree, "a file and a one-file tree never collide");
    write(dir.path(), "script.sh", "echo bye\n");
    assert_ne!(
        ov::path_content_digest(dir.path(), "script.sh")
            .unwrap()
            .unwrap(),
        file
    );
}

#[test]
fn path_digest_folds_symlinks_directories_and_a_top_level_link() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "tree/a", "a");
    fs::create_dir(dir.path().join("tree/d")).unwrap();
    std::os::unix::fs::symlink("a", dir.path().join("tree/l")).unwrap();
    let before = ov::path_content_digest(dir.path(), "tree")
        .unwrap()
        .unwrap();
    fs::remove_file(dir.path().join("tree/l")).unwrap();
    std::os::unix::fs::symlink("b", dir.path().join("tree/l")).unwrap();
    let after = ov::path_content_digest(dir.path(), "tree")
        .unwrap()
        .unwrap();
    assert_ne!(before, after, "a retargeted link inside the tree");
    std::os::unix::fs::symlink("tree", dir.path().join("top")).unwrap();
    let top = ov::path_content_digest(dir.path(), "top").unwrap().unwrap();
    assert!(top.starts_with("sha256:"));
    assert_ne!(top, after);
}

#[test]
fn clear_staging_removes_staged_overlays_and_reports_whether_it_did() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!ov::clear_staging(dir.path()).unwrap(), "nothing staged");
    write(dir.path(), ".avocado/overlay-staging/x/secret", "token");
    assert!(ov::clear_staging(dir.path()).unwrap());
    assert!(!dir.path().join(".avocado/overlay-staging").exists());
}

#[test]
fn clear_staging_refuses_a_symlinked_staging_dir_and_leaves_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    write(elsewhere.path(), "secret", "token");
    fs::create_dir_all(dir.path().join(".avocado")).unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path(),
        dir.path().join(".avocado/overlay-staging"),
    )
    .unwrap();
    let err = ov::clear_staging(dir.path()).unwrap_err().to_string();
    assert!(
        err.contains("is a symlink; staged overlays were written through it"),
        "{err}"
    );
    assert_eq!(read(elsewhere.path(), "secret"), "token");
}

// ===========================================================================
// shared: a process wired to a fake engine, and a loopback HTTP server
// ===========================================================================

/// The process wired to a fake engine, in a throwaway working directory. One
/// at a time (the `LOCK`): cwd and the environment are process-wide.
struct Scope {
    _guard: MutexGuard<'static, ()>,
    engine: FakeEngine,
    cwd: tempfile::TempDir,
    previous_cwd: PathBuf,
    previous_env: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)>,
}

/// Variables the library reads that a test must start without.
const SCRUBBED: [&str; 9] = [
    "AVOCADO_RELEASEVER",
    "AVOCADO_SDK_REPO_RELEASE",
    "AVOCADO_REPO_URL",
    "AVOCADO_SDK_REPO_URL",
    "AVOCADO_REPO_CA",
    "AVOCADO_REPO_INSECURE",
    "AVOCADO_OFFLINE",
    "AVOCADO_TARGET",
    "AVOCADO_RUNTIME",
];

impl Scope {
    fn new(engine: FakeEngine) -> Self {
        let guard = serial();
        detach_stdin();
        let wiring = engine.command("true", &[]);
        let mut previous_env = Vec::new();
        for (key, value) in wiring.get_envs() {
            // TMPDIR stays put: tests that make tempdirs without the lock
            // would otherwise land inside a directory this scope removes.
            if key == "TMPDIR" {
                continue;
            }
            if let Some(value) = value {
                previous_env.push((key.to_os_string(), std::env::var_os(key)));
                std::env::set_var(key, value);
            }
        }
        for key in SCRUBBED {
            previous_env.push((key.into(), std::env::var_os(key)));
            std::env::remove_var(key);
        }
        avocado_cli::utils::offline::set_offline(false);
        let cwd = tempfile::tempdir().unwrap();
        let previous_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(cwd.path()).unwrap();
        Self {
            _guard: guard,
            engine,
            cwd,
            previous_cwd,
            previous_env,
        }
    }

    fn path(&self) -> &Path {
        self.cwd.path()
    }

    fn set_env(&mut self, key: &str, value: &str) {
        self.previous_env.push((key.into(), std::env::var_os(key)));
        std::env::set_var(key, value);
    }

    fn calls(&self) -> Vec<Call> {
        calls_of(&self.engine)
    }

    /// The recorded `docker` argument lines, one string per call.
    fn lines(&self) -> Vec<String> {
        self.calls().iter().map(|c| c.argv.join(" ")).collect()
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        avocado_cli::utils::container::SessionContainers::shutdown("docker");
        avocado_cli::utils::offline::set_offline(false);
        let _ = std::env::set_current_dir(&self.previous_cwd);
        // Restore in reverse so a key set twice ends at its first value.
        for (key, value) in self.previous_env.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(&key, value),
                None => std::env::remove_var(&key),
            }
        }
    }
}

/// The fake `docker` reads its stdin to the end unless it is a terminal, and an
/// in-process engine call inherits the test harness's. Point it at /dev/null.
fn detach_stdin() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use std::os::fd::AsRawFd;
        let null = fs::File::open("/dev/null").unwrap();
        // SAFETY: dup2 onto fd 0 with a valid descriptor; nothing here reads fd 0.
        assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), 0) }, 0);
    });
}

/// One scripted reply of the loopback server.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn reply(status: u16, body: &str) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.to_string(),
    }
}

/// A loopback HTTP server answering `handler(method, path)`; every request is
/// recorded as `"METHOD path"`.
struct Server {
    base: String,
    hits: std::sync::Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(handler: impl Fn(&str, &str) -> Reply + Send + 'static) -> Server {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let mut first = text.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_string();
                let path = first.next().unwrap_or("").to_string();
                seen.lock().unwrap().push(format!("{method} {path}"));
                let r = handler(&method, &path);
                let mut head = format!(
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    r.status,
                    r.body.len()
                );
                for (k, v) in &r.headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = conn.write_all(head.as_bytes());
                if method != "HEAD" {
                    let _ = conn.write_all(r.body.as_bytes());
                }
            }
        });
        Server { base, hits }
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
}

// ===========================================================================
// volume
// ===========================================================================

const VOLUME: &str = "avo-11111111-2222-3333-4444-555555555555";

fn manager(verbose: bool) -> VolumeManager {
    VolumeManager::new("docker".into(), verbose)
}

fn state_in(dir: &Path, volume: &str) {
    let state = VolumeState {
        volume_name: volume.into(),
        source_path: dir.to_string_lossy().into_owned(),
        container_tool: "docker".into(),
    };
    state.save_to_dir(dir).unwrap();
}

#[test]
fn volume_state_new_names_an_avo_volume_for_the_source_and_tool() {
    let a = VolumeState::new(PathBuf::from("/work/p"), "podman".into());
    let b = VolumeState::new(PathBuf::from("/work/p"), "podman".into());
    assert!(a.volume_name.starts_with("avo-"), "{}", a.volume_name);
    assert_eq!(a.volume_name.len(), "avo-".len() + 36);
    assert_ne!(
        a.volume_name, b.volume_name,
        "every state mints its own volume"
    );
    assert_eq!(a.source_path, "/work/p");
    assert_eq!(a.container_tool, "podman");
}

#[test]
fn volume_state_round_trips_through_the_state_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(VolumeState::load_from_dir(dir.path()).unwrap().is_none());
    state_in(dir.path(), VOLUME);
    let back = VolumeState::load_from_dir(dir.path()).unwrap().unwrap();
    assert_eq!(back.volume_name, VOLUME);
    assert_eq!(back.container_tool, "docker");
    assert_eq!(back.source_path, dir.path().to_string_lossy());
}

#[test]
fn volume_state_with_garbage_content_fails_to_parse() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".avocado-state"), "not json").unwrap();
    let err = VolumeState::load_from_dir(dir.path()).unwrap_err();
    assert!(
        format!("{err:#}").contains("Failed to parse volume state file"),
        "{err:#}"
    );
}

#[test]
fn volume_state_saving_into_a_missing_directory_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let state = VolumeState::new(dir.path().to_path_buf(), "docker".into());
    let target = dir.path().join("absent");
    let err = state.save_to_dir(&target).unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to write volume state file")
            && err.to_string().contains("absent"),
        "{err:#}"
    );
}

#[test]
fn volume_state_loads_from_the_working_directory() {
    let scope = Scope::new(FakeEngine::new());
    assert!(VolumeState::load_from_current_dir().unwrap().is_none());
    state_in(scope.path(), VOLUME);
    assert_eq!(
        VolumeState::load_from_current_dir()
            .unwrap()
            .unwrap()
            .volume_name,
        VOLUME
    );
}

#[test]
fn source_path_verdict_is_same_for_a_symlinked_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
    assert_eq!(
        source_path_verdict(&real, &dir.path().join("link"), VOLUME),
        SourcePathVerdict::Same
    );
}

#[test]
fn source_path_verdict_is_shared_when_the_recorded_tree_still_names_the_volume() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    state_in(&a, VOLUME);
    assert_eq!(
        source_path_verdict(&a, &b, VOLUME),
        SourcePathVerdict::Shared {
            recorded: a.clone()
        }
    );
}

#[test]
fn source_path_verdict_is_moved_when_the_recorded_tree_is_gone_or_uses_another_volume() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    fs::create_dir(&b).unwrap();
    assert_eq!(
        source_path_verdict(&a, &b, VOLUME),
        SourcePathVerdict::Moved {
            recorded: a.clone()
        }
    );
    fs::create_dir(&a).unwrap();
    state_in(&a, "avo-other");
    assert_eq!(
        source_path_verdict(&a, &b, VOLUME),
        SourcePathVerdict::Moved {
            recorded: a.clone()
        }
    );
}

fn abandoned(scope: &Scope, volume: &str, source: Option<&str>) -> Option<String> {
    let _ = scope;
    rt().block_on(avo_abandonment_reason("docker", volume, source))
}

#[test]
fn abandonment_reasons_name_what_is_missing() {
    let scope = Scope::new(FakeEngine::new());
    assert_eq!(
        abandoned(&scope, VOLUME, None).as_deref(),
        Some("no source_path label found")
    );
    let gone = scope.path().join("gone");
    assert_eq!(
        abandoned(&scope, VOLUME, gone.to_str()),
        Some(format!(
            "source directory '{}' does not exist",
            gone.display()
        ))
    );
    let bare = scope.path().join("bare");
    fs::create_dir(&bare).unwrap();
    assert_eq!(
        abandoned(&scope, VOLUME, bare.to_str()),
        Some(format!("no .avocado-state file in '{}'", bare.display()))
    );
    let bad = scope.path().join("bad");
    fs::create_dir(&bad).unwrap();
    fs::write(bad.join(".avocado-state"), "{").unwrap();
    let reason = abandoned(&scope, VOLUME, bad.to_str()).unwrap();
    assert!(
        reason.starts_with("error reading .avocado-state: "),
        "{reason}"
    );
    assert!(
        scope.calls().is_empty(),
        "none of these needs the daemon: {:?}",
        scope.lines()
    );
}

#[test]
fn a_volume_the_project_state_still_names_is_not_abandoned() {
    let scope = Scope::new(FakeEngine::new());
    let proj = scope.path().join("p");
    fs::create_dir(&proj).unwrap();
    state_in(&proj, VOLUME);
    assert_eq!(abandoned(&scope, VOLUME, proj.to_str()), None);
}

#[test]
fn a_volume_the_state_replaced_is_abandoned_only_when_the_replacement_exists_here() {
    let mut engine = FakeEngine::new();
    engine.rule("volume inspect avo-new", 0, "[]", "");
    engine.rule(
        "volume inspect avo-elsewhere",
        1,
        "",
        "Error: No such volume: avo-elsewhere",
    );
    engine.rule(
        "volume inspect avo-down",
        1,
        "",
        "Cannot connect to the Docker daemon",
    );
    let scope = Scope::new(engine);
    let mk = |name: &str, volume: &str| {
        let p = scope.path().join(name);
        fs::create_dir(&p).unwrap();
        state_in(&p, volume);
        p
    };
    let replaced = mk("replaced", "avo-new");
    assert_eq!(
        abandoned(&scope, VOLUME, replaced.to_str()),
        Some(".avocado-state links to 'avo-new', not this volume".to_string())
    );
    let other_daemon = mk("elsewhere", "avo-elsewhere");
    assert_eq!(
        abandoned(&scope, VOLUME, other_daemon.to_str()),
        None,
        "the replacement may live on another daemon: keep this volume"
    );
    let down = mk("down", "avo-down");
    assert_eq!(
        abandoned(&scope, VOLUME, down.to_str()),
        None,
        "an inspect failure keeps the volume"
    );
}

#[test]
fn a_new_project_gets_a_labelled_volume_recorded_before_it_is_created() {
    let scope = Scope::new(FakeEngine::new());
    let state = rt()
        .block_on(manager(true).get_or_create_volume(scope.path()))
        .unwrap();
    assert!(state.volume_name.starts_with("avo-"));
    let on_disk = VolumeState::load_from_dir(scope.path()).unwrap().unwrap();
    assert_eq!(on_disk.volume_name, state.volume_name);
    assert_eq!(on_disk.source_path, scope.path().to_string_lossy());
    let lines = scope.lines();
    assert_eq!(
        lines[0], "volume ls --format {{.Name}}",
        "the reaper sweeps first"
    );
    assert_eq!(
        lines[1],
        format!(
            "volume create --label avocado.source_path={} {}",
            scope.path().display(),
            state.volume_name
        )
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
}

#[test]
fn a_failed_volume_create_rolls_back_the_state_file_and_reports_the_daemon_error() {
    let mut engine = FakeEngine::new();
    engine.rule("volume create", 1, "", "permission denied\n");
    let scope = Scope::new(engine);
    let err = rt()
        .block_on(manager(false).get_or_create_volume(scope.path()))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("Failed to create volume avo-") && err.contains("permission denied"),
        "{err}"
    );
    assert!(
        !scope.path().join(".avocado-state").exists(),
        "a state naming a volume that was never created must not stay"
    );
}

#[test]
fn an_existing_volume_is_reused_without_creating_another() {
    let scope = Scope::new(FakeEngine::new());
    state_in(scope.path(), VOLUME);
    let state = rt()
        .block_on(manager(true).get_or_create_volume(scope.path()))
        .unwrap();
    assert_eq!(state.volume_name, VOLUME);
    assert_eq!(scope.lines(), vec![format!("volume inspect {VOLUME}")]);
}

#[test]
fn a_recorded_volume_missing_from_the_daemon_tells_the_user_to_clean() {
    let mut engine = FakeEngine::new();
    engine.rule("volume inspect", 1, "", "Error: No such volume: x\n");
    let scope = Scope::new(engine);
    state_in(scope.path(), VOLUME);
    let err = rt()
        .block_on(manager(false).get_or_create_volume(scope.path()))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with(&format!(
            "Build volume '{VOLUME}' recorded in .avocado-state was not found in the docker daemon at DOCKER_HOST=unix://"
        )),
        "{err}"
    );
    assert!(
        err.contains("Run `avocado clean` to start this project over"),
        "{err}"
    );
}

#[test]
fn an_unreachable_daemon_is_not_reported_as_a_missing_volume() {
    let mut engine = FakeEngine::new();
    engine.rule(
        "volume inspect",
        1,
        "",
        "Cannot connect to the Docker daemon\n",
    );
    let scope = Scope::new(engine);
    state_in(scope.path(), VOLUME);
    let err = rt()
        .block_on(manager(false).get_or_create_volume(scope.path()))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        format!("Could not inspect build volume '{VOLUME}': Cannot connect to the Docker daemon")
    );
}

#[test]
fn a_volume_shared_with_another_tree_is_refused_naming_both_trees() {
    let scope = Scope::new(FakeEngine::new());
    let (here, there) = (scope.path().join("here"), scope.path().join("there"));
    fs::create_dir(&here).unwrap();
    fs::create_dir(&there).unwrap();
    state_in(&there, VOLUME);
    let state = VolumeState {
        volume_name: VOLUME.into(),
        source_path: there.to_string_lossy().into_owned(),
        container_tool: "docker".into(),
    };
    state.save_to_dir(&here).unwrap();
    let err = rt()
        .block_on(manager(false).get_or_create_volume(&here))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!(
            "is still used by the project at {}",
            there.display()
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!("Delete {}/.avocado-state", here.display())),
        "{err}"
    );
}

#[test]
fn a_volume_whose_recorded_tree_moved_is_kept_and_continues() {
    let scope = Scope::new(FakeEngine::new());
    let state = VolumeState {
        volume_name: VOLUME.into(),
        source_path: scope.path().join("old-home").to_string_lossy().into_owned(),
        container_tool: "docker".into(),
    };
    state.save_to_dir(scope.path()).unwrap();
    let got = rt()
        .block_on(manager(false).get_or_create_volume(scope.path()))
        .unwrap();
    assert_eq!(got.volume_name, VOLUME);
}

#[test]
fn reaping_removes_only_avo_volumes_whose_project_is_gone() {
    let mut engine = FakeEngine::new();
    engine.rule(
        "volume ls",
        0,
        "avo-dead\navo-broken\nnot-ours\navo-live\n",
        "",
    );
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live");
    fs::create_dir(&live).unwrap();
    state_in(&live, "avo-live");
    let label = |src: &Path| {
        format!(
            r#"[{{"Name":"x","Driver":"local","Mountpoint":"/m","Labels":{{"avocado.source_path":"{}"}}}}]"#,
            src.display()
        )
    };
    engine.rule(
        "volume inspect avo-dead",
        0,
        &label(&dir.path().join("deleted-project")),
        "",
    );
    engine.rule("volume inspect avo-broken", 1, "", "daemon hiccup");
    engine.rule("volume inspect avo-live", 0, &label(&live), "");
    let scope = Scope::new(engine);
    let removed = rt().block_on(manager(true).reap_abandoned_avo_volumes());
    assert_eq!(removed, vec!["avo-dead".to_string()]);
    let lines = scope.lines();
    assert!(
        lines.contains(&"volume rm avo-dead".to_string()),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("volume rm") && !l.ends_with("avo-dead")),
        "only the abandoned volume is removed: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("not-ours")),
        "a volume without the avo- prefix is never touched: {lines:?}"
    );
}

#[test]
fn reaping_with_an_unlistable_daemon_removes_nothing() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 1, "", "down");
    let scope = Scope::new(engine);
    assert!(rt()
        .block_on(manager(false).reap_abandoned_avo_volumes())
        .is_empty());
    assert_eq!(scope.lines().len(), 1);
}

#[test]
fn reaping_treats_unparseable_inspect_output_as_a_failed_inspect_and_skips() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avo-x\n", "");
    engine.rule("volume inspect", 0, "this is not json", "");
    let scope = Scope::new(engine);
    assert!(rt()
        .block_on(manager(false).reap_abandoned_avo_volumes())
        .is_empty());
    assert!(!scope.lines().iter().any(|l| l.starts_with("volume rm")));
}

#[test]
fn reaping_reads_a_missing_label_as_abandoned() {
    let mut engine = FakeEngine::new();
    engine.rule("volume ls", 0, "avo-nolabel\n", "");
    engine.rule(
        "volume inspect",
        0,
        r#"[{"Name":"avo-nolabel","Driver":"local","Mountpoint":"/m","Labels":null}]"#,
        "",
    );
    let scope = Scope::new(engine);
    let removed = rt().block_on(manager(false).reap_abandoned_avo_volumes());
    assert_eq!(removed, vec!["avo-nolabel".to_string()]);
    assert!(scope.lines().contains(&"volume rm avo-nolabel".to_string()));
}

#[test]
fn removing_a_volume_treats_an_already_gone_volume_as_removed_and_other_errors_as_failures() {
    let mut engine = FakeEngine::new();
    engine.rule(
        "volume rm gone",
        1,
        "",
        "Error response: No Such Volume: gone",
    );
    engine.rule(
        "volume rm busy",
        1,
        "",
        "remove busy: volume is in use - [abc]",
    );
    let scope = Scope::new(engine);
    let m = manager(false);
    rt().block_on(m.remove_volume("fine")).unwrap();
    rt().block_on(m.remove_volume("gone")).unwrap();
    let err = rt()
        .block_on(m.remove_volume("busy"))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "Failed to remove volume busy: remove busy: volume is in use - [abc]"
    );
    assert_eq!(scope.lines().len(), 3);
}

/// A `docker` whose answers depend on how often it was asked, for the volume
/// retry loops the rule file cannot express. `body` is a `case "$1 $2"` arm
/// list; `count NAME` prints how many times NAME was asked, this call
/// included. Every call is appended to `$d/log`.
fn counting_docker(scope: &mut Scope, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = scope.path().join("seq-bin");
    let state = scope.path().join("seq-state");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&state).unwrap();
    let script = format!(
        r#"#!/bin/sh
d={state}
echo "$*" >> "$d/log"
count() {{ n=$(cat "$d/$1" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$d/$1"; echo $n; }}
case "$1 $2" in
{body}
esac
exit 0
"#,
        state = state.display()
    );
    let docker = bin.join("docker");
    fs::write(&docker, script).unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    scope.set_env("PATH", &path);
    state
}

fn log_of(state: &Path) -> Vec<String> {
    fs::read_to_string(state.join("log"))
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect()
}

#[test]
fn force_removing_a_volume_kills_and_removes_its_containers_then_waits_for_the_release() {
    let mut scope = Scope::new(FakeEngine::new());
    let state = counting_docker(
        &mut scope,
        r#""ps -a") echo 0123456789abcdef0123; echo short;;
"volume rm") n=$(count rm); if [ "$n" -lt 3 ]; then echo "remove v: volume is in use - [x]" >&2; exit 1; fi;;"#,
    );
    rt().block_on(manager(true).force_remove_volume("v"))
        .unwrap();
    let log = log_of(&state);
    assert_eq!(log[0], "ps -a --filter volume=v --format {{.ID}}");
    for id in ["0123456789abcdef0123", "short"] {
        let kill = log.iter().position(|l| l == &format!("kill {id}")).unwrap();
        assert_eq!(log[kill + 1], format!("rm -f {id}"), "{log:?}");
    }
    assert_eq!(
        log.iter().filter(|l| l.as_str() == "volume rm v").count(),
        3,
        "retried while the daemon still said in use: {log:?}"
    );
}

#[test]
fn force_remove_gives_up_at_once_when_a_container_it_did_not_remove_holds_the_volume() {
    let mut scope = Scope::new(FakeEngine::new());
    let state = counting_docker(
        &mut scope,
        r#""ps -a") n=$(count ps); echo aaa; [ "$n" -gt 1 ] && echo zzz;;
"volume rm") echo "remove v: volume is in use - [zzz]" >&2; exit 1;;"#,
    );
    let err = rt()
        .block_on(manager(false).force_remove_volume("v"))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "Failed to remove volume v: remove v: volume is in use - [zzz]\n"
    );
    let log = log_of(&state);
    assert_eq!(
        log.iter().filter(|l| l.starts_with("volume rm")).count(),
        1,
        "no retry when the holder will not go away by itself: {log:?}"
    );
}

#[test]
fn force_remove_without_containers_removes_the_volume_directly() {
    let scope = Scope::new(FakeEngine::new());
    rt().block_on(manager(true).force_remove_volume("v"))
        .unwrap();
    assert_eq!(
        scope.lines(),
        vec![
            "ps -a --filter volume=v --format {{.ID}}".to_string(),
            "volume rm v".to_string()
        ]
    );
}

#[test]
fn force_remove_treats_a_failing_container_listing_as_no_containers() {
    let mut engine = FakeEngine::new();
    engine.rule("ps", 1, "", "daemon error");
    let scope = Scope::new(engine);
    rt().block_on(manager(false).force_remove_volume("v"))
        .unwrap();
    assert!(scope.lines().contains(&"volume rm v".to_string()));
}

const EXPLORERS: &str =
    "id1\tavocado-explorer-a\nid2\tavocado-explorer-b\nid3\tsomething-else\nid4\n\n";

#[test]
fn explorer_listing_keeps_only_containers_with_the_explorer_prefix() {
    let mut engine = FakeEngine::new();
    engine.rule("ps", 0, EXPLORERS, "");
    let scope = Scope::new(engine);
    let got = rt()
        .block_on(manager(false).get_explorer_containers_using_volume("v"))
        .unwrap();
    assert_eq!(got, vec!["id1".to_string(), "id2".to_string()]);
    assert_eq!(
        scope.lines(),
        vec![
            "ps -a --filter volume=v --filter name=avocado-explorer- --format {{.ID}}\t{{.Names}}"
        ]
    );
}

#[test]
fn explorer_listing_failure_means_no_explorers() {
    let mut engine = FakeEngine::new();
    engine.rule("ps", 1, "id1\tavocado-explorer-a\n", "boom");
    let _scope = Scope::new(engine);
    let got = rt()
        .block_on(manager(false).get_explorer_containers_using_volume("v"))
        .unwrap();
    assert!(got.is_empty());
}

#[test]
fn stopping_explorers_stops_gracefully_then_removes_each_and_returns_their_ids() {
    let mut engine = FakeEngine::new();
    engine.rule("ps", 0, EXPLORERS, "");
    let scope = Scope::new(engine);
    let got = rt()
        .block_on(manager(true).stop_explorer_containers("v"))
        .unwrap();
    assert_eq!(got, vec!["id1".to_string(), "id2".to_string()]);
    assert_eq!(
        scope.lines()[1..],
        [
            "stop -t 1 id1".to_string(),
            "rm -f id1".to_string(),
            "stop -t 1 id2".to_string(),
            "rm -f id2".to_string()
        ]
    );
}

#[test]
fn explorer_cleanup_with_no_explorers_removes_the_volume_straight_away() {
    let scope = Scope::new(FakeEngine::new());
    rt().block_on(manager(false).remove_volume_with_explorer_cleanup("v"))
        .unwrap();
    assert_eq!(scope.lines().last().unwrap(), "volume rm v");
    assert!(!scope.lines().iter().any(|l| l.starts_with("stop")));
}

#[test]
fn explorer_cleanup_stops_explorers_then_waits_until_the_volume_is_released() {
    let mut scope = Scope::new(FakeEngine::new());
    let state = counting_docker(
        &mut scope,
        r#""ps -a") case "$*" in *name=*) printf 'id1\tavocado-explorer-a\n';; *) echo id1;; esac;;
"volume rm") n=$(count rm); if [ "$n" -lt 2 ]; then echo "volume is being used" >&2; exit 1; fi;;"#,
    );
    rt().block_on(manager(true).remove_volume_with_explorer_cleanup("v"))
        .unwrap();
    let log = log_of(&state);
    assert!(log.contains(&"stop -t 1 id1".to_string()), "{log:?}");
    assert_eq!(
        log.iter().filter(|l| l.as_str() == "volume rm v").count(),
        2,
        "{log:?}"
    );
}

#[test]
fn explorer_cleanup_fails_with_the_daemons_reason_when_the_volume_stays_held() {
    let mut scope = Scope::new(FakeEngine::new());
    let _state = counting_docker(
        &mut scope,
        r#""ps -a") case "$*" in *name=*) printf 'id1\tavocado-explorer-a\n';; *) echo id1; echo other;; esac;;
"volume rm") echo "volume is in use - [other]" >&2; exit 1;;"#,
    );
    let err = rt()
        .block_on(manager(false).remove_volume_with_explorer_cleanup("v"))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "Failed to remove volume v: volume is in use - [other]\n"
    );
}

// ===========================================================================
// snapshot
// ===========================================================================

use avocado_cli::utils::config::Config;
use avocado_cli::utils::lockfile::{LockFile, RepoSnapshot};
use avocado_cli::utils::snapshot as snap;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const POINTER: &str = "/0.1.0/apollo-edge/target/x86_64-unknown-linux-gnu/snapshots-latest.json";

fn snap_config() -> Config {
    Config::load_from_yaml_str(&format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"
    ))
    .expect("config")
}

fn pin(release: &str, channel: &str, snapshot: &str, url: Option<&str>) -> RepoSnapshot {
    RepoSnapshot {
        release: release.into(),
        channel: channel.into(),
        snapshot: snapshot.into(),
        repo_url: url.map(String::from),
        created: None,
        org: None,
    }
}

fn lock_with(dir: &Path, p: Option<RepoSnapshot>) {
    let mut lock = LockFile::load(dir).unwrap();
    if let Some(p) = p {
        lock.set_repo_snapshot(TARGET, p);
    }
    lock.save_replacing(dir).unwrap();
}

fn recorded_pin(dir: &Path) -> Option<RepoSnapshot> {
    LockFile::load(dir)
        .unwrap()
        .get_repo_snapshot(TARGET)
        .cloned()
}

/// A port nothing listens on.
fn dead_base() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", l.local_addr().unwrap())
}

fn pointer_server(body: &'static str) -> Server {
    Server::start(move |_, path| {
        if path == POINTER {
            reply(200, body)
        } else {
            reply(404, "not found")
        }
    })
}

fn releasever() -> Option<String> {
    std::env::var("AVOCADO_RELEASEVER").ok()
}

#[test]
fn pin_status_matches_only_the_same_release_channel_and_feed() {
    use snap::{pin_status, PinStatus};
    let p = pin("0.1.0", "edge", "s1", Some("https://feed.example/"));
    assert_eq!(
        pin_status(None, "0.1.0", "edge", None, "https://feed.example"),
        PinStatus::None
    );
    assert_eq!(
        pin_status(Some(&p), "0.1.0", "edge", None, "https://feed.example"),
        PinStatus::Matches,
        "a trailing slash is not a different feed"
    );
    assert_eq!(
        pin_status(Some(&p), "0.2.0", "edge", None, "https://feed.example"),
        PinStatus::Mismatch
    );
    assert_eq!(
        pin_status(Some(&p), "0.1.0", "stable", None, "https://feed.example"),
        PinStatus::Mismatch
    );
    assert_eq!(
        pin_status(Some(&p), "0.1.0", "edge", None, "https://other.example"),
        PinStatus::Mismatch
    );
    let legacy = pin("0.1.0", "edge", "s1", None);
    assert_eq!(
        pin_status(Some(&legacy), "0.1.0", "edge", None, "https://anything"),
        PinStatus::Matches,
        "a pin recorded without a URL matches any feed"
    );
}

#[test]
fn snapshot_urls_drop_the_avocado_machine_prefix_and_the_trailing_slash() {
    assert_eq!(
        snap::effective_releasever("2026", "edge", "s9"),
        "2026/edge/snapshots/s9"
    );
    assert_eq!(
        snap::pointer_url("https://f.example/", "2026", "edge", "avocado-imx93"),
        "https://f.example/2026/edge/target/imx93/snapshots-latest.json"
    );
    assert_eq!(
        snap::pointer_url("https://f.example", "2026", "edge", "qemux86-64"),
        "https://f.example/2026/edge/target/qemux86-64/snapshots-latest.json"
    );
    assert_eq!(
        snap::repomd_url("https://f.example/", "2026", "edge", "avocado-imx93", "s9"),
        "https://f.example/2026/edge/snapshots/s9/target/imx93/repodata/repomd.xml"
    );
}

fn resolve_latest(config: &Config) -> anyhow::Result<Option<RepoSnapshot>> {
    rt().block_on(snap::resolve_latest(config, TARGET))
}

#[test]
fn resolve_latest_reads_the_pointer_into_a_pin_for_this_feed() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"snap-9","created":"2026-12-01T00:00:00Z"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    let got = resolve_latest(&snap_config()).unwrap().unwrap();
    assert_eq!(
        got,
        RepoSnapshot {
            release: "0.1.0".into(),
            channel: "apollo-edge".into(),
            snapshot: "snap-9".into(),
            repo_url: Some(server.base.clone()),
            created: Some("2026-12-01T00:00:00Z".into()),
            org: None,
        }
    );
    assert_eq!(server.hits(), vec![format!("GET {POINTER}")]);
}

#[test]
fn resolve_latest_on_a_feed_without_snapshots_is_none() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|_, _| reply(404, "nope"));
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    assert_eq!(resolve_latest(&snap_config()).unwrap(), None);
}

#[test]
fn resolve_latest_leaves_a_user_owned_releasever_alone_without_asking_the_feed() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    for var in ["AVOCADO_RELEASEVER", "AVOCADO_SDK_REPO_RELEASE"] {
        scope.set_env(var, "mine");
        assert_eq!(resolve_latest(&snap_config()).unwrap(), None, "{var}");
        std::env::remove_var(var);
    }
    assert!(server.hits().is_empty(), "{:?}", server.hits());
}

#[test]
fn resolve_latest_without_a_distro_has_nothing_to_pin() {
    let _scope = Scope::new(FakeEngine::new());
    let config = Config::load_from_yaml_str(&format!(
        "default_target: {TARGET}\nsdk:\n  image: ghcr.io/avocado-framework/avocado-sdk:latest\n"
    ))
    .unwrap();
    assert_eq!(resolve_latest(&config).unwrap(), None);
}

#[test]
fn resolve_latest_offline_refuses_with_the_reason() {
    let _scope = Scope::new(FakeEngine::new());
    avocado_cli::utils::offline::set_offline(true);
    let err = resolve_latest(&snap_config()).unwrap_err().to_string();
    assert!(
        err.starts_with("--offline: `avocado update` looks up the channel's latest snapshot"),
        "{err}"
    );
}

#[test]
fn resolve_latest_reports_rate_limiting_with_the_retry_hint() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|_, _| Reply {
        status: 429,
        headers: vec![("Retry-After", "42".into())],
        body: String::new(),
    });
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    let err = resolve_latest(&snap_config()).unwrap_err().to_string();
    assert!(
        err.contains("answered HTTP 429 (too many requests)") && err.contains("Try again in 42 s."),
        "{err}"
    );
}

#[test]
fn resolve_latest_names_the_pointer_url_on_a_server_error_a_bad_body_and_no_server() {
    let mut scope = Scope::new(FakeEngine::new());
    let broken = Server::start(|_, _| reply(500, "oops"));
    scope.set_env("AVOCADO_REPO_URL", &broken.base);
    let err = format!("{:#}", resolve_latest(&snap_config()).unwrap_err());
    assert!(
        err.contains(&format!(
            "Snapshot pointer request failed: {}{POINTER}",
            broken.base
        )),
        "{err}"
    );

    let garbled = pointer_server("not json");
    scope.set_env("AVOCADO_REPO_URL", &garbled.base);
    let err = format!("{:#}", resolve_latest(&snap_config()).unwrap_err());
    assert!(
        err.contains(&format!(
            "Failed to parse snapshot pointer: {}{POINTER}",
            garbled.base
        )),
        "{err}"
    );

    let dead = dead_base();
    scope.set_env("AVOCADO_REPO_URL", &dead);
    let err = format!("{:#}", resolve_latest(&snap_config()).unwrap_err());
    assert!(
        err.contains(&format!(
            "Failed to fetch snapshot pointer: {dead}{POINTER}"
        )),
        "{err}"
    );
}

#[test]
fn a_feed_url_carrying_credentials_is_refused_before_any_request() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    let with_user = server.base.replace("http://", "http://user:secret@");
    scope.set_env("AVOCADO_REPO_URL", &with_user);
    let err = resolve_latest(&snap_config()).unwrap_err().to_string();
    assert!(
        err.starts_with("the distro feed URL carries credentials in the URL"),
        "{err}"
    );
    assert!(
        !err.contains("secret"),
        "the password must not be echoed: {err}"
    );
    assert!(server.hits().is_empty());
}

#[test]
fn an_unreadable_or_invalid_repo_ca_bundle_is_reported_by_path() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    let missing = scope.path().join("no-ca.pem");
    scope.set_env("AVOCADO_REPO_CA", missing.to_str().unwrap());
    let err = resolve_latest(&snap_config()).unwrap_err().to_string();
    assert_eq!(
        err,
        format!("Failed to read repo CA bundle: {}", missing.display())
    );

    let junk = scope.path().join("junk.pem");
    fs::write(
        &junk,
        "-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    scope.set_env("AVOCADO_REPO_CA", junk.to_str().unwrap());
    let err = resolve_latest(&snap_config()).unwrap_err().to_string();
    assert_eq!(
        err,
        format!("Failed to parse repo CA bundle: {}", junk.display())
    );
}

#[test]
fn insecure_repo_tls_still_reaches_a_plain_loopback_feed() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"snap-i"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    scope.set_env("AVOCADO_REPO_INSECURE", "1");
    let got = resolve_latest(&snap_config()).unwrap().unwrap();
    assert_eq!(got.snapshot, "snap-i");
}

fn apply(config: &Config, dir: &Path) -> anyhow::Result<()> {
    rt().block_on(snap::resolve_and_apply(config, dir, TARGET))
}

#[test]
fn the_first_fetch_pins_the_latest_snapshot_records_it_and_exports_the_releasever() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"snap-1","created":"2026-12-02T00:00:00Z"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(
        releasever().as_deref(),
        Some("0.1.0/apollo-edge/snapshots/snap-1")
    );
    let recorded = recorded_pin(scope.path()).expect("the pin is saved in the lock");
    assert_eq!(recorded.snapshot, "snap-1");
    assert_eq!(recorded.repo_url.as_deref(), Some(server.base.as_str()));
    assert_eq!(recorded.created.as_deref(), Some("2026-12-02T00:00:00Z"));
    assert_eq!(server.hits(), vec![format!("GET {POINTER}")]);
}

#[test]
fn a_feed_without_snapshots_records_nothing_and_exports_nothing() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|_, _| reply(404, ""));
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(releasever(), None);
    assert_eq!(recorded_pin(scope.path()), None);
}

#[test]
fn a_pointer_failure_on_the_first_fetch_fails_the_command_instead_of_losing_reproducibility() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|_, _| reply(500, ""));
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    let err = format!("{:#}", apply(&snap_config(), scope.path()).unwrap_err());
    assert!(err.contains("Snapshot pointer request failed"), "{err}");
    assert_eq!(recorded_pin(scope.path()), None);
}

#[test]
fn a_recorded_pin_is_verified_against_its_repomd_and_reused_even_when_a_newer_one_exists() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|method, path| match (method, path) {
        ("HEAD", p) if p.contains("/snapshots/snap-old/") => reply(200, ""),
        ("GET", POINTER) => reply(200, r#"{"id":"snap-new"}"#),
        _ => reply(404, ""),
    });
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", Some(&server.base))),
    );
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(
        releasever().as_deref(),
        Some("0.1.0/apollo-edge/snapshots/snap-old")
    );
    assert_eq!(
        server.hits(),
        vec![
            "HEAD /0.1.0/apollo-edge/snapshots/snap-old/target/x86_64-unknown-linux-gnu/repodata/repomd.xml"
                .to_string(),
            format!("GET {POINTER}")
        ]
    );
    assert_eq!(
        recorded_pin(scope.path()).unwrap().snapshot,
        "snap-old",
        "the pin is not advanced"
    );
}

#[test]
fn a_recorded_pin_whose_snapshot_aged_out_tells_the_user_to_update() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = Server::start(|_, _| reply(404, ""));
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", None)),
    );
    let err = apply(&snap_config(), scope.path()).unwrap_err().to_string();
    assert_eq!(
        err,
        "Snapshot 'snap-old' for 0.1.0/apollo-edge is no longer available (retention horizon). Run 'avocado update' to re-pin to the latest snapshot."
    );
    assert_eq!(releasever(), None);
}

#[test]
fn an_unreachable_feed_does_not_block_a_rebuild_against_a_recorded_pin() {
    let mut scope = Scope::new(FakeEngine::new());
    let dead = dead_base();
    scope.set_env("AVOCADO_REPO_URL", &dead);
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", None)),
    );
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(
        releasever().as_deref(),
        Some("0.1.0/apollo-edge/snapshots/snap-old")
    );
}

#[test]
fn a_pin_for_another_channel_is_ignored_and_the_live_head_is_tracked() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "other-channel", "snap-old", None)),
    );
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(releasever(), None);
    assert!(server.hits().is_empty(), "{:?}", server.hits());
    assert_eq!(
        recorded_pin(scope.path()).unwrap().channel,
        "other-channel",
        "the stale pin is left for `update`"
    );
}

#[test]
fn a_pin_for_another_feed_url_with_the_same_channel_is_ignored_too() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    lock_with(
        scope.path(),
        Some(pin(
            "0.1.0",
            "apollo-edge",
            "snap-old",
            Some("https://elsewhere.example"),
        )),
    );
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(releasever(), None);
    assert!(server.hits().is_empty());
}

#[test]
fn offline_a_recorded_pin_is_used_without_any_request() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", None)),
    );
    avocado_cli::utils::offline::set_offline(true);
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(
        releasever().as_deref(),
        Some("0.1.0/apollo-edge/snapshots/snap-old")
    );
    assert!(server.hits().is_empty());
}

#[test]
fn offline_without_a_pin_on_a_custom_feed_goes_on_unpinned() {
    let mut scope = Scope::new(FakeEngine::new());
    scope.set_env("AVOCADO_REPO_URL", "http://127.0.0.1:9");
    avocado_cli::utils::offline::set_offline(true);
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(releasever(), None);
}

#[test]
fn offline_without_a_pin_on_the_default_feed_asks_for_an_online_update() {
    let scope = Scope::new(FakeEngine::new());
    avocado_cli::utils::offline::set_offline(true);
    let err = apply(&snap_config(), scope.path()).unwrap_err().to_string();
    assert_eq!(
        err,
        "--offline needs a locked snapshot pin for 0.1.0/apollo-edge on 'x86_64-unknown-linux-gnu', and none is recorded. Run `avocado update` online to create one."
    );
}

#[test]
fn a_user_set_releasever_is_left_in_place_and_no_request_is_made() {
    let mut scope = Scope::new(FakeEngine::new());
    let server = pointer_server(r#"{"id":"x"}"#);
    scope.set_env("AVOCADO_REPO_URL", &server.base);
    scope.set_env("AVOCADO_RELEASEVER", "my/own/ver");
    apply(&snap_config(), scope.path()).unwrap();
    assert_eq!(releasever().as_deref(), Some("my/own/ver"));
    assert!(server.hits().is_empty());
    assert_eq!(recorded_pin(scope.path()), None);
}

#[test]
fn a_config_without_a_distro_pins_nothing() {
    let scope = Scope::new(FakeEngine::new());
    let config = Config::load_from_yaml_str(&format!(
        "default_target: {TARGET}\nsdk:\n  image: ghcr.io/avocado-framework/avocado-sdk:latest\n"
    ))
    .unwrap();
    apply(&config, scope.path()).unwrap();
    assert_eq!(releasever(), None);
}

#[test]
fn an_unreadable_lock_file_fails_the_pin_with_its_directory() {
    let scope = Scope::new(FakeEngine::new());
    fs::write(scope.path().join("avocado.lock"), "{ not a lock").unwrap();
    let err = format!("{:#}", apply(&snap_config(), scope.path()).unwrap_err());
    assert!(
        err.contains(&format!(
            "Failed to load lock file from {}",
            scope.path().display()
        )),
        "{err}"
    );
}

#[test]
fn resolve_and_apply_for_finds_the_lock_beside_the_config_file() {
    let scope = Scope::new(FakeEngine::new());
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", None)),
    );
    avocado_cli::utils::offline::set_offline(true);
    let config_path = scope.path().join("avocado.yaml");
    rt().block_on(snap::resolve_and_apply_for(
        &snap_config(),
        config_path.to_str().unwrap(),
        TARGET,
    ))
    .unwrap();
    assert_eq!(
        releasever().as_deref(),
        Some("0.1.0/apollo-edge/snapshots/snap-old")
    );
}

#[test]
fn pinned_releasever_reads_the_lock_only_when_the_pin_applies() {
    let mut scope = Scope::new(FakeEngine::new());
    let config = snap_config();
    let mut lock = LockFile::load(scope.path()).unwrap();
    assert_eq!(
        snap::pinned_releasever(&config, &lock, TARGET),
        None,
        "no pin recorded"
    );
    lock.set_repo_snapshot(TARGET, pin("0.1.0", "apollo-edge", "s1", None));
    assert_eq!(
        snap::pinned_releasever(&config, &lock, TARGET).as_deref(),
        Some("0.1.0/apollo-edge/snapshots/s1")
    );
    lock.set_repo_snapshot(TARGET, pin("0.1.0", "other", "s1", None));
    assert_eq!(
        snap::pinned_releasever(&config, &lock, TARGET),
        None,
        "stale pin"
    );
    lock.set_repo_snapshot(TARGET, pin("0.1.0", "apollo-edge", "s1", None));
    scope.set_env("AVOCADO_SDK_REPO_RELEASE", "x");
    assert_eq!(
        snap::pinned_releasever(&config, &lock, TARGET),
        None,
        "user owns releasever"
    );
}

#[test]
fn a_user_releasever_that_shadows_a_locked_pin_is_announced_exactly_once() {
    let mut scope = Scope::new(FakeEngine::new());
    let config = snap_config();
    lock_with(
        scope.path(),
        Some(pin("0.1.0", "apollo-edge", "snap-old", None)),
    );
    assert!(
        !snap::announce_pin_ignored(&config, scope.path(), TARGET),
        "nothing overridden, nothing to announce"
    );
    scope.set_env("AVOCADO_RELEASEVER", "0.1.0/apollo-edge/snapshots/snap-old");
    assert!(
        !snap::announce_pin_ignored(&config, scope.path(), TARGET),
        "the user set the very pin the lock holds"
    );
    scope.set_env("AVOCADO_RELEASEVER", "custom/ver");
    let other = tempfile::tempdir().unwrap();
    assert!(
        !snap::announce_pin_ignored(&config, other.path(), TARGET),
        "no locked pin in that project"
    );
    assert!(snap::announce_pin_ignored(&config, scope.path(), TARGET));
    assert!(
        !snap::announce_pin_ignored(&config, scope.path(), TARGET),
        "printed once per process"
    );
}

// ===========================================================================
// provision --pack / --bundle end to end
// ===========================================================================

const RUN_STDOUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n";
const PACKED_TARGET: &str = "x86_64-unknown-linux-gnu";

fn project_yaml(extra_top: &str, extra_runtime: &str, extensions: &str) -> String {
    format!(
        "default_target: {PACKED_TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
{extra_top}runtimes:
  default:
    target: {PACKED_TARGET}
{extra_runtime}extensions:{extensions}
"
    )
}

fn plain_project() -> String {
    project_yaml("", "", " {}")
}

/// One fake-docker rule: a container call (`run` or `exec`) carrying `needle`
/// is answered with `exit`, `stdout` and `stderr`.
struct Rule {
    needle: &'static str,
    exit: i32,
    stdout: &'static str,
    stderr: &'static str,
}

/// Write the rules file directly: `exec` and `run` each get every rule, then
/// the catch-all answering [`RUN_STDOUT`].
fn write_rules(engine: &FakeEngine, rules: &[Rule]) {
    let state = engine.state_dir();
    let mut lines = String::new();
    let mut n = 0;
    let mut file = |text: &str| {
        if text.is_empty() {
            return "-".to_string();
        }
        n += 1;
        let name = format!("r{n}");
        fs::write(state.join(&name), text).unwrap();
        name
    };
    for r in rules {
        for prefix in ["exec", "run"] {
            lines.push_str(&format!(
                "{prefix}\t{}\t{}\t{}\t{}\n",
                r.exit,
                file(r.stdout),
                file(r.stderr),
                r.needle
            ));
        }
    }
    for prefix in ["exec", "run"] {
        lines.push_str(&format!("{prefix}\t0\t{}\t-\t-\n", file(RUN_STDOUT)));
    }
    fs::write(state.join("rules"), lines).unwrap();
}

struct Project {
    engine: FakeEngine,
    dir: tempfile::TempDir,
}

fn project(yaml: &str, rules: &[Rule]) -> Project {
    let engine = FakeEngine::new();
    write_rules(&engine, rules);
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("avocado.yaml"), yaml).unwrap();
    Project { engine, dir }
}

impl Project {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn avocado_in(&self, cwd: &Path, args: &[&str], vars: &[(&str, &str)]) -> Output {
        let mut argv = vec!["--offline"];
        argv.extend_from_slice(args);
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), &argv);
        cmd.env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env_remove("AVOCADO_RUNTIME")
            .env_remove("AVOCADO_USB_VIEW")
            .env_remove("AVOCADO_TARGET")
            .current_dir(cwd);
        for (k, v) in vars {
            cmd.env(k, v);
        }
        cmd.output().expect("run avocado")
    }

    fn avocado(&self, args: &[&str]) -> Output {
        self.avocado_in(self.path(), args, &[])
    }

    fn calls(&self) -> Vec<Call> {
        calls_of(&self.engine)
    }
}

fn succeeded(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "output: {}", text(out));
    text(out)
}

fn failed(out: &Output) -> String {
    assert_ne!(
        out.status.code(),
        Some(0),
        "unexpected success: {}",
        text(out)
    );
    text(out)
}

fn sha_of(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A bundle directory a replay can read, with blobs stored by their sha256.
struct Bundle {
    dir: tempfile::TempDir,
    meta: serde_json::Value,
}

impl Bundle {
    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn arg(&self) -> String {
        self.path().display().to_string()
    }

    fn write_meta(&self) {
        fs::write(
            self.path().join("bundle.json"),
            serde_json::to_vec_pretty(&self.meta).unwrap(),
        )
        .unwrap();
    }
}

fn new_bundle(yaml: &str, provision_script: &str) -> Bundle {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("blobs")).unwrap();
    let meta = serde_json::json!({
        "format": pb::FORMAT,
        "target": PACKED_TARGET,
        "runtime": "default",
        "sdk_host_arch": std::env::consts::ARCH,
        "env": {"AVOCADO_REPO_URL": "http://127.0.0.1:9", "AVOCADO_PROVISION_X": "from-bundle"},
        "avocado_yaml": yaml,
        "avocado_lock": lock_text(),
        "provision_script": provision_script,
        "clear": [],
        "files": [],
        "small_files": [],
        "created_at": "2026-12-08T00:00:00Z",
        "cli_version": "9.9.9",
    });
    let b = Bundle { dir, meta };
    b.write_meta();
    b
}

fn add_blob(b: &mut Bundle, data: &[u8]) -> String {
    let sha = sha_of(data);
    fs::write(b.path().join("blobs").join(&sha), data).unwrap();
    sha
}

/// The text of a valid, empty lock file.
fn lock_text() -> String {
    let dir = tempfile::tempdir().unwrap();
    LockFile::load(dir.path())
        .unwrap()
        .save_replacing(dir.path())
        .unwrap();
    fs::read_to_string(dir.path().join("avocado.lock")).unwrap()
}

/// An empty directory to replay in.
fn replay_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn replay(p: &Project, cwd: &Path, bundle: &str, more: &[&str]) -> Output {
    let mut args = vec!["provision", "--bundle", bundle];
    args.extend_from_slice(more);
    p.avocado_in(cwd, &args, &[])
}

#[test]
fn a_replay_restores_the_bundle_and_runs_the_provision_script_in_the_sdk_container() {
    let mut bundle = new_bundle(&plain_project(), "echo PROVISION-STEP\n");
    let big = add_blob(&mut bundle, b"big file body");
    let small = add_blob(&mut bundle, b"small archive");
    bundle.meta["files"] = serde_json::json!([{
        "path": "output/runtimes/default/stone/boot.img",
        "sha256": big, "size": 13, "mode": "640", "uid": 7, "gid": 8
    }]);
    bundle.meta["small_files"] =
        serde_json::json!([{"root": "runtimes/default/var-staging", "sha256": small, "size": 13}]);
    bundle.meta["clear"] = serde_json::json!(["output/runtimes/default/stone"]);
    bundle.meta["avocado_lock"] = serde_json::json!(lock_text());
    bundle.write_meta();
    let p = project("unused: true\n", &[]);
    let cwd = replay_dir();
    let out = replay(&p, cwd.path(), &bundle.arg(), &[]);
    let said = succeeded(&out);
    assert!(
        said.contains("Bundle: runtime 'default' for x86_64-unknown-linux-gnu (packed 2026-12-08T00:00:00Z by avocado 9.9.9)"),
        "{said}"
    );
    assert!(
        said.contains("Blobs: 2 needed, 0 fetched (0 MiB), 2 cached")
            || said.contains("Blobs: 2 needed, 2 fetched (0 MiB), 0 cached"),
        "{said}"
    );
    assert!(
        said.contains("Successfully provisioned runtime 'default' from bundle"),
        "{said}"
    );

    let work = cwd.path().join(".avocado-bundle");
    assert_eq!(
        fs::read(work.join("blobs").join(&big)).unwrap(),
        b"big file body"
    );
    assert_eq!(
        fs::read_to_string(work.join("files.tsv")).unwrap(),
        format!("{big}\t640\t7\t8\toutput/runtimes/default/stone/boot.img\n")
    );
    assert_eq!(
        fs::read_to_string(cwd.path().join("avocado.yaml")).unwrap(),
        plain_project()
    );
    let lock_after = fs::read_to_string(cwd.path().join("avocado.lock")).unwrap();
    assert!(
        lock_after.contains("\"avocado-sdk-toolchain\": \"1.0-r0.x86_64\""),
        "the bundled lock was the input of the replay's `sdk install`, which pinned the SDK in it: {lock_after}"
    );

    let calls = p.calls();
    let script_call = calls
        .iter()
        .find(|c| call_text(c).contains("echo PROVISION-STEP"))
        .expect("the provision script ran in a container");
    let script = call_text(script_call);
    assert!(
        script.contains("rm -rf 'output/runtimes/default/stone' || exit 1"),
        "{script}"
    );
    assert!(
        script.contains(&format!(
            "tar --numeric-owner --xattrs --xattrs-include='*' -xzf \"$B/blobs/{small}\" || exit 1"
        )),
        "{script}"
    );
    assert!(
        script.contains("Restored the bundle into $AVOCADO_PREFIX"),
        "{script}"
    );
    let restore = script.find("Restored the bundle").unwrap();
    let step = script.find("echo PROVISION-STEP").unwrap();
    assert!(restore < step, "files are restored before the hook runs");
    let vars = env_of(script_call);
    assert!(
        vars.contains(&("AVOCADO_PROVISION_X".to_string(), "from-bundle".to_string())),
        "the bundle's env reaches the container: {vars:?}"
    );
    assert!(
        vars.contains(&("AVOCADO_USB_PASSTHROUGH".to_string(), "1".to_string())),
        "{vars:?}"
    );
}

// ---------------------------------------------------------------------------
// --pack
// ---------------------------------------------------------------------------

const BIG_BODY: &[u8] = b"big file body";
const SMALL_BODY: &[u8] = b"small archive body";

fn pack_yaml() -> String {
    project_yaml(
        "",
        "    extensions:\n      - bsp\n    stone_manifest: boards/stone.json\n",
        "\n  bsp:\n    source:\n      type: path\n      path: ext/bsp\n",
    )
}

/// A project as the container leaves it after the pack's staging step: the
/// fake engine runs no scripts, so the files the real script would write
/// under `.avocado/bundle-stage/<runtime>-<target>` are written here.
struct Packed {
    p: Project,
    stage: PathBuf,
    big: String,
    small: String,
}

fn staged_project(yaml: &str) -> Packed {
    let p = project(yaml, &[]);
    let root = p.path();
    fs::create_dir_all(root.join("ext/bsp/stone")).unwrap();
    fs::write(root.join("ext/bsp/avocado.yaml"), "{}\n").unwrap();
    fs::write(root.join("ext/bsp/stone/x.json"), "{}").unwrap();
    fs::create_dir_all(root.join("ext/bsp/.git")).unwrap();
    fs::write(root.join("ext/bsp/.git/HEAD"), "ref").unwrap();
    fs::create_dir_all(root.join("carrier/stone/dtb")).unwrap();
    fs::write(root.join("carrier/stone/dtb/u-boot.dtb"), "dtb").unwrap();
    LockFile::load(root).unwrap().save_replacing(root).unwrap();
    let stage = root.join(pb::stage_dir("default", PACKED_TARGET));
    fs::create_dir_all(stage.join("blobs")).unwrap();
    let big = sha_of(BIG_BODY);
    let small = sha_of(SMALL_BODY);
    fs::write(stage.join("blobs").join(&big), BIG_BODY).unwrap();
    fs::write(stage.join("blobs").join(&small), SMALL_BODY).unwrap();
    fs::write(
        stage.join("files.tsv"),
        format!("{big}\t13\t640\t7\t8\toutput/runtimes/default/stone/boot.img\n"),
    )
    .unwrap();
    fs::write(
        stage.join("small.tsv"),
        format!("{small}\t18\truntimes/default/var-staging\n"),
    )
    .unwrap();
    fs::write(
        stage.join("paths"),
        "output/runtimes/default/stone runtimes/default/var-staging\n",
    )
    .unwrap();
    fs::write(stage.join("src_includes"), " ./carrier//stone/\n").unwrap();
    fs::write(
        stage.join("stone-manifest.json"),
        r#"{"runtime":{"provision_default":"usb"}}"#,
    )
    .unwrap();
    Packed {
        p,
        stage,
        big,
        small,
    }
}

fn pack(pk: &Packed, out: &Path) -> Output {
    pk.p.avocado(&[
        "--no-stamps",
        "provision",
        "default",
        "--pack",
        out.to_str().unwrap(),
    ])
}

fn bundle_json(dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(dir.join("bundle.json")).unwrap()).unwrap()
}

#[test]
fn pack_turns_the_containers_staging_into_a_bundle_directory() {
    let pk = staged_project(&pack_yaml());
    let out = pk.p.path().join("out");
    fs::create_dir(&out).unwrap();
    let said = succeeded(&pack(&pk, &out));
    let dir = out.join(format!("default-{PACKED_TARGET}.bundle"));
    assert!(
        said.contains(&format!(
            "Bundle written: {} (1 files referenced, 0 MiB in 4 distinct blobs; 0 MiB of large files before dedupe)",
            dir.display()
        )),
        "{said}"
    );
    let meta = bundle_json(&dir);
    assert_eq!(meta["format"], pb::FORMAT);
    assert_eq!(meta["target"], PACKED_TARGET);
    assert_eq!(meta["runtime"], "default");
    assert!(
        meta["cli_version"]
            .as_str()
            .unwrap()
            .starts_with(env!("CARGO_PKG_VERSION")),
        "{}",
        meta["cli_version"]
    );
    assert_eq!(
        meta["files"],
        serde_json::json!([{
            "path": "output/runtimes/default/stone/boot.img",
            "sha256": pk.big, "size": 13, "mode": "640", "uid": 7, "gid": 8
        }])
    );
    assert_eq!(
        meta["small_files"],
        serde_json::json!([{"root": "runtimes/default/var-staging", "sha256": pk.small, "size": 18}])
    );
    assert_eq!(
        meta["clear"],
        serde_json::json!([
            "output/runtimes/default/stone",
            "runtimes/default/var-staging"
        ])
    );
    assert_eq!(meta["avocado_lock"], lock_text());
    assert_eq!(
        meta["stone_manifest"],
        serde_json::json!([
            "boards/stone.json",
            r#"{"runtime":{"provision_default":"usb"}}"#
        ])
    );
    let carried = &meta["env"];
    assert_eq!(
        carried["AVOCADO_REPO_URL"], "http://127.0.0.1:9",
        "the feed rides along"
    );
    assert_eq!(
        carried["AVOCADO_STONE_MANIFEST"], "/opt/src/boards/stone.json",
        "{carried}"
    );
    for host_only in [
        "AVOCADO_AGENT_SOCK",
        "AVOCADO_PROVISION_OUT",
        "AVOCADO_PROVISION_STATE",
        "AVOCADO_PROVISION_PROFILE",
        "AVOCADO_USB_PASSTHROUGH",
        "AVOCADO_VERBOSE",
    ] {
        assert!(
            carried.get(host_only).is_none(),
            "{host_only} describes the packing host: {carried}"
        );
    }

    let ext = meta["ext_sources"].as_array().unwrap();
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0]["name"], "bsp");
    let ext_sha = ext[0]["sha256"].as_str().unwrap();
    assert_eq!(
        meta["src_includes"][0]["path"], "carrier/stone",
        "the include path is normalised"
    );
    let inc_sha = meta["src_includes"][0]["sha256"].as_str().unwrap();
    for sha in [pk.big.as_str(), pk.small.as_str(), ext_sha, inc_sha] {
        assert!(dir.join("blobs").join(sha).is_file(), "blob {sha}");
    }
    assert!(
        !pk.stage.exists(),
        "the staging is dropped once it is a bundle"
    );

    let yaml = meta["avocado_yaml"].as_str().unwrap();
    assert!(yaml.contains(".avocado-bundle/ext/bsp"), "{yaml}");

    let calls = pk.p.calls();
    let pack_run = calls
        .iter()
        .find(|c| call_text(c).contains("Packing provisioning bundle"))
        .expect("the container ran the pack tail");
    assert!(
        !call_text(pack_run).contains(&format!("avocado-provision-{PACKED_TARGET} default")),
        "the pack tail replaces the provision hook"
    );
}

#[test]
fn pack_to_a_path_that_is_not_a_directory_writes_the_bundle_there() {
    let pk = staged_project(&pack_yaml());
    let dest = pk.p.path().join("custom.bundle");
    succeeded(&pack(&pk, &dest));
    assert!(dest.join("bundle.json").is_file());
    assert!(dest.join("blobs").join(&pk.big).is_file());
}

#[test]
fn pack_replaces_an_earlier_bundle_of_the_same_runtime_and_target() {
    let pk = staged_project(&pack_yaml());
    let out = pk.p.path().join("out");
    let earlier = out.join(format!("default-{PACKED_TARGET}.bundle"));
    fs::create_dir_all(earlier.join("blobs")).unwrap();
    fs::write(earlier.join("blobs/stale"), "old").unwrap();
    succeeded(&pack(&pk, &out));
    assert!(!earlier.join("blobs/stale").exists());
    assert!(earlier.join("blobs").join(&pk.big).is_file());
}

#[test]
fn pack_refuses_a_staged_manifest_line_that_is_malformed() {
    let pk = staged_project(&pack_yaml());
    fs::write(pk.stage.join("files.tsv"), "only-one-field\n").unwrap();
    let said = failed(&pack(&pk, &pk.p.path().join("out.bundle")));
    assert!(
        said.contains(r#"malformed files.tsv line: "only-one-field""#),
        "{said}"
    );
    assert!(!pk.p.path().join("out.bundle").exists());
}

#[test]
fn pack_refuses_a_stone_include_that_escapes_the_project() {
    let pk = staged_project(&pack_yaml());
    fs::write(pk.stage.join("src_includes"), "../outside\n").unwrap();
    let said = failed(&pack(&pk, &pk.p.path().join("out.bundle")));
    assert!(
        said.contains("stone include path /opt/src/../outside is not a plain path in the project; it cannot be bundled"),
        "{said}"
    );
}

#[test]
fn pack_refuses_a_project_stone_manifest_the_container_did_not_stage() {
    let pk = staged_project(&pack_yaml());
    fs::remove_file(pk.stage.join("stone-manifest.json")).unwrap();
    let said = failed(&pack(&pk, &pk.p.path().join("out.bundle")));
    assert!(
        said.contains("stone manifest /opt/src/boards/stone.json not found"),
        "{said}"
    );
}

#[test]
fn pack_refuses_a_stone_manifest_path_outside_the_plain_project_paths() {
    let yaml = project_yaml(
        "",
        "    extensions:\n      - bsp\n    stone_manifest: '.avocado-bundle/stone.json'\n",
        "\n  bsp:\n    source:\n      type: path\n      path: ext/bsp\n",
    );
    let pk = staged_project(&yaml);
    let said = failed(&pack(&pk, &pk.p.path().join("out.bundle")));
    assert!(
        said.contains("stone manifest /opt/src/.avocado-bundle/stone.json is not a plain path in the project; it cannot be bundled"),
        "{said}"
    );
}

#[test]
fn pack_stops_on_a_path_extension_whose_directory_is_gone() {
    let pk = staged_project(&pack_yaml());
    fs::remove_dir_all(pk.p.path().join("ext/bsp")).unwrap();
    let said = failed(&pack(&pk, &pk.p.path().join("out.bundle")));
    assert!(
        said.contains("Extension 'bsp' declares `source: { type: path }`")
            && said.contains("directory has no readable avocado.yaml"),
        "{said}"
    );
    assert!(!pk.p.path().join("out.bundle").exists());
}

// ---------------------------------------------------------------------------
// the pack's own output, replayed
// ---------------------------------------------------------------------------

#[test]
fn a_packed_bundle_replays_into_an_empty_directory_with_its_extension_sources_unpacked() {
    let pk = staged_project(&pack_yaml());
    let out = pk.p.path().join("out");
    fs::create_dir(&out).unwrap();
    succeeded(&pack(&pk, &out));
    let bundle = out.join(format!("default-{PACKED_TARGET}.bundle"));
    let cwd = replay_dir();
    let said = succeeded(&replay(&pk.p, cwd.path(), bundle.to_str().unwrap(), &[]));
    assert!(
        said.contains("Successfully provisioned runtime 'default' from bundle"),
        "{said}"
    );
    let work = cwd.path().join(".avocado-bundle");
    assert_eq!(
        fs::read_to_string(work.join("ext/bsp/stone/x.json")).unwrap(),
        "{}"
    );
    assert!(
        !work.join("ext/bsp/.git").exists(),
        "repository metadata stays home"
    );
    assert_eq!(
        fs::read_to_string(cwd.path().join("carrier/stone/dtb/u-boot.dtb")).unwrap(),
        "dtb"
    );
    assert_eq!(
        fs::read_to_string(cwd.path().join("boards/stone.json")).unwrap(),
        r#"{"runtime":{"provision_default":"usb"}}"#
    );
    let blobs: Vec<String> = fs::read_dir(work.join("blobs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        blobs.len(),
        4,
        "every blob the bundle names is cached: {blobs:?}"
    );
}

#[test]
fn a_command_replay_fetches_only_the_sources_it_unpacks_and_runs_the_command_as_given() {
    let pk = staged_project(&pack_yaml());
    let bundle = pk.p.path().join("b.bundle");
    succeeded(&pack(&pk, &bundle));
    let cwd = replay_dir();
    let said = succeeded(&replay(
        &pk.p,
        cwd.path(),
        bundle.to_str().unwrap(),
        &["--", "boardctl", "recovery", "it's; rm -rf /"],
    ));
    assert!(said.contains("Blobs: 2 needed, 2 fetched"), "{said}");
    assert!(
        !said.contains("Successfully provisioned"),
        "a command is not a provision: {said}"
    );
    let blobs = fs::read_dir(cwd.path().join(".avocado-bundle/blobs"))
        .unwrap()
        .count();
    assert_eq!(
        blobs, 2,
        "only the extension source and the stone include were fetched"
    );
    let calls = pk.p.calls();
    let ran = calls
        .iter()
        .find(|c| call_text(c).contains("exec 'boardctl' 'recovery'"))
        .expect("the command ran in the SDK container");
    assert!(
        call_text(ran).contains("exec 'boardctl' 'recovery' 'it'\\''s; rm -rf /'\n"),
        "each word is quoted: {}",
        call_text(ran)
    );
    assert!(
        !call_text(ran).contains("Restored the bundle"),
        "nothing is restored for a command"
    );
}

// ---------------------------------------------------------------------------
// replay: refusals and failures
// ---------------------------------------------------------------------------

#[test]
fn a_bundle_of_another_format_is_refused_with_both_versions() {
    let mut bundle = new_bundle(&plain_project(), "");
    bundle.meta["format"] = serde_json::json!(1);
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains("unsupported bundle format 1 (this CLI reads 2 and 3)"),
        "{said}"
    );
}

#[test]
fn a_bundle_directory_without_bundle_json_is_an_error_naming_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        dir.path().to_str().unwrap(),
        &[],
    ));
    assert!(said.to_lowercase().contains("no such file"), "{said}");
}

#[test]
fn manifest_entries_that_could_write_outside_the_prefix_are_refused() {
    let p = project("x: 1\n", &[]);
    let ok_sha = "a".repeat(64);
    let cases: [(&str, serde_json::Value); 4] = [
        (
            "bundle manifest entry \"../escape\" is not valid",
            serde_json::json!({"files": [{"path": "../escape", "sha256": ok_sha, "size": 1, "mode": "644"}]}),
        ),
        (
            "bundle manifest entry \"fine\" is not valid",
            serde_json::json!({"files": [{"path": "fine", "sha256": "xyz", "size": 1, "mode": "644"}]}),
        ),
        (
            "bundle manifest entry \"fine\" is not valid",
            serde_json::json!({"files": [{"path": "fine", "sha256": ok_sha, "size": 1, "mode": "9"}]}),
        ),
        (
            "bundle small-file archive entry is not valid",
            serde_json::json!({"small_files": [{"root": "r", "sha256": "nope", "size": 1}]}),
        ),
    ];
    for (want, patch) in cases {
        let mut bundle = new_bundle(&plain_project(), "");
        for (k, v) in patch.as_object().unwrap() {
            bundle.meta[k] = v.clone();
        }
        bundle.write_meta();
        let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
        assert!(said.contains(want), "wanted {want:?} in {said}");
    }
}

#[test]
fn a_clear_path_that_is_not_a_plain_relative_path_is_refused() {
    let mut bundle = new_bundle(&plain_project(), "");
    bundle.meta["clear"] = serde_json::json!(["ok/path", "it's/../x"]);
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains(r#"bundle path "it's/../x" is not a plain relative path"#),
        "{said}"
    );
}

#[test]
fn a_replay_will_not_overwrite_a_project_it_did_not_write() {
    let bundle = new_bundle(&plain_project(), "");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    fs::write(cwd.path().join("avocado.yaml"), "mine: true\n").unwrap();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        said.contains("was not written by a bundle replay, which would replace it")
            && said.contains("run `avocado provision --bundle` from an empty directory"),
        "{said}"
    );
    assert_eq!(
        fs::read_to_string(cwd.path().join("avocado.yaml")).unwrap(),
        "mine: true\n"
    );
}

#[test]
fn a_second_replay_reuses_the_cache_and_drops_blobs_the_bundle_no_longer_uses() {
    let mut bundle = new_bundle(&plain_project(), "echo again\n");
    let big = add_blob(&mut bundle, b"payload");
    bundle.meta["files"] = serde_json::json!([{
        "path": "out/x", "sha256": big, "size": 7, "mode": "644", "uid": 0, "gid": 0
    }]);
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let first = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(first.contains("Blobs: 1 needed, 1 fetched"), "{first}");
    let stale = cwd
        .path()
        .join(".avocado-bundle/blobs")
        .join("f".repeat(64));
    fs::write(&stale, "left from another bundle").unwrap();
    let second = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        second.contains("Blobs: 1 needed, 0 fetched (0 MiB), 1 cached"),
        "{second}"
    );
    assert!(
        !stale.exists(),
        "a blob this bundle does not use is removed"
    );
    assert!(cwd
        .path()
        .join(".avocado-bundle/blobs")
        .join(&big)
        .is_file());
}

#[test]
fn a_blob_the_bundle_directory_lacks_names_the_path_it_was_looked_for_at() {
    let mut bundle = new_bundle(&plain_project(), "");
    let big = add_blob(&mut bundle, b"payload");
    bundle.meta["files"] = serde_json::json!([{
        "path": "out/x", "sha256": big, "size": 7, "mode": "644", "uid": 0, "gid": 0
    }]);
    bundle.write_meta();
    fs::remove_file(bundle.path().join("blobs").join(&big)).unwrap();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains(&format!(
            "copy {}",
            bundle.path().join("blobs").join(&big).display()
        )),
        "{said}"
    );
}

#[test]
fn a_blob_whose_content_does_not_match_its_hash_is_refused_and_not_cached() {
    let mut bundle = new_bundle(&plain_project(), "");
    let claimed = sha_of(b"what the manifest promises");
    fs::write(
        bundle.path().join("blobs").join(&claimed),
        b"something else",
    )
    .unwrap();
    bundle.meta["files"] = serde_json::json!([{
        "path": "out/x", "sha256": claimed, "size": 7, "mode": "644", "uid": 0, "gid": 0
    }]);
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        said.contains(&format!(
            "blob {claimed} is corrupt (got sha256 {})",
            sha_of(b"something else")
        )),
        "{said}"
    );
    let cache = cwd.path().join(".avocado-bundle/blobs");
    assert!(!cache.join(&claimed).exists());
    assert!(
        !cache.join(format!(".{claimed}.part")).exists(),
        "no partial download is left"
    );
}

/// A job's spec.json: the bundle.json plus where each blob is.
fn write_spec(dir: &Path, bundle: &Bundle, blobs: &[(&str, &str)]) -> PathBuf {
    let spec = serde_json::json!({
        "bundle_json": bundle.meta,
        "blobs": blobs.iter().map(|(sha, url)| serde_json::json!({"sha256": sha, "url": url})).collect::<Vec<_>>(),
    });
    let path = dir.join("spec.json");
    fs::write(&path, serde_json::to_vec(&spec).unwrap()).unwrap();
    path
}

fn payload_bundle(body: &[u8]) -> (Bundle, String) {
    let mut bundle = new_bundle(&plain_project(), "echo from-spec\n");
    let sha = sha_of(body);
    bundle.meta["files"] = serde_json::json!([{
        "path": "out/x", "sha256": sha, "size": body.len(), "mode": "644", "uid": 0, "gid": 0
    }]);
    bundle.write_meta();
    (bundle, sha)
}

#[test]
fn a_job_spec_downloads_its_blobs_over_http_and_provisions() {
    let (bundle, sha) = payload_bundle(b"over the wire");
    let want_path = format!("/blobs/{sha}");
    let server = Server::start(move |_, path| {
        if path == want_path {
            reply(200, "over the wire")
        } else {
            reply(404, "")
        }
    });
    let specs = tempfile::tempdir().unwrap();
    let spec = write_spec(
        specs.path(),
        &bundle,
        &[(&sha, &format!("{}/blobs/{sha}", server.base))],
    );
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = succeeded(&replay(&p, cwd.path(), spec.to_str().unwrap(), &[]));
    assert!(said.contains("Blobs: 1 needed, 1 fetched"), "{said}");
    assert_eq!(
        fs::read(cwd.path().join(".avocado-bundle/blobs").join(&sha)).unwrap(),
        b"over the wire"
    );
    assert_eq!(server.hits(), vec![format!("GET /blobs/{sha}")]);
}

#[test]
fn a_job_spec_blob_that_the_server_refuses_names_the_status() {
    let (bundle, sha) = payload_bundle(b"payload");
    let server = Server::start(|_, _| reply(404, "gone"));
    let specs = tempfile::tempdir().unwrap();
    let spec = write_spec(
        specs.path(),
        &bundle,
        &[(&sha, &format!("{}/x", server.base))],
    );
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        spec.to_str().unwrap(),
        &[],
    ));
    assert!(
        said.contains(&format!("blob {sha} download failed: HTTP 404")),
        "{said}"
    );
}

#[test]
fn a_job_spec_may_point_a_blob_at_a_local_file() {
    let (bundle, sha) = payload_bundle(b"local copy");
    let specs = tempfile::tempdir().unwrap();
    let local = specs.path().join("elsewhere.bin");
    fs::write(&local, b"local copy").unwrap();
    let spec = write_spec(specs.path(), &bundle, &[(&sha, local.to_str().unwrap())]);
    let p = project("x: 1\n", &[]);
    let said = succeeded(&replay(
        &p,
        replay_dir().path(),
        spec.to_str().unwrap(),
        &[],
    ));
    assert!(
        said.contains("Successfully provisioned runtime 'default' from bundle"),
        "{said}"
    );
}

#[test]
fn a_job_spec_that_lists_no_location_for_a_needed_blob_names_the_blob() {
    let (bundle, sha) = payload_bundle(b"payload");
    let specs = tempfile::tempdir().unwrap();
    let spec = write_spec(specs.path(), &bundle, &[]);
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        spec.to_str().unwrap(),
        &[],
    ));
    assert!(
        said.contains(&format!("no location for blob {sha}")),
        "{said}"
    );
}

#[test]
fn a_source_that_is_neither_a_bundle_directory_nor_a_spec_is_rejected_by_name() {
    let specs = tempfile::tempdir().unwrap();
    let junk = specs.path().join("junk.json");
    fs::write(&junk, "not a spec").unwrap();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        junk.to_str().unwrap(),
        &[],
    ));
    assert!(
        said.contains(&format!("{} is not a bundle spec", junk.display())),
        "{said}"
    );
}

#[test]
fn the_provision_script_failing_in_the_container_fails_the_replay_naming_the_runtime() {
    let bundle = new_bundle(&plain_project(), "echo PROVISION-STEP\n");
    let p = project(
        "x: 1\n",
        &[Rule {
            needle: "PROVISION-STEP",
            exit: 3,
            stdout: "",
            stderr: "flash failed\n",
        }],
    );
    let out = replay(&p, replay_dir().path(), &bundle.arg(), &[]);
    let said = failed(&out);
    assert!(
        said.contains("Failed to provision runtime 'default' from bundle"),
        "{said}"
    );
    assert!(!said.contains("Successfully provisioned"), "{said}");
}

#[test]
fn a_command_failing_in_the_bundles_sdk_names_the_command() {
    let bundle = new_bundle(&plain_project(), "");
    let p = project(
        "x: 1\n",
        &[Rule {
            needle: "exec 'boardctl'",
            exit: 1,
            stdout: "",
            stderr: "",
        }],
    );
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        &bundle.arg(),
        &["--", "boardctl", "x"],
    ));
    assert!(
        said.contains("boardctl failed in the bundle's SDK"),
        "{said}"
    );
}

#[test]
fn a_failing_sdk_install_fails_the_replay_before_any_provisioning() {
    let bundle = new_bundle(&plain_project(), "echo PROVISION-STEP\n");
    let p = project(
        "x: 1\n",
        &[Rule {
            needle: "avocado-sdk-toolchain",
            exit: 1,
            stdout: "",
            stderr: "dnf broke\n",
        }],
    );
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains("avocado sdk install failed (exit status: 1)"),
        "{said}"
    );
    assert!(
        !p.calls()
            .iter()
            .any(|c| call_text(c).contains("echo PROVISION-STEP")),
        "the provision script never ran"
    );
}

#[test]
fn a_bundle_of_a_runtime_that_signs_cannot_be_replayed() {
    let yaml = project_yaml("", "    signing:\n      key: k1\n", " {}");
    let bundle = new_bundle(&yaml, "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains(
            "runtime 'default' signs with key 'k1', and a bundle replay has no signing service"
        ),
        "{said}"
    );
    assert!(!p
        .calls()
        .iter()
        .any(|c| call_text(c).contains("echo PROVISION-STEP")));
}

#[test]
fn a_bundle_naming_a_runtime_its_config_lacks_is_called_inconsistent() {
    let mut bundle = new_bundle(&plain_project(), "");
    bundle.meta["runtime"] = serde_json::json!("ghost");
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(&p, replay_dir().path(), &bundle.arg(), &[]));
    assert!(
        said.contains(
            "bundle's own avocado.yaml has no runtime 'ghost' - the bundle is inconsistent"
        ),
        "{said}"
    );
}

fn profile_project() -> String {
    project_yaml(
        "provision_profiles:\n  usb:\n    state_file: .avocado/usb.state\n",
        "",
        " {}",
    )
}

#[test]
fn a_replay_with_a_profile_carries_its_state_file_in_and_out_of_the_container() {
    let bundle = new_bundle(&profile_project(), "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let said = succeeded(&replay(
        &p,
        replay_dir().path(),
        &bundle.arg(),
        &["--profile", "usb"],
    ));
    assert!(
        said.contains("Successfully provisioned runtime 'default' from bundle"),
        "{said}"
    );
    let calls = p.calls();
    let run = calls
        .iter()
        .find(|c| call_text(c).contains("echo PROVISION-STEP"))
        .unwrap();
    let script = call_text(run);
    let vars = env_of(run);
    let got = vars
        .iter()
        .find(|(k, _)| k == "AVOCADO_PROVISION_STATE")
        .map(|(_, v)| v.clone());
    let ctr = got.expect("the container is told where its state file is");
    assert!(
        ctr.starts_with(&format!("/opt/_avocado/{PACKED_TARGET}")),
        "{ctr}"
    );
    assert!(
        script.contains(&format!("if [ -f '/opt/src/.avocado/usb.state' ]; then mkdir -p \"$(dirname '{ctr}')\" && cp '/opt/src/.avocado/usb.state' '{ctr}' || exit 1; fi")),
        "the host's copy goes in before the hook: {script}"
    );
    let hook = script.find("echo PROVISION-STEP").unwrap();
    let back = script
        .find(&format!("cp '{ctr}' '/opt/src/.avocado/usb.state'"))
        .expect("the state is copied back out");
    assert!(
        back > hook,
        "the state is copied back only after the hook ran"
    );
    assert!(
        script.contains("rc=$?; [ \"$rc\" -eq 0 ] || exit \"$rc\""),
        "a failed hook never copies state back: {script}"
    );
}

#[test]
fn a_replay_with_a_state_file_outside_the_project_is_refused() {
    let yaml = project_yaml(
        "provision_profiles:\n  usb:\n    state_file: ../escape.state\n",
        "",
        " {}",
    );
    let bundle = new_bundle(&yaml, "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let said = failed(&replay(
        &p,
        replay_dir().path(),
        &bundle.arg(),
        &["--profile", "usb"],
    ));
    assert!(
        said.contains("provision state file \"../escape.state\" must be a path inside the project"),
        "{said}"
    );
}

#[test]
fn a_replay_passes_the_callers_env_and_verbose_flag_to_the_container() {
    let bundle = new_bundle(&plain_project(), "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let out = p.avocado_in(
        cwd.path(),
        &[
            "provision",
            "--bundle",
            &bundle.arg(),
            "--env",
            "AVOCADO_PROVISION_X=from-caller",
            "--env",
            "AVOCADO_USB_PASSTHROUGH=0",
            "-v",
        ],
        &[],
    );
    succeeded(&out);
    let calls = p.calls();
    let run = calls
        .iter()
        .find(|c| call_text(c).contains("echo PROVISION-STEP"))
        .unwrap();
    let vars = env_of(run);
    let last = |k: &str| {
        vars.iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .next_back()
    };
    assert_eq!(
        last("AVOCADO_PROVISION_X").as_deref(),
        Some("from-caller"),
        "{vars:?}"
    );
    assert_eq!(
        last("AVOCADO_USB_PASSTHROUGH").as_deref(),
        Some("0"),
        "{vars:?}"
    );
    assert_eq!(last("AVOCADO_VERBOSE").as_deref(), Some("1"), "{vars:?}");
}

// ---------------------------------------------------------------------------
// replay: path feeds the replaying machine never had
// ---------------------------------------------------------------------------

fn feed_project(path: &str) -> String {
    format!(
        "default_target: {PACKED_TARGET}
distro:
  release: 2026
  channel: next
  feeds: [local]
repos:
  local:
    path: {path}
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {PACKED_TARGET}
extensions: {{}}
"
    )
}

#[test]
fn a_missing_path_feed_is_stubbed_empty_with_a_warning_and_named_when_the_install_then_fails() {
    let bundle = new_bundle(&feed_project("feeds/local"), "echo PROVISION-STEP\n");
    let p = project(
        "x: 1\n",
        &[Rule {
            needle: "avocado-sdk-toolchain",
            exit: 1,
            stdout: "",
            stderr: "",
        }],
    );
    let cwd = replay_dir();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    let feed = cwd.path().join("feeds/local");
    assert!(
        said.contains(&format!(
            "repos.local: {} not found on this machine - stubbing an empty feed",
            feed.display()
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "path feeds missing on this machine were stubbed empty: repos.local ({})",
            feed.display()
        )),
        "{said}"
    );
    let repomd = fs::read(feed.join("repodata/repomd.xml")).unwrap();
    assert!(
        String::from_utf8_lossy(&repomd).contains("<repomd"),
        "a valid, empty repo index"
    );
    for f in ["primary.xml.gz", "filelists.xml.gz", "other.xml.gz"] {
        assert!(feed.join("repodata").join(f).is_file(), "{f}");
    }
}

#[test]
fn a_path_feed_outside_the_replay_directory_is_refused_and_nothing_is_created() {
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("never-created");
    let bundle = new_bundle(&feed_project(target.to_str().unwrap()), "");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        said.contains(&format!(
            "repos.local: path feed {} is outside the replay directory {}; refusing to create it there",
            target.display(),
            cwd.path().display()
        )),
        "{said}"
    );
    assert!(!target.exists());
}

#[test]
fn a_path_feed_reached_through_a_symlinked_directory_is_refused() {
    let outside = tempfile::tempdir().unwrap();
    let bundle = new_bundle(&feed_project("link/local"), "");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    std::os::unix::fs::symlink(outside.path(), cwd.path().join("link")).unwrap();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        said.contains("is a symlink; the bundle will not write through it"),
        "{said}"
    );
    assert!(
        fs::read_dir(outside.path()).unwrap().next().is_none(),
        "nothing was written through the link"
    );
}

#[test]
fn a_path_feed_directory_that_already_exists_is_left_untouched() {
    let bundle = new_bundle(&feed_project("feeds/local"), "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let feed = cwd.path().join("feeds/local");
    fs::create_dir_all(feed.join("repodata")).unwrap();
    fs::write(feed.join("repodata/repomd.xml"), "a real feed").unwrap();
    let said = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(!said.contains("stubbing an empty feed"), "{said}");
    assert_eq!(
        fs::read_to_string(feed.join("repodata/repomd.xml")).unwrap(),
        "a real feed"
    );
}

#[test]
fn a_stub_left_by_an_earlier_replay_is_reported_again() {
    let bundle = new_bundle(&feed_project("feeds/local"), "echo PROVISION-STEP\n");
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let first = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(first.contains("stubbing an empty feed"), "{first}");
    let second = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        second.contains("stubbing an empty feed"),
        "a retry still warns: {second}"
    );
}

// ===========================================================================
// provision (the shortcut for `runtime provision`)
// ===========================================================================

fn provision_run(calls: &[Call]) -> &Call {
    let found: Vec<&Call> = calls
        .iter()
        .filter(|c| call_text(c).contains("PROVISION_VAR_SRC="))
        .collect();
    assert_eq!(found.len(), 1, "provision script calls: {found:?}");
    found[0]
}

fn effective(call: &Call, name: &str) -> Option<String> {
    env_of(call)
        .into_iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v)
        .next_back()
}

#[test]
fn provision_runs_the_runtimes_hook_with_its_derived_environment() {
    let p = project(&plain_project(), &[]);
    let said = succeeded(&p.avocado(&["--no-stamps", "provision", "default"]));
    assert!(said.contains("Provisioning runtime 'default'"), "{said}");
    assert!(
        said.contains("Successfully provisioned runtime 'default'"),
        "{said}"
    );
    let calls = p.calls();
    let run = provision_run(&calls);
    for (name, want) in [
        ("AVOCADO_TARGET", PACKED_TARGET),
        ("AVOCADO_RUNTIME_NAME", "default"),
        ("AVOCADO_PROVISION_FORCE", "0"),
    ] {
        assert_eq!(effective(run, name).as_deref(), Some(want), "{name}");
    }
    assert!(
        call_text(run).contains(&format!("avocado-provision-{PACKED_TARGET} default")),
        "the script runs the platform hook"
    );
    assert_eq!(effective(run, "AVOCADO_PROVISION_OUT"), None);
}

#[test]
fn provision_hands_force_out_env_and_container_args_to_the_script_container() {
    let p = project(&plain_project(), &[]);
    succeeded(&p.avocado(&[
        "--no-stamps",
        "provision",
        "default",
        "--force",
        "--out",
        "artifacts/x",
        "--env",
        "BOARD_REV=b2",
        "--container-arg",
        "--cap-add=SYS_ADMIN",
        "--dnf-arg",
        "--nogpgcheck",
    ]));
    let calls = p.calls();
    let run = provision_run(&calls);
    assert_eq!(
        effective(run, "AVOCADO_PROVISION_FORCE").as_deref(),
        Some("1")
    );
    assert_eq!(effective(run, "BOARD_REV").as_deref(), Some("b2"));
    assert!(
        effective(run, "AVOCADO_PROVISION_OUT").is_some_and(|v| v.ends_with("artifacts/x")),
        "{:?}",
        env_of(run)
    );
    assert!(
        calls
            .iter()
            .any(|c| c.argv.iter().any(|a| a == "--cap-add=SYS_ADMIN")),
        "the container arg reaches the container the script runs in"
    );
}

#[test]
fn provision_with_a_profile_copies_its_state_file_in_before_and_out_after_the_script() {
    let p = project(&profile_project(), &[]);
    fs::create_dir_all(p.path().join(".avocado")).unwrap();
    fs::write(p.path().join(".avocado/usb.state"), "state-v1").unwrap();
    succeeded(&p.avocado(&["--no-stamps", "provision", "default", "--profile", "usb"]));
    let calls = p.calls();
    let run = provision_run(&calls);
    let ctr = effective(run, "AVOCADO_PROVISION_STATE")
        .expect("the profile's state file is handed to the script");
    let at = |needle: &str| {
        calls
            .iter()
            .position(|c| call_text(c).contains(needle))
            .unwrap_or_else(|| panic!("no call with {needle:?}"))
    };
    let copy_in = at(&format!("cp '/opt/src/.avocado/usb.state' '{ctr}'"));
    let script = at("PROVISION_VAR_SRC=");
    let copy_out = at(&format!("cp '{ctr}' '/opt/src/.avocado/usb.state'"));
    assert!(
        copy_in < script && script < copy_out,
        "{copy_in} {script} {copy_out}"
    );
}

#[test]
fn provision_reads_the_config_named_with_dash_c_and_says_which_one_failed_to_load() {
    let p = project(&plain_project(), &[]);
    let said = failed(&p.avocado(&["--no-stamps", "provision", "default", "-C", "absent.yaml"]));
    assert!(said.contains("absent.yaml"), "{said}");
    assert!(
        p.calls()
            .iter()
            .all(|c| !call_text(c).contains("PROVISION_VAR_SRC=")),
        "no script runs without a config"
    );
}

#[test]
fn provision_of_an_unknown_runtime_names_it() {
    let p = project(&plain_project(), &[]);
    let said = failed(&p.avocado(&["--no-stamps", "provision", "nope"]));
    assert!(
        said.contains(
            "Runtime 'nope' (from CLI argument (--runtime)) is not defined. Available: default"
        ),
        "{said}"
    );
}

#[test]
fn provision_with_a_script_that_fails_reports_the_failure_and_exits_nonzero() {
    let p = project(
        &plain_project(),
        &[Rule {
            needle: "PROVISION_VAR_SRC=",
            exit: 5,
            stdout: "",
            stderr: "flash failed\n",
        }],
    );
    let said = failed(&p.avocado(&["--no-stamps", "provision", "default"]));
    assert!(said.contains("Failed to provision runtime"), "{said}");
    assert!(!said.contains("Successfully provisioned"), "{said}");
}

// ===========================================================================
// bundle helpers that need no container
// ===========================================================================

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn meta_of(
    files: serde_json::Value,
    small: serde_json::Value,
    ext: serde_json::Value,
    inc: serde_json::Value,
) -> pb::BundleMeta {
    serde_json::from_value(serde_json::json!({
        "format": pb::FORMAT, "target": "t", "runtime": "r", "sdk_host_arch": "x86_64",
        "env": {"AVOCADO_REPO_URL": "http://127.0.0.1:8086", "SDK": "/x/sdk/x86_64/y", "PLAIN": "keep"},
        "avocado_yaml": "", "avocado_lock": "", "provision_script": "", "clear": [],
        "files": files, "small_files": small, "ext_sources": ext, "src_includes": inc,
        "created_at": "", "cli_version": ""
    }))
    .unwrap()
}

#[test]
fn blobs_lists_each_distinct_content_once_in_files_archives_sources_includes_order() {
    let file =
        |sha: &str| serde_json::json!({"path": "p", "sha256": sha, "size": 10, "mode": "644"});
    let m = meta_of(
        serde_json::json!([file(SHA_A), file(SHA_A)]),
        serde_json::json!([{"root": "r", "sha256": SHA_B, "size": 20}]),
        serde_json::json!([{"name": "e", "sha256": SHA_A, "size": 10}]),
        serde_json::json!([{"path": "inc", "sha256": "c".repeat(64), "size": 5}]),
    );
    let blobs = m.blobs();
    assert_eq!(
        blobs
            .iter()
            .map(|b| (b.sha256.as_str(), b.size))
            .collect::<Vec<_>>(),
        vec![
            (SHA_A, 10),
            (SHA_B, 20),
            (
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                5
            )
        ]
    );
    assert_eq!(m.total_bytes(), 35, "a shared blob is counted once");
    let exec: Vec<String> = m.blobs_for(true).into_iter().map(|b| b.sha256).collect();
    assert_eq!(
        exec,
        vec![SHA_A.to_string(), "c".repeat(64)],
        "a command needs only sources and includes"
    );
    assert_eq!(m.blobs_for(false).len(), 3);
}

#[test]
fn carried_feed_survives_unchanged_and_localize_rewrites_only_the_sdk_arch_path() {
    let mut env = HashMap::new();
    pb::carry_feed(&mut env, None);
    assert!(env.is_empty());
    pb::carry_feed(&mut env, Some("http://localhost:8086".into()));
    assert_eq!(env["AVOCADO_REPO_URL"], "http://localhost:8086");

    let mut m = meta_of(
        serde_json::json!([]),
        serde_json::json!([]),
        serde_json::json!([]),
        serde_json::json!([]),
    );
    let local = pb::localize_env(&m);
    assert_eq!(local["PLAIN"], "keep");
    let here = if std::env::consts::ARCH == "aarch64" {
        "aarch64"
    } else {
        "x86_64"
    };
    assert_eq!(local["SDK"], format!("/x/sdk/{here}/y"));

    pb::feed_for_local_vm(&mut m);
    assert_eq!(
        m.env["AVOCADO_REPO_URL"], "http://10.0.2.2:8086",
        "a loopback feed becomes the host's address for the VM"
    );
    m.env
        .insert("AVOCADO_REPO_URL".into(), "http://10.10.0.10:8086".into());
    pb::feed_for_local_vm(&mut m);
    assert_eq!(m.env["AVOCADO_REPO_URL"], "http://10.10.0.10:8086");
}

#[test]
fn stage_dir_and_hook_call_name_the_runtime_and_target() {
    assert_eq!(pb::stage_dir("rt", "tg"), ".avocado/bundle-stage/rt-tg");
    let hook = pb::hook_call("rt", "tg");
    assert!(hook.contains("'avocado-provision' for 'rt'."), "{hook}");
    assert!(hook.ends_with("avocado-provision-tg rt\n"), "{hook}");
}

#[test]
fn pack_tail_stages_files_and_archives_under_the_runtimes_stage_dir() {
    let tail = pb::pack_tail("rt", "tg");
    assert!(
        tail.contains("OUT=/opt/src/.avocado/bundle-stage/rt-tg"),
        "{tail}"
    );
    assert!(
        tail.contains("paths=\"output/runtimes/rt/stone runtimes/rt/var-staging\""),
        "{tail}"
    );
    assert!(
        tail.contains(&format!("-size +{}c", pb::LARGE_FILE - 1)),
        "files of 1 MiB and over become their own blobs: {tail}"
    );
    assert!(tail.contains("stone-tg.json"), "{tail}");
    let sh = std::process::Command::new("sh")
        .args(["-n", "-c", &tail])
        .output()
        .unwrap();
    assert!(sh.status.success(), "{}", text(&sh));
}

#[test]
fn sha256_file_hashes_the_whole_file_in_lowercase_hex() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("big");
    let body = vec![b'x'; (1 << 20) + 17];
    fs::write(&f, &body).unwrap();
    assert_eq!(pb::sha256_file(&f).unwrap(), sha_of(&body));
    let err = pb::sha256_file(&dir.path().join("absent"))
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("open ") && err.ends_with("absent"), "{err}");
}

#[test]
fn files_tsv_lines_parse_into_entries_and_a_short_or_non_numeric_line_is_refused() {
    let tsv =
        format!("{SHA_A}\t12\t755\t1000\t100\tusr/bin/with space\n\n{SHA_B}\t1\t644\t0\t0\tx\n");
    let got = pb::parse_files_tsv(&tsv).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(
        (
            got[0].path.as_str(),
            got[0].sha256.as_str(),
            got[0].size,
            got[0].mode.as_str(),
            got[0].uid,
            got[0].gid
        ),
        ("usr/bin/with space", SHA_A, 12, "755", 1000, 100)
    );
    let short = pb::parse_files_tsv("a\tb\tc\n").unwrap_err().to_string();
    assert!(short.contains("malformed files.tsv line"), "{short}");
    assert!(pb::parse_files_tsv(&format!("{SHA_A}\tNaN\t644\t0\t0\tx\n")).is_err());
}

#[test]
fn bundles_packed_before_owners_were_kept_default_to_root() {
    let m: pb::BundleMeta = serde_json::from_str(&format!(
        r#"{{"format":2,"target":"t","runtime":"r","sdk_host_arch":"x86_64","env":{{}},
        "avocado_yaml":"","avocado_lock":"","provision_script":"","clear":[],
        "files":[{{"path":"p","sha256":"{SHA_A}","size":1,"mode":"644"}}],
        "small_files":[],"created_at":"","cli_version":""}}"#
    ))
    .unwrap();
    assert_eq!((m.files[0].uid, m.files[0].gid), (0, 0));
    assert!(m.ext_sources.is_empty() && m.src_includes.is_empty() && m.stone_manifest.is_none());
    assert!(
        !serde_json::to_string(&m).unwrap().contains("ext_sources"),
        "an empty source list is not written back"
    );
}

#[test]
fn a_runtime_that_signs_cannot_be_bundled_but_another_one_can() {
    let signed: Config =
        serde_yaml::from_str("runtimes:\n  dev:\n    signing:\n      key: my-key\n").unwrap();
    let e = pb::check_unsigned(&signed, "dev").unwrap_err().to_string();
    assert!(e.contains("runtime 'dev' signs with key 'my-key'"), "{e}");
    pb::check_unsigned(&signed, "other").expect("another runtime does not sign");
}

#[test]
fn bundle_rubicon_carries_only_the_run_profiles_a_provision_profile_references() {
    let config: Config = serde_yaml::from_str(
        r#"
rubicon:
  run:
    off: [ { out: { power: "off" } } ]
    enter: [ { run: off }, { out: { ssr1: "on" } } ]
    check: [ { wait_ms: 5 } ]
    unused: [ { wait_ms: 1 } ]
provision:
  tegraflash:
    rubicon: { before: enter, after: check }
  noop: {}
"#,
    )
    .unwrap();
    let r = pb::bundle_rubicon(&config, Some("tegraflash".into()))
        .unwrap()
        .unwrap();
    assert_eq!(r.default_profile.as_deref(), Some("tegraflash"));
    assert_eq!(r.profiles.keys().collect::<Vec<_>>(), ["tegraflash"]);
    assert_eq!(r.run.keys().collect::<Vec<_>>(), ["check", "enter"]);
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(
        json["run"]["enter"],
        serde_json::json!([{"out": {"power": "off"}}, {"out": {"ssr1": "on"}}]),
        "`run:` steps are expanded: the hub runs plain steps"
    );
}

#[test]
fn bundle_rubicon_without_hooks_still_carries_console_and_wiring_and_is_none_when_empty() {
    let none: Config = serde_yaml::from_str("provision:\n  usb: {}\n").unwrap();
    assert!(pb::bundle_rubicon(&none, None).unwrap().is_none());
    let console: Config = serde_yaml::from_str(
        "rubicon:\n  console: { baud: 921600 }\n  wiring: { ssr1: REC }\nprovision:\n  usb: {}\n",
    )
    .unwrap();
    let r = pb::bundle_rubicon(&console, None).unwrap().unwrap();
    assert!(r.profiles.is_empty() && r.run.is_empty());
    assert_eq!(r.console.and_then(|c| c.baud), Some(921600));
    assert_eq!(r.wiring["ssr1"], "REC");
}

fn load_composed(dir: &Path, yaml: &str) -> avocado_cli::utils::config::ComposedConfig {
    let cfg = dir.join("avocado.yaml");
    fs::write(&cfg, yaml).unwrap();
    Config::load_composed(&cfg, Some("t")).unwrap()
}

#[test]
fn only_the_targets_extensions_and_what_they_depend_on_are_required() {
    let tmp = tempfile::tempdir().unwrap();
    for e in ["bsp", "dep", "other"] {
        fs::create_dir_all(tmp.path().join(e)).unwrap();
        fs::write(tmp.path().join(e).join("avocado.yaml"), "{}\n").unwrap();
    }
    let project = tmp.path().join("proj");
    fs::create_dir_all(&project).unwrap();
    let composed = load_composed(
        &project,
        "default_target: t\nruntimes:\n  r:\n    extensions: [bsp]\nextensions:\n  bsp:\n    source: { type: path, path: ../bsp }\n    depends_on: [dep]\n  dep:\n    source: { type: path, path: ../dep }\n  other:\n    source: { type: path, path: ../other }\n",
    );
    let mut names: Vec<String> = pb::required_extensions(&composed, "t")
        .unwrap()
        .into_iter()
        .collect();
    names.sort();
    assert_eq!(names, ["bsp", "dep"]);
}

fn pack_sources(cfg: &Path, blobs: &Path) -> (Vec<String>, String) {
    let composed = Config::load_composed(cfg, Some("t")).unwrap();
    let (found, yaml) = pb::pack_ext_sources(
        cfg,
        "t",
        &pb::required_extensions(&composed, "t").unwrap(),
        blobs,
    )
    .unwrap();
    (found.into_iter().map(|a| a.name).collect(), yaml)
}

#[test]
fn path_sources_resolve_against_src_dir_and_the_bundled_config_drops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let ext = tmp.path().join("bsp");
    fs::create_dir_all(&ext).unwrap();
    fs::write(ext.join("avocado.yaml"), "rubicon:\n  run: {}\n").unwrap();
    let project = tmp.path().join("runtimes/b1");
    fs::create_dir_all(&project).unwrap();
    let cfg = project.join("avocado.yaml");
    fs::write(
        &cfg,
        "src_dir: ../..\ndefault_target: t\nextensions:\n  bsp:\n    source:\n      type: path\n      path: bsp\n",
    )
    .unwrap();
    let (names, yaml) = pack_sources(&cfg, &tmp.path().join("blobs"));
    assert_eq!(names, ["bsp"]);
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    assert!(doc.get("src_dir").is_none(), "{yaml}");
    assert_eq!(
        doc["extensions"]["bsp"]["source"]["path"].as_str(),
        Some(".avocado-bundle/ext/bsp")
    );
}

#[test]
fn the_bundle_pins_the_board_and_the_runtime_the_pack_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    let ext = tmp.path().join("extensions/bsp-b1");
    fs::create_dir_all(&ext).unwrap();
    fs::write(ext.join("avocado.yaml"), "{}\n").unwrap();
    let project = tmp.path().join("proj");
    fs::create_dir_all(&project).unwrap();
    let cfg = project.join("avocado.yaml");
    fs::write(
        &cfg,
        "default_target: t\ndefault_target_board: b1\nruntimes:\n  r1:\n    target_board: b9\n    extensions: [bsp-b1]\n  r2: {}\nextensions:\n  bsp-{{ avocado.target.board }}:\n    source:\n      type: path\n      path: ../extensions/bsp-{{ avocado.target.board }}\n",
    )
    .unwrap();
    let composed = Config::load_composed(&cfg, Some("t")).unwrap();
    let (found, yaml) = pb::pack_ext_sources(
        &cfg,
        "t",
        &std::iter::once("bsp-b1".to_string()).collect(),
        &tmp.path().join("blobs"),
    )
    .unwrap();
    drop(composed);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "bsp-b1");
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(doc["default_target_board"].as_str(), Some("b1"));
    assert_eq!(
        doc["runtimes"]["r1"]["target_board"].as_str(),
        Some("b1"),
        "a runtime's own board outranks the default, so it is pinned too"
    );
    assert!(doc["runtimes"]["r2"].get("target_board").is_none());
    assert_eq!(
        doc["extensions"]["bsp-{{ avocado.target.board }}"]["source"]["path"].as_str(),
        Some(".avocado-bundle/ext/bsp-b1")
    );
}

#[test]
fn a_path_sourced_image_section_travels_inline_in_the_bundled_config() {
    let tmp = tempfile::tempdir().unwrap();
    let frag = tmp.path().join("os/rootfs");
    fs::create_dir_all(&frag).unwrap();
    fs::write(
        frag.join("avocado.yaml"),
        "rootfs:\n  filesystem: erofs-lz4\n  packages:\n    pkg-rootfs: '*'\n",
    )
    .unwrap();
    let project = tmp.path().join("proj");
    fs::create_dir_all(&project).unwrap();
    let cfg = project.join("avocado.yaml");
    fs::write(
        &cfg,
        "default_target: t\nrootfs:\n  source:\n    type: path\n    path: ../os/rootfs\n",
    )
    .unwrap();
    let (_, yaml) = pack_sources(&cfg, &tmp.path().join("blobs"));
    let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(
        doc["rootfs"]["filesystem"].as_str(),
        Some("erofs-lz4"),
        "{yaml}"
    );
    assert!(
        doc["rootfs"].get("source").is_none(),
        "the hub has no fragment directory: {yaml}"
    );
}

#[test]
fn an_extension_named_so_that_it_cannot_name_a_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let ext = tmp.path().join("bsp");
    fs::create_dir_all(&ext).unwrap();
    fs::write(ext.join("avocado.yaml"), "{}\n").unwrap();
    let project = tmp.path().join("proj");
    fs::create_dir_all(&project).unwrap();
    let cfg = project.join("avocado.yaml");
    fs::write(
        &cfg,
        "default_target: t\nextensions:\n  a/b:\n    source:\n      type: path\n      path: ../bsp\n",
    )
    .unwrap();
    let err = pb::pack_ext_sources(
        &cfg,
        "t",
        &std::iter::once("a/b".to_string()).collect(),
        &tmp.path().join("blobs"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("extension name \"a/b\" cannot name a bundle directory"),
        "{err}"
    );
}

#[test]
fn assemble_without_a_lock_file_says_to_install_first() {
    let tmp = tempfile::tempdir().unwrap();
    let composed = load_composed(tmp.path(), "default_target: t\n");
    let err = pb::assemble(
        &tmp.path().join("out"),
        pb::PackInputs {
            src_dir: tmp.path(),
            config_path: &tmp.path().join("avocado.yaml"),
            target: "t",
            runtime: "r",
            env: &HashMap::new(),
            provision_script: String::new(),
            composed: &composed,
            carried: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.ends_with("avocado.lock not found: run `avocado install` before packing"),
        "{err}"
    );
}

// ===========================================================================
// provision as a library call with a pre-composed config
// ===========================================================================

fn provision_config(
    env: Option<HashMap<String, String>>,
) -> avocado_cli::commands::provision::ProvisionConfig {
    avocado_cli::commands::provision::ProvisionConfig {
        runtime: "default".into(),
        config_path: "avocado.yaml".into(),
        verbose: false,
        force: true,
        dry_run: false,
        target: None,
        target_board: None,
        provision_profile: None,
        env_vars: env,
        out: None,
        container_args: None,
        dnf_args: None,
        no_stamps: true,
        runs_on: None,
        nfs_port: None,
        sdk_arch: None,
    }
}

#[test]
fn a_provision_with_a_precomposed_config_runs_the_script_with_the_callers_env() {
    use avocado_cli::commands::provision::ProvisionCommand;
    let engine = FakeEngine::new();
    write_rules(&engine, &[]);
    let scope = Scope::new(engine);
    let composed = load_composed(scope.path(), &plain_project());
    let vars = HashMap::from([("BOARD_REV".to_string(), "b7".to_string())]);
    let cmd = ProvisionCommand::new(provision_config(Some(vars.clone())))
        .with_composed_config(std::sync::Arc::new(composed));
    assert_eq!(cmd.env_vars(), Some(&vars));
    rt().block_on(cmd.execute())
        .expect("provision from the composed config");
    let calls = scope.calls();
    let run = calls
        .iter()
        .find(|c| call_text(c).contains("PROVISION_VAR_SRC="))
        .expect("the provision script ran");
    assert!(
        env_of(run).contains(&("BOARD_REV".to_string(), "b7".to_string())),
        "the caller's --env value reaches the script"
    );
}

#[test]
fn a_provision_without_env_exposes_none() {
    let cmd = avocado_cli::commands::provision::ProvisionCommand::new(provision_config(None));
    assert_eq!(cmd.env_vars(), None);
}

// ---------------------------------------------------------------------------
// carried SDK packages: the manifest
// ---------------------------------------------------------------------------

/// A carried bundle's `sdk_packages` for this machine: two package blobs and
/// the archive of the others.
fn carried_packages() -> serde_json::Value {
    serde_json::json!({
        "id": "1".repeat(64),
        "arch": std::env::consts::ARCH,
        "release": "2026/edge/snapshots/913",
        "files": [
            {"name": "gcc-14.rpm", "sha256": SHA_A, "size": 10},
            {"name": "glibc-2.rpm", "sha256": SHA_B, "size": 20},
        ],
        "archive": {"sha256": "c".repeat(64), "size": 5},
    })
}

/// Replays a bundle of `format` with this `sdk_packages`, whose blobs exist
/// nowhere, so the replay always fails. Returns its output and whether it had
/// started on its working directory.
fn refused_carried(format: u32, packages: serde_json::Value, more: &[&str]) -> (String, bool) {
    let mut bundle = new_bundle(&plain_project(), "");
    bundle.meta["format"] = serde_json::json!(format);
    if !packages.is_null() {
        bundle.meta["sdk_packages"] = packages;
    }
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), more));
    (said, cwd.path().join(".avocado-bundle").exists())
}

#[test]
fn carried_manifest_that_is_valid_passes_the_checks_and_its_blobs_are_fetched() {
    for more in [&[][..], &["--", "true"][..]] {
        let (said, started) = refused_carried(3, carried_packages(), more);
        assert!(
            said.contains("copy ") && said.contains(SHA_A),
            "the replay stops at the first package blob, which is missing: {said}"
        );
        assert!(started, "{said}");
    }
}

#[test]
fn carried_manifest_for_another_architecture_is_refused_before_anything_is_written() {
    let host = std::env::consts::ARCH;
    let (carried, option) = if host == "x86_64" {
        ("aarch64", "x86-64")
    } else {
        ("x86_64", host)
    };
    let mut packages = carried_packages();
    packages["arch"] = serde_json::json!(carried);
    let (said, started) = refused_carried(3, packages, &[]);
    assert!(
        said.contains(&format!(
            "the bundle carries SDK packages for {carried}, but this machine is {host}; \
             pack it with --sdk-arch {option}, or on a machine of that architecture"
        )),
        "{said}"
    );
    assert!(!started, ".avocado-bundle was created");
}

#[test]
fn carried_manifest_with_a_file_name_that_is_not_a_plain_rpm_name_is_refused() {
    for name in [
        "../evil.rpm",
        "a/b.rpm",
        "/abs.rpm",
        "a\\b.rpm",
        "evil.txt",
        "",
    ] {
        let mut packages = carried_packages();
        packages["files"][1]["name"] = serde_json::json!(name);
        let (said, started) = refused_carried(3, packages, &[]);
        assert!(
            said.contains(&format!("bundle SDK package name {name:?} is not valid")),
            "{name:?}: {said}"
        );
        assert!(!started, "{name:?}: .avocado-bundle was created");
    }
}

#[test]
fn carried_manifest_that_lists_a_file_name_twice_is_refused() {
    let mut packages = carried_packages();
    packages["files"][1]["name"] = serde_json::json!("gcc-14.rpm");
    let (said, started) = refused_carried(3, packages, &[]);
    assert!(
        said.contains("bundle SDK package \"gcc-14.rpm\" is listed twice"),
        "{said}"
    );
    assert!(!started, ".avocado-bundle was created");
}

#[test]
fn carried_manifest_with_an_id_or_a_digest_that_is_not_a_sha256_is_refused() {
    for (at, want) in [
        ("/id", "bundle SDK package set id \"../x\" is not a sha256"),
        (
            "/files/1/sha256",
            "bundle SDK package \"glibc-2.rpm\" has a digest that is not a sha256",
        ),
        (
            "/archive/sha256",
            "bundle SDK package archive has a digest that is not a sha256",
        ),
    ] {
        let mut packages = carried_packages();
        *packages.pointer_mut(at).unwrap() = serde_json::json!("../x");
        let (said, started) = refused_carried(3, packages, &[]);
        assert!(said.contains(want), "{at}: wanted {want:?} in {said}");
        assert!(!started, "{at}: .avocado-bundle was created");
    }
}

#[test]
fn carried_manifest_whose_format_does_not_match_its_packages_is_refused() {
    let (said, started) = refused_carried(3, serde_json::Value::Null, &[]);
    assert!(
        said.contains("bundle format 3 needs SDK packages, but the manifest has none"),
        "{said}"
    );
    assert!(!started, ".avocado-bundle was created");

    let (said, started) = refused_carried(2, carried_packages(), &[]);
    assert!(
        said.contains("bundle format 2 cannot carry SDK packages, but the manifest has some"),
        "{said}"
    );
    assert!(!started, ".avocado-bundle was created");
}

#[test]
fn carried_manifest_blobs_are_listed_for_a_provision_and_for_a_command() {
    let mut meta = serde_json::to_value(meta_of(
        serde_json::json!([{"path": "p", "sha256": "d".repeat(64), "size": 7, "mode": "644"}]),
        serde_json::json!([]),
        serde_json::json!([]),
        serde_json::json!([]),
    ))
    .unwrap();
    meta["format"] = serde_json::json!(3);
    meta["sdk_packages"] = carried_packages();
    let meta: pb::BundleMeta = serde_json::from_value(meta).unwrap();
    let listed = |blobs: Vec<pb::BlobRef>| -> Vec<(String, u64)> {
        blobs.into_iter().map(|b| (b.sha256, b.size)).collect()
    };
    let packages = [
        (SHA_A.to_string(), 10),
        (SHA_B.to_string(), 20),
        ("c".repeat(64), 5),
    ];
    let mut all = vec![("d".repeat(64), 7)];
    all.extend(packages.clone());
    assert_eq!(listed(meta.blobs()), all);
    assert_eq!(listed(meta.blobs_for(false)), all);
    assert_eq!(listed(meta.blobs_for(true)), packages);
}

#[test]
fn carried_manifest_leaves_an_ordinary_pack_with_its_format_and_keys() {
    let pk = staged_project(&pack_yaml());
    let dir = pk.p.path().join("b.bundle");
    succeeded(&pack(&pk, &dir));
    let meta = bundle_json(&dir);
    assert_eq!(meta["format"], 2);
    let mut keys: Vec<&str> = meta
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "avocado_lock",
            "avocado_yaml",
            "clear",
            "cli_version",
            "created_at",
            "env",
            "ext_sources",
            "files",
            "format",
            "provision_script",
            "runtime",
            "sdk_host_arch",
            "small_files",
            "src_includes",
            "stone_manifest",
            "target",
        ]
    );
}

// ---------------------------------------------------------------------------
// carried SDK packages: the replay
// ---------------------------------------------------------------------------

const LISTED: [(&str, &[u8]); 2] = [
    ("gcc-14.rpm", b"gcc package"),
    ("glibc-2.rpm", b"glibc package"),
];
const ARCHIVED: [(&str, &[u8]); 3] = [
    ("bash-5.rpm", b"bash package"),
    ("repodata/primary.xml.gz", b"primary"),
    ("repodata/repomd.xml", b"index"),
];
const CARRIED_RELEASE: &str = "2026/edge/snapshots/913";
const KERNEL_QUERY: &str = "repoquery --whatprovides";

fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, *data).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

/// A carried bundle with the set `id`: [`LISTED`] as blobs of their own and
/// `archived` in the archive.
fn carried_bundle(id: &str, archived: &[(&str, &[u8])]) -> Bundle {
    let mut bundle = new_bundle(&plain_project(), "echo PROVISION-STEP\n");
    let archive = tar_gz(archived);
    let files: Vec<_> = LISTED
        .iter()
        .map(|(name, data)| {
            let sha = add_blob(&mut bundle, data);
            serde_json::json!({"name": name, "sha256": sha, "size": data.len()})
        })
        .collect();
    let archive_sha = add_blob(&mut bundle, &archive);
    bundle.meta["format"] = serde_json::json!(3);
    bundle.meta["env"] = serde_json::json!({});
    bundle.meta["sdk_packages"] = serde_json::json!({
        "id": id,
        "arch": std::env::consts::ARCH,
        "release": CARRIED_RELEASE,
        "files": files,
        "archive": {"sha256": archive_sha, "size": archive.len()},
    });
    bundle.write_meta();
    bundle
}

/// [`replay`] without `--offline`, on a machine whose feed is `feed`.
fn replay_online(p: &Project, cwd: &Path, bundle: &Bundle, feed: &str, more: &[&str]) -> Output {
    let source = bundle.arg();
    let mut args = vec!["provision", "--bundle", &source];
    args.extend_from_slice(more);
    p.engine
        .command(env!("CARGO_BIN_EXE_avocado"), &args)
        .env("AVOCADO_REPO_URL", feed)
        .env_remove("AVOCADO_OFFLINE")
        .env_remove("AVOCADO_RELEASEVER")
        .env_remove("AVOCADO_RUNTIME")
        .env_remove("AVOCADO_USB_VIEW")
        .env_remove("AVOCADO_TARGET")
        .current_dir(cwd)
        .output()
        .expect("run avocado")
}

/// The container calls whose script runs dnf.
fn dnf_calls(p: &Project) -> Vec<Call> {
    p.calls()
        .into_iter()
        .filter(|c| call_text(c).contains("$DNF_SDK_HOST "))
        .collect()
}

/// Every dnf call has exactly the arguments that leave it the set `id` alone,
/// they cover the three installs of an SDK, and nothing asks for a kernel.
fn assert_installs_from_the_bundle_alone(p: &Project, id: &str) {
    let calls = dnf_calls(p);
    for package in [
        "avocado-sdk-x86_64-unknown-linux-gnu",
        "avocado-sdk-bootstrap",
        "avocado-sdk-toolchain",
    ] {
        assert!(
            calls.iter().any(|c| call_text(c).contains(package)),
            "no dnf call for {package}"
        );
    }
    let only_the_bundle = format!(
        "--repofrompath=avocado-bundle,file:///opt/src/.avocado-bundle/packages/{id} \
         --setopt=avocado-bundle.gpgcheck=0 --disablerepo=* --enablerepo=avocado-bundle"
    );
    for call in &calls {
        assert_eq!(
            effective(call, "AVOCADO_DNF_ARGS").as_ref(),
            Some(&only_the_bundle),
            "{}",
            call_text(call)
        );
        assert_eq!(
            effective(call, "AVOCADO_SDK_REPO_RELEASE").as_deref(),
            Some(CARRIED_RELEASE)
        );
    }
    assert!(
        !p.calls()
            .iter()
            .any(|c| call_text(c).contains(KERNEL_QUERY)),
        "a carried replay asked for a kernel"
    );
}

/// Every file under `dir`, relative to it, sorted.
fn files_under(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = walkdir::WalkDir::new(dir)
        .into_iter()
        .map(|e| e.unwrap())
        .filter(|e| !e.file_type().is_dir())
        .map(|e| {
            let rel = e.path().strip_prefix(dir).unwrap();
            rel.to_string_lossy().into_owned()
        })
        .collect();
    found.sort();
    found
}

#[test]
fn carried_replay_installs_from_the_bundle_alone_and_sends_no_request() {
    let feed = Server::start(|_, _| reply(404, ""));
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = succeeded(&replay_online(&p, cwd.path(), &bundle, &feed.base, &[]));
    assert!(
        said.contains("Installing the SDK from the bundle: 3 packages"),
        "{said}"
    );
    assert_installs_from_the_bundle_alone(&p, &id);
    assert_eq!(feed.hits(), Vec::<String>::new());
    assert!(
        p.calls()
            .iter()
            .any(|c| call_text(c).contains("echo PROVISION-STEP")),
        "the provision script did not run"
    );
    assert!(
        said.contains("skipping the feed preflight: --offline is set"),
        "{said}"
    );
}

#[test]
fn carried_replay_without_a_release_looks_up_no_snapshot() {
    let feed = Server::start(|_, _| reply(404, ""));
    let mut bundle = carried_bundle(&"1".repeat(64), &ARCHIVED);
    bundle.meta["sdk_packages"]
        .as_object_mut()
        .unwrap()
        .remove("release");
    bundle.write_meta();
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    succeeded(&replay_online(&p, cwd.path(), &bundle, &feed.base, &[]));
    assert_eq!(feed.hits(), Vec::<String>::new());
}

#[test]
fn carried_replay_directory_holds_the_archive_and_links_to_the_cached_blobs() {
    use std::os::unix::fs::MetadataExt;
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));

    let work = cwd.path().join(".avocado-bundle");
    let packages = work.join("packages").join(&id);
    assert_eq!(
        files_under(&packages),
        [
            "bash-5.rpm",
            "gcc-14.rpm",
            "glibc-2.rpm",
            "repodata/primary.xml.gz",
            "repodata/repomd.xml",
        ]
    );
    for (path, data) in ARCHIVED.iter().chain(&LISTED) {
        assert_eq!(&fs::read(packages.join(path)).unwrap(), data, "{path}");
    }
    for (name, data) in LISTED {
        assert_eq!(
            fs::metadata(packages.join(name)).unwrap().ino(),
            fs::metadata(work.join("blobs").join(sha_of(data)))
                .unwrap()
                .ino(),
            "{name} is not a link to its blob"
        );
    }
}

#[test]
fn carried_replay_of_a_command_fetches_the_packages_and_installs_the_same_way() {
    let feed = Server::start(|_, _| reply(404, ""));
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let out = replay_online(&p, cwd.path(), &bundle, &feed.base, &["--", "true"]);
    let said = succeeded(&out);
    assert!(said.contains("Blobs: 3 needed, 3 fetched"), "{said}");
    assert_installs_from_the_bundle_alone(&p, &id);
    assert_eq!(feed.hits(), Vec::<String>::new());
    assert!(
        p.calls()
            .iter()
            .any(|c| call_text(c).contains("exec 'true'\n")),
        "the command did not run"
    );
}

#[test]
fn carried_replay_refuses_a_listed_package_that_the_archive_already_has() {
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &[("gcc-14.rpm", b"from the archive")]);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = failed(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(
        said.contains("bundle SDK package \"gcc-14.rpm\" is also in the package archive"),
        "{said}"
    );
    let kept = cwd
        .path()
        .join(".avocado-bundle/packages")
        .join(&id)
        .join("gcc-14.rpm");
    assert_eq!(fs::read(kept).unwrap(), b"from the archive");
    assert_eq!(dnf_calls(&p), [], "something was installed");
}

#[test]
fn carried_replay_leaves_only_the_directory_of_the_last_set() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let (first, second) = ("1".repeat(64), "2".repeat(64));
    for id in [&first, &second] {
        let bundle = carried_bundle(id, &ARCHIVED);
        succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    }
    let left: Vec<String> = fs::read_dir(cwd.path().join(".avocado-bundle/packages"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, [second]);
}

#[test]
fn carried_replay_starts_no_download_for_an_extension_that_only_the_lock_names() {
    let mut lock: serde_json::Value = serde_json::from_str(&lock_text()).unwrap();
    lock["targets"][PACKED_TARGET]["extensions"]["dep-ext"]["source"] = serde_json::json!({
        "type": "package", "package": "dep-ext", "version": "1.0.0-r0", "implied": true
    });
    // The fetch only starts when a runtime uses an extension.
    let yaml = project_yaml(
        "",
        "    extensions:\n      - app\n",
        "\n  app:\n    source:\n      type: path\n      path: .avocado-bundle/ext/app",
    );
    let source = tar_gz(&[(
        "avocado.yaml",
        b"extensions:\n  app:\n    version: 1.0.0\n    types: [sysext]\n",
    )]);
    let mut carried = carried_bundle(&"1".repeat(64), &ARCHIVED);
    let mut ordinary = new_bundle(&yaml, "");
    for bundle in [&mut carried, &mut ordinary] {
        let sha = add_blob(bundle, &source);
        bundle.meta["ext_sources"] =
            serde_json::json!([{"name": "app", "sha256": sha, "size": source.len()}]);
        bundle.meta["avocado_yaml"] = serde_json::json!(yaml);
        bundle.meta["avocado_lock"] = serde_json::json!(lock.to_string());
        bundle.write_meta();
    }
    let names_it = |p: &Project| p.calls().iter().any(|c| call_text(c).contains("dep-ext"));

    // The ordinary replay fetches it, so the lock really offers a download.
    let p = project("x: 1\n", &[]);
    let said = text(&replay(&p, replay_dir().path(), &ordinary.arg(), &[]));
    assert!(said.contains("Fetching 1 package extension(s)"), "{said}");
    assert!(names_it(&p), "{said}");

    let p = project("x: 1\n", &[]);
    let said = succeeded(&replay(&p, replay_dir().path(), &carried.arg(), &[]));
    assert!(!said.contains("package extension(s)"), "{said}");
    assert!(!names_it(&p), "{said}");
}

#[test]
fn carried_replay_leaves_an_ordinary_replay_with_its_feed_and_kernel_query() {
    let feed = Server::start(|_, _| reply(404, ""));
    let mut bundle = new_bundle(&plain_project(), "");
    bundle.meta["env"]["AVOCADO_REPO_URL"] = serde_json::json!(feed.base);
    bundle.write_meta();

    // Online, the install asks the bundle's feed: it was not told offline.
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let out = replay_online(&p, cwd.path(), &bundle, "http://127.0.0.1:9", &[]);
    assert!(!feed.hits().is_empty(), "no request: {}", text(&out));

    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let said = succeeded(&replay(&p, cwd.path(), &bundle.arg(), &[]));
    assert!(!said.contains("SDK from the bundle"), "{said}");
    // A container reaches this machine's loopback under another name.
    let in_container = feed.base.replace("127.0.0.1", "host.docker.internal");
    for call in &dnf_calls(&p) {
        assert_eq!(effective(call, "AVOCADO_DNF_ARGS"), None);
        assert_eq!(
            effective(call, "AVOCADO_SDK_REPO_URL").as_ref(),
            Some(&in_container)
        );
        assert_eq!(
            effective(call, "AVOCADO_SDK_REPO_RELEASE").as_deref(),
            Some("0.1.0/apollo-edge")
        );
    }
    assert!(
        p.calls()
            .iter()
            .any(|c| call_text(c).contains(KERNEL_QUERY)),
        "the kernel query did not run"
    );
    assert!(!cwd.path().join(".avocado-bundle/packages").exists());
}

const SDK_REMOVAL: &str = "rm -rf $AVOCADO_SDK_PREFIX ";
const SET_ID_FILE: &str = ".avocado-bundle/sdk-packages.id";
const REMOVAL_NOTE: &str =
    "The SDK in this directory may hold packages that are not from this bundle; removing it first";
const BROKEN_INSTALL: Rule = Rule {
    needle: "avocado-sdk-toolchain",
    exit: 1,
    stdout: "",
    stderr: "dnf broke\n",
};
const BROKEN_REMOVAL: Rule = Rule {
    needle: SDK_REMOVAL,
    exit: 1,
    stdout: "",
    stderr: "device busy\n",
};

/// Replay `bundle` in `cwd` and say what that did to the SDK, in the order of
/// the container calls. Repeated steps count once, so `["clean", "install"]`
/// means that no install came before the removal.
fn sdk_steps(p: &Project, cwd: &Path, bundle: &Bundle) -> (Output, Vec<&'static str>) {
    let before = p.calls().len();
    let out = replay(p, cwd, &bundle.arg(), &[]);
    let mut steps: Vec<_> = p.calls()[before..]
        .iter()
        .filter_map(|c| {
            let said = call_text(c);
            if said.contains(SDK_REMOVAL) {
                Some("clean")
            } else if said.contains("$DNF_SDK_HOST ") {
                Some("install")
            } else {
                None
            }
        })
        .collect();
    steps.dedup();
    (out, steps)
}

fn set_id_in(cwd: &Path) -> Option<String> {
    fs::read_to_string(cwd.join(SET_ID_FILE)).ok()
}

#[test]
fn carried_set_in_an_empty_directory_removes_nothing_and_records_its_id() {
    let id = "1".repeat(64);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let (out, steps) = sdk_steps(&p, cwd.path(), &carried_bundle(&id, &ARCHIVED));
    let said = succeeded(&out);
    assert_eq!(steps, ["install"], "{said}");
    assert!(!said.contains("removing it first"), "{said}");
    assert_eq!(set_id_in(cwd.path()), Some(id));
}

#[test]
fn carried_set_that_differs_removes_the_sdk_before_it_installs() {
    let (first, second) = ("1".repeat(64), "2".repeat(64));
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    succeeded(&sdk_steps(&p, cwd.path(), &carried_bundle(&first, &ARCHIVED)).0);
    let (out, steps) = sdk_steps(&p, cwd.path(), &carried_bundle(&second, &ARCHIVED));
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
    assert!(said.contains(REMOVAL_NOTE), "{said}");
    assert_eq!(set_id_in(cwd.path()), Some(second));

    // The removal ran for the bundle's target, with the install's environment.
    let calls = p.calls();
    let removal = calls
        .iter()
        .find(|c| call_text(c).contains(SDK_REMOVAL))
        .unwrap();
    assert_eq!(
        effective(removal, "AVOCADO_TARGET").as_deref(),
        Some(PACKED_TARGET)
    );
    assert_eq!(
        effective(removal, "AVOCADO_SDK_REPO_RELEASE").as_deref(),
        Some(CARRIED_RELEASE)
    );
}

#[test]
fn carried_set_replayed_again_removes_nothing() {
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    succeeded(&sdk_steps(&p, cwd.path(), &bundle).0);
    let (out, steps) = sdk_steps(&p, cwd.path(), &bundle);
    let said = succeeded(&out);
    assert_eq!(steps, ["install"], "{said}");
    assert_eq!(set_id_in(cwd.path()), Some(id));
}

#[test]
fn carried_set_after_an_ordinary_bundle_removes_the_sdk() {
    let id = "1".repeat(64);
    let carried = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    // The set was here before, so only the replay in between can cause this.
    succeeded(&sdk_steps(&p, cwd.path(), &carried).0);
    succeeded(&sdk_steps(&p, cwd.path(), &new_bundle(&plain_project(), "")).0);
    let (out, steps) = sdk_steps(&p, cwd.path(), &carried);
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
    assert_eq!(set_id_in(cwd.path()), Some(id));
}

#[test]
fn carried_set_after_a_failed_install_removes_the_sdk() {
    let id = "1".repeat(64);
    let bundle = carried_bundle(&id, &ARCHIVED);
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    succeeded(&sdk_steps(&p, cwd.path(), &bundle).0);

    write_rules(&p.engine, &[BROKEN_INSTALL]);
    let said = failed(&sdk_steps(&p, cwd.path(), &bundle).0);
    assert!(said.contains("avocado sdk install failed"), "{said}");
    assert_eq!(set_id_in(cwd.path()), None);

    write_rules(&p.engine, &[]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &bundle);
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
    assert_eq!(set_id_in(cwd.path()), Some(id));
}

#[test]
fn carried_set_stops_before_the_install_when_the_removal_fails() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let first = carried_bundle(&"1".repeat(64), &ARCHIVED);
    succeeded(&sdk_steps(&p, cwd.path(), &first).0);

    write_rules(&p.engine, &[BROKEN_REMOVAL]);
    let second = carried_bundle(&"2".repeat(64), &ARCHIVED);
    let (out, steps) = sdk_steps(&p, cwd.path(), &second);
    let said = failed(&out);
    assert!(
        said.contains("avocado sdk clean failed (exit status: 1)"),
        "{said}"
    );
    assert_eq!(steps, ["clean"], "{said}");
    assert_eq!(set_id_in(cwd.path()), None);
}

#[test]
fn carried_set_followed_by_an_ordinary_bundle_removes_the_sdk_and_the_packages() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let carried = carried_bundle(&"1".repeat(64), &ARCHIVED);
    let ordinary = new_bundle(&plain_project(), "");
    succeeded(&sdk_steps(&p, cwd.path(), &carried).0);
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
    assert!(said.contains(REMOVAL_NOTE), "{said}");
    assert_eq!(set_id_in(cwd.path()), None);
    assert!(!cwd.path().join(".avocado-bundle/packages").exists());

    // The SDK is the feed's now, so the next ordinary replay keeps it.
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = succeeded(&out);
    assert_eq!(steps, ["install"], "{said}");
}

#[test]
fn carried_set_then_a_failed_ordinary_install_leaves_the_next_replay_starting_clean() {
    let id = "1".repeat(64);
    let carried = carried_bundle(&id, &ARCHIVED);
    let ordinary = new_bundle(&plain_project(), "");
    for (next, recorded) in [(&ordinary, None), (&carried, Some(id.clone()))] {
        let p = project("x: 1\n", &[]);
        let cwd = replay_dir();
        succeeded(&sdk_steps(&p, cwd.path(), &carried).0);

        write_rules(&p.engine, &[BROKEN_INSTALL]);
        let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
        let said = failed(&out);
        assert!(said.contains("avocado sdk install failed"), "{said}");
        assert_eq!(steps, ["clean", "install"], "{said}");
        assert_eq!(set_id_in(cwd.path()), None);

        write_rules(&p.engine, &[]);
        let (out, steps) = sdk_steps(&p, cwd.path(), next);
        let said = succeeded(&out);
        assert_eq!(steps, ["clean", "install"], "{said}");
        assert_eq!(set_id_in(cwd.path()), recorded);
    }
}

#[test]
fn carried_set_that_failed_to_install_is_removed_by_an_ordinary_bundle() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    write_rules(&p.engine, &[BROKEN_INSTALL]);
    let carried = carried_bundle(&"1".repeat(64), &ARCHIVED);
    failed(&sdk_steps(&p, cwd.path(), &carried).0);
    assert_eq!(set_id_in(cwd.path()), None);

    write_rules(&p.engine, &[]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &new_bundle(&plain_project(), ""));
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
}

#[test]
fn carried_set_that_an_ordinary_bundle_failed_to_remove_is_removed_by_the_next() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let ordinary = new_bundle(&plain_project(), "");
    let carried = carried_bundle(&"1".repeat(64), &ARCHIVED);
    succeeded(&sdk_steps(&p, cwd.path(), &carried).0);

    write_rules(&p.engine, &[BROKEN_REMOVAL]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = failed(&out);
    assert!(
        said.contains("avocado sdk clean failed (exit status: 1)"),
        "{said}"
    );
    assert_eq!(steps, ["clean"], "{said}");

    write_rules(&p.engine, &[]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = succeeded(&out);
    assert_eq!(steps, ["clean", "install"], "{said}");
}

#[test]
fn carried_set_never_recorded_leaves_ordinary_replays_with_their_sdk() {
    let p = project("x: 1\n", &[]);
    let cwd = replay_dir();
    let ordinary = new_bundle(&plain_project(), "");
    succeeded(&sdk_steps(&p, cwd.path(), &ordinary).0);

    write_rules(&p.engine, &[BROKEN_INSTALL]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = failed(&out);
    assert_eq!(steps, ["install"], "{said}");

    // Not even a failed install is a reason: dnf completes it from the feed.
    write_rules(&p.engine, &[]);
    let (out, steps) = sdk_steps(&p, cwd.path(), &ordinary);
    let said = succeeded(&out);
    assert_eq!(steps, ["install"], "{said}");
    assert!(!said.contains("removing it first"), "{said}");
}

// ---------------------------------------------------------------------------
// carried SDK packages: collecting them on the packing machine
// ---------------------------------------------------------------------------

/// The stub `rpm`. A package file of these tests holds two lines: what a list
/// query prints for it, and its package file name. `-qa` lists the packages
/// installed in the SDK, a signing key among them as in a real one.
const STUB_RPM: &str = r#"#!/usr/bin/env bash
if [ "$1" = -qa ]; then
    [ ! -e "$WORLD/rpm-fails" ] || { echo "rpmdb: damaged" >&2; exit 1; }
    cat "$WORLD/installed"
    printf 'gpg-pubkey-0:1-2.(none)\t(none)\n'
    exit 0
fi
[ "$1 $2 $3" = "-qp --nosignature --qf" ] || exit 64
format=$4
shift 4
status=0
for f in "$@"; do
    if [ "$(wc -l < "$f")" -ne 2 ]; then
        echo "error: $f: not an rpm package" >&2
        status=1
        continue
    fi
    case "$format" in
        *SHA256HEADER*) sed -n 1p "$f" ;;
        *) sed -n 2p "$f" | tr -d '\n' ;;
    esac
done
exit "$status"
"#;

/// The stub `dnf`. It logs the packages it is asked for, and takes them from
/// the feed under file names that are checksums.
const STUB_DNF: &str = r#"#!/usr/bin/env bash
packages=()
for arg in "$@"; do
    case "$arg" in
        --destdir=*) dest=${arg#--destdir=} ;;
        -*|install) ;;
        *) packages+=("$arg") ;;
    esac
done
echo "${packages[*]}" >> "$WORLD/dnf.log"
for p in "${packages[@]}"; do
    [ -e "$WORLD/feed/$p" ] || { echo "No match for argument: $p"; exit 1; }
    cp "$WORLD/feed/$p" "$dest/$(sha256sum "$WORLD/feed/$p" | cut -d' ' -f1).rpm"
done
"#;

/// An SDK container with a feed, as far as the collecting script sees them.
struct SdkWorld {
    dir: tempfile::TempDir,
}

impl SdkWorld {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [("rpm", STUB_RPM), ("dnf", STUB_DNF)] {
            let path = dir.path().join("bin").join(name);
            write(dir.path(), &format!("bin/{name}"), body);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir(dir.path().join("feed")).unwrap();
        SdkWorld { dir }
    }

    /// The feed has `name` at version 1 with this header digest.
    fn publish(&self, name: &str, digest: &str) {
        write(
            self.dir.path(),
            &format!("feed/{name}-0:1-r0.x86_64"),
            format!("{name}-0:1-r0.x86_64\t{digest}\n{name}-1-r0.x86_64.rpm\n"),
        );
    }

    fn installed(&self, packages: &[(&str, &str)]) {
        let list: String = packages
            .iter()
            .map(|(name, digest)| format!("{name}-0:1-r0.x86_64\t{digest}\n"))
            .collect();
        write(self.dir.path(), "installed", list);
    }

    fn stage(&self) -> PathBuf {
        self.dir.path().join("the stage")
    }

    fn run(&self, trees: &[&str]) -> Output {
        let trees: Vec<String> = trees.iter().map(|t| t.to_string()).collect();
        let script = pb::collect::script(self.stage().to_str().unwrap(), &trees);
        let path = std::env::var("PATH").unwrap();
        std::process::Command::new("bash")
            .args(["-c", &script])
            .env("PATH", format!("{}/bin:{path}", self.dir.path().display()))
            .env("WORLD", self.dir.path())
            .env("TMPDIR", self.dir.path())
            .env("AVOCADO_PREFIX", self.dir.path().join("volume"))
            .env("AVOCADO_SDK_PREFIX", self.dir.path().join("volume/sdk"))
            .env("DNF_SDK_HOST", "dnf --best")
            .env("DNF_NO_SCRIPTS", "--setopt=tsflags=noscripts")
            .env("DNF_SDK_HOST_OPTS", "--setopt=cachedir=/c")
            .env("DNF_SDK_COMBINED_REPO_CONF", "--setopt=reposdir=/r")
            .output()
            .expect("run bash")
    }

    /// The packages that each dnf call asked for.
    fn downloads(&self) -> Vec<String> {
        fs::read_to_string(self.dir.path().join("dnf.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn check(&self) -> Result<(), String> {
        let list = |name| read(&self.stage(), name);
        pb::collect::check(&list("installed.tsv"), &list("packed.tsv")).map_err(|e| e.to_string())
    }
}

/// An SDK with bash and zlib, both in the feed.
fn sdk_world() -> SdkWorld {
    let world = SdkWorld::new();
    world.publish("bash", SHA_A);
    world.publish("zlib", SHA_B);
    world.installed(&[("zlib", SHA_B), ("bash", SHA_A)]);
    world
}

const BASH_AND_ZLIB: &str = "bash-0:1-r0.x86_64 zlib-0:1-r0.x86_64";

#[test]
fn collect_first_run_downloads_the_installed_versions_and_names_the_files_after_them() {
    let world = sdk_world();
    succeeded(&world.run(&[]));
    assert_eq!(world.downloads(), [BASH_AND_ZLIB]);
    assert_eq!(
        files_under(&world.stage().join("rpms")),
        ["bash-1-r0.x86_64.rpm", "zlib-1-r0.x86_64.rpm"]
    );
    assert_eq!(world.check(), Ok(()));
    assert_eq!(
        read(&world.stage(), "arch").trim(),
        std::env::consts::ARCH,
        "the machine the script ran on"
    );
}

#[test]
fn collect_second_run_with_an_unchanged_sdk_downloads_nothing() {
    let world = sdk_world();
    succeeded(&world.run(&[]));
    // The feed is not needed for it either.
    fs::remove_dir_all(world.dir.path().join("feed")).unwrap();
    let said = succeeded(&world.run(&[]));
    assert!(said.contains("are here from the last pack"), "{said}");
    assert_eq!(world.downloads(), [BASH_AND_ZLIB]);
    assert_eq!(world.check(), Ok(()));
}

#[test]
fn collect_downloads_again_when_the_installed_packages_changed() {
    let world = sdk_world();
    succeeded(&world.run(&[]));
    world.publish("curl", SHA_B);
    world.installed(&[("bash", SHA_A), ("curl", SHA_B)]);
    succeeded(&world.run(&[]));
    assert_eq!(
        world.downloads(),
        [BASH_AND_ZLIB, "bash-0:1-r0.x86_64 curl-0:1-r0.x86_64"]
    );
    assert_eq!(
        files_under(&world.stage().join("rpms")),
        ["bash-1-r0.x86_64.rpm", "curl-1-r0.x86_64.rpm"],
        "the package that is no longer installed is gone"
    );
    assert_eq!(world.check(), Ok(()));
}

#[test]
fn collect_downloads_again_when_a_kept_file_is_damaged() {
    let world = sdk_world();
    succeeded(&world.run(&[]));
    write(&world.stage(), "rpms/zlib-1-r0.x86_64.rpm", "cut off");
    succeeded(&world.run(&[]));
    assert_eq!(world.downloads(), [BASH_AND_ZLIB, BASH_AND_ZLIB]);
    assert_eq!(world.check(), Ok(()));
}

#[test]
fn collect_with_a_package_that_no_feed_has_names_it_and_exits_1_with_the_advice() {
    let world = sdk_world();
    world.installed(&[("bash", SHA_A), ("gone", SHA_B)]);
    let out = world.run(&[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("gone-0:1-r0.x86_64"), "{said}");
    assert!(
        said.contains("Run 'avocado update' and 'avocado install', build again, then pack again."),
        "{said}"
    );
}

#[test]
fn collect_with_a_feed_rebuilt_in_place_ends_in_a_digest_error() {
    let world = sdk_world();
    world.publish("zlib", SHA_A);
    succeeded(&world.run(&[]));
    let err = world.check().unwrap_err();
    assert!(err.contains("zlib-0:1-r0.x86_64"), "{err}");
    assert!(!err.contains("bash-0:1-r0.x86_64"), "{err}");
}

#[test]
fn collect_does_not_take_an_unreadable_or_empty_sdk_for_a_complete_set() {
    let world = sdk_world();
    write(world.dir.path(), "rpm-fails", "");
    let out = world.run(&[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_eq!(world.downloads(), Vec::<String>::new());

    let world = sdk_world();
    world.installed(&[]);
    let out = world.run(&[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("The SDK has no installed package. Run 'avocado install'"),
        "{}",
        text(&out)
    );
    assert_eq!(world.downloads(), Vec::<String>::new());
}

#[test]
fn collect_copies_the_extension_trees_and_lists_the_missing_ones() {
    let world = sdk_world();
    let includes = world.dir.path().join("volume/includes");
    write(&includes, "it's here/avocado.yaml", "x: 1\n");
    write(&includes, "not asked for/avocado.yaml", "x: 2\n");
    succeeded(&world.run(&["it's here", "-n", "$(gone)"]));
    assert_eq!(
        files_under(&world.stage().join("ext")),
        ["it's here/avocado.yaml"]
    );
    assert_eq!(read(&world.stage(), "missing-ext"), "-n\n$(gone)\n");

    // The next pack starts from nothing: the tree is no longer used.
    succeeded(&world.run(&[]));
    assert_eq!(
        files_under(&world.stage().join("ext")),
        Vec::<String>::new()
    );
    assert_eq!(read(&world.stage(), "missing-ext"), "");
}

fn package_list(packages: &[(&str, &str)]) -> String {
    packages
        .iter()
        .map(|(name, digest)| format!("{name}\t{digest}\n"))
        .collect()
}

#[test]
fn collect_check_names_a_package_with_another_digest_and_says_how_to_reinstall() {
    let err = pb::collect::check(
        &package_list(&[("bash-1", SHA_A), ("zlib-1", SHA_A)]),
        &package_list(&[("bash-1", SHA_A), ("zlib-1", SHA_B)]),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        "the feed now has other content under the version of these installed SDK packages: \
         zlib-1; run 'avocado sdk clean' and 'avocado install', then pack again"
    );
}

#[test]
fn collect_check_names_a_package_that_is_on_one_side_only() {
    let both = package_list(&[("bash-1", SHA_A), ("zlib-1", SHA_B)]);
    let one = package_list(&[("bash-1", SHA_A)]);
    assert!(pb::collect::check(&both, &both).is_ok());
    let missing = pb::collect::check(&both, &one).unwrap_err().to_string();
    assert!(
        missing.starts_with("installed SDK packages that were not collected: zlib-1;"),
        "{missing}"
    );
    let extra = pb::collect::check(&one, &both).unwrap_err().to_string();
    assert!(
        extra.starts_with("collected packages that are not installed in the SDK: zlib-1;"),
        "{extra}"
    );
}

#[test]
fn collect_check_lists_ten_names_and_counts_the_others() {
    let names: Vec<String> = (10..22).map(|n| format!("p{n}")).collect();
    let installed: String = names.iter().map(|n| format!("{n}\t{SHA_A}\n")).collect();
    let err = pb::collect::check(&installed, "").unwrap_err().to_string();
    assert!(
        err.contains(": p10, p11, p12, p13, p14, p15, p16, p17, p18, p19 and 2 more;"),
        "{err}"
    );
}

#[test]
fn collect_check_refuses_a_package_without_a_header_digest() {
    let list = package_list(&[("old-1", "(none)")]);
    let err = pb::collect::check(&list, &list).unwrap_err().to_string();
    assert!(err.contains("old-1"), "{err}");
}

/// Runs `collect` against the fake engine, which runs no script: the stage
/// holds what the test put there.
fn collect_with(
    scope: &Scope,
    trees: &[&str],
    stage: &[(&str, &str)],
) -> Result<pb::collect::Collected, String> {
    let config = scope.path().join("avocado.yaml");
    fs::write(&config, plain_project()).unwrap();
    let composed = Config::load_composed(&config, None).unwrap();
    for (name, body) in stage {
        let rel = format!(".avocado/bundle-packages/default-x86_64-unknown-linux-gnu/{name}");
        write(scope.path(), &rel, body);
    }
    rt().block_on(pb::collect::collect(pb::collect::CollectRun {
        composed: &composed,
        config_path: config.to_str().unwrap(),
        target: "x86_64-unknown-linux-gnu",
        runtime: "default",
        src_dir: scope.path(),
        trees: trees.iter().map(|t| t.to_string()).collect(),
        container_args: Some(&vec!["--label=from-cli".to_string()]),
        dnf_args: Some(&vec!["--setopt=retries=9".to_string()]),
        sdk_arch: None,
        verbose: false,
    }))
    .map_err(|e| format!("{e:#}"))
}

fn collect_scope(rules: &[Rule]) -> Scope {
    let engine = FakeEngine::new();
    write_rules(&engine, rules);
    Scope::new(engine)
}

#[test]
fn collect_runs_the_script_with_the_settings_of_the_sdk_install() {
    let scope = collect_scope(&[]);
    let list = package_list(&[("bash-1", SHA_A)]);
    let got = collect_with(
        &scope,
        &["bsp"],
        &[
            ("installed.tsv", &list),
            ("packed.tsv", &list),
            ("missing-ext", ""),
        ],
    )
    .unwrap();
    let rel = ".avocado/bundle-packages/default-x86_64-unknown-linux-gnu";
    assert_eq!(got.stage, scope.path().join(rel));
    assert_eq!(got.release.as_deref(), Some("0.1.0/apollo-edge"));
    assert_eq!(got.trees, ["bsp"]);

    let calls = scope.calls();
    let call = calls
        .iter()
        .find(|c| call_text(c).contains("--downloadonly"))
        .expect("the script ran");
    let said = call_text(call);
    let script = pb::collect::script(&format!("/opt/src/{rel}"), &["bsp".to_string()]);
    assert!(said.contains(&script), "{said}");
    assert_eq!(
        effective(call, "AVOCADO_SDK_REPO_RELEASE").as_deref(),
        Some("0.1.0/apollo-edge")
    );
    assert_eq!(
        effective(call, "AVOCADO_DNF_ARGS").as_deref(),
        Some("--setopt=retries=9")
    );
    assert!(
        calls
            .iter()
            .any(|c| call_text(c).contains("--label=from-cli")),
        "the container arguments of the command line are missing"
    );
}

#[test]
fn collect_checks_the_digests_also_when_the_script_succeeded() {
    let scope = collect_scope(&[]);
    let err = collect_with(
        &scope,
        &[],
        &[
            ("installed.tsv", &package_list(&[("bash-1", SHA_A)])),
            ("packed.tsv", &package_list(&[("bash-1", SHA_B)])),
            ("missing-ext", ""),
        ],
    )
    .err()
    .expect("another digest is refused");
    assert!(err.contains("bash-1"), "{err}");
}

#[test]
fn collect_names_an_extension_whose_source_is_not_in_the_sdk_volume() {
    let scope = collect_scope(&[]);
    let list = package_list(&[("bash-1", SHA_A)]);
    let err = collect_with(
        &scope,
        &["bsp"],
        &[
            ("installed.tsv", &list),
            ("packed.tsv", &list),
            ("missing-ext", "bsp\n"),
        ],
    )
    .err()
    .expect("a missing source is refused");
    assert_eq!(
        err,
        "the source of extension 'bsp' is not in the SDK volume; \
         run 'avocado install' and pack again"
    );
}

#[test]
fn collect_refuses_a_tree_that_is_not_a_plain_name_before_a_container_runs() {
    let scope = collect_scope(&[]);
    let err = collect_with(&scope, &["../sdk"], &[])
        .err()
        .expect("a path is refused");
    assert!(err.contains("\"../sdk\""), "{err}");
    assert_eq!(scope.calls().len(), 0);
}

#[test]
fn collect_does_not_use_an_earlier_stage_when_the_script_fails() {
    let scope = collect_scope(&[Rule {
        needle: "--downloadonly",
        exit: 1,
        stdout: "",
        stderr: "",
    }]);
    let list = package_list(&[("bash-1", SHA_A)]);
    let err = collect_with(
        &scope,
        &[],
        &[
            ("installed.tsv", &list),
            ("packed.tsv", &list),
            ("missing-ext", ""),
        ],
    )
    .err()
    .expect("a failed script is an error");
    assert_eq!(err, "Failed to collect the SDK packages for the bundle");
}

const LARGE: usize = pb::LARGE_FILE as usize;

/// A stage as `collect` and `index` leave it: `large` packages of 1 MiB,
/// `small` packages below that, and a repository index.
fn split_stage(large: usize, small: usize) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path();
    write(stage, "arch", "aarch64\n");
    for n in 0..large {
        let mut body = format!("large {n}").into_bytes();
        body.resize(LARGE, 0);
        write(stage, &format!("rpms/large{n}-1-r0.aarch64.rpm"), body);
    }
    for n in 0..small {
        let name = format!("rpms/small{n}-1-r0.noarch.rpm");
        write(stage, &name, format!("small {n}"));
    }
    write(stage, "rpms/repodata/repomd.xml", "<repomd/>");
    write(stage, "rpms/repodata/primary.xml.gz", "primary");
    dir
}

/// The set of `stage` and the names of the blobs that a pack of it writes.
fn split(stage: &Path) -> (pb::packages::SdkPackages, Vec<String>) {
    let blobs = tempfile::tempdir().unwrap();
    let set = pb::collect::split(stage, None, blobs.path()).unwrap();
    let names = files_under(blobs.path());
    for name in &names {
        let hash = pb::sha256_file(&blobs.path().join(name)).unwrap();
        assert_eq!(&hash, name, "a blob is named after its content");
    }
    (set, names)
}

fn set_mode_and_time(path: &Path, mode: u32, secs: u64) {
    use std::os::unix::fs::PermissionsExt;
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    fs::File::open(path).unwrap().set_modified(time).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn carried_split_of_480_packages_with_40_large_ones_gives_41_blobs() {
    let stage = split_stage(40, 440);
    let (set, blobs) = split(stage.path());
    assert_eq!(blobs.len(), 41);
    assert_eq!(set.files.len(), 40);
    let mut listed: Vec<String> = set.files.iter().map(|f| f.sha256.clone()).collect();
    listed.push(set.archive.sha256.clone());
    listed.sort();
    assert_eq!(listed, blobs, "the manifest names every blob");
}

#[test]
fn carried_split_describes_the_set_for_the_manifest() {
    let stage = split_stage(2, 1);
    let blobs = tempfile::tempdir().unwrap();
    let set = pb::collect::split(
        stage.path(),
        Some("2026/edge/snapshots/913".to_string()),
        blobs.path(),
    )
    .unwrap();
    assert_eq!(set.arch, "aarch64");
    assert_eq!(set.release.as_deref(), Some("2026/edge/snapshots/913"));
    let rpms = stage.path().join("rpms");
    let sha = |name: &str| pb::sha256_file(&rpms.join(name)).unwrap();
    let file = |name: &str| pb::packages::PackageFile {
        name: name.to_string(),
        sha256: sha(name),
        size: pb::LARGE_FILE,
    };
    assert_eq!(
        set.files,
        [
            file("large0-1-r0.aarch64.rpm"),
            file("large1-1-r0.aarch64.rpm")
        ]
    );
    assert_eq!(
        set.archive.size,
        fs::metadata(blobs.path().join(&set.archive.sha256))
            .unwrap()
            .len()
    );
    let lines: String = [
        "large0-1-r0.aarch64.rpm",
        "large1-1-r0.aarch64.rpm",
        "small0-1-r0.noarch.rpm",
    ]
    .map(|name| format!("{name} {}\n", sha(name)))
    .concat();
    let list = tempfile::tempdir().unwrap();
    write(list.path(), "list", lines);
    assert_eq!(
        set.id,
        pb::sha256_file(&list.path().join("list")).unwrap(),
        "the id covers the large and the small packages"
    );
    set.check("aarch64").unwrap();
}

#[test]
fn carried_split_after_a_large_package_changes_adds_only_it_and_the_archive() {
    let stage = split_stage(3, 5);
    let (_, before) = split(stage.path());
    let name = "large1-1-r0.aarch64.rpm";
    write(stage.path(), &format!("rpms/{name}"), vec![7u8; LARGE + 1]);
    // The index lists the digest of the package, so it changes with it.
    write(
        stage.path(),
        "rpms/repodata/repomd.xml",
        "<repomd>2</repomd>",
    );
    let (set, after) = split(stage.path());
    let new: Vec<&String> = after.iter().filter(|b| !before.contains(b)).collect();
    let package = &set.files.iter().find(|f| f.name == name).unwrap().sha256;
    let mut expected = vec![package, &set.archive.sha256];
    expected.sort();
    assert_eq!(new, expected);
}

#[test]
fn carried_split_of_the_same_files_with_other_times_and_modes_gives_the_same_blobs_and_id() {
    use std::os::unix::fs::PermissionsExt;
    let one = split_stage(2, 3);
    let two = split_stage(2, 3);
    let repodata = two.path().join("rpms/repodata");
    for (dir, mode) in [(two.path().join("rpms"), 0o600), (repodata.clone(), 0o444)] {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                set_mode_and_time(&path, mode, 1_700_000_000);
            }
        }
    }
    fs::set_permissions(&repodata, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(split(one.path()), split(two.path()));
    // A second pack of one stage finds what the first one left there.
    assert_eq!(split(one.path()), split(two.path()));
}

#[test]
fn carried_split_gives_another_id_when_a_small_package_changes() {
    let stage = split_stage(1, 3);
    let (before, _) = split(stage.path());
    write(stage.path(), "rpms/small1-1-r0.noarch.rpm", "rebuilt");
    let (after, _) = split(stage.path());
    assert_ne!(before.id, after.id);
    assert_eq!(before.files, after.files);
}

#[test]
fn carried_split_archive_holds_the_index_and_every_small_package_and_no_large_one() {
    let stage = split_stage(2, 2);
    // One byte below the limit, and a file that an earlier pack left behind.
    write(
        stage.path(),
        "rpms/under-1-r0.noarch.rpm",
        vec![1u8; LARGE - 1],
    );
    write(stage.path(), "archive/old-1-r0.noarch.rpm", "old");
    let blobs = tempfile::tempdir().unwrap();
    let set = pb::collect::split(stage.path(), None, blobs.path()).unwrap();
    let out = tempfile::tempdir().unwrap();
    let blob = fs::File::open(blobs.path().join(&set.archive.sha256)).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(blob))
        .unpack(out.path())
        .unwrap();
    assert_eq!(
        files_under(out.path()),
        [
            "repodata/primary.xml.gz",
            "repodata/repomd.xml",
            "small0-1-r0.noarch.rpm",
            "small1-1-r0.noarch.rpm",
            "under-1-r0.noarch.rpm",
        ]
    );
    assert_eq!(read(out.path(), "small1-1-r0.noarch.rpm"), "small 1");
    assert_eq!(read(out.path(), "repodata/repomd.xml"), "<repomd/>");
}

#[test]
fn carried_split_into_a_directory_that_has_the_blobs_keeps_them_and_the_packages_whole() {
    let stage = split_stage(1, 1);
    let blobs = tempfile::tempdir().unwrap();
    let first = pb::collect::split(stage.path(), None, blobs.path()).unwrap();
    let second = pb::collect::split(stage.path(), None, blobs.path()).unwrap();
    assert_eq!(first, second);
    let blob = blobs.path().join(&first.files[0].sha256);
    assert_eq!(pb::sha256_file(&blob).unwrap(), first.files[0].sha256);
}

#[test]
fn carried_split_index_sets_times_and_modes_and_replaces_the_old_index() {
    use std::os::unix::fs::PermissionsExt;
    let mut scope = collect_scope(&[]);
    // Like the real tool it takes the directory last. It fails when the old
    // index is still there.
    let bin = scope.path().join("index-bin");
    write(
        &bin,
        "createrepo_c",
        "#!/bin/sh\nset -e\nfor dir; do :; done\nmkdir \"$dir/repodata\"\n\
         echo \"$*\" >\"$dir/repodata/argv\"\n",
    );
    set_mode_and_time(&bin.join("createrepo_c"), 0o755, 1);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    scope.set_env("PATH", &path);

    let stage = split_stage(1, 1);
    let rpms = stage.path().join("rpms");
    let packages = ["large0-1-r0.aarch64.rpm", "small0-1-r0.noarch.rpm"];
    for name in packages {
        set_mode_and_time(&rpms.join(name), 0o600, 1_700_000_000);
    }
    pb::collect::index(stage.path()).unwrap();
    for name in packages {
        let meta = fs::metadata(rpms.join(name)).unwrap();
        assert_eq!(meta.modified().unwrap(), std::time::UNIX_EPOCH, "{name}");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o644, "{name}");
    }
    assert_eq!(files_under(&rpms.join("repodata")), ["argv"]);
    assert_eq!(
        read(&rpms, "repodata/argv").trim(),
        format!(
            "--error-exit-val --revision=0 --set-timestamp-to-revision {}",
            rpms.display()
        )
    );
}

#[test]
fn carried_split_without_the_index_tool_says_how_to_install_it() {
    use avocado_cli::commands::feed::index::require_tool;
    let mut scope = collect_scope(&[]);
    let empty = tempfile::tempdir().unwrap();
    scope.set_env("PATH", empty.path().to_str().unwrap());
    assert_eq!(
        require_tool().unwrap_err().to_string(),
        "createrepo_c not found in $PATH; install it (e.g. `pacman -S createrepo_c`, \
         `apt install createrepo-c` or `dnf install createrepo_c`)"
    );
}

/// The bundled text of a carried bundle, and the text parsed.
fn carried_config(yaml: &str, trees: &[&str]) -> (String, serde_yaml::Value) {
    let trees: Vec<String> = trees.iter().map(|t| t.to_string()).collect();
    let text = pb::collect::bundled_config(yaml, "t", &trees).unwrap();
    let doc = serde_yaml::from_str(&text).unwrap();
    (text, doc)
}

fn carried_config_error(yaml: &str) -> String {
    format!(
        "{:#}",
        pb::collect::bundled_config(yaml, "t", &[]).unwrap_err()
    )
}

#[test]
fn carried_config_keeps_no_trace_of_a_feed() {
    let (text, doc) = carried_config(
        r#"
default_target: t
repos:
  named-feed:
    url: http://127.0.0.1:8090/packages
    username: feed-user
    password: feed-password
  org-feed: { org: named-organization, release: 2026, channel: edge }
distro:
  release: 2026
  channel: edge
  repo: { url: 'http://127.0.0.1:8080', releasever: feed-releasever }
  feeds: [named-feed, avocado]
  org: distro-organization
  target-t:
    channel: next
    repo: named-feed
    feeds: [org-feed]
    org: target-organization
  target-other:
    repo: { url: 'http://127.0.0.1:8081' }
sdk:
  image: sdk:edge
  repo_url: http://127.0.0.1:8082
  t: { repo_url: 'http://127.0.0.1:8083', image: sdk:t }
sdk.t: { repo_url: 'http://127.0.0.1:8084', image: sdk:top }
connect:
  org: connect-organization
  project: my-project
  target-t: { org: connect-target-organization, project: target-project }
"#,
        &[],
    );
    for trace in [
        "127.0.0.1",
        "feed",
        "organization",
        "repos",
        "repo_url",
        "org:",
    ] {
        assert!(!text.contains(trace), "{trace} is in:\n{text}");
    }
    let expected: serde_yaml::Value = serde_yaml::from_str(
        r#"
default_target: t
distro:
  release: 2026
  channel: edge
  target-t: { channel: next }
  target-other: {}
sdk:
  image: sdk:edge
  t: { image: sdk:t }
sdk.t: { image: sdk:top }
connect:
  project: my-project
  target-t: { project: target-project }
"#,
    )
    .unwrap();
    assert_eq!(doc, expected);
}

#[test]
fn carried_config_points_a_templated_package_extension_at_its_copy_and_keeps_its_include_list() {
    let (_, doc) = carried_config(
        r#"
default_target_board: b1
distro: { channel: edge }
extensions:
  bsp-{{ avocado.target.board }}:
    source:
      type: package
      version: '1.0'
      package: vendor-bsp
      repo_name: named-feed
      include: [provision_profiles.usb, sdk.packages.*]
    types: [sysext]
  from-git-{{ config.distro.channel }}:
    source: { type: git, url: 'https://git.example/x.git', ref: main }
"#,
        &["bsp-b1", "from-git-edge"],
    );
    let expected: serde_yaml::Value = serde_yaml::from_str(
        r#"
bsp-{{ avocado.target.board }}:
  source:
    type: path
    path: .avocado-bundle/ext/bsp-b1
    include: [provision_profiles.usb, sdk.packages.*]
  types: [sysext]
from-git-{{ config.distro.channel }}:
  source: { type: path, path: .avocado-bundle/ext/from-git-edge }
"#,
    )
    .unwrap();
    assert_eq!(doc["extensions"], expected);
}

#[test]
fn carried_config_adds_a_dependency_that_the_project_does_not_declare() {
    let expected: serde_yaml::Value =
        serde_yaml::from_str("dep: { source: { type: path, path: .avocado-bundle/ext/dep } }")
            .unwrap();
    let (_, doc) = carried_config("default_target: t\n", &["dep"]);
    assert_eq!(doc["extensions"], expected, "no `extensions` in the file");

    let (_, doc) = carried_config("extensions:\n  app: { types: [sysext] }\n", &["dep"]);
    let names: Vec<_> = doc["extensions"].as_mapping().unwrap().keys().collect();
    assert_eq!(names, ["app", "dep"]);
    assert_eq!(doc["extensions"]["dep"], expected["dep"]);
}

#[test]
fn carried_config_leaves_an_extension_of_another_target_as_written_without_its_feed() {
    let (_, doc) = carried_config(
        r#"
extensions:
  bsp-other:
    source: { type: package, version: '2.*', package: vendor, repo_name: named-feed, include: [a.b] }
    version: '2.1'
  git-other:
    source: { type: git, url: 'https://git.example/x.git', ref: main }
"#,
        &[],
    );
    let expected: serde_yaml::Value = serde_yaml::from_str(
        r#"
bsp-other:
  source: { type: package, version: '2.*', package: vendor, include: [a.b] }
  version: '2.1'
git-other:
  source: { type: git, url: 'https://git.example/x.git', ref: main }
"#,
    )
    .unwrap();
    assert_eq!(doc["extensions"], expected);
}

#[test]
fn carried_config_with_a_value_that_refers_to_the_feed_address_is_an_error() {
    let err = carried_config_error(
        "distro:\n  repo: { url: 'http://127.0.0.1:8080' }\nsdk:\n  image: 'sdk:{{ config.distro.repo.url }}'\n",
    );
    assert!(
        err.contains("'{{ config.distro.repo.url }}' at sdk.image"),
        "{err}"
    );
    assert!(err.contains("carries no feed settings"), "{err}");
}

#[test]
fn carried_config_with_the_feed_address_in_another_value_is_an_error_that_names_the_key() {
    let err = carried_config_error(
        "mirror: http://user:secret@127.0.0.1:8080/\ndistro:\n  repo: { url: '{{ config.mirror }}' }\n",
    );
    assert!(err.contains("`mirror:`"), "{err}");
    assert!(!err.contains("secret"), "{err}");
}

#[test]
fn carried_config_with_a_shared_value_that_a_feed_setting_refers_to_is_an_error_that_names_the_key()
{
    for (key, yaml) in [
        (
            "feed_password",
            "feed_password: hunter2\nrepos:\n  vendor: { password: '{{ config.feed_password }}' }\n",
        ),
        (
            "mirror",
            "mirror: http://hunter2\ndistro:\n  repo: { url: '{{ config.mirror }}/packages' }\n",
        ),
        // Only the last one of a chain has the text.
        (
            "shared.host",
            "feed: '{{ env.SCHEME }}{{ config.shared.host }}'\nshared: { host: hunter2 }\n\
             sdk:\n  other: { repo_url: 'http://{{ config.feed }}/x' }\n",
        ),
        (
            "shared.names[0]",
            "shared: { names: [hunter2] }\nconnect:\n  target-x: { org: '{{ config.shared }}' }\n",
        ),
        // The fold for the target moves this value to `config.distro.host`.
        (
            "distro.target-t.host",
            "distro:\n  target-t: { host: hunter2, repo: { url: 'http://{{ config.distro.host }}/x' } }\n",
        ),
        (
            "pin",
            "pin: 90210\nrepos:\n  vendor: { username: 'user-{{ config.pin }}' }\n",
        ),
        (
            "ca",
            "ca: hunter2\nsdk.x: { repo_url: 'http://host/{{ config.ca }}' }\n",
        ),
    ] {
        let err = carried_config_error(yaml);
        assert!(
            err.starts_with("a setting of a package feed is also"),
            "{err}"
        );
        assert!(err.contains(&format!("`{key}:`")), "{key}: {err}");
        assert!(!err.contains("hunter2") && !err.contains("90210"), "{err}");
    }
}

#[test]
fn carried_config_keeps_a_shared_value_that_comes_from_the_environment_or_names_the_release() {
    let yaml = "\
feed_password: '{{ env.CARRIED_TEST_UNSET }}'
distro:
  release: 2026
  channel: edge
  repo: { url: 'http://host/{{ config.distro.release }}/{{ config.distro.channel }}' }
repos:
  vendor: { password: '{{ config.feed_password }}', channel: '{{ config.stream }}' }
stream: nightly
";
    let (_, doc) = carried_config(yaml, &[]);
    let expected: serde_yaml::Value = serde_yaml::from_str(
        "feed_password: '{{ env.CARRIED_TEST_UNSET }}'\n\
         distro: { release: 2026, channel: edge }\nstream: nightly\n",
    )
    .unwrap();
    assert_eq!(doc, expected);
}

#[test]
fn carried_config_with_a_copy_of_a_credential_is_an_error_that_names_the_key() {
    let feed = "repos:\n  vendor: { username: builder, password: 73310 }\n";
    for (key, rest) in [
        ("notes.token", "notes: { token: 73310 }\n"),
        ("notes[1]", "notes: [a, 'curl -u x:73310 http://host']\n"),
        ("login", "login: builder\n"),
    ] {
        let err = carried_config_error(&format!("{feed}{rest}"));
        assert!(err.contains(&format!("`{key}:`")), "{key}: {err}");
        assert!(!err.contains("73310") && !err.contains("builder"), "{err}");
    }
    // A user name is often a common word.
    let (_, doc) = carried_config(&format!("{feed}image: builder-image\n"), &[]);
    assert_eq!(doc["image"], "builder-image");
}

#[test]
fn carried_config_matches_a_feed_address_only_up_to_the_end_of_a_host_or_path_segment() {
    let with = |address: &str, value: &str| {
        let yaml = format!("distro:\n  repo: {{ url: '{address}' }}\napi: |-\n  {value}\n");
        pb::collect::bundled_config(&yaml, "t", &[])
    };
    for (address, value) in [
        ("http://10.0.0.1", "http://10.0.0.10:9000/api"),
        ("http://10.0.0.1/", "http://10.0.0.1:9000/api"),
        ("http://host/feed", "http://host/feeds"),
        ("http://host", "http://host.example"),
        ("http://host", "http://host-b"),
        // The variable is not set, so no address is left.
        ("http://{{ env.CARRIED_TEST_UNSET }}/", "http://host/api"),
    ] {
        let text = with(address, value).unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(doc["api"], value);
    }
    for value in [
        "http://10.0.0.1",
        "http://10.0.0.1/api",
        "http://10.0.0.1?a",
        "http://10.0.0.1#a",
        "'http://10.0.0.1'",
        "\"http://10.0.0.1\"",
        "http://10.0.0.1 a",
        "http://10.0.0.10 http://10.0.0.1",
        // Punctuation ends an address too.
        "http://10.0.0.1,http://b/feed",
        "curl -O http://10.0.0.1; echo done",
        "(http://10.0.0.1)",
        "[http://10.0.0.1]",
        "<http://10.0.0.1>",
        "http://10.0.0.1|tee",
        "http://10.0.0.1&",
        "See http://10.0.0.1.",
        "http://10.0.0.1: the feed",
    ] {
        let err = with("http://10.0.0.1", value).unwrap_err().to_string();
        assert!(err.contains("`api:`"), "{value}: {err}");
    }
}

/// A project whose SDK volume has these extension trees under `includes/`,
/// composed as a provision composes it.
fn composed_with_trees(
    yaml: &str,
    trees: &[(&str, &str)],
) -> (Scope, PathBuf, avocado_cli::utils::config::ComposedConfig) {
    use std::os::unix::fs::PermissionsExt;
    let scope = collect_scope(&[]);
    let root = scope.path().to_path_buf();
    for (tree, body) in trees {
        write(&root, &format!("volume/t/includes/{tree}"), body);
    }
    // The tool only says where the volume is. A container cannot read more.
    let tool = root.join("tool");
    let volume = root.join("volume");
    write(
        &root,
        "tool",
        format!(
            "#!/bin/sh\n[ \"$1\" = volume ] || exit 1\necho '{}'\n",
            volume.display()
        ),
    );
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    VolumeState {
        volume_name: VOLUME.into(),
        source_path: root.to_string_lossy().into_owned(),
        container_tool: tool.to_string_lossy().into_owned(),
    }
    .save_to_dir(&root)
    .unwrap();
    let composed = load_composed(&root, yaml);
    (scope, root.join("avocado.yaml"), composed)
}

fn fetched_trees(yaml: &str, trees: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let (_scope, config, composed) = composed_with_trees(yaml, trees);
    let required = pb::required_extensions(&composed, "t").unwrap();
    pb::collect::fetched_trees(&composed, &config, "t", &required).map_err(|e| format!("{e:#}"))
}

#[test]
fn carried_config_takes_the_trees_of_fetched_extensions_and_their_dependencies() {
    let yaml = r#"
default_target: t
runtimes:
  r: { extensions: [zeta, local, here] }
extensions:
  zeta: { source: { type: package, version: '*' } }
  local: { source: { type: path, path: local } }
  here: { types: [sysext] }
  unused: { source: { type: package, version: '*' } }
"#;
    let (_scope, config, _) = composed_with_trees(
        yaml,
        &[
            (
                "zeta/avocado.yaml",
                "extensions:\n  zeta: { types: [sysext], depends_on: [dep] }\n",
            ),
            (
                "dep/avocado.yml",
                "extensions:\n  dep: { types: [sysext] }\n",
            ),
            (
                "unused/avocado.yaml",
                "extensions:\n  unused: { types: [sysext] }\n",
            ),
            // The package manager's own directory is no extension.
            ("var/lib/rpm/db", ""),
        ],
    );
    write(
        config.parent().unwrap(),
        "local/avocado.yaml",
        "extensions:\n  local: { types: [sysext] }\n",
    );
    let composed = Config::load_composed(&config, Some("t")).unwrap();
    let required = pb::required_extensions(&composed, "t").unwrap();
    assert_eq!(
        pb::collect::fetched_trees(&composed, &config, "t", &required).unwrap(),
        ["dep", "zeta"]
    );
}

#[test]
fn carried_config_takes_the_tree_of_the_file_that_defines_a_nested_extension_once() {
    let suite = "extensions:\n  suite: { types: [sysext] }\n  part-{{ avocado.target }}: { types: [sysext] }\n";
    let trees = fetched_trees(
        r#"
default_target: t
runtimes:
  r: { extensions: [suite, part-t] }
extensions:
  suite: { source: { type: package, version: '*' } }
  part-t: {}
"#,
        &[("suite/avocado.yaml", suite)],
    );
    assert_eq!(trees.unwrap(), ["suite"]);

    // Without a declaration in the project the only entry is the templated
    // name in the other file.
    let (_scope, config, composed) = composed_with_trees(
        "default_target: t\nextensions:\n  suite: { source: { type: package, version: '*' } }\n",
        &[("suite/avocado.yaml", suite)],
    );
    let required = std::iter::once("part-t".to_string()).collect();
    assert_eq!(
        pb::collect::fetched_trees(&composed, &config, "t", &required).unwrap(),
        ["suite"]
    );
}

#[test]
fn carried_config_also_takes_the_own_tree_of_an_extension_that_another_file_defines_too() {
    let trees = fetched_trees(
        r#"
default_target: t
runtimes:
  r: { extensions: [part, suite] }
extensions:
  part: { source: { type: package, version: '*' } }
  suite: { source: { type: package, version: '*' } }
"#,
        &[
            (
                "part/avocado.yaml",
                "extensions:\n  part: { types: [sysext] }\n",
            ),
            (
                "suite/avocado.yaml",
                "extensions:\n  suite: { types: [sysext] }\n  part: { types: [sysext] }\n",
            ),
        ],
    );
    assert_eq!(trees.unwrap(), ["part", "suite"]);
}

#[test]
fn carried_config_with_an_extension_that_was_never_fetched_says_to_install() {
    let never = |name: &str| {
        format!("the source of extension '{name}' was never fetched; run `avocado install` and pack again")
    };
    for source in [
        "{ type: package, version: '*' }",
        "{ type: git, url: 'https://git.example/x.git' }",
    ] {
        let err = fetched_trees(
            &format!("default_target: t\nruntimes:\n  r: {{ extensions: [bsp] }}\nextensions:\n  bsp: {{ source: {source} }}\n"),
            &[],
        );
        assert_eq!(err.unwrap_err(), never("bsp"));
    }
    let err = fetched_trees(
        "default_target: t\nruntimes:\n  r: { extensions: [app] }\nextensions:\n  app: { types: [sysext], depends_on: [dep] }\n",
        &[],
    );
    assert_eq!(err.unwrap_err(), never("dep"));
}

// ---------------------------------------------------------------------------
// carried SDK packages: the pack
// ---------------------------------------------------------------------------

/// The feed of the packing machine, on its loopback address.
const LOCAL_FEED: &str = "http://127.0.0.1:9/feed";
const COLLECT_SCRIPT: &str = "--downloadonly";
const PACK_SCRIPT: &str = "Packing provisioning bundle";
/// The packages in [`carry_project`]'s SDK: two large ones and one small one.
const SDK_FILES: [(&str, usize); 3] = [
    ("gcc-14-r0.x86_64.rpm", 2 * LARGE),
    ("glibc-2-r0.x86_64.rpm", LARGE),
    ("bash-5-r0.x86_64.rpm", 20),
];

/// A project that takes its packages from [`LOCAL_FEED`] and the extension
/// `net` from a package, with everything in place that the containers of a
/// pack would write. The process runs in its directory.
struct CarryProject {
    scope: Scope,
    dir: tempfile::TempDir,
    packages: PathBuf,
}

fn carry_project(extra_top: &str, rules: &[Rule]) -> CarryProject {
    use std::os::unix::fs::PermissionsExt;
    let yaml = project_yaml(
        extra_top,
        "    extensions:\n      - bsp\n      - net\n    stone_manifest: boards/stone.json\n",
        "\n  bsp:\n    source:\n      type: path\n      path: ext/bsp\n  net:\n    source:\n      type: package\n      version: '*'\n",
    )
    .replace(
        "distro:\n",
        &format!("distro:\n  repo:\n    url: {LOCAL_FEED}\n"),
    );
    let Packed { p, .. } = staged_project(&yaml);
    write_rules(&p.engine, rules);
    let Project { engine, dir } = p;
    let root = dir.path();

    let net = "extensions:\n  net: { types: [sysext] }\n";
    let volume = format!("volume/{PACKED_TARGET}/includes/net/avocado.yaml");
    write(root, &volume, net);
    // The tool only says where the volume is.
    let tool = root.join("tool");
    write(
        root,
        "tool",
        format!(
            "#!/bin/sh\n[ \"$1\" = volume ] || exit 1\necho '{}'\n",
            root.join("volume").display()
        ),
    );
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    VolumeState {
        volume_name: VOLUME.into(),
        source_path: root.canonicalize().unwrap().display().to_string(),
        container_tool: tool.display().to_string(),
    }
    .save_to_dir(root)
    .unwrap();

    let packages = root.join(format!(".avocado/bundle-packages/default-{PACKED_TARGET}"));
    let list = package_list(&SDK_FILES.map(|(name, _)| (name, SHA_A)));
    write(&packages, "installed.tsv", &list);
    write(&packages, "packed.tsv", &list);
    write(&packages, "missing-ext", "");
    write(&packages, "arch", format!("{}\n", std::env::consts::ARCH));
    write(&packages, "ext/net/avocado.yaml", net);
    for (name, size) in SDK_FILES {
        let mut body = name.as_bytes().to_vec();
        body.resize(size, 0);
        write(&packages, &format!("rpms/{name}"), body);
    }

    let mut scope = Scope::new(engine);
    fs::create_dir(root.join("out")).unwrap();
    std::env::set_current_dir(root).unwrap();
    scope.set_env("AVOCADO_RELEASEVER", CARRIED_RELEASE);
    let bin = scope.path().join("index-bin");
    write(
        &bin,
        "createrepo_c",
        "#!/bin/sh\nset -e\nfor dir; do :; done\nmkdir \"$dir/repodata\"\n\
         echo index >\"$dir/repodata/repomd.xml\"\n",
    );
    fs::set_permissions(bin.join("createrepo_c"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    scope.set_env("PATH", &path);
    CarryProject {
        scope,
        dir,
        packages,
    }
}

impl CarryProject {
    fn bundle(&self) -> PathBuf {
        let name = format!("out/default-{PACKED_TARGET}.bundle");
        self.dir.path().join(name)
    }

    fn pack(&self, carry_sdk: bool) -> Result<(), String> {
        use avocado_cli::commands::runtime::provision::{
            RuntimeProvisionCommand, RuntimeProvisionConfig,
        };
        let mut command = RuntimeProvisionCommand::new(RuntimeProvisionConfig {
            runtime_name: "default".into(),
            config_path: "avocado.yaml".into(),
            verbose: false,
            force: true,
            dry_run: false,
            target: None,
            target_board: None,
            provision_profile: None,
            env_vars: None,
            out: None,
            container_args: None,
            dnf_args: None,
            state_file: None,
            no_stamps: true,
            runs_on: None,
            nfs_port: None,
            sdk_arch: None,
        })
        .with_pack(Some(self.dir.path().join("out")))
        .with_carry_sdk(carry_sdk);
        rt().block_on(command.execute())
            .map_err(|e| format!("{e:#}"))
    }

    /// The place of the first call that has `needle`.
    fn call(&self, needle: &str) -> Option<usize> {
        self.scope
            .calls()
            .iter()
            .position(|c| call_text(c).contains(needle))
    }

    /// Pack over an earlier bundle, and again with no bundle there. Both fail
    /// with the returned error, and neither changes what was there.
    fn fails_and_leaves_the_bundle_alone(&self) -> String {
        let earlier = self.bundle();
        write(&earlier, "bundle.json", "earlier");
        write(&earlier, "blobs/kept", "blob");
        let error = self.pack(true).unwrap_err();
        assert_eq!(files_under(&earlier), ["blobs/kept", "bundle.json"]);
        assert_eq!(read(&earlier, "bundle.json"), "earlier");
        assert_eq!(read(&earlier, "blobs/kept"), "blob");

        fs::remove_dir_all(&earlier).unwrap();
        assert_eq!(self.pack(true).unwrap_err(), error);
        assert!(!earlier.exists(), "a failed pack left a bundle");
        error
    }
}

/// Run the body of the calling test in a process of its own and return what
/// that printed; `None` in that process. The release and the PATH of a packing
/// machine must not reach the tests that run beside it.
fn alone<F: FnOnce()>(body: F) -> Option<String> {
    const INNER: &str = "CARRY_PACK_INNER";
    if std::env::var_os(INNER).is_some() {
        body();
        return None;
    }
    // `provision_bundle::<test>::{{closure}}`
    let test = std::any::type_name::<F>().split("::").nth(1).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(INNER, "1")
        // A test beside this one can be in a directory that it then removes.
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let said = succeeded(&out);
    assert!(said.contains("1 passed"), "{test} did not run: {said}");
    Some(said)
}

#[test]
fn carry_pack_writes_the_packages_and_extension_sources_and_names_no_feed() {
    alone(|| {
        let project = carry_project("", &[]);
        project.pack(true).unwrap();

        let collected = project.call(COLLECT_SCRIPT).expect("packages collected");
        let packed = project.call(PACK_SCRIPT).expect("the pack ran");
        assert!(collected < packed, "the collection runs before the pack");

        let dir = project.bundle();
        let meta: pb::BundleMeta = serde_json::from_value(bundle_json(&dir)).unwrap();
        assert_eq!(meta.format, 3);
        let set = meta.sdk_packages.as_ref().expect("the bundle has packages");
        assert_eq!(set.arch, std::env::consts::ARCH);
        assert_eq!(set.release.as_deref(), Some(CARRIED_RELEASE));
        let large: Vec<_> = set.files.iter().map(|f| (&*f.name, f.size)).collect();
        assert_eq!(
            large,
            [
                ("gcc-14-r0.x86_64.rpm", 2 * pb::LARGE_FILE),
                ("glibc-2-r0.x86_64.rpm", pb::LARGE_FILE)
            ]
        );
        let sources: Vec<_> = meta.ext_sources.iter().map(|e| &*e.name).collect();
        assert_eq!(sources, ["bsp", "net"]);

        let mut listed: Vec<String> = meta.blobs().into_iter().map(|b| b.sha256).collect();
        listed.sort();
        assert_eq!(files_under(&dir.join("blobs")), listed);
        for blob in meta.blobs() {
            let path = dir.join("blobs").join(&blob.sha256);
            assert_eq!(pb::sha256_file(&path).unwrap(), blob.sha256);
            assert_eq!(fs::metadata(&path).unwrap().len(), blob.size);
        }

        let config: serde_yaml::Value = serde_yaml::from_str(&meta.avocado_yaml).unwrap();
        for name in ["bsp", "net"] {
            let source = &config["extensions"][name]["source"];
            assert_eq!(source["type"], "path", "{name}");
            assert_eq!(source["path"], format!(".avocado-bundle/ext/{name}"));
        }
        assert!(!meta.env.contains_key("AVOCADO_REPO_URL"), "{:?}", meta.env);
        let manifest = read(&dir, "bundle.json");
        assert!(!manifest.contains("127.0.0.1"), "{manifest}");
    });
}

#[test]
fn carry_pack_says_how_many_packages_it_carries_their_size_and_their_architecture() {
    let Some(said) = alone(|| carry_project("", &[]).pack(true).unwrap()) else {
        return;
    };
    let written = said.find("Bundle written: ").expect("the bundle's line");
    let carries = said
        .find(&format!(
            "Carries the SDK: 3 packages, 3 MiB, {}\n",
            std::env::consts::ARCH
        ))
        .unwrap_or_else(|| panic!("no line about the SDK: {said}"));
    assert!(written < carries, "{said}");
}

#[test]
fn carry_pack_is_replayed_from_the_bundle_alone() {
    alone(|| {
        let packing = carry_project("", &[]);
        packing.pack(true).unwrap();
        let source = packing.bundle();
        let meta = bundle_json(&source);
        let bundle = Bundle {
            dir: tempfile::tempdir().unwrap(),
            meta,
        };
        bundle.write_meta();
        fs::rename(source.join("blobs"), bundle.path().join("blobs")).unwrap();
        // Nothing of the packing machine is left for the replay.
        drop(packing);

        let feed = Server::start(|_, _| reply(404, ""));
        let p = project("x: 1\n", &[]);
        let cwd = replay_dir();
        let said = succeeded(&replay_online(&p, cwd.path(), &bundle, &feed.base, &[]));
        assert!(
            said.contains("Installing the SDK from the bundle: 3 packages"),
            "{said}"
        );
        assert_installs_from_the_bundle_alone(
            &p,
            bundle.meta["sdk_packages"]["id"].as_str().unwrap(),
        );
        assert_eq!(feed.hits(), Vec::<String>::new());
        assert_eq!(
            read(cwd.path(), ".avocado-bundle/ext/net/avocado.yaml"),
            "extensions:\n  net: { types: [sysext] }\n"
        );
    });
}

#[test]
fn carry_pack_without_the_index_tool_stops_before_any_container() {
    alone(|| {
        let mut project = carry_project("", &[]);
        // Only what the fake engine needs, so that it would record a call.
        let bin = project.scope.path().join("engine-bin");
        fs::create_dir(&bin).unwrap();
        for tool in ["cat", "grep", "mkdir"] {
            let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
                .map(|dir| dir.join(tool))
                .find(|path| path.is_file())
                .unwrap();
            std::os::unix::fs::symlink(real, bin.join(tool)).unwrap();
        }
        let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        let path = format!("{}:{}", support.display(), bin.display());
        project.scope.set_env("PATH", &path);
        let error = project.fails_and_leaves_the_bundle_alone();
        assert_eq!(
            error,
            "createrepo_c not found in $PATH; install it (e.g. `pacman -S createrepo_c`, \
         `apt install createrepo-c` or `dnf install createrepo_c`)"
        );
        assert_eq!(project.scope.lines(), Vec::<String>::new());
    });
}

#[test]
fn carry_pack_with_another_digest_leaves_no_bundle_and_keeps_an_earlier_one() {
    alone(|| {
        let project = carry_project("", &[]);
        let list = package_list(&SDK_FILES.map(|(name, _)| (name, SHA_B)));
        write(&project.packages, "packed.tsv", list);
        let error = project.fails_and_leaves_the_bundle_alone();
        assert!(
            error.starts_with("the feed now has other content under the version of these"),
            "{error}"
        );
        assert_eq!(project.call(PACK_SCRIPT), None, "the pack ran");
    });
}

#[test]
fn carry_pack_with_a_failed_collection_leaves_no_bundle_and_keeps_an_earlier_one() {
    alone(|| {
        let project = carry_project(
            "",
            &[Rule {
                needle: COLLECT_SCRIPT,
                exit: 1,
                stdout: "",
                stderr: "",
            }],
        );
        let error = project.fails_and_leaves_the_bundle_alone();
        assert_eq!(error, "Failed to collect the SDK packages for the bundle");
        assert_eq!(project.call(PACK_SCRIPT), None, "the pack ran");
    });
}

#[test]
fn carry_pack_that_fails_after_the_container_leaves_no_bundle_and_keeps_an_earlier_one() {
    alone(|| {
        let project = carry_project(&format!("notes: {LOCAL_FEED}\n"), &[]);
        let error = project.fails_and_leaves_the_bundle_alone();
        assert!(error.contains("`notes:`"), "{error}");
        assert!(project.call(PACK_SCRIPT).is_some(), "the pack did not run");
    });
}

#[test]
fn carry_pack_with_an_extension_file_that_refers_to_a_removed_setting_leaves_no_bundle() {
    alone(|| {
        let project = carry_project("connect: { org: my-organization }\n", &[]);
        for (setting, file) in [
            ("connect.org", project.packages.join("ext/net/avocado.yaml")),
            (
                "distro.repo.url",
                project.dir.path().join("ext/bsp/avocado.yaml"),
            ),
        ] {
            let before = fs::read_to_string(&file).unwrap();
            let name = file.parent().unwrap().file_name().unwrap();
            let name = name.to_str().unwrap();
            fs::write(
                &file,
                format!("extensions:\n  {name}: {{ types: [sysext], summary: 'for {{{{ config.{setting} }}}}' }}\n"),
            )
            .unwrap();
            let error = project.fails_and_leaves_the_bundle_alone();
            assert!(
                error.contains(&format!(
                    "'{{{{ config.{setting} }}}}' at extensions.{name}.summary"
                )),
                "{error}"
            );
            assert!(error.contains("carries no feed settings"), "{error}");
            fs::write(&file, before).unwrap();
        }
        project.pack(true).unwrap();
    });
}

#[test]
fn carry_pack_ignores_extension_files_that_the_bundle_does_not_carry() {
    alone(|| {
        let project = carry_project("connect: { org: my-organization }\n", &[]);
        let root = project.dir.path();
        let refers = |name: &str| {
            format!("extensions:\n  {name}: {{ types: [sysext], summary: '{{{{ config.connect.org }}}}' }}\n")
        };
        // `part` needs the file of `suite`, but not what `suite` depends on.
        let suite = "extensions:\n  suite: { types: [sysext], depends_on: [undeclared] }\n  part: { types: [sysext] }\n";
        let includes = root.join(format!("volume/{PACKED_TARGET}/includes"));
        write(&includes, "suite/avocado.yaml", suite);
        write(&includes, "undeclared/avocado.yaml", refers("undeclared"));
        write(&includes, "package/avocado.yaml", refers("package"));
        write(&includes, "git/avocado.yaml", refers("git"));
        write(root, "elsewhere/avocado.yaml", refers("elsewhere"));
        write(&project.packages, "ext/suite/avocado.yaml", suite);
        let yaml =
            read(root, "avocado.yaml").replace("      - net\n", "      - net\n      - part\n");
        let elsewhere = root.join("elsewhere");
        write(
            root,
            "avocado.yaml",
            format!(
                "{yaml}  part: {{}}
  suite: {{ source: {{ type: package, version: '*' }} }}
  package: {{ source: {{ type: package, version: '*' }} }}
  git: {{ source: {{ type: git, url: 'https://git.example/x.git' }} }}
  elsewhere: {{ source: {{ type: path, path: '{}' }} }}
",
                elsewhere.display()
            ),
        );
        project.pack(true).unwrap();

        let meta = bundle_json(&project.bundle());
        let sources: Vec<_> = meta["ext_sources"].as_array().unwrap().iter().collect();
        let names: Vec<_> = sources
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["bsp", "net", "suite"]);
        let config: serde_yaml::Value =
            serde_yaml::from_str(meta["avocado_yaml"].as_str().unwrap()).unwrap();
        let extensions = &config["extensions"];
        assert_eq!(extensions["package"]["source"]["type"], "package");
        assert_eq!(extensions.get("undeclared"), None);
    });
}

#[test]
fn carry_pack_without_the_option_collects_nothing_and_keeps_the_feed() {
    alone(|| {
        let project = carry_project("", &[]);
        fs::remove_dir_all(&project.packages).unwrap();
        // It would leave this file if the pack started it.
        let started = project.dir.path().join("index-started");
        write(
            project.scope.path(),
            "index-bin/createrepo_c",
            format!("#!/bin/sh\n: >'{}'\n", started.display()),
        );
        project.pack(false).unwrap();
        assert_eq!(project.call(COLLECT_SCRIPT), None);
        assert!(!project.packages.exists(), "a pack collected packages");
        assert!(!started.exists(), "a pack started the index tool");

        let meta = bundle_json(&project.bundle());
        assert_eq!(meta["format"], 2);
        assert_eq!(meta.get("sdk_packages"), None);
        assert_eq!(meta["env"]["AVOCADO_REPO_URL"], LOCAL_FEED);
        let config: serde_yaml::Value =
            serde_yaml::from_str(meta["avocado_yaml"].as_str().unwrap()).unwrap();
        assert_eq!(config["distro"]["repo"]["url"], LOCAL_FEED);
        assert_eq!(config["extensions"]["net"]["source"]["type"], "package");
        let sources = meta["ext_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0]["name"], "bsp");
    });
}
