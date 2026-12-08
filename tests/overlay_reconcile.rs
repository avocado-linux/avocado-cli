//! A rebuild must reconcile the extension sysroot: a file deleted from the
//! overlay and a service dropped from `enable_services` have to be gone from
//! the image after the next build, not linger because the sysroot persists.
//!
//! The confext build script is not unit-testable as text: what matters is what
//! it does to a tree. So these tests take the script the CLI really hands the
//! container (read from the recording fake `docker`, the way
//! tests/kernel_cmdline_wiring.rs reads its env vars), run it with `bash`
//! against a temp tree standing in for the SDK volume, and assert on the tree.
//!
//! Documented substitution: the container wrapper that precedes the build
//! section (volume mounts, package install, env export) is cut off, and the
//! script's one hard-coded absolute path, the source mount `/opt/src`, is
//! rewritten to a temp directory. `AVOCADO_PREFIX` and `AVOCADO_EXT_SYSROOTS`,
//! which the wrapper normally exports, are set through the environment.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

const EXT: &str = "myext";
const UNIT_X: &str = "[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n";
const UNIT_Y: &str = "[Unit]\nDescription=y\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n";
const X_LINK: &str = "etc/systemd/system/multi-user.target.wants/x.service";
const Y_LINK: &str = "etc/systemd/system/multi-user.target.wants/y.service";
const UNIT_TARGET_X: &str = "-> /usr/lib/systemd/system/x.service";
const UNIT_TARGET_Y: &str = "-> /usr/lib/systemd/system/y.service";

/// The part of the container command that reconciles and builds the extension.
const BUILD_SECTION_START: &str = "# Remove what the previous overlay";

/// The script the CLI sends the container for `ext build` of a confext with the
/// given `enable_services`, from the build section on.
fn generated_script(services: &[&str]) -> String {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, "kernel-6.12\n", "");
    let project = tempfile::tempdir().unwrap();
    let list: String = services.iter().map(|s| format!("      - {s}\n")).collect();
    fs::write(
        project.path().join("avocado.yaml"),
        format!(
            "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
extensions:
  {EXT}:
    version: 1.0.0
    types:
      - confext
    overlay: overlay
    enable_services:
{list}"
        ),
    )
    .unwrap();
    fs::create_dir_all(project.path().join("overlay")).unwrap();
    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &["--offline", "--no-stamps", "ext", "build", EXT],
        )
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .expect("run avocado ext build");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let script = engine
        .calls()
        .into_iter()
        .filter_map(|c| c.argv.last().cloned())
        .find(|a| a.contains(BUILD_SECTION_START))
        .expect("a recorded container call carries the build script");
    let start = script.find(BUILD_SECTION_START).unwrap();
    script[start..].to_string()
}

/// The additive variant: the same script with the removal step cut out, so it
/// only copies the overlay in and links services, as a naive build would.
fn without_removal(script: &str) -> String {
    let start = script
        .find("if [ -f \"$overlay_list\" ]; then\n    while")
        .expect("removal step present");
    let end = start + script[start..].find("\nfi\n").expect("removal step ends") + "\nfi\n".len();
    let cut = format!("{}{}", &script[..start], &script[end..]);
    assert!(
        !cut.contains("Removed /") && cut.len() < script.len(),
        "the removal step was not cut out"
    );
    cut
}

/// Every file and symlink under `root`, with its content or link target.
/// Directories are not entries: an empty one left behind is harmless.
/// The extension-release file is the build's own bookkeeping, not overlay state.
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.insert(rel, format!("-> {}", target.display()));
            } else if meta.is_dir() {
                walk(root, &path, out);
            } else if !rel.starts_with("etc/extension-release.d/") {
                out.insert(rel, fs::read_to_string(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn expected(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Ok when `actual` is exactly `want`; otherwise every difference, by path.
fn check_tree(
    run: &str,
    actual: &BTreeMap<String, String>,
    want: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut diffs = Vec::new();
    for (path, content) in actual {
        match want.get(path) {
            None => diffs.push(format!("unexpected: {path}")),
            Some(w) if w != content => diffs.push(format!("changed: {path}: {content:?}")),
            Some(_) => {}
        }
    }
    for path in want.keys().filter(|p| !actual.contains_key(*p)) {
        diffs.push(format!("missing: {path}"));
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(format!("{run}: {}", diffs.join("; ")))
    }
}

/// Write the overlay source tree: exactly `files`, nothing left from before.
fn write_overlay(src: &Path, files: &[(&str, &str)]) {
    let overlay = src.join("overlay");
    if overlay.exists() {
        fs::remove_dir_all(&overlay).unwrap();
    }
    for (rel, content) in files {
        let path = overlay.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

fn run_script(script: &str, work: &Path) {
    let src = work.join("src");
    let prefix = work.join("prefix");
    let script = script.replace("/opt/src", &src.to_string_lossy());
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!("set -e\n{script}"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AVOCADO_PREFIX", &prefix)
        .env("AVOCADO_EXT_SYSROOTS", prefix.join("extensions"))
        .output()
        .expect("run bash");
    assert!(
        out.status.success(),
        "script failed: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&out.stderr).lines())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Build the extension three times in one tree: with overlay a, b, c and
/// services x, y; then without b and with only x; then again unchanged.
/// `transform` rewrites each generated script, so a broken variant can be
/// judged by the same checks.
fn scenario(transform: impl Fn(&str) -> String) -> Result<(), String> {
    let first = transform(&generated_script(&["x.service", "y.service"]));
    let second = transform(&generated_script(&["x.service"]));
    let work = tempfile::tempdir().unwrap();
    // `ext install` creates the sysroot before any build runs.
    let sysroot = work.path().join("prefix/extensions").join(EXT);
    fs::create_dir_all(&sysroot).unwrap();

    let units = [
        ("usr/lib/systemd/system/x.service", UNIT_X),
        ("usr/lib/systemd/system/y.service", UNIT_Y),
    ];
    let with = |files: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> {
        files.iter().copied().chain(units).collect()
    };

    write_overlay(
        &work.path().join("src"),
        &with(&[
            ("etc/a.conf", "a1"),
            ("etc/b.conf", "b1"),
            ("etc/c.conf", "c1"),
        ]),
    );
    run_script(&first, work.path());
    check_tree(
        "run 1",
        &snapshot(&sysroot),
        &expected(&[
            ("etc/a.conf", "a1"),
            ("etc/b.conf", "b1"),
            ("etc/c.conf", "c1"),
            ("usr/lib/systemd/system/x.service", UNIT_X),
            ("usr/lib/systemd/system/y.service", UNIT_Y),
            (X_LINK, UNIT_TARGET_X),
            (Y_LINK, UNIT_TARGET_Y),
        ]),
    )?;

    // b is deleted from the overlay; y is dropped from enable_services.
    write_overlay(
        &work.path().join("src"),
        &with(&[("etc/a.conf", "a1"), ("etc/c.conf", "c1")]),
    );
    let after_second = {
        run_script(&second, work.path());
        let tree = snapshot(&sysroot);
        check_tree(
            "run 2",
            &tree,
            &expected(&[
                ("etc/a.conf", "a1"),
                ("etc/c.conf", "c1"),
                ("usr/lib/systemd/system/x.service", UNIT_X),
                ("usr/lib/systemd/system/y.service", UNIT_Y),
                (X_LINK, UNIT_TARGET_X),
            ]),
        )?;
        tree
    };

    run_script(&second, work.path());
    check_tree("run 3", &snapshot(&sysroot), &after_second)
}

#[test]
fn a_rebuild_removes_a_deleted_overlay_file_and_a_dropped_service() {
    scenario(str::to_string).unwrap();
}

#[test]
fn an_additive_copy_would_fail_this_reconcile_check() {
    // Falsifier: the same script with its removal step cut out leaves b and
    // y's link in place, so the check that passes the real script must reject it.
    let err = scenario(without_removal).expect_err("the check accepted an additive build");
    assert!(
        err.starts_with("run 2:")
            && err.contains("unexpected: etc/b.conf")
            && err.contains(&format!("unexpected: {Y_LINK}")),
        "rejected for the wrong reason: {err}"
    );
}
