//! Behavior of `avocado sign` and `avocado runtime sign`.
//!
//! The binary runs against the recording fake `docker` in tests/support, with a
//! tiny wrapper in front of it that makes `docker cp <container>:/opt/_avocado/..
//! <dir>` hand back checksum files from a fixture directory, the way the real
//! volume would. Signing itself runs on the host with a real ed25519 key
//! registered through `signing-keys create` in a throwaway HOME;
//! PKCS11_MODULE_PATH points at a missing file so no token is ever touched.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::{Call, FakeEngine};
use std::path::{Path, PathBuf};
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const OTHER_TARGET: &str = "aarch64-unknown-linux-gnu";

/// Records a call through the real fake, then, for a `docker cp` whose source
/// is a container path under /opt/_avocado, copies $FAKE_CP_SRC into the
/// destination directory under the source's last path component.
const DOCKER_WRAPPER: &str = r#"#!/bin/sh
support=${FAKE_SUPPORT:?}
"$support/fake-docker" "$@" || exit $?
if [ "${1:-}" = cp ] && [ -n "${FAKE_CP_SRC:-}" ]; then
  case ${2:-} in
    *:/opt/_avocado/*)
      leaf=$(basename "${2#*:}")
      mkdir -p "$3/$leaf"
      cp -R "$FAKE_CP_SRC/." "$3/$leaf/"
      ;;
  esac
fi
exit 0
"#;

struct Sandbox {
    engine: FakeEngine,
    project: tempfile::TempDir,
    wrapper_dir: tempfile::TempDir,
    cp_src: tempfile::TempDir,
    rules: Vec<String>,
}

impl Sandbox {
    fn new(yaml: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let engine = FakeEngine::new();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
        let wrapper_dir = tempfile::tempdir().unwrap();
        let docker = wrapper_dir.path().join("docker");
        std::fs::write(&docker, DOCKER_WRAPPER).unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sb = Self {
            engine,
            project,
            wrapper_dir,
            cp_src: tempfile::tempdir().unwrap(),
            rules: Vec::new(),
        };
        // Register a real ed25519 key `k1` in the throwaway HOME.
        let out = sb.run_raw(&["signing-keys", "create", "k1"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        sb
    }

    /// Checksum files `docker cp` will hand back (file name -> contents).
    fn checksums(&self, files: &[(&str, &str)]) {
        for (name, body) in files {
            std::fs::write(self.cp_src.path().join(name), body).unwrap();
        }
    }

    /// A rule with an optional NEEDLE, written straight to the rules file.
    fn rule(&mut self, prefix: &str, exit: i32, stderr: &str, needle: &str) {
        let n = self.rules.len();
        let err = if stderr.is_empty() {
            "-".to_string()
        } else {
            let name = format!("sandbox{n}.err");
            std::fs::write(self.engine.state_dir().join(&name), stderr).unwrap();
            name
        };
        let needle = if needle.is_empty() { "-" } else { needle };
        self.rules
            .push(format!("{prefix}\t{exit}\t-\t{err}\t{needle}"));
        let mut body = self.rules.join("\n");
        body.push('\n');
        std::fs::write(self.engine.state_dir().join("rules"), body).unwrap();
    }

    fn command(&self, args: &[&str]) -> std::process::Command {
        let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), args);
        let path = format!(
            "{}:{}",
            self.wrapper_dir.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        cmd.env("PATH", path)
            .env("FAKE_SUPPORT", support)
            .env("FAKE_CP_SRC", self.cp_src.path())
            .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .env(
                "PKCS11_MODULE_PATH",
                self.engine.home().join("missing-pkcs11-module.so"),
            )
            .env_remove("AVOCADO_RUNTIME")
            .current_dir(self.project.path());
        cmd
    }

    fn run_raw(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run avocado")
    }

    /// `avocado --offline --no-stamps <args>`.
    fn run(&self, args: &[&str]) -> Output {
        let mut argv = vec!["--offline", "--no-stamps"];
        argv.extend_from_slice(args);
        self.run_raw(&argv)
    }

    fn calls(&self) -> Vec<Call> {
        for _ in 0..50 {
            let read =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.engine.calls()));
            if let Ok(calls) = read {
                return calls;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the recorded calls stayed unreadable");
    }

    fn project_file(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.project.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        p
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn call_text(c: &Call) -> String {
    format!("{}\n{}", c.argv.join("\n"), c.stdin_text())
}

/// The recorded `docker run` that generated checksums.
fn checksum_script(calls: &[Call]) -> String {
    let c = calls
        .iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("run")
                && call_text(c).contains("Generating checksums")
        })
        .expect("a checksum generation run was recorded");
    call_text(c)
}

fn head() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
"
    )
}

/// One runtime `rt` signed by `k1`, whose package list names `myext`, which in
/// turn depends on the local extension `dep`.
fn basic_config(extra_signing: &str) -> String {
    format!(
        "{}runtimes:
  rt:
    target: {TARGET}
    signing:
      key: k1
{extra_signing}    packages:
      myext:
        extensions: myext
extensions:
  myext:
    version: 1.0.0
    types:
      - sysext
    packages:
      depref:
        extensions: dep
  dep:
    version: 1.0.0
    types:
      - sysext
",
        head()
    )
}

// ---------------------------------------------------------------------------
// sign (all runtimes)
// ---------------------------------------------------------------------------

#[test]
fn sign_all_signs_the_keyed_runtime_and_writes_one_signature_per_checksum_file() {
    let sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[
        ("myext-1.0.0.raw.sha256", "aa11\n"),
        ("dep.raw.sha256", "bb22\n"),
    ]);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    for want in [
        "Signing 1 runtime(s) with signing configuration...",
        "Signing runtime images for 'rt' (target: x86_64-unknown-linux-gnu)",
        "Signing runtime images with key 'k1' using sha256 checksums",
        "Found checksum: myext-1.0.0.raw",
        "Found checksum: dep.raw",
        "Signed 2 image file(s)",
        "Successfully signed runtime 'rt'",
        "Successfully signed 1 runtime(s)!",
    ] {
        assert!(t.contains(want), "missing {want:?} in:\n{t}");
    }

    let calls = sb.calls();
    let script = checksum_script(&calls);
    assert!(
        script.contains("RUNTIME_EXT_DIR=\"runtimes/rt/extensions\""),
        "{script}"
    );
    assert!(script.contains("sha256sum \"$file\""), "{script}");
    for pat in ["myext-*.raw", "myext.raw", "dep-*.raw", "dep.raw"] {
        assert!(
            script.contains(&format!("for file in {pat};")),
            "{pat} not in {script}"
        );
    }
    // Two signature files were copied into the temporary writer container.
    let sig_copies: Vec<_> = calls
        .iter()
        .filter(|c| {
            c.argv.first().map(String::as_str) == Some("cp") && c.argv[1].ends_with(".json")
        })
        .collect();
    assert_eq!(sig_copies.len(), 2, "{calls:?}");
    let dests: Vec<_> = sig_copies.iter().map(|c| c.argv[2].clone()).collect();
    let base = ":/opt/_avocado/x86_64-unknown-linux-gnu/runtimes/rt/extensions";
    for image in ["myext-1.0.0.raw.sig", "dep.raw.sig"] {
        assert!(
            dests
                .iter()
                .any(|d| d.ends_with(&format!("{base}/{image}"))),
            "{image} not in {dests:?}"
        );
    }
}

#[test]
fn sign_all_uses_blake3_commands_and_file_names_when_the_runtime_asks_for_blake3() {
    let sb = Sandbox::new(&basic_config("      checksum_algorithm: blake3\n"));
    sb.checksums(&[
        ("dep.raw.blake3", "cc33\n"),
        ("ignored.raw.sha256", "dd44\n"),
    ]);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("using blake3 checksums"), "{t}");
    assert!(t.contains("Looking for .blake3 files"), "{t}");
    assert!(t.contains("Signed 1 image file(s)"), "{t}");
    assert!(!t.contains("Found checksum: ignored.raw"), "{t}");
    let script = checksum_script(&sb.calls());
    assert!(script.contains("b3sum \"$file\""), "{script}");
    assert!(script.contains("> \"$file.blake3\""), "{script}");
    assert!(!script.contains("sha256sum"), "{script}");
}

#[test]
fn sign_all_with_an_unsupported_checksum_algorithm_fails_without_running_a_container() {
    let sb = Sandbox::new(&basic_config("      checksum_algorithm: md5\n"));
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Failed to sign runtime 'rt'"), "{t}");
    assert!(
        !sb.calls()
            .iter()
            .any(|c| call_text(c).contains("Generating checksums")),
        "a checksum run happened"
    );
}

#[test]
fn sign_all_with_no_keyed_runtime_says_so_and_runs_no_container() {
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("No runtimes with signing configuration found."),
        "{t}"
    );
    assert!(
        sb.calls()
            .iter()
            .all(|c| !call_text(c).contains("checksum")),
        "{:?}",
        sb.calls()
    );
}

#[test]
fn sign_all_without_a_runtimes_section_fails_naming_the_missing_configuration() {
    let sb = Sandbox::new(&head());
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("No runtime configuration found"), "{t}");
}

#[test]
fn sign_all_lists_every_runtime_whose_key_is_not_in_the_registry() {
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
    signing:
      key: ghost
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("The following runtimes have signing configuration with keys that could not be resolved:"),
        "{t}"
    );
    assert!(t.contains("  - runtime 'rt' references key 'ghost'"), "{t}");
    assert!(t.contains("avocado signing-keys list"), "{t}");
    assert!(sb.calls().is_empty(), "{:?}", sb.calls());
}

#[test]
fn sign_all_skips_a_runtime_scoped_to_another_target() {
    let yaml = format!(
        "{}runtimes:
  rt:
    targets:
      - {OTHER_TARGET}
    signing:
      key: k1
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("No runtimes with signing configuration found."),
        "{t}"
    );
}

#[test]
fn sign_all_signs_a_runtime_whose_targets_list_includes_the_target() {
    let yaml = format!(
        "{}runtimes:
  rt:
    targets:
      - {TARGET}
      - {OTHER_TARGET}
    signing:
      key: k1
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("Signing 1 runtime(s) with signing configuration..."),
        "{t}"
    );
    assert!(t.contains("Successfully signed 1 runtime(s)!"), "{t}");
}

#[test]
fn sign_all_verbose_names_each_runtime_it_signs() {
    let sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    let out = sb.run(&["sign", "-v"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Signing runtime 'rt'"), "{t}");
    assert!(t.contains("Generating checksums in container..."), "{t}");
    assert!(t.contains("Extracting checksums from volume..."), "{t}");
    assert!(
        t.contains("Writing 1 signature file(s) to volume..."),
        "{t}"
    );
    assert!(
        t.contains("Successfully wrote 1 signature file(s) to volume"),
        "{t}"
    );
}

#[test]
fn sign_all_stops_at_the_first_runtime_that_fails_and_wraps_the_cause() {
    let yaml = format!(
        "{}runtimes:
  a:
    target: {TARGET}
    signing:
      key: k1
  b:
    target: {TARGET}
    signing:
      key: k1
",
        head()
    );
    let mut sb = Sandbox::new(&yaml);
    sb.rule("run", 3, "disk full", "Generating checksums");
    let out = sb.run(&["sign"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Failed to sign runtime 'a'"), "{t}");
    assert!(t.contains("Checksum generation failed: disk full"), "{t}");
    assert!(!t.contains("runtime 'b'"), "the second runtime ran: {t}");
    assert!(!t.contains("Successfully signed 2 runtime(s)!"), "{t}");
}

// ---------------------------------------------------------------------------
// sign -r / runtime sign
// ---------------------------------------------------------------------------

#[test]
fn sign_with_r_signs_exactly_the_named_runtime() {
    let sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    let out = sb.run(&["sign", "-r", "rt"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("Signing runtime 'rt' for target 'x86_64-unknown-linux-gnu'"),
        "{t}"
    );
    assert!(t.contains("Successfully signed runtime 'rt'"), "{t}");
    assert!(!t.contains("runtime(s)"), "{t}");
}

#[test]
fn sign_with_an_unknown_runtime_fails_naming_it() {
    let sb = Sandbox::new(&basic_config(""));
    let out = sb.run(&["sign", "-r", "nope"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Invalid runtime specified: 'nope'"), "{t}");
    assert!(
        t.contains("Runtime 'nope' not found in configuration. Available runtimes: rt"),
        "{t}"
    );
}

#[test]
fn runtime_sign_without_a_signing_key_warns_and_skips_signing() {
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("No signing key configured for runtime 'rt'. Skipping signing."),
        "{t}"
    );
    assert!(t.contains("Successfully signed runtime 'rt'"), "{t}");
    assert!(sb
        .calls()
        .iter()
        .all(|c| !call_text(c).contains("checksum")));
}

#[test]
fn runtime_sign_with_no_checksum_files_warns_and_writes_no_signature() {
    let sb = Sandbox::new(&basic_config(""));
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("No image files found to sign. Searched in: x86_64-unknown-linux-gnu/runtimes/rt/extensions"),
        "{t}"
    );
    assert!(
        t.contains("No .sha256 files found in this directory"),
        "{t}"
    );
    assert!(
        !sb.calls()
            .iter()
            .any(|c| c.argv.first().map(String::as_str) == Some("cp")
                && c.argv[1].ends_with(".json")),
        "a signature was written"
    );
}

#[test]
fn runtime_sign_reports_a_failed_docker_cp_and_then_finds_nothing_to_sign() {
    let mut sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    sb.rule("cp", 1, "no such container path", "/opt/_avocado/");
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("Docker cp failed: no such container path"),
        "{t}"
    );
    assert!(t.contains("Directory not found"), "{t}");
    assert!(t.contains("No image files found to sign."), "{t}");
}

#[test]
fn runtime_sign_fails_when_the_extract_container_cannot_be_created() {
    let mut sb = Sandbox::new(&basic_config(""));
    sb.rule("create", 1, "no space", "busybox");
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("Failed to create extract container: no space"),
        "{t}"
    );
}

#[test]
fn runtime_sign_fails_when_the_signature_writer_container_cannot_be_created() {
    let mut sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    sb.rule("create", 1, "no space", "alpine");
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("Failed to create temporary container: no space"),
        "{t}"
    );
    assert!(!t.contains("Successfully signed runtime"), "{t}");
}

#[test]
fn runtime_sign_fails_when_a_signature_file_cannot_be_copied_into_the_volume() {
    let mut sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    sb.rule("cp", 1, "read-only volume", "sig_0.json");
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Failed to copy signature file"), "{t}");
    assert!(t.contains("read-only volume"), "{t}");
}

#[test]
fn runtime_sign_signature_names_the_image_by_its_checksum() {
    let sb = Sandbox::new(&basic_config(""));
    sb.checksums(&[("dep.raw.sha256", "bb22\n")]);
    let out = sb.run(&["runtime", "sign", "rt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let calls = sb.calls();
    let cp = calls
        .iter()
        .find(|c| {
            c.argv.first().map(String::as_str) == Some("cp") && c.argv[1].ends_with("sig_0.json")
        })
        .expect("signature copy");
    assert!(
        cp.argv[2].ends_with(
            ":/opt/_avocado/x86_64-unknown-linux-gnu/runtimes/rt/extensions/dep.raw.sig"
        ),
        "{:?}",
        cp.argv
    );
}

// ---------------------------------------------------------------------------
// Extension dependency closure
// ---------------------------------------------------------------------------

#[test]
fn the_checksum_script_covers_a_local_extension_only_reached_through_depends_on_chain() {
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
    signing:
      key: k1
    packages:
      a:
        extensions: a
extensions:
  a:
    version: 1.0.0
    types: [sysext]
    packages:
      b:
        extensions: b
  b:
    version: 1.0.0
    types: [sysext]
    packages:
      c:
        extensions: c
  c:
    version: 1.0.0
    types: [sysext]
    packages:
      a-again:
        extensions: a
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["runtime", "sign", "rt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let script = checksum_script(&sb.calls());
    for name in ["a", "b", "c"] {
        assert!(
            script.contains(&format!("for file in {name}.raw;")),
            "{name}: {script}"
        );
    }
    // The cycle a -> b -> c -> a lists each extension exactly once.
    assert_eq!(script.matches("for file in a.raw;").count(), 1, "{script}");
}

#[test]
fn the_checksum_script_covers_an_external_extension_and_the_extensions_it_depends_on() {
    sub_external(true);
}

#[test]
fn the_checksum_script_covers_extensions_nested_under_an_external_runtime_package() {
    sub_external(false);
}

/// `via_local`: the external extension is reached through a local extension's
/// package list; otherwise straight from the runtime's package list.
fn sub_external(via_local: bool) {
    let (runtime_pkgs, local_exts) = if via_local {
        (
            "      lx:\n        extensions: lx\n",
            "  lx:
    version: 1.0.0
    types: [sysext]
    packages:
      ex:
        extensions: ext-ext
        config: ext/avocado.yaml
",
        )
    } else {
        (
            "      ex:\n        extensions: ext-ext\n        config: ext/avocado.yaml\n",
            "  unused:\n    version: 1.0.0\n    types: [sysext]\n",
        )
    };
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
    signing:
      key: k1
    packages:
{runtime_pkgs}extensions:
{local_exts}",
        head()
    );
    let sb = Sandbox::new(&yaml);
    sb.project_file(
        "ext/avocado.yaml",
        "extensions:
  ext-ext:
    version: 1.0.0
    types: [sysext]
    packages:
      inner:
        extensions: inner-ext
      deep:
        extensions: deep-ext
        config: avocado.yaml
  inner-ext:
    version: 1.0.0
    types: [sysext]
  deep-ext:
    version: 1.0.0
    types: [sysext]
    packages:
      leaf:
        extensions: leaf-ext
  leaf-ext:
    version: 1.0.0
    types: [sysext]
",
    );
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    let script = checksum_script(&sb.calls());
    for name in ["ext-ext", "inner-ext"] {
        assert!(
            script.contains(&format!("for file in {name}.raw;")),
            "{name} missing: {script}"
        );
    }
}

#[test]
fn a_dependency_on_an_external_config_that_does_not_exist_fails_naming_the_file() {
    let yaml = format!(
        "{}runtimes:
  rt:
    target: {TARGET}
    signing:
      key: k1
    packages:
      ex:
        extensions: ext-ext
        config: missing/avocado.yaml
extensions:
  unused:
    version: 1.0.0
    types: [sysext]
",
        head()
    );
    let sb = Sandbox::new(&yaml);
    let out = sb.run(&["runtime", "sign", "rt"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains("External extension config file not found"),
        "{t}"
    );
    assert!(t.contains("missing/avocado.yaml"), "{t}");
}

// ---------------------------------------------------------------------------
// Stamps
// ---------------------------------------------------------------------------

#[test]
fn runtime_sign_refuses_to_run_before_the_runtime_was_built() {
    let sb = Sandbox::new(&basic_config(""));
    // No --no-stamps: the stamp read finds nothing on the volume.
    let out = sb.run_raw(&["--offline", "runtime", "sign", "rt"]);
    let t = text(&out);
    assert_ne!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("Cannot sign runtime 'rt'"), "{t}");
    assert!(t.contains("runtime build rt"), "{t}");
    assert!(
        !sb.calls()
            .iter()
            .any(|c| call_text(c).contains("Generating checksums")),
        "signing started without a build stamp"
    );
}
