//! Guard: a configuration form is honored by EVERY command that consumes it,
//! not just the one a fix was last applied to.
//!
//! Three forms are each read by several commands that resolve them separately,
//! and a fix at one site has repeatedly missed its siblings:
//!
//! * `runtimes.<n>.signing.key` naming a key by its registry name;
//! * an extension reached only through another extension's `depends_on`;
//! * `kernel.cmdline` / `kernel.cmdline_extra`.
//!
//! One test per form; each loops over every consumer of that form and every
//! failure message names the consumer, so a regression reads
//! "`runtime provision` ignored ..." rather than "assertion failed". The tests
//! run the built `avocado` binary against the recording fake `docker` in
//! tests/support and read what the recorded container calls were given (`-v`
//! mounts, `-e` variables, script text on argv and stdin), so they hold for
//! any code shape that honors the form.
//!
//! tests/kernel_cmdline_wiring.rs already pins the resolver's variants on
//! `runtime build` and `runtime provision` one at a time; this file adds the
//! consumer-completeness view, the same value seen by every consumer.
//!
//! Consumers a form does NOT reach, and why (not silently dropped):
//!
//! * signing key: `runtime build` and `ext *` never run a signing step, so the
//!   key is exercised only where a step signs (`sign`, `runtime provision`,
//!   `sdk run -r`); `runtime sign` is the same handler as `sign`. `sign` signs
//!   on the host and ends before any signing with no image files in the fake
//!   volume, so it is asserted by the key it names, not by a mount; the other
//!   two are compared by their mounted key files.
//! * `depends_on` closure: `runtime install` installs only the runtime's own
//!   packages and runs no extension container call, and `ext build <name>`
//!   builds exactly the named extension by design (the dependency is built by
//!   `build`/`runtime build`, which enumerate the closure), so neither is a
//!   closure consumer; `ext install <name>` and `ext install` are.
//! * kernel command line: the only exporters are `runtime build` and
//!   `runtime provision` (`inject_kernel_cmdline` has exactly those two call
//!   sites); the top-level `build` and `provision` shortcuts dispatch to them
//!   and are checked too.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::path::{Path, PathBuf};
use std::process::Output;

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// What every container run prints: a kernel package name for the kernel
/// version choice, and `NAME VERSION` rows for the installed-package query.
const RUN_STDOUT: &str = "kernel-6.12\navocado-sdk-toolchain 1.0-r0.x86_64\n";

/// A fake engine answering both `run` and `exec` (the session container a
/// command reuses) with [`RUN_STDOUT`], and a fresh project holding `yaml`.
fn session(yaml: &str) -> (FakeEngine, tempfile::TempDir) {
    let mut engine = FakeEngine::new();
    engine.rule("run", 0, RUN_STDOUT, "");
    engine.rule("exec", 0, RUN_STDOUT, "");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), yaml).unwrap();
    (engine, project)
}

fn avocado(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut argv = vec!["--offline", "--no-stamps"];
    argv.extend_from_slice(args);
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &argv)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .env_remove("AVOCADO_RUNTIME")
        .current_dir(project)
        .output()
        .expect("run avocado")
}

/// `avocado <args>` must exit 0; `who` names the consumer in the failure.
fn succeed(engine: &FakeEngine, project: &Path, who: &str, args: &[&str]) {
    let out = avocado(engine, project, args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{who}: `avocado {args:?}` stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The recorded calls after the first `skip`. A call directory can exist for an
/// instant before its `argv` does while the engine tears a session container
/// down, so a read that races it is retried.
fn calls_after(engine: &FakeEngine, skip: usize) -> Vec<fake_engine::Call> {
    for _ in 0..50 {
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls()));
        if let Ok(calls) = read {
            return calls.into_iter().skip(skip).collect();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the recorded calls stayed unreadable");
}

/// Everything a call was given as text: its arguments and what was piped in.
fn call_text(call: &fake_engine::Call) -> String {
    format!("{}\n{}", call.argv.join("\n"), call.stdin_text())
}

// ---------------------------------------------------------------------------
// Form 1: signing key by registry name
// ---------------------------------------------------------------------------

fn signing_config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    signing:
      key: k1
extensions: {{}}
"
    )
}

fn keys_dir(engine: &FakeEngine) -> PathBuf {
    engine.home().join(".config/avocado/signing-keys")
}

/// Every `-v` value of `calls` that carries key material: a mount whose
/// destination is under `/opt/signing-keys` or whose source is in `dir`.
fn key_mounts(calls: &[fake_engine::Call], dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for call in calls {
        for pair in call.argv.windows(2) {
            if pair[0] == "-v"
                && (pair[1].contains("/opt/signing-keys")
                    || pair[1].starts_with(dir.to_str().unwrap()))
            {
                found.push(pair[1].clone());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The mounted key files as `<file name in the keys dir> -> <container path>`,
/// with the host directory stripped, so consumers compare by key identity.
fn key_identity(mounts: &[String], dir: &Path) -> Vec<String> {
    let prefix = format!("{}/", dir.display());
    mounts
        .iter()
        .map(|m| m.replace(&prefix, ""))
        .collect::<Vec<_>>()
}

/// The signing step of `sign` runs on the host, not in a container: the
/// container only checksums images, and with no image files in the fake volume
/// the command ends before it signs anything. What it exposes is the key it
/// resolved, named in its output before the first container call.
fn sign_resolves(engine: &FakeEngine, project: &Path) {
    let out = avocado(engine, project, &["sign", "default"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "sign: output: {text}");
    assert!(
        !text.contains("No signing key configured"),
        "sign: did not resolve `key: k1` by registry name: {text}"
    );
    assert!(
        text.contains("Signing runtime images with key 'k1'"),
        "sign: did not resolve `key: k1` to the registry key k1: {text}"
    );
}

#[test]
fn a_signing_key_named_in_the_registry_resolves_to_the_same_key_in_every_consumer() {
    // Consumers of `runtimes.<n>.signing.key`: `sign` (resolution only, see
    // [`sign_resolves`]), and the two that mount the key into a container:
    // `runtime provision` (against the fake engine, so no device is written)
    // and `sdk run -r`.
    let mounting: [(&str, &[&str]); 2] = [
        ("runtime provision", &["runtime", "provision", "default"]),
        ("sdk run -r", &["sdk", "run", "-r", "default", "-c", ":"]),
    ];

    let mut per_consumer: Vec<(&str, Vec<String>)> = Vec::new();
    {
        let (engine, project) = session(&signing_config());
        create_keys(&engine, project.path(), "sign");
        sign_resolves(&engine, project.path());
    }
    for (who, args) in mounting {
        let (engine, project) = session(&signing_config());
        let (k1, k2) = create_keys(&engine, project.path(), who);

        let before = calls_after(&engine, 0).len();
        succeed(&engine, project.path(), who, args);
        let calls = calls_after(&engine, before);
        let dir = keys_dir(&engine);
        let mounts = key_mounts(&calls, &dir);

        assert!(
            !mounts.is_empty(),
            "{who}: resolved no signing key for `key: k1`; recorded calls: {calls:?}"
        );
        assert!(
            mounts.iter().any(|m| m.contains(&k1)),
            "{who}: did not mount k1 ({k1}); key mounts: {mounts:?}"
        );
        assert!(
            !mounts.iter().any(|m| m.contains(&k2)),
            "{who}: mounted the other key k2 ({k2}); key mounts: {mounts:?}"
        );
        for m in &mounts {
            assert!(m.ends_with(":ro"), "{who}: key mount is not read-only: {m}");
        }
        // Each consumer has its own fresh HOME and so its own key ids; compare
        // the mounted files as <k1>-relative names in the container.
        let identity = key_identity(&mounts, &dir)
            .into_iter()
            .map(|m| m.replace(&k1, "<k1>"))
            .collect();
        per_consumer.push((who, identity));
    }

    let (first, expected) = &per_consumer[0];
    for (who, identity) in &per_consumer[1..] {
        assert_eq!(
            identity, expected,
            "{who} resolved a different signing key than {first}"
        );
    }
}

/// Register keys `k1` and `k2` in the engine's HOME; returns their key ids.
fn create_keys(engine: &FakeEngine, project: &Path, who: &str) -> (String, String) {
    for name in ["k1", "k2"] {
        succeed(
            engine,
            project,
            &format!("{who} (setup)"),
            &["signing-keys", "create", name],
        );
    }
    let registry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(keys_dir(engine).join("keys.json")).unwrap())
            .unwrap();
    let keyid = |name: &str| {
        registry["keys"][name]["keyid"]
            .as_str()
            .unwrap()
            .to_string()
    };
    (keyid("k1"), keyid("k2"))
}

// ---------------------------------------------------------------------------
// Form 2: an extension reached only through depends_on
// ---------------------------------------------------------------------------

/// runtime -> `appext` -> `depends_on: libext`; the runtime never lists
/// `libext`.
fn depends_on_config() -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
runtimes:
  default:
    target: {TARGET}
    extensions:
      - appext
extensions:
  appext:
    version: 1.0.0
    types:
      - sysext
    depends_on:
      - libext
    packages:
      app-pkg: '*'
  libext:
    version: 1.0.0
    types:
      - sysext
    packages:
      lib-pkg: '*'
"
    )
}

#[derive(Clone, Copy)]
enum Reach {
    /// The dependency's own packages reach a dnf install call.
    Installed,
    /// The dependency's sysroot is addressed by a build call.
    Built,
}

#[test]
fn an_extension_reached_only_through_depends_on_is_installed_and_built_by_every_consumer() {
    // (consumer, args, whether it needs `install` first, what it must reach).
    // `ext install` of one extension and of all of them both pull the closure;
    // `build` and `runtime build` enumerate it for building.
    let consumers: [(&str, &[&str], bool, Reach); 5] = [
        ("install", &["install"], false, Reach::Installed),
        (
            "ext install (all)",
            &["ext", "install"],
            false,
            Reach::Installed,
        ),
        (
            "ext install appext",
            &["ext", "install", "appext"],
            false,
            Reach::Installed,
        ),
        ("build", &["build"], true, Reach::Built),
        (
            "runtime build",
            &["runtime", "build", "default"],
            true,
            Reach::Built,
        ),
    ];

    for (who, args, needs_install, reach) in consumers {
        let (engine, project) = session(&depends_on_config());
        if needs_install {
            succeed(
                &engine,
                project.path(),
                &format!("{who} (setup install)"),
                &["install"],
            );
        }
        let before = calls_after(&engine, 0).len();
        succeed(&engine, project.path(), who, args);
        let calls = calls_after(&engine, before);
        let texts: Vec<String> = calls.iter().map(call_text).collect();

        let (needle, what) = match reach {
            Reach::Installed => ("lib-pkg", "installed"),
            Reach::Built => ("libext", "built"),
        };
        assert!(
            texts.iter().any(|t| t.contains(needle)),
            "{who}: `libext` (reached only through appext's depends_on) was never {what}: \
             no recorded container call mentions `{needle}`"
        );
        // The directly listed extension must still be handled: the closure
        // adds the dependency, it does not replace the root.
        let root = match reach {
            Reach::Installed => "app-pkg",
            Reach::Built => "appext",
        };
        if who != "runtime build" {
            assert!(
                texts.iter().any(|t| t.contains(root)),
                "{who}: the directly listed `appext` was not handled either"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Form 3: kernel command line
// ---------------------------------------------------------------------------

/// Config skeleton; `kernel` is the top-level `kernel:` block and
/// `runtime_kernel` the runtime's, each already indented for its place.
fn kernel_config(kernel: &str, runtime_kernel: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
  packages:
    avocado-sdk-toolchain: '*'
{kernel}runtimes:
  default:
    target: {TARGET}
{runtime_kernel}extensions: {{}}
"
    )
}

/// Every value the recorded container calls were given for variable `name`.
fn exported(calls: &[fake_engine::Call], name: &str) -> Vec<String> {
    let prefix = format!("{name}=");
    let mut found = Vec::new();
    for call in calls {
        for pair in call.argv.windows(2) {
            if pair[0] == "-e" {
                if let Some(value) = pair[1].strip_prefix(&prefix) {
                    found.push(value.to_string());
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

#[test]
fn kernel_cmdline_settings_reach_every_consumer() {
    // The consumers are the two exporters, `runtime build` (the build hook that
    // bakes the line into a UKI) and `runtime provision`, plus the top-level
    // shortcuts that dispatch to them.
    let consumers: [(&str, &[&str]); 4] = [
        ("runtime build", &["runtime", "build", "default"]),
        ("runtime provision", &["runtime", "provision", "default"]),
        ("build", &["build"]),
        ("provision", &["provision", "default"]),
    ];
    // (form, yaml, variable, value every consumer must export, variable that
    // must stay unexported).
    let forms: [(&str, String, &str, &str, &str); 4] = [
        (
            "runtime kernel.cmdline",
            kernel_config("", "    kernel:\n      cmdline: console=rt\n"),
            "AVOCADO_KERNEL_CMDLINE",
            "console=rt",
            "AVOCADO_KERNEL_CMDLINE_EXTRA",
        ),
        (
            "runtime kernel.cmdline_extra",
            kernel_config("", "    kernel:\n      cmdline_extra: quiet\n"),
            "AVOCADO_KERNEL_CMDLINE_EXTRA",
            "quiet",
            "AVOCADO_KERNEL_CMDLINE",
        ),
        (
            "top-level kernel.cmdline",
            kernel_config("kernel:\n  cmdline: console=top\n", ""),
            "AVOCADO_KERNEL_CMDLINE",
            "console=top",
            "AVOCADO_KERNEL_CMDLINE_EXTRA",
        ),
        (
            "top-level kernel.cmdline_extra",
            kernel_config("kernel:\n  cmdline_extra: splash\n", ""),
            "AVOCADO_KERNEL_CMDLINE_EXTRA",
            "splash",
            "AVOCADO_KERNEL_CMDLINE",
        ),
    ];

    for (form, yaml, var, value, other) in &forms {
        for (who, args) in consumers {
            let (engine, project) = session(yaml);
            succeed(&engine, project.path(), who, args);
            let calls = calls_after(&engine, 0);
            assert_eq!(
                exported(&calls, var),
                [*value],
                "{who}: did not export {var}={value} for {form}"
            );
            assert!(
                exported(&calls, other).is_empty(),
                "{who}: exported {other} for {form}, which sets only {var}"
            );
        }
    }
}
