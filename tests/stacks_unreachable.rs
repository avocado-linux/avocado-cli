//! A project whose SDK lives in a stack view, run where stacks cannot run (the helper fails
//! its check, or `AVOCADO_STACKS=off`). The view is not mounted then, so a command that
//! changes the SDK would change the volume's empty directory and report success, while the
//! view comes back untouched once stacks run again. Those commands must refuse instead.

use std::path::Path;
use std::process::{Command, Output};

/// A project on stacks: its `.avocado-state` says the SDK lives in a view.
fn project_on_stacks() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("avocado.yaml"),
        "default_target: qemux86-64\nsdk:\n  image: example.invalid/sdk:1\n",
    )
    .unwrap();
    let state = serde_json::json!({
        "volume_name": "avo-00000000-0000-0000-0000-000000000000",
        "source_path": dir.path(),
        "container_tool": "docker",
        "stacks": true,
    });
    std::fs::write(dir.path().join(".avocado-state"), state.to_string()).unwrap();
    std::fs::create_dir_all(dir.path().join("home")).unwrap();
    dir
}

/// Run `avocado <args>` in `dir` with no docker (the container tool fails every call), a
/// private home and the given `AVOCADO_STACKS`.
fn avocado(dir: &Path, stacks: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_avocado"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir.join("home"))
        .env("AVOCADO_CONTAINER_TOOL", "false")
        .env("AVOCADO_STACKS", stacks)
        .env_remove("AVOCADO_STACKS_HELPER")
        .env_remove("DOCKER_HOST")
        .output()
        .unwrap()
}

fn assert_refused(out: &Output, what: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{what} succeeded: {stderr}");
    assert!(
        stderr.contains("this project's SDK lives in stacks"),
        "{what}: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn cleans_refuse_while_the_stack_view_cannot_be_reached() {
    let dir = project_on_stacks();
    let stacks_root = dir.path().join("stacks");
    let stacks_root = stacks_root.to_str().unwrap();
    // Turned off on purpose, and on but unable to run (the helper's check fails).
    for stacks in ["off", stacks_root] {
        for args in [
            &["sdk", "clean", "-C", "avocado.yaml"][..],
            &[
                "clean",
                "--skip-volumes",
                "--container-tool",
                "false",
                "--stamps",
                "-C",
                "avocado.yaml",
            ][..],
            &["rootfs", "clean", "-C", "avocado.yaml"][..],
            &["initramfs", "clean", "-C", "avocado.yaml"][..],
        ] {
            let out = avocado(dir.path(), stacks, args);
            assert_refused(&out, &format!("AVOCADO_STACKS={stacks} avocado {args:?}"));
        }
    }
}

/// `save` tars the volume directly. Unmounted, the view reads as an empty SDK, and the archive
/// would hold nothing while `save` reported success.
#[cfg(unix)]
#[test]
fn save_refuses_while_the_stack_view_cannot_be_reached() {
    let dir = project_on_stacks();
    let stacks_root = dir.path().join("stacks");
    for stacks in ["off", stacks_root.to_str().unwrap()] {
        let out = avocado(
            dir.path(),
            stacks,
            &[
                "save",
                "-o",
                "out.tar",
                "--container-tool",
                "false",
                "-C",
                "avocado.yaml",
            ],
        );
        assert_refused(&out, &format!("AVOCADO_STACKS={stacks} avocado save"));
        assert!(!dir.path().join("out.tar").exists());
    }
}
