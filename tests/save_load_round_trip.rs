//! `avocado save` then `avocado load` on the archive `save` produced, both run
//! as the built binary against the recording fake `docker`. The archive is never
//! hand-built, so these tests cover what `save` really writes for a project's
//! `.avocado` directory and what `load` then does with it.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Output;

const CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: ghcr.io/avocado-framework/avocado-sdk:latest
runtimes:
  rt:
    target: x86_64-unknown-linux-gnu
";

struct Fixture {
    engine: FakeEngine,
    work: tempfile::TempDir,
}

impl Fixture {
    /// The fake answers `docker exec ... tar cf` with a one-file volume stream,
    /// which is all `save` needs from the container.
    fn new() -> Self {
        let engine = FakeEngine::new();
        let mut volume = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        volume.append_data(&mut file, "marker", &b"v"[..]).unwrap();
        fs::write(
            engine.state_dir().join("volume.tar"),
            volume.into_inner().unwrap(),
        )
        .unwrap();
        fs::write(
            engine.state_dir().join("rules"),
            "exec\t0\tvolume.tar\t-\ttar cf\n",
        )
        .unwrap();
        Self {
            engine,
            work: tempfile::tempdir().unwrap(),
        }
    }

    /// A project holding a config, the state file `save` requires and `.avocado`.
    fn project(&self, name: &str) -> PathBuf {
        let p = self.work.path().join(name);
        fs::create_dir_all(p.join(".avocado")).unwrap();
        fs::write(p.join("avocado.yaml"), CONFIG).unwrap();
        fs::write(
            p.join(".avocado-state"),
            format!(
                r#"{{"volume_name":"avocado-vol-test","source_path":"{}","container_tool":"docker"}}"#,
                p.display()
            ),
        )
        .unwrap();
        p
    }

    fn run(&self, project: &Path, args: &[&str]) -> Output {
        self.engine
            .command(env!("CARGO_BIN_EXE_avocado"), args)
            .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
            .current_dir(project)
            .output()
            .expect("run avocado")
    }

    fn save_with(&self, project: &Path, extra: &[&str]) -> PathBuf {
        let archive = self.work.path().join(format!(
            "{}.tar.gz",
            project.file_name().unwrap().to_string_lossy()
        ));
        let out = self.run(
            project,
            &[&["save", "-o", archive.to_str().unwrap()][..], extra].concat(),
        );
        assert!(out.status.success(), "save failed: {}", combined(&out));
        archive
    }

    fn save(&self, project: &Path) -> PathBuf {
        self.save_with(project, &[])
    }

    /// Load `archive` into a project directory that holds nothing yet.
    fn load(&self, archive: &Path) -> (PathBuf, Output) {
        let dest = self.work.path().join("restored");
        fs::create_dir_all(&dest).unwrap();
        let config = dest.join("avocado.yaml");
        let out = self.run(
            &dest,
            &[
                "load",
                "--input",
                archive.to_str().unwrap(),
                "--config",
                config.to_str().unwrap(),
            ],
        );
        (dest, out)
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

struct Saved {
    path: String,
    kind: tar::EntryType,
    data: Vec<u8>,
}

fn entries(archive: &Path) -> Vec<Saved> {
    let gz = flate2::read::GzDecoder::new(fs::File::open(archive).unwrap());
    let mut ar = tar::Archive::new(gz);
    ar.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            Saved {
                path: e.path().unwrap().to_string_lossy().into_owned(),
                kind: e.header().entry_type(),
                data,
            }
        })
        .collect()
}

fn entry<'a>(saved: &'a [Saved], path: &str) -> &'a Saved {
    saved
        .iter()
        .find(|s| s.path.trim_end_matches('/') == path)
        .unwrap_or_else(|| panic!("save wrote no {path}"))
}

/// A staged overlay label as a build leaves it: a `..` link, an absolute link
/// (a masked unit) and a plain file.
fn stage_overlay(avocado: &Path) {
    let label = avocado.join("overlay-staging/rt");
    let wants = label.join("etc/systemd/system/multi-user.target.wants");
    fs::create_dir_all(&wants).unwrap();
    fs::write(label.join("etc/systemd/system/x.service"), "[Service]\n").unwrap();
    symlink("../x.service", wants.join("x.service")).unwrap();
    symlink("/dev/null", label.join("etc/systemd/system/masked.service")).unwrap();
    fs::write(label.join("etc/app.conf"), "plain staged file").unwrap();
}

/// Load must succeed on what `save` wrote for staging, and drop the staging.
fn assert_loads_without_staging(fx: &Fixture, archive: &Path) {
    let (dest, out) = fx.load(archive);

    assert!(out.status.success(), "load failed: {}", combined(&out));
    assert_eq!(
        fs::read_to_string(dest.join(".avocado/cache/x.bin")).unwrap(),
        "cached",
        "the rest of .avocado is restored"
    );
    assert!(
        fs::symlink_metadata(dest.join(".avocado/overlay-staging")).is_err(),
        "generated staging is discarded, the next build recreates it"
    );
}

fn staged_project(fx: &Fixture, name: &str) -> PathBuf {
    let project = fx.project(name);
    let avocado = project.join(".avocado");
    stage_overlay(&avocado);
    fs::create_dir_all(avocado.join("cache")).unwrap();
    fs::write(avocado.join("cache/x.bin"), "cached").unwrap();
    project
}

#[test]
fn save_flattens_staged_overlay_links_and_load_restores_the_project_without_staging() {
    let fx = Fixture::new();
    let project = staged_project(&fx, "staged");

    let archive = fx.save(&project);

    // `save` follows symlinks, so no link survives into the archive. A relative
    // link becomes a copy of its target and /dev/null becomes a device node.
    let saved = entries(&archive);
    let staged = "avocado-state/config/.avocado/overlay-staging/rt/etc";
    let wants = entry(
        &saved,
        &format!("{staged}/systemd/system/multi-user.target.wants/x.service"),
    );
    assert_eq!(wants.kind, tar::EntryType::Regular);
    assert_eq!(wants.data, b"[Service]\n");
    let masked = entry(&saved, &format!("{staged}/systemd/system/masked.service"));
    assert_eq!(masked.kind, tar::EntryType::Char);
    assert_eq!(
        entry(&saved, &format!("{staged}/app.conf")).data,
        b"plain staged file"
    );
    assert!(
        saved.iter().all(|s| s.kind != tar::EntryType::Symlink),
        "save wrote a symlink"
    );

    assert_loads_without_staging(&fx, &archive);
}

#[test]
fn save_include_src_with_staged_overlay_loads_without_staging() {
    let fx = Fixture::new();
    let project = staged_project(&fx, "staged-src");

    let archive = fx.save_with(&project, &["--include-src"]);

    let saved = entries(&archive);
    let masked = entry(
        &saved,
        "avocado-state/src/.avocado/overlay-staging/rt/etc/systemd/system/masked.service",
    );
    assert_eq!(masked.kind, tar::EntryType::Char);

    assert_loads_without_staging(&fx, &archive);
}
