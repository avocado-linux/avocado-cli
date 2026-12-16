//! `avocado load` must keep every create, chmod and write inside the
//! extraction root, and must never copy what a symlink points at.

#![cfg(unix)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tar::{Builder, EntryType, Header};

const SENTINEL_TEXT: &str = "host secret sentinel 7f3a";

struct Fixture {
    engine: FakeEngine,
    work: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            engine: FakeEngine::new(),
            work: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn project(&self) -> PathBuf {
        let p = self.work.path().join("project");
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// A directory outside any extraction root, with a known mode and one file.
    fn outside_dir(&self) -> PathBuf {
        let d = self.work.path().join("outside");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("keep.txt"), "keep").unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn sentinel_file(&self) -> PathBuf {
        let f = self.work.path().join("host-secret.txt");
        fs::write(&f, SENTINEL_TEXT).unwrap();
        f
    }

    fn load(&self, archive: &Path) -> std::process::Output {
        self.load_with(archive, &[])
    }

    fn load_with(&self, archive: &Path, extra: &[&str]) -> std::process::Output {
        let project = self.project();
        let config = project.join("avocado.yaml");
        self.engine
            .command(
                env!("CARGO_BIN_EXE_avocado"),
                &[
                    &["load", "--input", archive.to_str().unwrap()][..],
                    &["--config", config.to_str().unwrap()][..],
                    extra,
                ]
                .concat(),
            )
            .current_dir(&project)
            .output()
            .expect("run avocado load")
    }
}

enum Item<'a> {
    File(&'a str, &'a [u8]),
    Dir(&'a str, u32),
    Symlink(&'a str, &'a str),
    /// Written with the name bytes as given, bypassing the builder's path check.
    RawFile(&'a str, &'a [u8]),
    RawDir(&'a str),
}

fn write_archive(path: &Path, items: &[Item]) {
    let gz = GzEncoder::new(fs::File::create(path).unwrap(), Compression::fast());
    let mut tar = Builder::new(gz);
    let manifest = format!(
        r#"{{"version":1,"created_at":"x","cli_version":"{}","target":"t","container_tool":"docker","volume_contents_path":"volume","include_src":false}}"#,
        env!("CARGO_PKG_VERSION")
    );
    let mut h = Header::new_gnu();
    h.set_size(manifest.len() as u64);
    h.set_mode(0o644);
    tar.append_data(&mut h, "avocado-state/manifest.json", manifest.as_bytes())
        .unwrap();
    let mut h = Header::new_gnu();
    h.set_size(1);
    h.set_mode(0o644);
    tar.append_data(&mut h, "avocado-state/volume/marker", &b"v"[..])
        .unwrap();
    for item in items {
        match item {
            Item::File(name, data) => {
                let mut h = Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                tar.append_data(&mut h, name, *data).unwrap();
            }
            Item::Dir(name, mode) => {
                let mut h = Header::new_gnu();
                h.set_entry_type(EntryType::Directory);
                h.set_size(0);
                h.set_mode(*mode);
                tar.append_data(&mut h, name, std::io::empty()).unwrap();
            }
            Item::Symlink(name, target) => {
                let mut h = Header::new_gnu();
                h.set_entry_type(EntryType::Symlink);
                h.set_size(0);
                h.set_mode(0o777);
                tar.append_link(&mut h, name, target).unwrap();
            }
            Item::RawFile(name, data) => append_raw(&mut tar, name, EntryType::Regular, data),
            Item::RawDir(name) => append_raw(&mut tar, name, EntryType::Directory, b""),
        }
    }
    tar.into_inner().unwrap().finish().unwrap();
}

fn append_raw<W: std::io::Write>(tar: &mut Builder<W>, name: &str, kind: EntryType, data: &[u8]) {
    let mut h = Header::new_gnu();
    h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
    h.set_entry_type(kind);
    h.set_size(data.len() as u64);
    h.set_mode(0o755);
    h.set_cksum();
    tar.append(&h, data).unwrap();
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Every regular file under `dir`, found without following symlinks.
fn regular_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            regular_files(&e.path(), out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn directory_entry_under_an_escaping_symlink_is_rejected_and_touches_nothing() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Symlink("avocado-state/link", outside.to_str().unwrap()),
            Item::Dir("avocado-state/link/sub", 0o700),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains("avocado-state/link/sub"),
        "message must name the entry: {}",
        combined(&out)
    );
    assert_eq!(listing(&outside), ["keep.txt"]);
    assert_eq!(
        fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "keep"
    );
    assert_eq!(
        fs::metadata(&outside).unwrap().permissions().mode() & 0o7777,
        0o755
    );
}

#[test]
fn symlink_to_a_host_file_is_not_copied_into_the_project() {
    let fx = Fixture::new();
    let secret = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink(
                "avocado-state/config/.avocado/leak",
                secret.to_str().unwrap(),
            ),
        ],
    );

    let _ = fx.load(&archive);

    let mut files = Vec::new();
    regular_files(&fx.project(), &mut files);
    for f in files {
        let text = fs::read_to_string(&f).unwrap_or_default();
        assert!(
            !text.contains(SENTINEL_TEXT),
            "{} holds the host file's content",
            f.display()
        );
    }
    assert_eq!(fs::read_to_string(&secret).unwrap(), SENTINEL_TEXT);
}

#[test]
fn file_entry_that_climbs_out_of_the_root_is_rejected_and_named() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[Item::RawFile("../../escaped-file.txt", b"pwned")],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains("../../escaped-file.txt"),
        "message must name the entry: {}",
        combined(&out)
    );
    // The extraction root is a directory under the sandboxed TMPDIR, so two
    // levels up from it is the TMPDIR itself.
    assert!(!fx.engine.tmp().join("escaped-file.txt").exists());
    assert!(!fx
        .engine
        .tmp()
        .parent()
        .unwrap()
        .join("escaped-file.txt")
        .exists());
}

#[test]
fn directory_entry_that_climbs_out_of_the_root_is_rejected_and_named() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(&archive, &[Item::RawDir("../../escaped-dir")]);

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains("../../escaped-dir"),
        "message must name the entry: {}",
        combined(&out)
    );
    assert!(!fx.engine.tmp().join("escaped-dir").exists());
    assert!(!fx
        .engine
        .tmp()
        .parent()
        .unwrap()
        .join("escaped-dir")
        .exists());
}

#[test]
fn in_root_symlink_loads_and_is_recreated_as_a_symlink() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Dir("avocado-state/config/.avocado/usr", 0o755),
            Item::Dir("avocado-state/config/.avocado/usr/lib", 0o755),
            Item::File("avocado-state/config/.avocado/usr/lib/libx.so", b"lib"),
            Item::Symlink("avocado-state/config/.avocado/lib", "usr/lib"),
        ],
    );

    let out = fx.load(&archive);

    assert!(
        out.status.success(),
        "load must succeed: {}",
        combined(&out)
    );
    let link = fx.project().join(".avocado/lib");
    let meta = fs::symlink_metadata(&link).unwrap();
    assert!(meta.file_type().is_symlink(), "lib must stay a symlink");
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("usr/lib"));
    assert_eq!(
        fs::read_to_string(fx.project().join(".avocado/usr/lib/libx.so")).unwrap(),
        "lib"
    );
}

#[test]
fn nested_symlink_to_outside_the_project_under_config_avocado_is_refused() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink(
                "avocado-state/config/.avocado/feeds",
                outside.to_str().unwrap(),
            ),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/feeds"),
        "the error must name the symlink: {}",
        combined(&out)
    );
    assert!(
        fs::symlink_metadata(fx.project().join(".avocado/feeds")).is_err(),
        "the archive planted a symlink under the project's .avocado"
    );
}

#[test]
fn nested_symlink_that_climbs_out_under_src_avocado_is_refused() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/src", 0o755),
            Item::Dir("avocado-state/src/.avocado", 0o755),
            Item::Dir("avocado-state/src/.avocado/sub", 0o755),
            Item::Symlink("avocado-state/src/.avocado/sub/feeds", "../../../outside"),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/sub/feeds"),
        "the error must name the symlink: {}",
        combined(&out)
    );
    assert!(
        fs::symlink_metadata(fx.project().join(".avocado/sub/feeds")).is_err(),
        "the archive planted a symlink under the project's .avocado"
    );
}

#[test]
fn symlinked_avocado_yaml_is_not_copied_into_the_project() {
    let fx = Fixture::new();
    let secret = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config", 0o755),
            Item::Symlink(
                "avocado-state/config/avocado.yaml",
                secret.to_str().unwrap(),
            ),
        ],
    );

    let _ = fx.load(&archive);

    assert!(
        !fx.project().join("avocado.yaml").exists(),
        "a symlinked avocado.yaml must not be restored"
    );
}

#[test]
fn symlinked_src_directory_is_refused_and_pulls_no_host_files_into_the_project() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[Item::Symlink(
            "avocado-state/src",
            outside.to_str().unwrap(),
        )],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains("avocado-state/src"),
        "message must name the entry: {}",
        combined(&out)
    );
    assert!(
        !fx.project().join("keep.txt").exists(),
        "the host directory's files must not be copied into the project"
    );
}

#[test]
fn symlink_planted_by_the_config_restore_is_not_written_through_by_the_src_restore() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink("avocado-state/config/.avocado/x", victim.to_str().unwrap()),
            Item::Dir("avocado-state/src", 0o755),
            Item::Dir("avocado-state/src/.avocado", 0o755),
            Item::File("avocado-state/src/.avocado/x", b"attacker bytes"),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        SENTINEL_TEXT,
        "a file outside the project was overwritten through a symlink the archive planted"
    );
}

#[test]
fn directory_symlink_planted_by_the_config_restore_gets_no_files_from_the_src_restore() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink("avocado-state/config/.avocado/d", outside.to_str().unwrap()),
            Item::Dir("avocado-state/src", 0o755),
            Item::Dir("avocado-state/src/.avocado", 0o755),
            Item::Dir("avocado-state/src/.avocado/d", 0o755),
            Item::File("avocado-state/src/.avocado/d/evil.txt", b"attacker bytes"),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(listing(&outside), ["keep.txt"]);
}

#[test]
fn src_restore_cannot_plant_the_project_avocado_directory_as_a_symlink() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/src", 0o755),
            Item::Symlink("avocado-state/src/.avocado", outside.to_str().unwrap()),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        !fs::symlink_metadata(fx.project().join(".avocado"))
            .is_ok_and(|m| m.file_type().is_symlink()),
        "the archive planted a symlink at the project's .avocado"
    );
}

#[test]
fn config_restore_does_not_write_through_a_project_avocado_symlink() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    std::os::unix::fs::symlink(&outside, fx.project().join(".avocado")).unwrap();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::File("avocado-state/config/.avocado/x.desktop", b"attacker bytes"),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(listing(&outside), ["keep.txt"]);
}

#[test]
fn src_restore_cannot_plant_the_config_file_as_a_symlink() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/src", 0o755),
            Item::Symlink("avocado-state/src/avocado.yaml", victim.to_str().unwrap()),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        !fs::symlink_metadata(fx.project().join("avocado.yaml"))
            .is_ok_and(|m| m.file_type().is_symlink()),
        "the archive planted a symlink at avocado.yaml"
    );
}

#[test]
fn src_restore_cannot_plant_the_volume_state_file_as_a_symlink() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/src", 0o755),
            Item::Symlink("avocado-state/src/.avocado-state", victim.to_str().unwrap()),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        SENTINEL_TEXT,
        "the volume state was written through a symlink the archive planted"
    );
}

#[test]
fn forced_config_restore_does_not_write_through_a_symlinked_avocado_yaml() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    std::os::unix::fs::symlink(&victim, fx.project().join("avocado.yaml")).unwrap();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config", 0o755),
            Item::File("avocado-state/config/avocado.yaml", b"attacker bytes"),
        ],
    );

    let out = fx.load_with(&archive, &["--force"]);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(fs::read_to_string(&victim).unwrap(), SENTINEL_TEXT);
}

#[test]
fn forced_lock_restore_does_not_write_through_a_symlinked_avocado_lock() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    std::os::unix::fs::symlink(&victim, fx.project().join("avocado.lock")).unwrap();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config", 0o755),
            Item::File("avocado-state/config/avocado.lock", b"attacker bytes"),
        ],
    );

    let out = fx.load_with(&archive, &["--force"]);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(fs::read_to_string(&victim).unwrap(), SENTINEL_TEXT);
}

#[test]
fn src_restore_cannot_plant_the_lock_file_as_a_symlink() {
    let fx = Fixture::new();
    let victim = fx.sentinel_file();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/src", 0o755),
            Item::Symlink("avocado-state/src/avocado.lock", victim.to_str().unwrap()),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        !fs::symlink_metadata(fx.project().join("avocado.lock"))
            .is_ok_and(|m| m.file_type().is_symlink()),
        "the archive planted a symlink at avocado.lock"
    );
}

#[test]
fn a_refused_archive_creates_no_volume_and_leaves_the_project_config_alone() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    fs::write(fx.project().join("avocado.yaml"), "old: config\n").unwrap();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config", 0o755),
            Item::File("avocado-state/config/avocado.yaml", b"new: config\n"),
            Item::Dir("avocado-state/src", 0o755),
            Item::Symlink("avocado-state/src/.avocado", outside.to_str().unwrap()),
        ],
    );

    let out = fx.load_with(&archive, &["--force"]);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert_eq!(
        fs::read_to_string(fx.project().join("avocado.yaml")).unwrap(),
        "old: config\n",
        "the config was overwritten before the archive was refused"
    );
    let created: Vec<_> = fx
        .engine
        .calls()
        .into_iter()
        .filter(|c| c.argv.iter().take(2).eq(["volume", "create"].iter()))
        .collect();
    assert!(created.is_empty(), "a volume was created: {created:?}");
}

#[test]
fn archive_without_a_project_avocado_directory_still_loads() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[Item::File(
            "avocado-state/config/avocado.yaml",
            b"default_target: t\n",
        )],
    );

    let out = fx.load(&archive);

    assert!(
        out.status.success(),
        "load must succeed: {}",
        combined(&out)
    );
    assert!(fx.project().join("avocado.yaml").is_file());
}

#[test]
fn unreadable_directory_under_config_avocado_is_refused_and_named() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root reads a mode 000 directory");
        return;
    }
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    // The directory entry comes last: its mode applies after the file inside
    // it was written, so extraction succeeds and the shape check cannot list it.
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::File("avocado-state/config/.avocado/sub/hidden", b"x"),
            Item::Dir("avocado-state/config/.avocado/sub", 0o000),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/sub"),
        "the error must name the directory: {}",
        combined(&out)
    );
    assert!(
        fs::symlink_metadata(fx.project().join(".avocado/sub")).is_err(),
        "the refused archive restored part of the tree"
    );
    assert!(
        fs::read_dir(fx.engine.tmp()).unwrap().next().is_none(),
        "the rejected archive left an unreadable extraction tree behind"
    );
}

#[test]
fn symlink_chain_that_stays_in_the_tree_loads() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::File("avocado-state/config/.avocado/real", b"r"),
            Item::Symlink("avocado-state/config/.avocado/mid", "real"),
            Item::Symlink("avocado-state/config/.avocado/top", "mid"),
        ],
    );

    let out = fx.load(&archive);

    assert!(
        out.status.success(),
        "load must succeed: {}",
        combined(&out)
    );
    assert_eq!(
        fs::read_link(fx.project().join(".avocado/top")).unwrap(),
        Path::new("mid")
    );
}

#[test]
fn symlink_to_a_link_that_leaves_the_tree_is_refused() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink(
                "avocado-state/config/.avocado/mid",
                outside.to_str().unwrap(),
            ),
            Item::Symlink("avocado-state/config/.avocado/top", "mid"),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/mid"),
        "the error must name the escaping link: {}",
        combined(&out)
    );
}

#[test]
fn symlink_that_points_at_its_own_directory_is_refused() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Dir("avocado-state/config/.avocado/sub", 0o755),
            Item::Symlink("avocado-state/config/.avocado/sub/self", "."),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/sub/self"),
        "the error must name the symlink: {}",
        combined(&out)
    );
}

#[test]
fn nested_relative_symlink_inside_the_tree_loads() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Dir("avocado-state/config/.avocado/a", 0o755),
            Item::Dir("avocado-state/config/.avocado/a/b", 0o755),
            Item::File("avocado-state/config/.avocado/a/b/file", b"f"),
            Item::Symlink("avocado-state/config/.avocado/a/link", "b/file"),
        ],
    );

    let out = fx.load(&archive);

    assert!(
        out.status.success(),
        "load must succeed: {}",
        combined(&out)
    );
    let link = fx.project().join(".avocado/a/link");
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("b/file"));
    assert_eq!(fs::read_to_string(&link).unwrap(), "f");
}

/// Staged overlays copy the user's overlay symlinks verbatim, so an absolute
/// `/dev/null` mask or a `../x.service` link is normal there.
const STAGED_LINKS: [(&str, &str); 2] = [
    ("rootfs/etc/systemd/system/masked.service", "/dev/null"),
    ("rootfs/etc/systemd/system/wants/x.service", "../x.service"),
];

fn assert_staging_skipped_under(root: &str, extra_dirs: &[&str]) {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    let names: Vec<String> = STAGED_LINKS
        .iter()
        .map(|(rel, _)| format!("avocado-state/{root}/.avocado/overlay-staging/{rel}"))
        .collect();
    let mut items: Vec<Item> = extra_dirs.iter().map(|d| Item::Dir(d, 0o755)).collect();
    for (name, (_, target)) in names.iter().zip(STAGED_LINKS) {
        items.push(Item::Symlink(name, target));
    }

    write_archive(&archive, &items);
    let out = fx.load(&archive);

    assert!(
        out.status.success(),
        "load must succeed: {}",
        combined(&out)
    );
    assert!(!fx
        .project()
        .join(".avocado/overlay-staging")
        .try_exists()
        .unwrap());
}

#[test]
fn config_restore_skips_staged_overlay_links() {
    assert_staging_skipped_under("config", &["avocado-state/config/.avocado"]);
}

#[test]
fn src_restore_skips_staged_overlay_links() {
    assert_staging_skipped_under("src", &["avocado-state/src", "avocado-state/src/.avocado"]);
}

#[test]
fn unreadable_staging_is_discarded_but_nested_staging_is_restored() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("./avocado-state/config/.avocado/overlay-staging", 0o000),
            Item::File("avocado-state/src/.avocado/sub/overlay-staging/keep", b"ok"),
        ],
    );

    let out = fx.load(&archive);
    assert!(out.status.success(), "{}", combined(&out));
    let tree = fx.project().join(".avocado");
    assert!(!tree.join("overlay-staging").try_exists().unwrap());
    assert_eq!(
        fs::read(tree.join("sub/overlay-staging/keep")).unwrap(),
        b"ok"
    );
}

#[test]
fn restored_links_cannot_alias_existing_overlay_staging() {
    let fx = Fixture::new();
    let archive = fx.work.path().join("a.tar.gz");
    let staged = fx.project().join(".avocado/overlay-staging");
    fs::create_dir_all(&staged).unwrap();
    write_archive(
        &archive,
        &[
            Item::Symlink("avocado-state/config/.avocado/feeds", "alias"),
            Item::Symlink("avocado-state/src/.avocado/alias", "overlay-staging/rootfs"),
        ],
    );

    let out = fx.load(&archive);
    assert!(!out.status.success(), "{}", combined(&out));
    assert!(
        combined(&out).contains(".avocado/alias"),
        "{}",
        combined(&out)
    );
    assert!(!fx.project().join(".avocado/feeds").is_symlink());
    assert!(staged.is_dir());
}

#[test]
fn escaping_links_outside_overlay_staging_are_still_refused() {
    for (name, target) in [
        ("avocado-state/config/.avocado/feeds", "/dev/null"),
        ("avocado-state/config/.avocado/feeds", "../x.service"),
        (
            "avocado-state/config/.avocado/sub/overlay-staging",
            "../x.service",
        ),
    ] {
        let fx = Fixture::new();
        let archive = fx.work.path().join("a.tar.gz");
        write_archive(
            &archive,
            &[
                Item::Dir("avocado-state/config/.avocado", 0o755),
                Item::Dir("avocado-state/config/.avocado/sub", 0o755),
                Item::Symlink(name, target),
            ],
        );

        let out = fx.load(&archive);

        assert!(
            !out.status.success(),
            "{name} -> {target} must be refused: {}",
            combined(&out)
        );
    }
}

#[test]
fn symlinked_overlay_staging_directory_is_still_refused() {
    let fx = Fixture::new();
    let outside = fx.outside_dir();
    let archive = fx.work.path().join("a.tar.gz");
    write_archive(
        &archive,
        &[
            Item::Dir("avocado-state/config/.avocado", 0o755),
            Item::Symlink(
                "avocado-state/config/.avocado/overlay-staging",
                outside.to_str().unwrap(),
            ),
        ],
    );

    let out = fx.load(&archive);

    assert!(!out.status.success(), "load must fail: {}", combined(&out));
}
