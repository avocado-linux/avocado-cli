//! Residual coverage sweep: behavior tests for production code that the
//! per-command test targets leave uncovered (`load`, `upgrade`, the TUI
//! helpers, small `utils` modules, the container wrapper and config loading).
//!
//! Library calls here read process-wide state (environment variables, the
//! JSON-output flag), so every in-process test takes the one `serial()` lock.

#![cfg(unix)]
// The tests that await while holding `serial()` run on a single-threaded test
// runtime and nothing else awaits that lock, so the guard cannot deadlock.
#![allow(clippy::await_holding_lock)]

#[path = "common/fake_engine.rs"]
mod fake_engine;

use fake_engine::FakeEngine;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Set an environment variable for the life of the guard, then restore it.
struct EnvVar {
    key: &'static str,
    old: Option<std::ffi::OsString>,
}

impl EnvVar {
    fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let old = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, old }
    }

    fn unset(key: &'static str) -> Self {
        let old = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, old }
    }
}

impl Drop for EnvVar {
    fn drop(&mut self) {
        match &self.old {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

/// Serve `routes` (path -> status, body) from a thread per connection; any
/// other path answers 404. Returns the `http://127.0.0.1:PORT` base.
fn serve(routes: Vec<(String, u16, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    spawn_server(listener, Arc::new(routes));
    base
}

fn spawn_server(listener: TcpListener, routes: Arc<Vec<(String, u16, Vec<u8>)>>) {
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            thread::spawn(move || answer(conn, &routes));
        }
    });
}

fn answer(mut conn: TcpStream, routes: &[(String, u16, Vec<u8>)]) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string();
    let (status, body) = routes
        .iter()
        .find(|(p, _, _)| *p == path)
        .map(|(_, s, b)| (*s, b.clone()))
        .unwrap_or((404, b"not found".to_vec()));
    match status {
        // Drop the connection without answering.
        0 => {}
        // Hold the connection open without answering.
        HOLD => thread::sleep(std::time::Duration::from_secs(30)),
        // A 200 with no Content-Length, sent in chunks.
        CHUNKED => {
            let _ = conn.write_all(
                b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for part in body.chunks(1024) {
                let _ = conn.write_all(format!("{:x}\r\n", part.len()).as_bytes());
                let _ = conn.write_all(part);
                let _ = conn.write_all(b"\r\n");
            }
            let _ = conn.write_all(b"0\r\n\r\n");
        }
        // Announce 1000 bytes, send the body given, then hang up or hold.
        PARTIAL | PARTIAL_HOLD => {
            let _ = conn
                .write_all(b"HTTP/1.1 200 X\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n");
            let _ = conn.write_all(&body);
            let _ = conn.flush();
            if status == PARTIAL_HOLD {
                thread::sleep(std::time::Duration::from_secs(30));
            }
        }
        _ => {
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(reply.as_bytes());
            let _ = conn.write_all(&body);
        }
    }
}

/// Pseudo statuses for `serve` routes.
const HOLD: u16 = 9000;
const CHUNKED: u16 = 1200;
const PARTIAL: u16 = 1300;
const PARTIAL_HOLD: u16 = 1301;

fn project_with(config: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("avocado.yaml");
    std::fs::write(&path, config).unwrap();
    (dir, path)
}

fn avocado(dir: &Path, args: &[&str]) -> Output {
    FakeEngine::new()
        .command(env!("CARGO_BIN_EXE_avocado"), args)
        .current_dir(dir)
        .output()
        .expect("run avocado")
}

// ---------------------------------------------------------------------------
// runtime list / runtime deps
// ---------------------------------------------------------------------------

const RUNTIMES_CONFIG: &str = "default_target: x86_64-unknown-linux-gnu
extensions:
  alpha:
    version: '2.5.0'
  beta: {}
runtimes:
  zeta:
    target: x86_64-unknown-linux-gnu
    extensions:
      - beta
      - alpha
    packages:
      zlib: '1.3'
      aaa-tool:
        version: '4.0'
      bare-tool: {}
  apex:
    target: x86_64-unknown-linux-gnu
";

#[test]
fn runtime_list_prints_runtime_names_sorted_and_counts_them() {
    let (dir, cfg) = project_with(RUNTIMES_CONFIG);
    let out = avocado(
        dir.path(),
        &["runtime", "list", "-C", cfg.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let names: Vec<&str> = stdout
        .lines()
        .filter(|l| *l == "apex" || *l == "zeta")
        .collect();
    assert_eq!(names, ["apex", "zeta"]);
    assert!(
        text(&out).contains("Listed 2 runtime(s)."),
        "{}",
        text(&out)
    );
}

#[test]
fn runtime_list_without_a_runtimes_section_reports_zero() {
    let (dir, cfg) = project_with("default_target: x86_64-unknown-linux-gnu\n");
    let out = avocado(
        dir.path(),
        &["runtime", "list", "-C", cfg.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("Listed 0 runtime(s)."),
        "{}",
        text(&out)
    );
}

#[test]
fn runtime_deps_lists_extensions_before_packages_with_versions() {
    let (dir, cfg) = project_with(RUNTIMES_CONFIG);
    let out = avocado(
        dir.path(),
        &["runtime", "deps", "zeta", "-C", cfg.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<&str> = stdout.lines().filter(|l| l.starts_with('(')).collect();
    assert_eq!(
        rows,
        [
            "(ext) alpha (2.5.0)",
            "(ext) beta (*)",
            "(pkg) aaa-tool (4.0)",
            "(pkg) bare-tool (*)",
            "(pkg) zlib (1.3)",
        ]
    );
    assert!(
        text(&out).contains("Listed 5 dependency(s)."),
        "{}",
        text(&out)
    );
}

#[test]
fn runtime_commands_use_a_supplied_composed_config_instead_of_reading_the_file() {
    use avocado_cli::commands::runtime::deps::RuntimeDepsCommand;
    use avocado_cli::commands::runtime::list::RuntimeListCommand;
    use avocado_cli::utils::config::Config;

    let (dir, cfg) = project_with(RUNTIMES_CONFIG);
    let composed = Arc::new(Config::load_composed(&cfg, None).unwrap());
    let missing = dir.path().join("gone/avocado.yaml");
    let missing = missing.to_str().unwrap().to_string();

    RuntimeListCommand::new(missing.clone())
        .with_composed_config(Arc::clone(&composed))
        .execute()
        .unwrap();
    RuntimeDepsCommand::new(missing.clone(), "zeta".to_string())
        .with_composed_config(composed)
        .execute()
        .unwrap();

    // Without it the same path is read, and does not exist.
    assert!(RuntimeListCommand::new(missing.clone()).execute().is_err());
    assert!(RuntimeDepsCommand::new(missing, "zeta".to_string())
        .execute()
        .is_err());
}

// `main` validates the runtime name before the command runs, so these two
// errors are reachable only through the library.
#[test]
fn runtime_deps_for_an_unknown_runtime_fails_naming_it() {
    use avocado_cli::commands::runtime::deps::RuntimeDepsCommand;
    let (_dir, cfg) = project_with(RUNTIMES_CONFIG);
    let err = RuntimeDepsCommand::new(cfg.to_str().unwrap().to_string(), "ghost".to_string())
        .execute()
        .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "Runtime 'ghost' not found in configuration"
    );
}

#[test]
fn runtime_deps_without_a_runtimes_section_fails() {
    use avocado_cli::commands::runtime::deps::RuntimeDepsCommand;
    let (_dir, cfg) = project_with("default_target: x86_64-unknown-linux-gnu\n");
    let err = RuntimeDepsCommand::new(cfg.to_str().unwrap().to_string(), "ghost".to_string())
        .execute()
        .unwrap_err();
    assert_eq!(format!("{err:#}"), "No runtime configuration found");
}

// ---------------------------------------------------------------------------
// target resolution
// ---------------------------------------------------------------------------

mod target_resolution {
    use super::*;
    use avocado_cli::utils::config::Config;
    use avocado_cli::utils::target::{
        resolve_and_validate_target_with_source, resolve_target_required,
        resolve_target_with_source, TargetSource,
    };

    fn config(yaml: &str) -> Config {
        Config::load_from_yaml_str(yaml).unwrap()
    }

    #[test]
    fn environment_target_beats_the_config_default_and_names_its_source() {
        let _l = serial();
        let _t = EnvVar::set("AVOCADO_TARGET", "env-target");
        let cfg = config("default_target: cfg-target\n");
        let r = resolve_target_with_source(None, &cfg).unwrap();
        assert_eq!(r.target, "env-target");
        assert_eq!(r.source, TargetSource::Environment);
        assert_eq!(
            r.source.to_string(),
            "environment variable (AVOCADO_TARGET)"
        );
    }

    #[test]
    fn config_default_is_used_when_nothing_else_is_given() {
        let _l = serial();
        let _t = EnvVar::unset("AVOCADO_TARGET");
        let cfg = config("default_target: cfg-target\n");
        let r = resolve_target_with_source(None, &cfg).unwrap();
        assert_eq!(r.target, "cfg-target");
        assert_eq!(r.source, TargetSource::Config);
        assert_eq!(r.source.to_string(), "config file (default_target)");
    }

    #[test]
    fn no_target_anywhere_is_none_and_required_fails_with_guidance() {
        let _l = serial();
        let _t = EnvVar::unset("AVOCADO_TARGET");
        let cfg = config("sdk: {}\n");
        assert!(resolve_target_with_source(None, &cfg).is_none());
        let err = resolve_target_required(None, &cfg).unwrap_err().to_string();
        assert!(
            err.contains("No target architecture specified. Use --target, AVOCADO_TARGET env var"),
            "{err}"
        );
        let err = resolve_and_validate_target_with_source(None, &cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains("No target architecture specified"), "{err}");
    }

    #[test]
    fn unsupported_target_lists_the_supported_ones() {
        let _l = serial();
        let _t = EnvVar::unset("AVOCADO_TARGET");
        let cfg = config("supported_targets:\n  - aaa\n  - bbb\n");
        let err = resolve_and_validate_target_with_source(Some("ccc"), &cfg)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "Target 'ccc' is not supported by this configuration. Supported targets: aaa, bbb"
        );
        let ok = resolve_and_validate_target_with_source(Some("bbb"), &cfg).unwrap();
        assert_eq!(ok.source, TargetSource::Cli);
    }
}

// ---------------------------------------------------------------------------
// TUI helpers
// ---------------------------------------------------------------------------

mod tui {
    use super::*;
    use avocado_cli::utils::output_format::JsonOutputGuard;
    use avocado_cli::utils::tui::task_state::TaskState;
    use avocado_cli::utils::tui::{
        clear_active_renderer, create_standalone_tui, get_active_renderer, set_active_renderer,
        TaskId, TaskRenderer, TaskStatus, TuiGuard,
    };

    #[test]
    fn replace_last_line_overwrites_the_newest_line_or_starts_one() {
        let mut state = TaskState::new(TaskId::SdkInstall, "sdk".to_string());
        state.replace_last_line("first".to_string());
        assert_eq!(state.full_output, ["first"]);
        assert_eq!(state.output_ring, ["first"]);
        state.append_line("second".to_string());
        state.replace_last_line("second 50%".to_string());
        assert_eq!(state.full_output, ["first", "second 50%"]);
        assert_eq!(state.output_ring, ["first", "second 50%"]);
    }

    #[test]
    fn the_active_renderer_is_registered_and_cleared() {
        let _l = serial();
        let renderer = Arc::new(TaskRenderer::new(false));
        set_active_renderer(&renderer);
        let got = get_active_renderer().expect("registered");
        assert!(Arc::ptr_eq(&got, &renderer));
        clear_active_renderer();
        assert!(get_active_renderer().is_none());
    }

    #[test]
    fn standalone_tui_is_disabled_when_verbose() {
        let _l = serial();
        let _json = JsonOutputGuard::enable();
        assert!(create_standalone_tui(TaskId::SdkInstall, "sdk", true).is_none());
        assert!(!TuiGuard::new(TaskId::SdkInstall, "sdk", true).is_active());
    }

    #[tokio::test]
    async fn guard_marks_the_task_failed_unless_success_was_recorded() {
        let _l = serial();
        let _json = JsonOutputGuard::enable();
        let guard = TuiGuard::new(TaskId::SdkInstall, "sdk install", false);
        assert!(guard.is_active());
        let ctx = guard.tui_context().expect("active");
        let renderer = Arc::clone(&ctx.renderer);
        assert_eq!(
            renderer.get_task_status(&TaskId::SdkInstall),
            Some(TaskStatus::Running)
        );
        guard.set_error("boom");
        drop(guard);
        assert_eq!(
            renderer.get_task_status(&TaskId::SdkInstall),
            Some(TaskStatus::Failed)
        );
        assert!(get_active_renderer().is_none(), "shutdown clears it");
    }

    #[tokio::test]
    async fn guard_marks_the_task_successful_after_mark_success() {
        let _l = serial();
        let _json = JsonOutputGuard::enable();
        let guard = TuiGuard::new(TaskId::RootfsInstall, "rootfs", false);
        let renderer = Arc::clone(&guard.tui_context().expect("active").renderer);
        guard.mark_success();
        drop(guard);
        assert_eq!(
            renderer.get_task_status(&TaskId::RootfsInstall),
            Some(TaskStatus::Success)
        );
    }
}

// ---------------------------------------------------------------------------
// vm update check
// ---------------------------------------------------------------------------

mod vm_update_check {
    use super::*;
    use avocado_cli::utils::vm_update_check::{check_for_vm_update, VmUpdateStatus};

    fn pointer(version: &str, min_cli: Option<&str>) -> Vec<u8> {
        let min = min_cli
            .map(|m| format!(r#","min_cli_version":"{m}""#))
            .unwrap_or_default();
        format!(
            r#"{{"channel":"stable","version":"{version}","released_at":"2026-01-01T00:00:00Z","platforms":{{"p":{{"manifest_url":"http://x/m.json","base_url":"http://x/"}}}}{min}}}"#
        )
        .into_bytes()
    }

    fn cache_env(dir: &Path) -> (EnvVar, EnvVar, EnvVar) {
        (
            EnvVar::set("XDG_CACHE_HOME", dir),
            EnvVar::set("HOME", dir),
            EnvVar::unset("AVOCADO_NO_UPDATE_CHECK"),
        )
    }

    #[tokio::test]
    async fn a_newer_channel_release_is_reported_and_cached_for_the_next_check() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _env = cache_env(dir.path());
        let base = serve(vec![("/stable.json".into(), 200, pointer("9.0.0", None))]);
        let _b = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &base);

        match check_for_vm_update("stable", Some("1.0.0")).await {
            VmUpdateStatus::Available(u) => {
                assert_eq!(u.pointer.version, "9.0.0");
                assert_eq!(u.installed_version.as_deref(), Some("1.0.0"));
            }
            _ => panic!("expected an available update"),
        }

        // The answer comes from the cache now: the server is gone.
        let dead = serve(vec![]);
        let _b2 = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &dead);
        match check_for_vm_update("stable", Some("1.0.0")).await {
            VmUpdateStatus::Available(u) => assert_eq!(u.pointer.version, "9.0.0"),
            _ => panic!("expected the cached update"),
        }
    }

    #[tokio::test]
    async fn the_installed_release_is_no_update() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _env = cache_env(dir.path());
        let base = serve(vec![("/stable.json".into(), 200, pointer("2.0.0", None))]);
        let _b = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &base);
        assert!(matches!(
            check_for_vm_update("stable", Some("2.0.0")).await,
            VmUpdateStatus::NoUpdate
        ));
    }

    #[tokio::test]
    async fn a_release_needing_a_newer_cli_is_reported_as_cli_too_old() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _env = cache_env(dir.path());
        let base = serve(vec![(
            "/stable.json".into(),
            200,
            pointer("9.0.0", Some("999.0.0")),
        )]);
        let _b = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &base);
        match check_for_vm_update("stable", None).await {
            VmUpdateStatus::CliTooOld { message, remote } => {
                assert_eq!(remote, "9.0.0");
                assert!(
                    message.contains("requires avocado-cli >= 999.0.0"),
                    "{message}"
                );
            }
            _ => panic!("expected CliTooOld"),
        }
    }

    #[tokio::test]
    async fn an_unreachable_channel_degrades_to_no_update() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _env = cache_env(dir.path());
        let base = serve(vec![("/stable.json".into(), 500, b"oops".to_vec())]);
        let _b = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &base);
        assert!(matches!(
            check_for_vm_update("stable", None).await,
            VmUpdateStatus::NoUpdate
        ));
    }

    #[tokio::test]
    async fn the_opt_out_variable_skips_the_check_without_touching_the_network() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _env = cache_env(dir.path());
        let _off = EnvVar::set("AVOCADO_NO_UPDATE_CHECK", "1");
        let base = serve(vec![("/stable.json".into(), 200, pointer("9.0.0", None))]);
        let _b = EnvVar::set("AVOCADO_VM_CHANNEL_URL_BASE", &base);
        assert!(matches!(
            check_for_vm_update("stable", None).await,
            VmUpdateStatus::NoUpdate
        ));
    }
}

// ---------------------------------------------------------------------------
// avocado load
// ---------------------------------------------------------------------------

mod load {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::fs;
    use tar::{Builder, EntryType, Header};

    enum E<'a> {
        File(&'a str, &'a [u8]),
        Dir(&'a str),
        Symlink(&'a str, &'a str),
        Hardlink(&'a str, &'a str),
    }

    fn manifest(version: u32, cli_version: &str) -> String {
        format!(
            r#"{{"version":{version},"created_at":"x","cli_version":"{cli_version}","target":"qemux86-64","container_tool":"docker","volume_contents_path":"volume","include_src":false}}"#
        )
    }

    fn write_archive(path: &Path, manifest: &str, entries: &[E]) {
        let gz = GzEncoder::new(fs::File::create(path).unwrap(), Compression::fast());
        let mut tar = Builder::new(gz);
        let mut h = Header::new_gnu();
        h.set_size(manifest.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, "avocado-state/manifest.json", manifest.as_bytes())
            .unwrap();
        for e in entries {
            let mut h = Header::new_gnu();
            match e {
                E::File(name, data) => {
                    h.set_size(data.len() as u64);
                    h.set_mode(0o644);
                    tar.append_data(&mut h, name, *data).unwrap();
                }
                E::Dir(name) => {
                    h.set_entry_type(EntryType::Directory);
                    h.set_size(0);
                    h.set_mode(0o755);
                    tar.append_data(&mut h, name, std::io::empty()).unwrap();
                }
                E::Symlink(name, target) => {
                    h.set_entry_type(EntryType::Symlink);
                    h.set_size(0);
                    h.set_mode(0o777);
                    tar.append_link(&mut h, name, target).unwrap();
                }
                E::Hardlink(name, target) => {
                    h.set_entry_type(EntryType::Link);
                    h.set_size(0);
                    h.set_mode(0o644);
                    tar.append_link(&mut h, name, target).unwrap();
                }
            }
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    fn current_manifest() -> String {
        manifest(1, env!("CARGO_PKG_VERSION"))
    }

    const VOLUME_MARKER: E<'static> = E::File("avocado-state/volume/marker", b"v");

    struct Fx {
        engine: FakeEngine,
        work: tempfile::TempDir,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                engine: FakeEngine::new(),
                work: tempfile::tempdir().unwrap(),
            }
        }

        fn project(&self) -> PathBuf {
            let p = self.work.path().join("project");
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn archive(&self, manifest: &str, entries: &[E]) -> PathBuf {
            let p = self.work.path().join("state.tar.gz");
            write_archive(&p, manifest, entries);
            p
        }

        fn load_args(&self, archive: &Path, extra: &[&str]) -> Output {
            let project = self.project();
            let cfg = project.join("avocado.yaml");
            let mut args = vec![
                "load",
                "--input",
                archive.to_str().unwrap(),
                "--config",
                cfg.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            self.engine
                .command(env!("CARGO_BIN_EXE_avocado"), &args)
                .current_dir(&project)
                .output()
                .unwrap()
        }

        fn load(&self, archive: &Path) -> Output {
            self.load_args(archive, &[])
        }

        fn state_volume(&self) -> String {
            let state = fs::read_to_string(self.project().join(".avocado-state")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&state).unwrap();
            v["volume_name"].as_str().unwrap().to_string()
        }
    }

    #[test]
    fn a_loaded_state_records_the_new_volume_and_streams_the_volume_entries() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                E::Dir("avocado-state/volume"),
                E::Dir("avocado-state/volume/usr"),
                VOLUME_MARKER,
                E::Hardlink("avocado-state/volume/hard", "avocado-state/volume/marker"),
                E::Symlink("avocado-state/volume/soft", "marker"),
            ],
        );
        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("Loaded state for target 'qemux86-64' into volume 'avo-"),
            "{}",
            text(&out)
        );
        let volume = fx.state_volume();
        let calls = fx.engine.calls();
        let run = calls
            .iter()
            .find(|c| c.argv.first().map(String::as_str) == Some("run"))
            .expect("import run");
        assert!(
            run.argv.contains(&format!("{volume}:/data")),
            "{:?}",
            run.argv
        );
        let mut tar = tar::Archive::new(&run.stdin[..]);
        let mut seen: Vec<(String, bool, Option<String>)> = tar
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let link = e
                    .link_name()
                    .unwrap()
                    .map(|l| l.to_string_lossy().into_owned());
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    e.header().entry_type().is_dir(),
                    link,
                )
            })
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                (".".to_string(), true, None),
                ("hard".to_string(), false, Some("marker".to_string())),
                ("marker".to_string(), false, None),
                ("soft".to_string(), false, Some("marker".to_string())),
                ("usr".to_string(), true, None),
            ]
        );
    }

    #[test]
    fn loading_over_an_existing_state_needs_force_and_keeps_the_old_volume() {
        let fx = Fx::new();
        let archive = fx.archive(&current_manifest(), &[VOLUME_MARKER]);
        assert!(fx.load(&archive).status.success());
        let first = fx.state_volume();

        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains(&format!(
                "Volume '{first}' already exists for this project. Use --force to overwrite."
            )),
            "{}",
            text(&out)
        );
        assert_eq!(fx.state_volume(), first);

        let out = fx.load_args(&archive, &["--force"]);
        assert!(out.status.success(), "{}", text(&out));
        assert_ne!(fx.state_volume(), first);
        assert!(
            fx.engine
                .calls()
                .iter()
                .any(|c| c.argv == ["volume", "rm", first.as_str()]),
            "the replaced volume must be removed"
        );
    }

    #[test]
    fn a_future_archive_version_is_refused() {
        let fx = Fx::new();
        let archive = fx.archive(&manifest(2, env!("CARGO_PKG_VERSION")), &[VOLUME_MARKER]);
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Unsupported archive version: 2 (this CLI supports version 1)"),
            "{}",
            text(&out)
        );
        assert!(!fx.project().join(".avocado-state").exists());
    }

    #[test]
    fn an_archive_from_another_cli_version_warns_and_still_loads() {
        let fx = Fx::new();
        let archive = fx.archive(&manifest(1, "0.0.1"), &[VOLUME_MARKER]);
        let out = fx.load_args(&archive, &["--verbose"]);
        assert!(out.status.success(), "{}", text(&out));
        let t = text(&out);
        assert!(
            t.contains(&format!(
                "Archive was created with CLI v0.0.1, current is v{}",
                env!("CARGO_PKG_VERSION")
            )),
            "{t}"
        );
        assert!(t.contains("Loading state from"), "{t}");
        assert!(t.contains("Creating volume 'avo-"), "{t}");
    }

    #[test]
    fn a_failing_volume_create_fails_the_load_with_the_engine_message() {
        let mut fx = Fx::new();
        fx.engine.rule("volume create", 1, "", "no space left");
        let archive = fx.archive(&current_manifest(), &[VOLUME_MARKER]);
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to create volume: no space left"),
            "{}",
            text(&out)
        );
        assert!(!fx.project().join(".avocado-state").exists());
    }

    #[test]
    fn an_archive_without_volume_data_is_refused() {
        let fx = Fx::new();
        let archive = fx.archive(&current_manifest(), &[E::File("avocado-state/other", b"x")]);
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Archive does not contain volume data"),
            "{}",
            text(&out)
        );
        assert!(!fx.project().join(".avocado-state").exists());
    }

    #[test]
    fn a_failing_volume_import_removes_the_new_volume_and_reports_the_tar_error() {
        let mut fx = Fx::new();
        fx.engine.rule("run", 3, "", "tar: cannot create /data/x");
        let archive = fx.archive(&current_manifest(), &[VOLUME_MARKER]);
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Volume import failed: tar: cannot create /data/x"),
            "{}",
            text(&out)
        );
        let calls = fx.engine.calls();
        let created = calls
            .iter()
            .find(|c| {
                c.argv
                    .starts_with(&["volume".to_string(), "create".to_string()])
            })
            .expect("volume create");
        let name = created.argv.last().unwrap();
        assert!(
            calls
                .iter()
                .any(|c| c.argv == ["volume", "rm", name.as_str()]),
            "{calls:?}"
        );
        assert!(!fx.project().join(".avocado-state").exists());
    }

    #[test]
    fn a_file_that_is_not_an_archive_is_reported_as_corrupted() {
        let fx = Fx::new();
        let bad = fx.work.path().join("bad.tar.gz");
        fs::write(&bad, b"this is not gzip").unwrap();
        let out = fx.load(&bad);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to extract archive (corrupted or not a valid tar.gz?)"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_missing_input_file_is_named() {
        let fx = Fx::new();
        let out = fx.load(&fx.work.path().join("absent.tar.gz"));
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Input file not found:"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_hard_link_pointing_outside_the_archive_root_is_refused() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::Hardlink("avocado-state/config/steal", "../../etc/passwd"),
            ],
        );
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains(
                "Archive entry links outside the archive root: avocado-state/config/steal"
            ),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn config_files_are_restored_and_an_existing_yaml_is_kept_without_force() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::File("avocado-state/config/avocado.yaml", b"from: archive\n"),
            ],
        );
        let yaml = fx.project().join("avocado.yaml");

        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(fs::read_to_string(&yaml).unwrap(), "from: archive\n");

        fs::write(&yaml, "from: local\n").unwrap();
        let out = fx.load_args(&archive, &["--force"]);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(fs::read_to_string(&yaml).unwrap(), "from: archive\n");

        // A state file from the loads above is in the way of a plain load.
        fs::remove_file(fx.project().join(".avocado-state")).unwrap();
        fs::write(&yaml, "from: local\n").unwrap();
        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(fs::read_to_string(&yaml).unwrap(), "from: local\n");
        assert!(
            text(&out).contains("avocado.yaml already exists, skipping (use --force to overwrite)"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_legacy_lock_file_is_normalized_to_the_top_level_and_the_copy_removed() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::Dir("avocado-state/config/.avocado"),
                E::File("avocado-state/config/.avocado/lock.json", b"{\"legacy\":1}"),
            ],
        );
        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(
            fs::read_to_string(fx.project().join("avocado.lock")).unwrap(),
            "{\"legacy\":1}"
        );
        assert!(!fx.project().join(".avocado/lock.json").exists());
    }

    #[test]
    fn an_existing_lock_file_is_kept_without_force_and_replaced_with_it() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::File("avocado-state/config/avocado.lock", b"archived-lock"),
            ],
        );
        let lock = fx.project().join("avocado.lock");
        fs::write(&lock, "local-lock").unwrap();

        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(fs::read_to_string(&lock).unwrap(), "local-lock");
        assert!(
            text(&out).contains("avocado.lock already exists, skipping (use --force to overwrite)"),
            "{}",
            text(&out)
        );

        fs::remove_file(fx.project().join(".avocado-state")).unwrap();
        let out = fx.load_args(&archive, &["--force"]);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(fs::read_to_string(&lock).unwrap(), "archived-lock");
    }

    #[test]
    fn an_archive_without_a_manifest_is_refused() {
        let fx = Fx::new();
        let bare = fx.work.path().join("bare.tar.gz");
        let gz = GzEncoder::new(fs::File::create(&bare).unwrap(), Compression::fast());
        Builder::new(gz).into_inner().unwrap().finish().unwrap();
        let out = fx.load(&bare);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Archive does not contain avocado-state/manifest.json"),
            "{}",
            text(&out)
        );

        let empty = fx.work.path().join("empty.tar.gz");
        fs::write(&empty, b"").unwrap();
        let out = fx.load(&empty);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to extract archive (corrupted or not a valid tar.gz?)"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_gzip_stream_that_is_not_a_tar_is_reported_as_corrupted() {
        let fx = Fx::new();
        let junk = fx.work.path().join("junk.tar.gz");
        let mut gz = GzEncoder::new(fs::File::create(&junk).unwrap(), Compression::fast());
        gz.write_all(&[0xffu8; 1024]).unwrap();
        gz.finish().unwrap();
        let out = fx.load(&junk);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to extract archive (corrupted or not a valid tar.gz?)"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_missing_container_tool_fails_the_volume_create() {
        let fx = Fx::new();
        let archive = fx.archive(&current_manifest(), &[VOLUME_MARKER]);
        let out = fx.load_args(&archive, &["--container-tool", "/nonexistent/docker"]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to create Docker volume"),
            "{}",
            text(&out)
        );
        assert!(!fx.project().join(".avocado-state").exists());
    }

    #[test]
    fn a_dot_prefixed_directory_entry_is_unpacked_like_any_other() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::Dir("./avocado-state/config/.avocado"),
                E::File("avocado-state/config/.avocado/note", b"n"),
            ],
        );
        let out = fx.load(&archive);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(
            fs::read_to_string(fx.project().join(".avocado/note")).unwrap(),
            "n"
        );
    }

    #[test]
    fn restore_failures_name_the_part_that_could_not_be_written() {
        // avocado.yaml: the destination is a directory.
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::File("avocado-state/config/avocado.yaml", b"a: b\n"),
            ],
        );
        fs::create_dir(fx.project().join("avocado.yaml")).unwrap();
        let out = fx.load_args(&archive, &["--force"]);
        assert!(!out.status.success());
        assert!(text(&out).contains("Failed to restore"), "{}", text(&out));

        // .avocado/: the destination is a file.
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::File("avocado-state/config/.avocado/x", b"x"),
            ],
        );
        fs::write(fx.project().join(".avocado"), "in the way").unwrap();
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to restore .avocado/ directory"),
            "{}",
            text(&out)
        );

        // src_dir: a file where the archive has a directory.
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[VOLUME_MARKER, E::File("avocado-state/src/app/main.c", b"c")],
        );
        fs::write(fx.project().join("app"), "in the way").unwrap();
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Failed to restore src_dir"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_symlinked_lock_file_is_refused() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::Symlink("avocado-state/config/avocado.lock", "/etc/hostname"),
            ],
        );
        let out = fx.load(&archive);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("Archive entry is a symlink, not a file: avocado.lock"),
            "{}",
            text(&out)
        );
        assert!(!fx.project().join("avocado.lock").exists());
    }

    #[test]
    fn an_included_src_dir_is_restored_into_the_project() {
        let fx = Fx::new();
        let archive = fx.archive(
            &current_manifest(),
            &[
                VOLUME_MARKER,
                E::Dir("avocado-state/src"),
                E::File("avocado-state/src/app/main.c", b"int main;"),
            ],
        );
        let out = fx.load_args(&archive, &["--verbose"]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("Restoring src_dir..."),
            "{}",
            text(&out)
        );
        assert_eq!(
            fs::read_to_string(fx.project().join("app/main.c")).unwrap(),
            "int main;"
        );
    }

    #[test]
    fn a_relative_config_path_records_the_absolute_project_dir_in_the_state() {
        let fx = Fx::new();
        let archive = fx.archive(&current_manifest(), &[VOLUME_MARKER]);
        let project = fx.project();
        fs::create_dir_all(project.join("sub")).unwrap();
        let out = fx
            .engine
            .command(
                env!("CARGO_BIN_EXE_avocado"),
                &[
                    "load",
                    "--input",
                    archive.to_str().unwrap(),
                    "--config",
                    "sub/avocado.yaml",
                ],
            )
            .current_dir(&project)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        let state = fs::read_to_string(project.join("sub/.avocado-state")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&state).unwrap();
        let recorded = fs::canonicalize(v["source_path"].as_str().unwrap()).unwrap();
        assert_eq!(recorded, fs::canonicalize(project.join("sub")).unwrap());

        // And a bare file name resolves against the working directory.
        fs::remove_file(project.join("sub/.avocado-state")).unwrap();
        let out = fx
            .engine
            .command(
                env!("CARGO_BIN_EXE_avocado"),
                &[
                    "load",
                    "--input",
                    archive.to_str().unwrap(),
                    "--config",
                    "avocado.yaml",
                ],
            )
            .current_dir(&project)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        let state = fs::read_to_string(project.join(".avocado-state")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&state).unwrap();
        let recorded = fs::canonicalize(v["source_path"].as_str().unwrap()).unwrap();
        assert_eq!(recorded, fs::canonicalize(&project).unwrap());
    }
}

// ---------------------------------------------------------------------------
// avocado upgrade
// ---------------------------------------------------------------------------

mod upgrade {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const TAG: &str = "v99.0.0";
    const OLD_EXE: &str = "#!/bin/sh\necho old-avocado\n";
    const GOOD_EXE: &str = "#!/bin/sh\necho avocado 99.0.0\n";

    fn archive_name() -> String {
        format!("avocado-{TAG}_{}.tar.gz", env!("TARGET"))
    }

    enum Member<'a> {
        File(&'a str, &'a [u8]),
        Dir(&'a str),
    }

    fn make_archive(members: &[Member]) -> Vec<u8> {
        let mut raw = Vec::new();
        {
            let mut b = tar::Builder::new(&mut raw);
            for m in members {
                let mut h = tar::Header::new_gnu();
                match m {
                    Member::File(name, data) => {
                        h.set_size(data.len() as u64);
                        h.set_mode(0o755);
                        b.append_data(&mut h, name, *data).unwrap();
                    }
                    Member::Dir(name) => {
                        h.set_entry_type(tar::EntryType::Directory);
                        h.set_size(0);
                        h.set_mode(0o755);
                        b.append_data(&mut h, name, std::io::empty()).unwrap();
                    }
                }
            }
            b.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    }

    fn sha(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn release_json(base: &str, tag: &str, with_assets: bool) -> Vec<u8> {
        let name = archive_name();
        let assets = if with_assets {
            format!(
                r#"{{"name":"{name}","browser_download_url":"{base}/dl/{name}"}},{{"name":"{name}.sha256","browser_download_url":"{base}/dl/{name}.sha256"}}"#
            )
        } else {
            String::new()
        };
        format!(r#"{{"tag_name":"{tag}","assets":[{assets}]}}"#).into_bytes()
    }

    struct Release {
        base: String,
    }

    /// A release serving `archive` with `checksum_body` as its checksum file.
    fn release(archive: Vec<u8>, checksum_body: Vec<u8>) -> Release {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let name = archive_name();
        let routes = vec![
            (
                "/releases/latest".to_string(),
                200,
                release_json(&base, TAG, true),
            ),
            (format!("/dl/{name}"), 200, archive),
            (format!("/dl/{name}.sha256"), 200, checksum_body),
        ];
        spawn_server(listener, Arc::new(routes));
        Release { base }
    }

    fn good_release(script: &str) -> Release {
        let archive = make_archive(&[Member::File("./avocado", script.as_bytes())]);
        let sum = format!("{}  {}\n", sha(&archive), archive_name());
        release(archive, sum.into_bytes())
    }

    /// A server whose release JSON is valid and whose checksum file is the
    /// given pseudo-status route.
    fn release_with_checksum_route(status: u16, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let name = archive_name();
        spawn_server(
            listener,
            Arc::new(vec![
                (
                    "/releases/latest".to_string(),
                    200,
                    release_json(&base, TAG, true),
                ),
                (format!("/dl/{name}.sha256"), status, body),
            ]),
        );
        base
    }

    struct Install {
        dir: tempfile::TempDir,
        exe: PathBuf,
    }

    impl Install {
        fn new() -> Self {
            Self::at("install")
        }

        fn at(sub: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let exe = dir.path().join(sub).join("avocado");
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(&exe, OLD_EXE).unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir, exe }
        }

        fn run(&self, base: &str, extra: &[&str]) -> Output {
            self.run_with(base, &self.exe, None, extra)
        }

        fn run_with(
            &self,
            base: &str,
            exe: &Path,
            timeout_secs: Option<&str>,
            extra: &[&str],
        ) -> Output {
            let mut args = vec!["upgrade"];
            args.extend_from_slice(extra);
            let mut cmd = FakeEngine::new().command(env!("CARGO_BIN_EXE_avocado"), &args);
            cmd.env("AVOCADO_UPGRADE_TEST_BASE_URL", base)
                .env("AVOCADO_UPGRADE_TEST_INSTALL_PATH", exe)
                .env("TMPDIR", self.dir.path());
            if let Some(t) = timeout_secs {
                cmd.env("AVOCADO_UPGRADE_TEST_TIMEOUT_SECS", t);
            }
            cmd.output().unwrap()
        }

        fn exe_text(&self) -> String {
            fs::read_to_string(&self.exe).unwrap()
        }
    }

    #[test]
    fn a_release_equal_to_the_running_version_is_reported_up_to_date() {
        let inst = Install::new();
        let base = serve(vec![(
            "/releases/latest".into(),
            200,
            release_json("http://127.0.0.1:1", env!("CARGO_PKG_VERSION"), false),
        )]);
        let out = inst.run(&base, &[]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("CLI already up to date"),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn a_release_without_an_archive_for_this_target_is_refused() {
        let inst = Install::new();
        let base = serve(vec![(
            "/releases/latest".into(),
            200,
            release_json("http://127.0.0.1:1", TAG, false),
        )]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains(&format!(
                "version {TAG} does not include a pre-built binary for target {}",
                env!("TARGET")
            )),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn an_unknown_requested_version_is_named_in_the_error() {
        let inst = Install::new();
        let base = serve(vec![]);
        let out = inst.run(&base, &["--version", "v0.0.1"]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("No releases match version 'v0.0.1'"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_requested_version_is_looked_up_by_tag() {
        let inst = Install::new();
        let base = serve(vec![(
            "/releases/tags/v99.0.0".into(),
            200,
            release_json("http://127.0.0.1:1", env!("CARGO_PKG_VERSION"), false),
        )]);
        let out = inst.run(&base, &["--version", "v99.0.0"]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(
            text(&out).contains("CLI already up to date"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_failing_latest_lookup_reports_the_status() {
        let inst = Install::new();
        let base = serve(vec![]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(text(&out).contains("HTTP status 404"), "{}", text(&out));
    }

    #[test]
    fn a_release_document_cut_short_by_the_server_fails_the_lookup() {
        let inst = Install::new();
        let base = serve(vec![(
            "/releases/latest".into(),
            PARTIAL,
            b"{\"tag".to_vec(),
        )]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        let t = text(&out);
        assert!(t.contains("release lookup failed for"), "{t}");
        assert!(t.contains("Error while downloading file"), "{t}");
    }

    #[test]
    fn a_release_document_that_stalls_midway_times_out() {
        let inst = Install::new();
        let base = serve(vec![(
            "/releases/latest".into(),
            PARTIAL_HOLD,
            b"{\"tag".to_vec(),
        )]);
        let out = inst.run_with(&base, &inst.exe, Some("1"), &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("download timed out after 1s with no data"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn an_unreadable_release_document_fails_the_lookup() {
        let inst = Install::new();
        let base = serve(vec![("/releases/latest".into(), 200, b"<html>".to_vec())]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("release lookup returned an unreadable response from"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_release_lookup_that_never_answers_times_out() {
        let inst = Install::new();
        let base = serve(vec![("/releases/latest".into(), HOLD, vec![])]);
        let out = inst.run_with(&base, &inst.exe, Some("1"), &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("release lookup timed out after 1s with no data from"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn asset_urls_outside_the_override_host_are_refused() {
        let inst = Install::new();
        let name = archive_name();
        let json = format!(
            r#"{{"tag_name":"{TAG}","assets":[{{"name":"{name}","browser_download_url":"https://example.invalid/{name}"}},{{"name":"{name}.sha256","browser_download_url":"https://example.invalid/{name}.sha256"}}]}}"#
        );
        let base = serve(vec![("/releases/latest".into(), 200, json.into_bytes())]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains(&format!(
                "refusing asset URL 'https://example.invalid/{name}': outside the test override host"
            )),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn an_asset_url_that_is_not_a_url_is_refused() {
        let inst = Install::new();
        let name = archive_name();
        let json = format!(
            r#"{{"tag_name":"{TAG}","assets":[{{"name":"{name}","browser_download_url":"not a url"}},{{"name":"{name}.sha256","browser_download_url":"not a url"}}]}}"#
        );
        let base = serve(vec![("/releases/latest".into(), 200, json.into_bytes())]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("invalid asset URL 'not a url'"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn an_empty_checksum_file_refuses_the_install() {
        let inst = Install::new();
        let archive = make_archive(&[Member::File("./avocado", GOOD_EXE.as_bytes())]);
        let rel = release(archive, b"  \n".to_vec());
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("checksum file is empty"),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn a_checksum_file_that_is_not_a_sha256_digest_refuses_the_install() {
        let inst = Install::new();
        let archive = make_archive(&[Member::File("./avocado", GOOD_EXE.as_bytes())]);
        let rel = release(archive, b"nothex  file\n".to_vec());
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("checksum file does not start with a SHA-256 hex digest"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn an_oversized_checksum_file_is_rejected_by_its_declared_length() {
        let inst = Install::new();
        let archive = make_archive(&[Member::File("./avocado", GOOD_EXE.as_bytes())]);
        let rel = release(archive, vec![b'a'; 5000]);
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("response is 5000 bytes, over the 4096 byte limit"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn an_oversized_checksum_body_without_a_length_is_cut_off_while_streaming() {
        let inst = Install::new();
        let base = release_with_checksum_route(CHUNKED, vec![b'a'; 6000]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("response is over the 4096 byte limit"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_checksum_download_that_drops_the_connection_fails_the_request() {
        let inst = Install::new();
        let base = release_with_checksum_route(0, vec![]);
        let out = inst.run(&base, &[]);
        assert!(!out.status.success());
        assert!(text(&out).contains("Failed to GET from"), "{}", text(&out));
    }

    #[test]
    fn an_archive_without_an_avocado_executable_leaves_the_install_alone() {
        let inst = Install::new();
        let archive = make_archive(&[Member::Dir("./docs"), Member::File("./README", b"hi")]);
        let sum = format!("{}  x\n", sha(&archive));
        let rel = release(archive, sum.into_bytes());
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("the downloaded archive does not contain an avocado executable"),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
        let names: Vec<_> = fs::read_dir(inst.exe.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["avocado"], "no staged file may be left behind");
    }

    #[test]
    fn an_install_directory_that_does_not_exist_reports_the_write_error() {
        let inst = Install::new();
        let rel = good_release(GOOD_EXE);
        let missing = inst.dir.path().join("gone/avocado");
        let out = inst.run_with(&rel.base, &missing, None, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains(&format!(
                "CLI failed to upgrade: error writing to {}:",
                missing.display()
            )),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_read_only_install_directory_reports_permission_denied() {
        let inst = Install::new();
        let dir = inst.exe.parent().unwrap().to_path_buf();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        // A privileged user can write anyway; the case cannot arise there.
        let writable = fs::write(dir.join("probe"), b"x").is_ok();
        let rel = good_release(GOOD_EXE);
        let out = inst.run(&rel.base, &[]);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            return;
        }
        assert!(!out.status.success());
        assert!(
            text(&out).contains(&format!(
                "CLI failed to upgrade: permission denied writing to {}",
                inst.exe.display()
            )),
            "{}",
            text(&out)
        );
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn an_install_path_without_a_parent_is_refused() {
        let inst = Install::new();
        let rel = good_release(GOOD_EXE);
        let out = inst.run_with(&rel.base, Path::new("/"), None, &[]);
        assert!(!out.status.success());
        assert!(
            text(&out).contains("/ has no parent directory"),
            "{}",
            text(&out)
        );
    }

    #[test]
    fn a_new_executable_the_system_cannot_run_is_rolled_back() {
        let inst = Install::new();
        // No shebang and not an object file: exec fails with ENOEXEC.
        let rel = good_release("not an executable");
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        let t = text(&out);
        assert!(
            t.contains("the new executable failed its --version check; the previous executable was restored"),
            "{t}"
        );
        assert!(t.contains("could not run"), "{t}");
        assert_eq!(inst.exe_text(), OLD_EXE);
    }

    #[test]
    fn a_failed_rollback_names_where_the_previous_executable_is() {
        let inst = Install::new();
        // On `--version` it deletes its own backup, then fails.
        let rel = good_release("#!/bin/sh\nrm -f \"$0.bak\"\nexit 1\n");
        let out = inst.run(&rel.base, &[]);
        assert!(!out.status.success());
        let t = text(&out);
        assert!(
            t.contains(
                "failed its --version check and the previous executable could not be restored"
            ),
            "{t}"
        );
        assert!(
            t.contains(&format!("it is at {}.bak", inst.exe.display())),
            "{t}"
        );
    }

    #[test]
    fn a_backup_that_cannot_be_removed_only_warns() {
        let inst = Install::new();
        // On `--version` it swaps its backup for a non-empty directory.
        let rel = good_release(
            "#!/bin/sh\nrm -f \"$0.bak\"\nmkdir \"$0.bak\"\ntouch \"$0.bak/x\"\nexit 0\n",
        );
        let out = inst.run(&rel.base, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let t = text(&out);
        assert!(
            t.contains("warning: could not remove the previous executable"),
            "{t}"
        );
        assert!(t.contains("CLI upgraded successfully (v99.0.0)"), "{t}");
    }

    #[test]
    fn a_homebrew_install_is_told_to_sync_with_brew() {
        let inst = Install::at("Cellar/avocado-cli/1.0.0/bin");
        let rel = good_release(GOOD_EXE);
        let out = inst.run(&rel.base, &[]);
        assert!(out.status.success(), "{}", text(&out));
        let t = text(&out);
        assert!(t.contains("CLI upgraded successfully (v99.0.0)"), "{t}");
        assert!(
            t.contains("Note: Homebrew install detected. Run `brew upgrade avocado-cli`"),
            "{t}"
        );
        assert_eq!(inst.exe_text(), GOOD_EXE);
    }
}

// ---------------------------------------------------------------------------
// lock file
// ---------------------------------------------------------------------------

mod lockfile {
    use avocado_cli::utils::lockfile::{
        parse_provides_output, parse_rpm_query_output, LockFile, RpmQueryConfig, SysrootType,
    };
    use std::collections::HashMap;
    use std::fs;

    fn lock_dir(content: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("avocado.lock"), content).unwrap();
        dir
    }

    fn version(lock: &LockFile, target: &str, sys: &SysrootType, pkg: &str) -> Option<String> {
        lock.get_locked_version(target, sys, pkg).cloned()
    }

    #[test]
    fn a_v1_lock_keeps_rootfs_sysroot_extensions_and_runtimes_and_drops_the_sdk() {
        let dir = lock_dir(
            r#"{"version":1,"targets":{"t":{
                "sdk":{"nativesdk-x":"1"},
                "rootfs":{"base":"1.0"},
                "target-sysroot":{"libc":"2.0"},
                "extensions/app":{"app-pkg":"3.0"},
                "runtimes/main":{"rt-pkg":"4.0"},
                "mystery":{"z":"9"},
                "scalar":5}}}"#,
        );
        let lock = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            version(&lock, "t", &SysrootType::Rootfs, "base").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::TargetSysroot, "libc").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::Extension("app".into()), "app-pkg").as_deref(),
            Some("3.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::Runtime("main".into()), "rt-pkg").as_deref(),
            Some("4.0")
        );
        assert!(
            lock.targets["t"].sdk.is_empty(),
            "the flat v1 sdk is dropped"
        );
        assert_eq!(lock.get_targets(), ["t"]);
    }

    #[test]
    fn a_v2_lock_wraps_extensions_and_turns_fetched_extensions_into_a_source() {
        let dir = lock_dir(
            r#"{"version":2,"targets":{"t":{
                "sdk":{"x86_64":{"sdk-pkg":"1.1"},"junk":7},
                "rootfs":{"base":"1.0"},
                "target-sysroot":{"libc":"2.0"},
                "extensions":{"app":{"app-pkg":"3.0"}},
                "fetched-extensions":{"net":{"net-ext":"5.5"},"odd":{"p":7},"notmap":1},
                "runtimes":{"main":{"rt-pkg":"4.0"},"bad":1}}}}"#,
        );
        let lock = LockFile::load(dir.path()).unwrap();
        let sdk = SysrootType::Sdk("x86_64".into());
        assert_eq!(version(&lock, "t", &sdk, "sdk-pkg").as_deref(), Some("1.1"));
        assert_eq!(
            version(&lock, "t", &SysrootType::Rootfs, "base").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::TargetSysroot, "libc").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::Extension("app".into()), "app-pkg").as_deref(),
            Some("3.0")
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::Runtime("main".into()), "rt-pkg").as_deref(),
            Some("4.0")
        );
        let src = lock
            .get_extension_source("t", "net")
            .expect("fetched extension becomes a source");
        assert_eq!(src.source_type, "package");
        assert_eq!(src.package.as_deref(), Some("net-ext"));
        assert_eq!(src.version.as_deref(), Some("5.5"));
        assert!(!src.implied);
        assert!(
            lock.get_extension_source("t", "odd").is_none(),
            "a non-string version yields no source"
        );
    }

    #[test]
    fn a_v5_lock_wraps_each_runtime_and_skips_targets_without_runtimes() {
        let dir = lock_dir(
            r#"{"version":5,"targets":{
                "with":{"runtimes":{"main":{"rt-pkg":"4.0"}}},
                "none":{"rootfs":{"base":"1.0"}}}}"#,
        );
        let lock = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            version(
                &lock,
                "with",
                &SysrootType::Runtime("main".into()),
                "rt-pkg"
            )
            .as_deref(),
            Some("4.0")
        );
        assert_eq!(
            version(&lock, "none", &SysrootType::Rootfs, "base").as_deref(),
            Some("1.0")
        );
        let mut targets = lock.get_targets();
        targets.sort();
        assert_eq!(targets, ["none", "with"]);
    }

    #[test]
    fn a_v5_lock_with_a_malformed_runtimes_entry_falls_back_to_an_empty_lock() {
        let dir = lock_dir(r#"{"version":5,"targets":{"weird":{"runtimes":7}}}"#);
        let lock = LockFile::load(dir.path()).unwrap();
        assert!(lock.get_targets().is_empty());
    }

    #[test]
    fn a_lock_from_a_newer_cli_is_refused() {
        let dir = lock_dir(r#"{"version":99,"targets":{}}"#);
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert_eq!(
            err,
            "Lock file version 99 is newer than supported version 9. Please upgrade avocado-cli."
        );
    }

    #[test]
    fn a_lock_in_an_unknown_old_format_is_refused() {
        let dir = lock_dir(r#"{"version":9}"#);
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert_eq!(err, "Unable to parse lock file format");
        let dir = lock_dir("not json");
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert!(err.starts_with("Failed to parse lock file:"), "{err}");
    }

    #[test]
    fn a_lock_path_that_is_a_directory_fails_to_read() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("avocado.lock")).unwrap();
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert!(err.starts_with("Failed to read lock file:"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".avocado/lock.json")).unwrap();
        let err = LockFile::load(dir.path()).unwrap_err().to_string();
        assert!(err.contains("lock.json"), "{err}");
    }

    #[test]
    fn a_legacy_lock_is_read_and_replaced_by_the_top_level_file_on_save() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".avocado")).unwrap();
        fs::write(
            dir.path().join(".avocado/lock.json"),
            r#"{"version":8,"targets":{"t":{"rootfs":{"base":"1.0"}}}}"#,
        )
        .unwrap();
        let mut lock = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            version(&lock, "t", &SysrootType::Rootfs, "base").as_deref(),
            Some("1.0")
        );
        lock.set_locked_version("t", &SysrootType::Rootfs, "extra", "2.0");
        lock.save(dir.path()).unwrap();
        assert!(dir.path().join("avocado.lock").is_file());
        assert!(!dir.path().join(".avocado/lock.json").exists());
        let again = LockFile::load(dir.path()).unwrap();
        assert_eq!(
            version(&again, "t", &SysrootType::Rootfs, "base").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            version(&again, "t", &SysrootType::Rootfs, "extra").as_deref(),
            Some("2.0")
        );
    }

    #[test]
    fn saving_fails_with_the_failing_step_when_the_destination_is_unwritable() {
        // The lock directory cannot be created below a regular file.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        fs::write(&file, "x").unwrap();
        let mut lock = LockFile::new();
        let err = lock.save_replacing(&file.join("sub")).unwrap_err();
        assert!(
            format!("{err:#}").contains("Failed to write lock file temp")
                || format!("{err:#}").contains("Failed to create lock file directory"),
            "{err:#}"
        );

        // The temp file's name is taken by a directory.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("avocado.lock.tmp")).unwrap();
        let err = LockFile::new().save_replacing(dir.path()).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("Failed to write lock file temp:"),
            "{err:#}"
        );

        // The lock's own name is taken by a non-empty directory.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("avocado.lock")).unwrap();
        fs::write(dir.path().join("avocado.lock/x"), "x").unwrap();
        let err = LockFile::new().save_replacing(dir.path()).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("Failed to rename lock file temp into place:"),
            "{err:#}"
        );
    }

    fn every_sysroot() -> Vec<SysrootType> {
        vec![
            SysrootType::Sdk("x86_64".into()),
            SysrootType::Rootfs,
            SysrootType::Initramfs,
            SysrootType::TargetSysroot,
            SysrootType::Extension("ext".into()),
            SysrootType::Runtime("rt".into()),
            SysrootType::Kernel("6.1.0".into()),
            SysrootType::RuntimeExtension {
                runtime: "rt".into(),
                extension: "ext".into(),
            },
        ]
    }

    #[test]
    fn every_sysroot_kind_stores_clears_and_drops_packages_with_its_providers() {
        for sys in every_sysroot() {
            let mut lock = LockFile::new();
            lock.set_locked_version("t", &sys, "keep", "1.0");
            lock.set_locked_version("t", &sys, "gone", "2.0");
            lock.set_sysroot_providers(
                "t",
                &sys,
                HashMap::from([("gone".to_string(), vec!["prov 1".to_string()])]),
            );
            assert_eq!(version(&lock, "t", &sys, "gone").as_deref(), Some("2.0"));

            lock.remove_packages_from_sysroot("t", &sys, &["gone".to_string()]);
            assert_eq!(version(&lock, "t", &sys, "gone"), None, "{sys:?}");
            assert_eq!(version(&lock, "t", &sys, "keep").as_deref(), Some("1.0"));
            assert!(
                lock.get_sysroot_providers("t", &sys).is_none(),
                "an emptied providers entry is dropped: {sys:?}"
            );

            lock.clear_sysroot_packages("t", &sys);
            assert_eq!(version(&lock, "t", &sys, "keep"), None, "{sys:?}");
        }
    }

    #[test]
    fn removing_packages_from_an_unknown_target_or_sysroot_changes_nothing() {
        let mut lock = LockFile::new();
        lock.remove_packages_from_sysroot("ghost", &SysrootType::Rootfs, &["a".to_string()]);
        assert!(lock.get_targets().is_empty());
        lock.set_locked_version("t", &SysrootType::Rootfs, "a", "1");
        lock.remove_packages_from_sysroot(
            "t",
            &SysrootType::Sdk("aarch64".into()),
            &["a".to_string()],
        );
        assert_eq!(
            version(&lock, "t", &SysrootType::Rootfs, "a").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn clearing_sections_of_an_unknown_target_is_a_no_op() {
        let mut lock = LockFile::new();
        lock.clear_sdk("ghost");
        lock.clear_rootfs("ghost");
        lock.clear_initramfs("ghost");
        lock.clear_target_sysroot("ghost");
        lock.clear_extension("ghost", "e");
        lock.clear_all_extensions("ghost");
        lock.clear_runtime("ghost", "r");
        lock.clear_all_runtimes("ghost");
        lock.clear_extension_source("ghost", "e");
        lock.clear_all("ghost");
        assert!(lock.is_empty());
    }

    #[test]
    fn clearing_extensions_and_runtimes_also_drops_their_scoped_providers() {
        let prov = || HashMap::from([("n".to_string(), vec!["p 1".to_string()])]);
        let ext = SysrootType::Extension("e".into());
        let scoped = SysrootType::RuntimeExtension {
            runtime: "r".into(),
            extension: "e".into(),
        };
        let rt = SysrootType::Runtime("r".into());
        let mut lock = LockFile::new();
        for s in [&ext, &scoped, &rt] {
            lock.set_locked_version("t", s, "n", "1");
            lock.set_sysroot_providers("t", s, prov());
        }
        lock.set_extension_source(
            "t",
            "e",
            avocado_cli::utils::lockfile::ExtensionSourceLock {
                source_type: "package".into(),
                package: Some("p".into()),
                version: None,
                implied: false,
            },
        );
        lock.clear_extension_source("t", "e");
        assert!(lock.get_extension_source("t", "e").is_none());

        lock.clear_extension("t", "e");
        assert!(lock.get_sysroot_providers("t", &ext).is_none());
        assert!(lock.get_sysroot_providers("t", &scoped).is_none());
        assert!(lock.get_sysroot_providers("t", &rt).is_some());

        lock.set_sysroot_providers("t", &ext, prov());
        lock.set_sysroot_providers("t", &scoped, prov());
        lock.clear_all_extensions("t");
        assert!(lock.get_sysroot_providers("t", &ext).is_none());
        assert!(lock.get_sysroot_providers("t", &scoped).is_none());

        lock.set_sysroot_providers("t", &scoped, prov());
        lock.clear_runtime("t", "r");
        assert!(lock.get_sysroot_providers("t", &rt).is_none());
        assert!(lock.get_sysroot_providers("t", &scoped).is_none());

        lock.set_sysroot_providers("t", &rt, prov());
        lock.clear_all_runtimes("t");
        assert!(lock.get_sysroot_providers("t", &rt).is_none());
    }

    #[test]
    fn extension_packages_fall_back_to_the_runtime_scoped_install() {
        let mut lock = LockFile::new();
        let scoped = SysrootType::RuntimeExtension {
            runtime: "r".into(),
            extension: "e".into(),
        };
        lock.set_locked_version("t", &scoped, "pkg", "7.0");
        let found = lock.get_extension_packages_any_scope("t", "e").unwrap();
        assert_eq!(found["pkg"].version, "7.0");
        assert!(lock
            .get_extension_packages_any_scope("t", "other")
            .is_none());
        assert!(lock
            .get_extension_packages_any_scope("ghost", "e")
            .is_none());
    }

    fn yaml(s: &str) -> serde_yaml::Value {
        serde_yaml::from_str(s).unwrap()
    }

    #[test]
    fn exact_pin_gate_judges_only_repo_pins_of_the_install_scope() {
        let sys = SysrootType::Extension("e".into());
        let mut lock = LockFile::new();
        lock.set_locked_version("t", &sys, "pinned", "1.2.3-r0");

        // Nothing declared: nothing to gate on.
        assert!(lock.extension_exact_pins_match_lock("t", &sys, None));
        assert!(lock.extension_exact_pins_match_lock("t", &sys, Some(&yaml("version: 1\n"))));

        // Skipped entries never gate: globs, compile and extension deps,
        // mappings without a version, non-string specs, templated names.
        let skipped = yaml(
            "packages:
  globbed: '1.*'
  star: '*'
  built:
    compile: x
    version: '9.9'
  dep:
    extensions: other
    version: '9.9'
  nover:
    note: x
  number: 5
  '{{ avocado.kernel.version }}': '9.9'
  7: '9.9'
",
        );
        assert!(lock.extension_exact_pins_match_lock("t", &sys, Some(&skipped)));

        let matching = yaml("packages:\n  pinned:\n    version: '1.2.3-r0'\n");
        assert!(lock.extension_exact_pins_match_lock("t", &sys, Some(&matching)));

        let drift = yaml("packages:\n  pinned: '9.9.9'\n");
        assert!(!lock.extension_exact_pins_match_lock("t", &sys, Some(&drift)));

        let unlocked = yaml("packages:\n  fresh: '1.0'\n");
        assert!(!lock.extension_exact_pins_match_lock("t", &sys, Some(&unlocked)));
    }

    #[test]
    fn rpm_query_commands_export_the_configured_rpm_directories() {
        let cfg = RpmQueryConfig {
            rpm_etcconfigdir: Some("/etc/x".into()),
            rpm_configdir: Some("/lib/rpm".into()),
            root_path: Some("/sysroot".into()),
        };
        assert_eq!(
            cfg.build_query_command(&["a".to_string(), "b".to_string()]),
            "(unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; export RPM_ETCCONFIGDIR=\"/etc/x\"; \
             export RPM_CONFIGDIR=\"/lib/rpm\"; rpm -q --root=\"/sysroot\" --qf \
             '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\\n' a b) || true"
        );
        let native = RpmQueryConfig {
            root_path: None,
            ..cfg
        };
        assert_eq!(
            native.build_query_command(&["a".to_string()]),
            "RPM_ETCCONFIGDIR=\"/etc/x\" RPM_CONFIGDIR=\"/lib/rpm\" rpm -q --qf \
             '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\\n' a || true"
        );
        assert_eq!(
            native.build_query_all_command("--qf X"),
            "RPM_ETCCONFIGDIR=\"/etc/x\" RPM_CONFIGDIR=\"/lib/rpm\" rpm -qa --qf X"
        );
    }

    #[test]
    fn rpm_and_provides_output_skip_noise_and_deduplicate() {
        let parsed = parse_rpm_query_output(
            "good 1.0-r0\n[warning] 2\nname=thing 3\n\n  spaced 4.1  \nsingle\n",
        );
        assert_eq!(parsed.len(), 2, "{parsed:?}");
        assert_eq!(parsed["good"], "1.0-r0");
        assert_eq!(parsed["spaced"], "4.1");

        let provides = parse_provides_output(
            "orphan 1\n@@ virt\nimpl 2.0\nimpl 2.0\nother 3.0\nwarning: x\nthree tokens here\n[noise]\n",
        );
        assert_eq!(provides["virt"], ["impl 2.0", "other 3.0"]);
        assert_eq!(provides.len(), 1);
    }
}

// ---------------------------------------------------------------------------
// extension dependency graph
// ---------------------------------------------------------------------------

mod ext_deps {
    use super::*;
    use avocado_cli::utils::config::Config;
    use avocado_cli::utils::ext_deps::{
        dependency_names, is_rpm_downgrade, rpm_version_constraints, runtime_members,
        DependencyGraph, ExtensionClass, ExtensionDependency, ResolvedClosure,
    };
    use semver::VersionReq;
    use serde_yaml::Value;
    use std::collections::HashSet;

    fn yaml(s: &str) -> Value {
        serde_yaml::from_str(s).unwrap()
    }

    fn entry_err(entry: &str) -> String {
        ExtensionDependency::parse_entry("app", &yaml(entry), "t")
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_class_that_is_not_a_string_is_rejected() {
        let err = ExtensionClass::from_ext_config("app", &yaml("class: 5\n"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "Extension 'app': `class` must be a string, one of 'application' or 'platform'."
        );
        assert_eq!(
            ExtensionClass::from_ext_config("app", &yaml("class: platform\n")).unwrap(),
            ExtensionClass::Platform
        );
    }

    #[test]
    fn malformed_depends_on_entries_name_the_extension_and_the_problem() {
        assert_eq!(
            entry_err("5"),
            "Extension 'app': each `depends_on` entry must be an extension name or a mapping, got a number."
        );
        assert_eq!(
            entry_err("name: 5"),
            "Extension 'app': `depends_on` entry has a non-string `name`."
        );
        assert_eq!(
            entry_err("{name: base, version: 1}"),
            "Extension 'app': `depends_on` entry for 'base' has a non-string `version`. \
             Quote it (e.g. version: \">=1.2.0\")."
        );
        assert_eq!(
            entry_err("{a: '1', b: '2'}"),
            "Extension 'app': ambiguous `depends_on` entry with 2 keys. \
             Use `- { name: <ext>, version: <req> }` for the explicit form."
        );
        assert_eq!(
            entry_err("{5: '1'}"),
            "Extension 'app': `depends_on` entry has a non-string key."
        );
        assert_eq!(
            entry_err("{name: ''}"),
            "Extension 'app': `depends_on` entry has an empty extension name."
        );
        assert!(entry_err("{base: 3}").contains("non-string `version`"));
        assert!(entry_err("{base: '>=oops'}").contains("Invalid version requirement '>=oops'"));
    }

    #[test]
    fn entry_type_errors_say_what_kind_of_value_was_found() {
        for (entry, kind) in [("~", "null"), ("true", "a boolean"), ("[a, b]", "a list")] {
            assert_eq!(
                entry_err(entry),
                format!(
                    "Extension 'app': each `depends_on` entry must be an extension name or a mapping, got {kind}."
                ),
                "{entry}"
            );
        }
        let err = DependencyGraph::from_extensions_section(
            &yaml("app: {depends_on: oops}\n"),
            "t",
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            "Extension 'app': `depends_on` must be a list, got a string."
        );
        let err = DependencyGraph::from_extensions_section(
            &yaml("app: {depends_on: {a: 1}}\n"),
            "t",
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.ends_with("got a mapping."), "{err}");
    }

    #[test]
    #[ignore = "bug: a bare empty-string depends_on entry is accepted; the mapping form {name: ''} is rejected as an empty extension name"]
    fn an_empty_bare_depends_on_entry_is_rejected_like_the_mapping_form() {
        assert_eq!(
            entry_err("''"),
            "Extension 'app': `depends_on` entry has an empty extension name."
        );
    }

    #[test]
    fn dependency_entries_accept_every_documented_shape() {
        let parse = |s: &str| ExtensionDependency::parse_entry("app", &yaml(s), "qemu").unwrap();
        let d = parse("base");
        assert_eq!((d.name.as_str(), d.version.as_deref()), ("base", None));
        let d = parse("{name: base, version: '>=1.2.0'}");
        assert_eq!(
            (d.name.as_str(), d.version.as_deref()),
            ("base", Some(">=1.2.0"))
        );
        let d = parse("{name: base}");
        assert_eq!(d.version, None);
        let d = parse("{base: '^1.2'}");
        assert_eq!(d.version.as_deref(), Some("^1.2"));
        let d = parse("{base: ~}");
        assert_eq!(d.version, None);
        let d = parse("{base: {version: '1.0.0'}}");
        assert_eq!(d.version.as_deref(), Some("1.0.0"));
        let d = parse("{base: {note: x}}");
        assert_eq!(d.version, None);
        let d = parse("bsp-{{ avocado.target }}");
        assert_eq!(d.name, "bsp-qemu");
    }

    fn constraints(req: &str) -> Vec<(String, String)> {
        rpm_version_constraints(&VersionReq::parse(req).unwrap())
            .into_iter()
            .map(|(op, v)| (op.to_string(), v))
            .collect()
    }

    fn pair(op: &str, v: &str) -> (String, String) {
        (op.to_string(), v.to_string())
    }

    #[test]
    fn semver_requirements_expand_to_rpm_bounds() {
        assert_eq!(constraints("=1.2.3"), [pair("=", "1.2.3")]);
        assert_eq!(constraints(">1.2.3"), [pair(">", "1.2.3")]);
        assert_eq!(constraints(">1.2"), [pair(">=", "1.3.0")]);
        assert_eq!(constraints(">=1.2.3"), [pair(">=", "1.2.3")]);
        assert_eq!(constraints("<1.2.3"), [pair("<", "1.2.3")]);
        assert_eq!(constraints("<=1.2.3"), [pair("<=", "1.2.3")]);
        assert_eq!(constraints("<=1.2"), [pair("<", "1.3.0")]);
        assert_eq!(
            constraints("^1.2.3"),
            [pair(">=", "1.2.3"), pair("<", "2.0.0")]
        );
        assert_eq!(
            constraints("^0.2.3"),
            [pair(">=", "0.2.3"), pair("<", "0.3.0")]
        );
        assert_eq!(constraints("^0"), [pair(">=", "0.0.0"), pair("<", "1.0.0")]);
        assert_eq!(
            constraints("1.*"),
            [pair(">=", "1.0.0"), pair("<", "2.0.0")]
        );
        assert_eq!(
            constraints("1.2.*"),
            [pair(">=", "1.2.0"), pair("<", "1.3.0")]
        );
        assert!(constraints("*").is_empty());
    }

    #[test]
    fn rpm_downgrade_follows_rpmvercmp_segment_rules() {
        assert!(is_rpm_downgrade("1.10", "1.9"));
        assert!(!is_rpm_downgrade("1.9", "1.10"));
        assert!(!is_rpm_downgrade("1.0", "1.0"));
        // A longer version outranks its prefix.
        assert!(!is_rpm_downgrade("1.0", "1.0.1"));
        assert!(is_rpm_downgrade("1.0.1", "1.0"));
        // A tilde sorts before everything, including the bare release.
        assert!(is_rpm_downgrade("1.0", "1.0~rc1"));
        assert!(!is_rpm_downgrade("1.0~rc1", "1.0"));
        assert!(!is_rpm_downgrade("1.0~rc1", "1.0~rc1"));
        assert!(is_rpm_downgrade("1.0~rc2", "1.0~rc1"));
    }

    #[test]
    fn dependency_names_read_every_entry_form_and_skip_unreadable_ones() {
        let ext = yaml(
            "depends_on:
  - plain
  - {name: named, version: '1'}
  - {single: '1.0'}
  - {a: '1', b: '2'}
  - 5
",
        );
        assert_eq!(dependency_names(&ext), ["plain", "named", "single"]);
        assert!(dependency_names(&yaml("version: 1\n")).is_empty());
    }

    fn graph(yaml_text: &str) -> DependencyGraph {
        let v = yaml(yaml_text);
        DependencyGraph::from_extensions_section(
            v.get("extensions").unwrap(),
            "qemu",
            &HashSet::new(),
        )
        .unwrap()
    }

    #[test]
    fn the_runtime_order_lists_unknown_authored_names_and_cyclic_leftovers() {
        let g = graph("extensions: {}\n");
        let order = g.order_runtime_list(&["ghost".to_string()]);
        assert_eq!(order.len(), 1);
        assert_eq!(order[0].name, "ghost");
        assert!(order[0].authored);

        // An unvalidated cycle cannot be placed by dependents-first order and
        // is appended after the authored entries instead of being dropped.
        let cyclic = graph(
            "extensions:
  x: {depends_on: [a]}
  a: {depends_on: [b]}
  b: {depends_on: [a]}
",
        );
        let names: Vec<(String, bool)> = cyclic
            .order_runtime_list(&["x".to_string()])
            .into_iter()
            .map(|e| (e.name, e.authored))
            .collect();
        assert_eq!(
            names,
            [
                ("x".to_string(), true),
                ("a".to_string(), false),
                ("b".to_string(), false)
            ]
        );
    }

    #[test]
    fn lint_skips_closure_members_and_dependencies_the_graph_does_not_know() {
        let g = graph(
            "extensions:
  app: {depends_on: [ghost]}
",
        );
        let closure = ResolvedClosure {
            order: vec!["unknown".to_string(), "app".to_string()],
            roots: vec![],
        };
        assert!(g.lint(&closure).is_empty());
    }

    const PROJECT: &str = "default_target: qemux86-64
extensions:
  app:
    version: '1.0.0'
    depends_on:
      - base
  base:
    class: platform
    version: '1.0.0'
runtimes:
  main:
    target: qemux86-64
    extensions:
      - app
";

    fn composed(
        yaml_text: &str,
    ) -> (
        tempfile::TempDir,
        avocado_cli::utils::config::ComposedConfig,
        String,
    ) {
        let (dir, cfg) = project_with(yaml_text);
        let path = cfg.to_str().unwrap().to_string();
        let composed = Config::load_composed(&path, Some("qemux86-64")).unwrap();
        (dir, composed, path)
    }

    #[test]
    fn runtime_members_include_dependencies_reached_through_depends_on() {
        let (_d, composed, path) = composed(PROJECT);
        let members = runtime_members(&composed, "main", "qemux86-64", &path).unwrap();
        assert_eq!(members, ["base", "app"]);
    }

    #[test]
    fn runtime_members_fall_back_to_the_authored_list_when_the_graph_is_broken() {
        // A dependency the project never defines: resolve fails.
        let missing = PROJECT.replace("      - base\n", "      - ghost\n");
        let (_d, composed_missing, path) = composed(&missing);
        assert_eq!(
            runtime_members(&composed_missing, "main", "qemux86-64", &path).unwrap(),
            ["app"]
        );
        // A `depends_on` that is not a list: the graph cannot be built.
        let malformed = PROJECT.replace("    depends_on:\n      - base\n", "    depends_on: 5\n");
        let (_d2, composed_bad, path2) = composed(&malformed);
        assert_eq!(
            runtime_members(&composed_bad, "main", "qemux86-64", &path2).unwrap(),
            ["app"]
        );
    }

    #[test]
    fn an_extension_with_a_remote_source_is_unfetched_unless_its_config_was_merged() {
        let (_d, composed, _p) = composed(
            "default_target: qemux86-64
extensions:
  remote:
    source:
      type: package
      package: remote-pkg
      version: '*'
  app:
    depends_on: [remote]
",
        );
        let g = DependencyGraph::from_composed(&composed, "qemux86-64").unwrap();
        let err = g.resolve(&["app".to_string()]).unwrap_err().to_string();
        assert!(err.contains("remote"), "{err}");
        assert!(err.contains("package"), "{err}");
    }
}

// ---------------------------------------------------------------------------
// container wrapper
// ---------------------------------------------------------------------------

mod container {
    use super::*;
    use avocado_cli::utils::container::{
        container_failure_detail, container_failure_message, inject_repo_tls_env, RunConfig,
        SdkContainer, SessionContainers, STDERR_TAIL_LINES,
    };
    use avocado_cli::utils::lockfile::SysrootType;
    use fake_engine::Call;
    use std::collections::HashMap;

    const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";
    const TARGET: &str = "qemux86-64";

    #[test]
    fn a_failure_without_stderr_says_the_container_printed_nothing() {
        assert_eq!(container_failure_detail("", 15), None);
        assert_eq!(container_failure_detail("  \n\t\n", 15), None);
        assert_eq!(
            container_failure_message("Install failed", ""),
            "Install failed (no stderr output from the container)"
        );
    }

    #[test]
    fn a_long_stderr_keeps_the_last_lines_and_counts_the_omitted_ones() {
        let stderr: String = (1..=20).map(|n| format!("line {n}\n")).collect();
        let detail = container_failure_detail(&stderr, STDERR_TAIL_LINES).unwrap();
        let mut lines = detail.lines();
        assert_eq!(lines.next(), Some("… (5 earlier line(s) omitted)"));
        let kept: Vec<&str> = lines.collect();
        assert_eq!(kept.len(), STDERR_TAIL_LINES);
        assert_eq!(kept.first(), Some(&"line 6"));
        assert_eq!(kept.last(), Some(&"line 20"));
        assert_eq!(
            container_failure_message("Build failed", "a\n\nb\n"),
            "Build failed:\na\nb"
        );
    }

    #[test]
    fn a_single_enormous_line_is_cut_to_its_tail_and_marked() {
        let line = format!("{}END", "x".repeat(10_000));
        let detail = container_failure_detail(&line, 15).unwrap();
        assert!(detail.starts_with("… (output truncated)\n"), "{detail:.60}");
        assert!(detail.ends_with("xxEND"));
        assert!(detail.len() < 4200, "{}", detail.len());
    }

    #[test]
    fn recognized_daemon_errors_get_an_actionable_hint_appended() {
        let bridge = container_failure_message(
            "Run failed",
            "docker: Error response from daemon: failed to create endpoint x on network bridge\n",
        );
        assert!(
            bridge.contains(
                "The Docker daemon appears to have a broken network bridge (docker0 missing).\n"
            ),
            "{bridge}"
        );
        assert!(
            bridge.ends_with("  sudo systemctl restart docker\n"),
            "{bridge}"
        );

        let down = container_failure_message(
            "Run failed",
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n",
        );
        assert!(
            down.contains("The Docker daemon is not running or its socket is not accessible.\n"),
            "{down}"
        );
        assert!(down.ends_with("  sudo systemctl start docker\n"), "{down}");

        let dial = container_failure_message(
            "Run failed",
            "dial unix /var/run/docker.sock: connect: no such file or directory\n",
        );
        assert!(dial.contains("sudo systemctl start docker"), "{dial}");

        let plain = container_failure_message("Run failed", "just a normal error\n");
        assert_eq!(plain, "Run failed:\njust a normal error");
    }

    #[test]
    fn repo_tls_env_passes_the_ca_as_base64_and_the_insecure_flag_through() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "-----BEGIN CERTIFICATE-----\nabc\n").unwrap();
        let _ca = EnvVar::set("AVOCADO_REPO_CA", &ca);
        let _insecure = EnvVar::set("AVOCADO_REPO_INSECURE", "YES");
        let mut env = HashMap::new();
        inject_repo_tls_env(&mut env);
        assert_eq!(
            env["AVOCADO_REPO_CA_B64"],
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCmFiYwo="
        );
        assert_eq!(env["AVOCADO_REPO_INSECURE"], "1");
    }

    #[test]
    fn an_unreadable_repo_ca_is_not_passed_and_a_falsy_insecure_flag_is_ignored() {
        let _l = serial();
        let dir = tempfile::tempdir().unwrap();
        let _ca = EnvVar::set("AVOCADO_REPO_CA", dir.path().join("missing.pem"));
        let _insecure = EnvVar::set("AVOCADO_REPO_INSECURE", "no");
        let mut env = HashMap::new();
        inject_repo_tls_env(&mut env);
        assert!(env.is_empty(), "{env:?}");

        let _empty = EnvVar::set("AVOCADO_REPO_CA", "");
        inject_repo_tls_env(&mut env);
        assert!(env.is_empty(), "{env:?}");
    }

    /// The process wired to a fake engine, in a throwaway working directory.
    pub(super) struct Scope {
        _guard: MutexGuard<'static, ()>,
        engine: FakeEngine,
        cwd: tempfile::TempDir,
        previous_cwd: PathBuf,
        previous_env: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)>,
    }

    impl Scope {
        /// The engine is built after the lock is held: its tempdir lives under
        /// the TMPDIR of whichever scope is current, which goes away with it.
        pub(super) fn new(make_engine: impl FnOnce() -> FakeEngine) -> Self {
            let guard = serial();
            let engine = make_engine();
            detach_stdin();
            let wiring = engine.command("true", &[]);
            let mut previous_env = Vec::new();
            for (key, value) in wiring.get_envs() {
                // TMPDIR stays put: tests that do not take the lock create
                // tempdirs under it while a scope is current.
                if key == "TMPDIR" {
                    continue;
                }
                if let Some(value) = value {
                    previous_env.push((key.to_os_string(), std::env::var_os(key)));
                    std::env::set_var(key, value);
                }
            }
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

        pub(super) fn path(&self) -> &Path {
            self.cwd.path()
        }

        pub(super) fn calls(&self) -> Vec<Call> {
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
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            SessionContainers::shutdown("docker");
            let _ = std::env::set_current_dir(&self.previous_cwd);
            for (key, value) in self.previous_env.drain(..) {
                match value {
                    Some(value) => std::env::set_var(&key, value),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }

    /// The fake `docker` reads its stdin to the end unless it is a terminal, and
    /// an in-process engine call inherits the harness's. Point it at /dev/null.
    fn detach_stdin() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            use std::os::fd::AsRawFd;
            let null = std::fs::File::open("/dev/null").unwrap();
            // SAFETY: dup2 onto fd 0 with a valid descriptor; nothing here reads fd 0.
            assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), 0) }, 0);
        });
    }

    pub(super) fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A fake engine whose `exec` calls carrying `needle` answer as given; every
    /// other call (volume create, the session container start and its liveness
    /// probe) takes the fake's default success.
    pub(super) fn engine(
        needle: &str,
        exec_exit: i32,
        exec_out: &str,
        exec_err: &str,
    ) -> FakeEngine {
        let engine = FakeEngine::new();
        let dir = engine.state_dir();
        let field = |name: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            std::fs::write(dir.join(name), text).unwrap();
            name.to_string()
        };
        let line = format!(
            "exec\t{exec_exit}\t{}\t{}\t{needle}\n",
            field("exec.out", exec_out),
            field("exec.err", exec_err)
        );
        std::fs::write(dir.join("rules"), line).unwrap();
        engine
    }

    fn config(command: &str) -> RunConfig {
        RunConfig {
            container_image: IMAGE.to_string(),
            target: TARGET.to_string(),
            command: command.to_string(),
            ..Default::default()
        }
    }

    /// The `bash -c` script of the last `exec` call.
    pub(super) fn last_exec_script(calls: &[Call]) -> String {
        let exec = calls
            .iter()
            .rev()
            .find(|c| c.argv.first().map(String::as_str) == Some("exec"))
            .expect("an exec call");
        exec.argv.last().unwrap().clone()
    }

    #[test]
    fn captured_stdout_is_trimmed_and_the_command_runs_in_the_session_container() {
        let scope = Scope::new(|| engine("echo hi", 0, "\n  hello world \n\n", ""));
        let out = rt()
            .block_on(SdkContainer::new().run_in_container_capture(config("echo hi")))
            .unwrap();
        assert!(out.success);
        assert_eq!(out.stdout, "hello world");
        let script = last_exec_script(&scope.calls());
        assert!(script.ends_with("\necho hi"), "{script}");
        assert!(
            scope.calls().iter().any(|c| c.argv == ["volume", "create"]
                || c.argv
                    .starts_with(&["volume".to_string(), "create".to_string()])),
            "the project volume is created on first use"
        );
    }

    #[test]
    fn a_failed_capture_keeps_both_streams_and_the_exit_state() {
        let _scope = Scope::new(|| engine("false-step", 3, "partial\n", "boom\n"));
        let out = rt()
            .block_on(SdkContainer::new().run_in_container_capture(config("false-step")))
            .unwrap();
        assert!(!out.success);
        assert_eq!(out.stdout, "partial");
        assert_eq!(out.stderr, "boom\n");
    }

    #[test]
    fn output_mode_returns_trimmed_stdout_on_success_and_none_on_failure() {
        let _scope = Scope::new(|| engine("echo v", 0, "  value \n", ""));
        let ok = rt()
            .block_on(SdkContainer::new().run_in_container_with_output(config("echo v")))
            .unwrap();
        assert_eq!(ok.as_deref(), Some("value"));
        drop(_scope);

        for (verbose, stderr) in [
            (false, "bad thing\n"),
            (true, "bad thing\n"),
            (false, ""),
            (false, "Cannot connect to the Docker daemon\n"),
        ] {
            let _scope = Scope::new(|| engine("false-step", 2, "out\n", stderr));
            let container = SdkContainer::new().verbose(verbose);
            let got = rt()
                .block_on(container.run_in_container_with_output(config("false-step")))
                .unwrap();
            assert_eq!(got, None, "verbose={verbose} stderr={stderr:?}");
        }
    }

    fn query(
        container: &SdkContainer,
        sysroot: &SysrootType,
        packages: &[&str],
    ) -> HashMap<String, String> {
        let packages: Vec<String> = packages.iter().map(|p| p.to_string()).collect();
        rt().block_on(container.query_installed_packages(
            sysroot, &packages, IMAGE, TARGET, None, None, None, None, None, None,
        ))
        .unwrap()
    }

    #[test]
    fn installed_package_queries_parse_name_version_rows() {
        let scope = Scope::new(|| {
            engine(
                "rpm -q",
                0,
                "glibc 2.39-r0.x86_64\n[noise]\nzlib 1.3-r1.x86_64\n",
                "",
            )
        });
        let versions = query(
            &SdkContainer::new(),
            &SysrootType::Rootfs,
            &["glibc", "zlib"],
        );
        assert_eq!(versions.len(), 2);
        assert_eq!(versions["glibc"], "2.39-r0.x86_64");
        assert_eq!(versions["zlib"], "1.3-r1.x86_64");
        let script = last_exec_script(&scope.calls());
        assert!(
            script.contains("rpm -q --root=\"$AVOCADO_PREFIX/rootfs\"")
                && script.contains("glibc zlib"),
            "{script}"
        );
    }

    #[test]
    fn installed_package_queries_with_no_packages_start_no_container() {
        let scope = Scope::new(|| engine("rpm -q", 0, "unused", ""));
        assert!(query(&SdkContainer::new(), &SysrootType::Rootfs, &[]).is_empty());
        assert!(scope.calls().is_empty());
    }

    #[test]
    fn unparseable_or_failed_package_queries_yield_an_empty_map() {
        let _scope = Scope::new(|| engine("rpm -q", 0, "garbage-without-a-version\n", ""));
        let verbose = SdkContainer::new().verbose(true);
        assert!(query(&verbose, &SysrootType::Rootfs, &["glibc"]).is_empty());
        drop(_scope);

        let _scope = Scope::new(|| engine("rpm -q", 1, "", "rpm exploded\n"));
        assert!(query(&SdkContainer::new(), &SysrootType::Rootfs, &["glibc"]).is_empty());
    }

    #[test]
    fn origin_queries_skip_sysroots_without_an_installroot() {
        let scope = Scope::new(|| engine("rpm -q", 0, "unused", ""));
        let origins = rt().block_on(SdkContainer::new().query_installed_origins(
            &SysrootType::Sdk("x86_64".into()),
            IMAGE,
            TARGET,
            None,
            None,
            None,
            None,
            None,
            None,
        ));
        assert!(origins.is_empty());
        assert!(scope.calls().is_empty());
    }

    #[test]
    fn origin_queries_map_package_names_to_their_repositories() {
        let scope = Scope::new(|| engine("repoquery", 0, "glibc|avocado-main\nodd|@System\n", ""));
        let origins = rt().block_on(SdkContainer::new().query_installed_origins(
            &SysrootType::Rootfs,
            IMAGE,
            TARGET,
            None,
            None,
            None,
            None,
            None,
            None,
        ));
        assert_eq!(origins.len(), 1);
        assert_eq!(origins["glibc"], "avocado-main");
        let script = last_exec_script(&scope.calls());
        assert!(script.contains("repoquery --installed"), "{script}");
        let _ = scope.path();
    }
}

// ---------------------------------------------------------------------------
// config composition
// ---------------------------------------------------------------------------

mod config {
    use super::*;
    use avocado_cli::utils::config::{Config, ExtensionLocation};
    use serde_yaml::Value;
    use std::fs;

    fn write(dir: &Path, rel: &str, content: &str) -> PathBuf {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn get<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
        path.split('.').try_fold(v, |cur, key| cur.get(key))
    }

    fn s(v: Option<&Value>) -> Option<&str> {
        v.and_then(Value::as_str)
    }

    const MAIN: &str = "default_target: qemux86-64
extensions:
  app:
    source:
      type: path
      path: ./ext-app
      include:
        - provision_profiles.*
        - sdk.packages.*
        - sdk.compile.*
        - rootfs
        - initramfs
  bsp-{{ avocado.target }}:
    source:
      type: path
      path: ./ext-bsp
  ghost:
    source:
      type: path
      path: ./does-not-exist
sdk:
  packages:
    existing: '1'
provision_profiles:
  local:
    container_args: [main]
rootfs:
  filesystem: erofs-lz4
";

    const EXT_APP: &str = "extensions:
  app:
    version: '1.0.0'
    sdk:
      compile:
        build:
          compile: build.sh
provision_profiles:
  usb:
    container_args: [usb]
  local:
    container_args: [ext]
rubicon:
  run:
    flash:
      - wait_ms: 100
  wiring:
    pin1: gpio
  analyzer:
    bus1:
      protocol: spi
      clk: la0
sdk:
  packages:
    extra-tool: '2'
    existing: '9'
  compile:
    build:
      compile: build.sh
    unrelated:
      compile: other.sh
rootfs:
  filesystem: cpio
  overlay: rootfs-overlay
initramfs:
  filesystem: cpio.zst
";

    const EXT_BSP: &str = "extensions:
  bsp-qemux86-64:
    class: platform
    version: '2.0.0'
";

    fn compose_project() -> (
        tempfile::TempDir,
        avocado_cli::utils::config::ComposedConfig,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let main = write(dir.path(), "avocado.yaml", MAIN);
        write(dir.path(), "ext-app/avocado.yaml", EXT_APP);
        write(dir.path(), "ext-bsp/avocado.yaml", EXT_BSP);
        let composed = Config::load_composed(main.to_str().unwrap(), Some("qemux86-64")).unwrap();
        (dir, composed)
    }

    #[test]
    fn path_sourced_extensions_merge_their_sections_and_the_project_wins_conflicts() {
        let _l = serial();
        let _debug = EnvVar::set("AVOCADO_DEBUG", "1");
        let (_dir, composed) = compose_project();
        let v = &composed.merged_value;

        // The extension's own section is deep-merged under the project's stub.
        assert_eq!(s(get(v, "extensions.app.version")), Some("1.0.0"));
        assert!(get(v, "extensions.app.source.path").is_some());
        // A template key in the project absorbs the extension's concrete one.
        assert_eq!(
            s(get(v, "extensions.bsp-qemux86-64.class")),
            Some("platform")
        );

        // Provision profiles: the extension adds `usb`; the project's `local` wins.
        assert_eq!(
            s(get(v, "provision_profiles.usb.container_args").and_then(|a| a.get(0))),
            Some("usb")
        );
        assert_eq!(
            s(get(v, "provision_profiles.local.container_args").and_then(|a| a.get(0))),
            Some("main")
        );
        // Rubicon sections merge by name.
        assert!(get(v, "rubicon.run.flash").is_some());
        assert_eq!(s(get(v, "rubicon.wiring.pin1")), Some("gpio"));
        assert_eq!(s(get(v, "rubicon.analyzer.bus1.protocol")), Some("spi"));
        // sdk.packages and sdk.compile follow the include patterns.
        assert_eq!(s(get(v, "sdk.packages.extra-tool")), Some("2"));
        assert_eq!(s(get(v, "sdk.packages.existing")), Some("1"));
        assert!(get(v, "sdk.compile.build").is_some());
        assert!(get(v, "sdk.compile.unrelated").is_some());
        // rootfs / initramfs: missing keys are added, existing ones kept.
        assert_eq!(s(get(v, "rootfs.filesystem")), Some("erofs-lz4"));
        assert_eq!(s(get(v, "rootfs.overlay")), Some("rootfs-overlay"));
        assert_eq!(s(get(v, "initramfs.filesystem")), Some("cpio.zst"));

        // Where each extension was read from.
        assert!(composed.extension_sources["app"].ends_with("ext-app/avocado.yaml"));
        assert!(composed.extension_sources["bsp-qemux86-64"].ends_with("ext-bsp/avocado.yaml"));
        assert_eq!(
            composed.extension_sources["ghost"], composed.config_path,
            "an extension whose tree is missing keeps pointing at the project config"
        );
    }

    #[test]
    fn a_remote_extension_config_that_is_not_yaml_fails_composition_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let main = write(
            dir.path(),
            "avocado.yaml",
            "default_target: qemux86-64
extensions:
  broken:
    source:
      type: path
      path: ./ext-broken
",
        );
        write(
            dir.path(),
            "ext-broken/avocado.yaml",
            "extensions: [unclosed\n",
        );
        let err = Config::load_composed(main.to_str().unwrap(), Some("qemux86-64"))
            .expect_err("composition fails")
            .to_string();
        assert!(
            err.starts_with("Failed to parse config for remote extension 'broken':"),
            "{err}"
        );
        assert!(
            err.contains("Check the extension's avocado.yaml for syntax errors."),
            "{err}"
        );
    }

    #[test]
    fn extension_sdk_dependencies_follow_nested_external_package_references() {
        let dir = tempfile::tempdir().unwrap();
        let main_text = "default_target: qemux86-64
extensions:
  app:
    sdk:
      packages:
        base-tool: '1.0'
    target-qemux86-64:
      sdk:
        packages:
          target-tool: '1.1'
    packages:
      one:
        extensions: ext-one
        config: one/avocado.yaml
      missing:
        extensions: ext-missing
        config: missing/avocado.yaml
      broken:
        extensions: ext-broken
        config: broken/avocado.yaml
runtimes:
  main:
    packages:
      rt-dep:
        extensions: ext-two
        config: two/avocado.yaml
    qemux86-64:
      packages:
        rt-target-dep:
          extensions: ext-two
          config: two/avocado.yaml
";
        let main = write(dir.path(), "avocado.yaml", main_text);
        write(
            dir.path(),
            "one/avocado.yaml",
            "extensions:
  ext-one:
    sdk:
      packages:
        one-tool: '2'
    qemux86-64:
      sdk:
        packages:
          one-target-tool: '3'
    packages:
      back:
        extensions: ext-one
        config: avocado.yaml
      nested:
        extensions: ext-three
        config: ../three/avocado.yaml
",
        );
        write(
            dir.path(),
            "two/avocado.yaml",
            "extensions:
  ext-two:
    sdk:
      packages:
        two-tool: '4'
",
        );
        write(
            dir.path(),
            "three/avocado.yaml",
            "extensions:
  ext-three:
    sdk:
      packages:
        three-tool: '5'
",
        );
        write(dir.path(), "broken/avocado.yaml", "extensions: [unclosed\n");

        let config = Config::load(main.to_str().unwrap()).unwrap();
        let deps = config
            .get_extension_sdk_dependencies_with_config_path_and_target(
                main_text,
                Some(main.to_str().unwrap()),
                Some("qemux86-64"),
            )
            .unwrap();

        let tools = |ext: &str| {
            let mut names: Vec<String> = deps[ext].keys().cloned().collect();
            names.sort();
            names
        };
        assert_eq!(tools("app"), ["base-tool", "target-tool"]);
        assert_eq!(tools("ext-one"), ["one-target-tool", "one-tool"]);
        assert_eq!(tools("ext-two"), ["two-tool"]);
        assert_eq!(tools("ext-three"), ["three-tool"]);
        assert!(!deps.contains_key("ext-missing"));
        assert!(!deps.contains_key("ext-broken"));
        assert_eq!(deps.len(), 4);
    }

    #[test]
    fn extension_lookup_distinguishes_local_remote_runtime_listed_and_absent() {
        let dir = tempfile::tempdir().unwrap();
        let main = write(
            dir.path(),
            "avocado.yaml",
            "default_target: qemux86-64
extensions:
  local-ext:
    version: '1.0.0'
  remote-ext:
    source:
      type: package
      package: remote-pkg
      version: '*'
runtimes:
  main:
    target: qemux86-64
    extensions:
      - local-ext
",
        );
        let path = main.to_str().unwrap();
        let config = Config::load(path).unwrap();

        match config
            .find_extension_in_dependency_tree(path, "local-ext", "qemux86-64")
            .unwrap()
        {
            Some(ExtensionLocation::Local { name, config_path }) => {
                assert_eq!(name, "local-ext");
                assert_eq!(config_path, path);
            }
            other => panic!("expected a local extension, got {other:?}"),
        }
        match config
            .find_extension_in_dependency_tree(path, "remote-ext", "qemux86-64")
            .unwrap()
        {
            Some(ExtensionLocation::Remote { name, .. }) => assert_eq!(name, "remote-ext"),
            other => panic!("expected a remote extension, got {other:?}"),
        }
        assert!(config
            .find_extension_in_dependency_tree(path, "nobody", "qemux86-64")
            .unwrap()
            .is_none());
    }
}

// ---------------------------------------------------------------------------
// extension source reader
// ---------------------------------------------------------------------------

mod ext_source_reader {
    use super::container::Scope;
    use super::*;
    use avocado_cli::utils::config::ExtensionSource;
    use avocado_cli::utils::ext_source_reader::{
        volume_mountpoint, DirOrigin, ExtSourceReader, EXT_CONFIG_NAMES,
    };
    use avocado_cli::utils::volume::VolumeState;
    use std::fs;

    fn state(tool: &str) -> VolumeState {
        VolumeState {
            volume_name: "avo-vol".to_string(),
            source_path: "/src".to_string(),
            container_tool: tool.to_string(),
            stacks: false,
        }
    }

    /// Rules for the fake engine: (prefix, exit, stdout, stderr, needle). First match wins.
    fn rules(engine: &FakeEngine, rules: &[(&str, i32, &str, &str, &str)]) {
        let dir = engine.state_dir();
        let mut body = String::new();
        for (n, (prefix, exit, out, err, needle)) in rules.iter().enumerate() {
            let field = |kind: &str, text: &str| {
                if text.is_empty() {
                    return "-".to_string();
                }
                let name = format!("r{n}.{kind}");
                fs::write(dir.join(&name), text).unwrap();
                name
            };
            let needle = if needle.is_empty() { "-" } else { needle };
            body.push_str(&format!(
                "{prefix}\t{exit}\t{}\t{}\t{needle}\n",
                field("out", out),
                field("err", err)
            ));
        }
        fs::write(dir.join("rules"), body).unwrap();
    }

    fn volume_reader(sdk_image: Option<&str>) -> ExtSourceReader {
        ExtSourceReader::Volume {
            state: state("docker"),
            target: "qemux86-64".to_string(),
            ext_name: "demo".to_string(),
            sdk_image: sdk_image.map(str::to_string),
        }
    }

    #[test]
    fn a_directory_reader_reports_empty_and_unreadable_config_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("avocado.yaml"), "  \n").unwrap();
        fs::write(dir.path().join("avocado.yml"), "").unwrap();
        let reader = ExtSourceReader::dir(dir.path(), DirOrigin::SourcePath);
        let err = format!("{:#}", reader.read_ext_config().unwrap_err());
        assert!(
            err.starts_with("no readable avocado.yaml in extension source path"),
            "{err}"
        );
        assert!(err.ends_with("avocado.yml is empty"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("avocado.yaml")).unwrap();
        let reader = ExtSourceReader::dir(dir.path(), DirOrigin::LocalConfig);
        let err = reader.read("avocado.yaml").unwrap_err().to_string();
        assert!(err.starts_with("Failed to read"), "{err}");
        assert_eq!(EXT_CONFIG_NAMES, ["avocado.yaml", "avocado.yml"]);
    }

    #[test]
    fn discovery_reads_a_path_source_given_as_an_absolute_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("avocado.yml"), "extensions: {}\n").unwrap();
        let source = ExtensionSource::Path {
            path: dir.path().to_str().unwrap().to_string(),
            include: None,
        };
        let found = ExtSourceReader::discover(
            "demo",
            &source,
            Path::new("/unused"),
            "qemux86-64",
            None,
            None,
            true,
        )
        .expect("the absolute path is read as is");
        assert_eq!(found.config_name, "avocado.yml");
        assert_eq!(found.config_content, "extensions: {}\n");

        let empty = tempfile::tempdir().unwrap();
        let source = ExtensionSource::Path {
            path: empty.path().to_str().unwrap().to_string(),
            include: None,
        };
        assert!(ExtSourceReader::discover(
            "demo",
            &source,
            Path::new("/unused"),
            "qemux86-64",
            None,
            None,
            true
        )
        .is_none());
    }

    #[test]
    fn the_volume_mountpoint_comes_from_the_engine_or_names_why_not() {
        let _scope = Scope::new(|| {
            let e = FakeEngine::new();
            rules(
                &e,
                &[
                    (
                        "volume inspect avo-vol",
                        0,
                        "/var/lib/docker/volumes/avo-vol/_data\n",
                        "",
                        "",
                    ),
                    ("volume inspect empty", 0, "\n", "", ""),
                    ("volume inspect broken", 1, "", "no such volume", ""),
                ],
            );
            e
        });
        let mut st = state("docker");
        assert_eq!(
            volume_mountpoint(&st).unwrap(),
            PathBuf::from("/var/lib/docker/volumes/avo-vol/_data")
        );
        st.volume_name = "empty".to_string();
        assert_eq!(
            volume_mountpoint(&st).unwrap_err().to_string(),
            "Volume 'empty' has no mountpoint"
        );
        st.volume_name = "broken".to_string();
        assert_eq!(
            volume_mountpoint(&st).unwrap_err().to_string(),
            "Failed to get mountpoint for volume 'broken': no such volume"
        );
        let missing = state("/nonexistent/docker");
        assert_eq!(
            volume_mountpoint(&missing).unwrap_err().to_string(),
            "Failed to inspect volume 'avo-vol'"
        );
    }

    #[test]
    fn a_volume_reader_prefers_the_host_mountpoint_when_it_is_readable() {
        let data = tempfile::tempdir().unwrap();
        let ext_dir = data.path().join("qemux86-64/includes/demo");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(ext_dir.join("avocado.yaml"), "from: mountpoint\n").unwrap();
        let mountpoint = format!("{}\n", data.path().display());
        let scope = Scope::new(|| {
            let e = FakeEngine::new();
            rules(&e, &[("volume inspect", 0, mountpoint.as_str(), "", "")]);
            e
        });
        let text = volume_reader(None).read("avocado.yaml").unwrap();
        assert_eq!(text, "from: mountpoint\n");
        assert!(
            scope
                .calls()
                .iter()
                .all(|c| c.argv.first().map(String::as_str) != Some("exec")),
            "no container is needed when the mountpoint is readable"
        );
    }

    #[test]
    fn a_volume_reader_falls_back_to_cat_in_a_container() {
        let scope = Scope::new(|| {
            let e = FakeEngine::new();
            rules(
                &e,
                &[
                    ("volume inspect", 1, "", "permission denied", ""),
                    (
                        "exec",
                        0,
                        "from: container\n",
                        "",
                        "/opt/_avocado/qemux86-64/includes/demo/avocado.yaml",
                    ),
                ],
            );
            e
        });
        let text = volume_reader(Some("sdk:image"))
            .read("avocado.yaml")
            .unwrap();
        assert_eq!(text, "from: container\n");
        let calls = scope.calls();
        let create = calls
            .iter()
            .find(|c| c.argv.first().map(String::as_str) == Some("run"))
            .expect("the throwaway container is started");
        assert!(
            create
                .argv
                .contains(&"avo-vol:/opt/_avocado:ro".to_string())
                && create.argv.contains(&"sdk:image".to_string()),
            "{:?}",
            create.argv
        );
    }

    #[test]
    fn a_volume_reader_distinguishes_missing_empty_and_unreadable_files() {
        let cat = "/opt/_avocado/qemux86-64/includes/demo/avocado.yaml";
        let cases: [(i32, &str, &str, &str); 3] = [
            (
                1,
                "",
                "cat: can't open: No such file or directory",
                "not found in volume",
            ),
            (0, "", "", "is empty"),
            (1, "", "I/O error", "could not read"),
        ];
        for (exit, out, err, expect) in cases {
            let _scope = Scope::new(|| {
                let e = FakeEngine::new();
                rules(
                    &e,
                    &[
                        ("volume inspect", 1, "", "denied", ""),
                        ("exec", exit, out, err, cat),
                    ],
                );
                e
            });
            let msg = volume_reader(None)
                .read("avocado.yaml")
                .unwrap_err()
                .to_string();
            assert!(msg.contains(expect), "{msg}");
            assert!(msg.contains(cat), "{msg}");
        }
    }
}

// ---------------------------------------------------------------------------
// rate-limit probe after a failed container run
// ---------------------------------------------------------------------------

mod feed_limit {
    use super::container::{rt, Scope};
    use super::*;
    use avocado_cli::utils::container::{RunConfig, SdkContainer};

    /// A server that records each request line and answers every request with
    /// `status_line` plus `extra_headers`.
    fn recording_server(
        status_line: &'static str,
        extra_headers: &'static str,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let reply = format!(
                    "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });
        (base, seen)
    }

    fn failing_engine() -> FakeEngine {
        let engine = FakeEngine::new();
        let dir = engine.state_dir();
        std::fs::write(dir.join("run.err"), "dnf: No more mirrors to try\n").unwrap();
        std::fs::write(dir.join("rules"), "run\t1\t-\trun.err\tfailing-step\n").unwrap();
        engine
    }

    fn failing_run(repo_url: &str) -> bool {
        let config = RunConfig {
            container_image: "ghcr.io/avocado-framework/avocado-sdk:latest".to_string(),
            target: "qemux86-64".to_string(),
            command: "failing-step".to_string(),
            repo_url: Some(repo_url.to_string()),
            // Not eligible for the session container: this is a plain `docker run`.
            container_name: Some("probe-run".to_string()),
            ..Default::default()
        };
        rt().block_on(SdkContainer::new().run_in_container(config))
            .unwrap()
    }

    #[test]
    fn a_failed_run_probes_the_feed_once_with_the_user_agent_dnf_sent() {
        let (base, seen) = recording_server("429 Too Many Requests", "Retry-After: 7\r\n");
        let _scope = Scope::new(failing_engine);
        assert!(!failing_run(&base), "the engine failure is passed through");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0].starts_with("HEAD / HTTP/1.1"),
            "{}",
            requests[0]
        );
        assert!(
            requests[0].contains(concat!("avocado-cli/", env!("CARGO_PKG_VERSION"))),
            "{}",
            requests[0]
        );

        // Once the explanation has been given, a later failure is not probed again.
        assert!(!failing_run(&base));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}

// ---------------------------------------------------------------------------
// interpolation
// ---------------------------------------------------------------------------

mod interpolation {
    use super::*;
    use avocado_cli::utils::interpolation::avocado::AvocadoContext;
    use avocado_cli::utils::interpolation::{interpolate_config, interpolate_config_with_context};
    use serde_yaml::Value;

    fn yaml(text: &str) -> Value {
        serde_yaml::from_str(text).unwrap()
    }

    fn expand(text: &str, target: Option<&str>) -> Result<Value, String> {
        let mut v = yaml(text);
        interpolate_config(&mut v, target, None).map_err(|e| format!("{e:#}"))?;
        Ok(v)
    }

    fn at<'a>(v: &'a Value, key: &str) -> &'a str {
        v.get(key).and_then(Value::as_str).unwrap_or_else(|| {
            panic!("{key} is not a string in {v:?}");
        })
    }

    #[test]
    fn config_references_render_null_collections_and_scalars() {
        let v = expand(
            "nothing: ~
list: [1, 2]
map: {k: v}
count: 3
flag: true
out_null: 'a{{ config.nothing }}b'
out_list: '{{ config.list }}'
out_map: '{{ config.map }}'
out_count: '{{ config.count }}'
out_flag: '{{ config.flag }}'
",
            None,
        )
        .unwrap();
        assert_eq!(at(&v, "out_null"), "ab");
        assert_eq!(at(&v, "out_list"), "- 1\n- 2\n");
        assert_eq!(at(&v, "out_map"), "k: v\n");
        assert_eq!(at(&v, "out_count"), "3");
        assert_eq!(at(&v, "out_flag"), "true");
    }

    #[test]
    fn distro_numbers_and_booleans_render_as_plain_text() {
        let v = expand(
            "distro:
  release: -5
  channel: true
a: '{{ avocado.distro.release }}'
c: '{{ avocado.distro.channel }}'
",
            None,
        )
        .unwrap();
        assert_eq!(at(&v, "a"), "-5");
        assert_eq!(at(&v, "c"), "true");
        let v = expand(
            "distro:
  version: 2024.5
b: '{{ avocado.distro.version }}'
",
            None,
        )
        .unwrap();
        assert_eq!(at(&v, "b"), "2024.5");
    }

    #[test]
    fn default_target_and_board_fill_in_when_nothing_overrides_them() {
        let _l = serial();
        let _t = EnvVar::unset("AVOCADO_TARGET");
        let _b = EnvVar::unset("AVOCADO_TARGET_BOARD");
        let _r = EnvVar::unset("AVOCADO_RUNTIME");
        let v = expand(
            "default_target: qemux86-64
default_target_board: rpi4
t: '{{ avocado.target }}'
b: '{{ avocado.target.board }}'
",
            None,
        )
        .unwrap();
        assert_eq!(at(&v, "t"), "qemux86-64");
        assert_eq!(at(&v, "b"), "rpi4");
    }

    #[test]
    fn a_context_supplies_target_runtime_and_channel_ahead_of_the_document() {
        let _l = serial();
        let _r = EnvVar::unset("AVOCADO_RUNTIME");
        let ctx = AvocadoContext::with_values(
            Some("ctx-target".into()),
            Some("ctx-board".into()),
            Some("ctx-runtime".into()),
            Some("2030".into()),
            Some("edge".into()),
        );
        let mut v = yaml(
            "default_target: doc-target
t: '{{ avocado.target }}'
b: '{{ avocado.target.board }}'
r: '{{ avocado.runtime }}'
c: '{{ avocado.distro.channel }}'
",
        );
        interpolate_config_with_context(&mut v, &ctx).unwrap();
        assert_eq!(at(&v, "t"), "ctx-target");
        assert_eq!(at(&v, "b"), "ctx-board");
        assert_eq!(at(&v, "r"), "ctx-runtime");
        assert_eq!(at(&v, "c"), "edge");
    }

    #[test]
    fn the_runtime_comes_from_the_environment_when_the_context_has_none() {
        let _l = serial();
        let _r = EnvVar::set("AVOCADO_RUNTIME", "from-env");
        let v = expand("r: '{{ avocado.runtime }}'\n", None).unwrap();
        assert_eq!(at(&v, "r"), "from-env");
    }

    #[test]
    fn references_that_loop_are_refused() {
        let err = expand("a: '{{ config.a }}'\n", None).unwrap_err();
        assert!(
            err.contains("configuration contains templates that reference each other in a cycle"),
            "{err}"
        );
        let err = expand("a: '{{ config.b }}'\nb: '{{ config.a }}'\n", None).unwrap_err();
        assert!(err.contains("Circular reference detected"), "{err}");
    }

    #[test]
    fn templates_without_a_field_name_are_refused() {
        for (template, message) in [
            ("env", "Invalid env template: env"),
            ("config", "Invalid config template: config"),
            ("avocado", "Invalid avocado template: avocado"),
        ] {
            let err = expand(&format!("a: '{{{{ {template} }}}}'\n"), None).unwrap_err();
            assert!(err.contains(message), "{template}: {err}");
        }
    }
}

// ---------------------------------------------------------------------------
// container output routed to the task renderer
// ---------------------------------------------------------------------------

mod container_output {
    use super::container::{rt, Scope};
    use super::*;
    use avocado_cli::utils::container::{RunConfig, SdkContainer, SessionContainers, TuiContext};
    use avocado_cli::utils::tui::{
        clear_active_renderer, set_active_renderer, TaskId, TaskRenderer, TaskStatus,
    };

    fn config(command: &str) -> RunConfig {
        RunConfig {
            container_image: "ghcr.io/avocado-framework/avocado-sdk:latest".to_string(),
            target: "qemux86-64".to_string(),
            command: command.to_string(),
            // A named one-off `docker run`, not a session container exec.
            container_name: Some("one-off".to_string()),
            ..Default::default()
        }
    }

    fn running_renderer() -> Arc<TaskRenderer> {
        let renderer = Arc::new(TaskRenderer::new(false));
        renderer.register_task(TaskId::SdkInstall, "sdk install".to_string());
        renderer.set_status(&TaskId::SdkInstall, TaskStatus::Running);
        renderer
    }

    fn run_engine(needle: &str, exit: i32, out: &str, err: &str) -> FakeEngine {
        let engine = FakeEngine::new();
        let dir = engine.state_dir();
        let field = |name: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            std::fs::write(dir.join(name), text).unwrap();
            name.to_string()
        };
        let line = format!(
            "run\t{exit}\t{}\t{}\t{needle}\n",
            field("run.out", out),
            field("run.err", err)
        );
        std::fs::write(dir.join("rules"), line).unwrap();
        engine
    }

    #[test]
    fn output_of_a_run_goes_to_the_first_running_task_while_a_renderer_is_active() {
        let _scope =
            Scope::new(|| run_engine("emit-lines", 0, "first line\nsecond line\n", "a warning\n"));
        let renderer = running_renderer();
        set_active_renderer(&renderer);
        let ok = rt()
            .block_on(SdkContainer::new().run_in_container(config("emit-lines")))
            .unwrap();
        clear_active_renderer();
        assert!(ok);
        let mut lines = renderer.get_full_output(&TaskId::SdkInstall);
        lines.sort();
        assert_eq!(lines, ["a warning", "first line", "second line"]);
    }

    #[test]
    fn a_failing_run_is_reported_false_and_still_captured_with_no_running_task() {
        let _scope = Scope::new(|| run_engine("emit-lines", 1, "lost\n", "failed\n"));
        // A renderer with no task running: the output is drained, not stored.
        let renderer = Arc::new(TaskRenderer::new(false));
        renderer.register_task(TaskId::SdkInstall, "sdk install".to_string());
        set_active_renderer(&renderer);
        let ok = rt()
            .block_on(SdkContainer::new().run_in_container(config("emit-lines")))
            .unwrap();
        clear_active_renderer();
        assert!(!ok);
        assert!(renderer.get_full_output(&TaskId::SdkInstall).is_empty());
    }

    #[test]
    fn a_task_context_receives_the_output_and_the_task_is_marked_running() {
        let _scope = Scope::new(|| run_engine("emit-lines", 0, "step one\n", "step two\n"));
        let renderer = Arc::new(TaskRenderer::new(false));
        renderer.register_task(TaskId::RootfsInstall, "rootfs".to_string());
        let mut cfg = config("emit-lines");
        cfg.tui_context = Some(TuiContext {
            task_id: TaskId::RootfsInstall,
            renderer: Arc::clone(&renderer),
        });
        cfg.verbose = true;
        let ok = rt()
            .block_on(SdkContainer::new().run_in_container(cfg))
            .unwrap();
        assert!(ok);
        assert_eq!(
            renderer.get_task_status(&TaskId::RootfsInstall),
            Some(TaskStatus::Running)
        );
        let mut lines = renderer.get_full_output(&TaskId::RootfsInstall);
        lines.sort();
        assert_eq!(lines, ["step one", "step two"]);
    }

    #[test]
    fn abandoned_session_containers_of_dead_processes_are_removed_and_live_ones_kept() {
        let own = std::process::id();
        let dead = "avocado-sess-2147480000-aaaa";
        let listing = format!(
            "{dead}\navocado-sess-{own}-bbbb\navocado-sess-1-cccc\nunrelated\navocado-sess-notapid-dddd\n"
        );
        let scope = Scope::new(|| {
            let engine = FakeEngine::new();
            let dir = engine.state_dir();
            std::fs::write(dir.join("ps.out"), &listing).unwrap();
            std::fs::write(dir.join("rules"), "ps\t0\tps.out\n").unwrap();
            engine
        });
        SessionContainers::sweep_abandoned("docker");
        let removed: Vec<Vec<String>> = scope
            .calls()
            .into_iter()
            .filter(|c| c.argv.first().map(String::as_str) == Some("rm"))
            .map(|c| c.argv)
            .collect();
        assert_eq!(removed, [["rm", "-f", dead]]);
    }
}

// ---------------------------------------------------------------------------
// config validation and defaults
// ---------------------------------------------------------------------------

mod config_validation {
    use super::*;
    use avocado_cli::utils::config::{Config, ImageRef, SdkConfig};

    /// The error from loading `yaml` and validating its references.
    fn rejection(yaml: &str) -> String {
        match Config::load_from_yaml_str(yaml) {
            Err(e) => format!("{e:#}"),
            Ok(config) => match config.validate_runtime_refs() {
                Err(e) => format!("{e:#}"),
                Ok(()) => panic!("expected a rejection for:\n{yaml}"),
            },
        }
    }

    #[test]
    fn a_default_runtime_that_is_not_defined_is_rejected_with_the_alternatives() {
        let msg = rejection("default_target: t\ndefault_runtime: ghost\n");
        assert!(
            msg.contains(
                "`default_runtime: ghost` is set but no `runtimes:` block is defined in avocado.yaml"
            ),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
default_runtime: ghost
runtimes:
  beta: {target: t}
  alpha: {target: t}
",
        );
        assert!(
            msg.contains(
                "`default_runtime: ghost` does not match any defined runtime. Available: alpha, beta"
            ),
            "{msg}"
        );
    }

    #[test]
    fn runtime_references_to_undefined_kernel_rootfs_and_initramfs_entries_are_rejected() {
        let msg = rejection(
            "default_target: t
runtimes:
  main: {target: t, kernel: nokernel}
",
        );
        assert!(
            msg.contains(
                "runtime 'main' references kernel 'nokernel', but no top-level `kernel:` map is defined in avocado.yaml"
            ),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
rootfs:
  real: {filesystem: erofs-lz4}
runtimes:
  main: {target: t, rootfs: missing}
",
        );
        assert!(
            msg.contains("runtime 'main' references rootfs 'missing'")
                && msg.contains("Available: real"),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
initramfs:
  real: {filesystem: cpio.zst}
runtimes:
  main: {target: t, initramfs: missing}
",
        );
        assert!(
            msg.contains("runtime 'main' references initramfs 'missing'")
                && msg.contains("Available: real"),
            "{msg}"
        );
    }

    #[test]
    fn image_permissions_must_name_a_defined_permissions_entry() {
        let msg = rejection(
            "default_target: t
rootfs:
  base: {permissions: nope}
",
        );
        assert!(
            msg.contains(
                "rootfs 'base' references permissions 'nope', but no top-level `permissions:` map is defined in avocado.yaml"
            ),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
permissions:
  strict: {}
initramfs:
  early: {permissions: nope}
",
        );
        assert!(
            msg.contains("initramfs 'early' references permissions 'nope', which is not defined in the top-level `permissions:` map. Available: strict"),
            "{msg}"
        );
    }

    #[test]
    fn runtime_var_settings_that_would_lose_the_partition_are_rejected() {
        let msg = rejection(
            "default_target: t
runtimes:
  main: {target: t, targets: []}
",
        );
        assert!(msg.contains("runtimes.main.targets is empty"), "{msg}");
        let msg = rejection(
            "default_target: t
runtimes:
  main: {target: t, var: {hardware: magic}}
",
        );
        assert!(
            msg.contains(
                "runtimes.main.var.hardware: 'magic' is not one of auto, caam, tpm2, none"
            ),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
runtimes:
  main: {target: t, var: {hardware: none, encrypt: true}}
",
        );
        assert!(
            msg.contains("runtimes.main.var.hardware: 'none' needs var.recovery"),
            "{msg}"
        );
        let msg = rejection(
            "default_target: t
runtimes:
  main: {target: t, var: {recovery: secret}}
",
        );
        assert!(
            msg.contains("runtimes.main.var.recovery is set but var.encrypt is not true"),
            "{msg}"
        );
    }

    #[test]
    fn a_project_with_top_level_images_and_no_runtimes_gets_an_implicit_default_runtime() {
        let config = Config::load_from_yaml_str(
            "default_target: qemux86-64
kernel:
  linux: {package: kernel-image, version: '*'}
rootfs:
  base: {filesystem: erofs-lz4}
initramfs:
  default: {filesystem: cpio.zst}
",
        )
        .unwrap();
        let runtimes = config.runtimes.as_ref().expect("a default runtime");
        assert_eq!(runtimes.len(), 1);
        let default = &runtimes["default"];
        assert_eq!(default.target.as_deref(), Some("qemux86-64"));
        assert!(matches!(default.rootfs, Some(ImageRef::Named(ref n)) if n == "base"));
        assert!(matches!(default.initramfs, Some(ImageRef::Named(ref n)) if n == "default"));

        // Without a default target, or without any top-level image, nothing is made up.
        let none = Config::load_from_yaml_str("kernel:\n  linux: {package: k}\n").unwrap();
        assert!(none.runtimes.is_none());
        let none = Config::load_from_yaml_str("default_target: t\n").unwrap();
        assert!(none.runtimes.is_none());
    }

    #[test]
    fn host_uid_and_gid_resolve_from_the_environment_then_the_config_then_the_process() {
        use avocado_cli::utils::config::resolve_host_uid_gid;
        let _l = serial();
        // SAFETY: getuid/getgid take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let sdk: SdkConfig = serde_yaml::from_str("host_uid: 4242\nhost_gid: 2424\n").unwrap();

        let _u = EnvVar::unset("AVOCADO_HOST_UID");
        let _g = EnvVar::unset("AVOCADO_HOST_GID");
        assert_eq!(resolve_host_uid_gid(None), (uid, gid));
        assert_eq!(resolve_host_uid_gid(Some(&sdk)), (4242, 2424));

        let _eu = EnvVar::set("AVOCADO_HOST_UID", "77");
        let _eg = EnvVar::set("AVOCADO_HOST_GID", "88");
        assert_eq!(resolve_host_uid_gid(Some(&sdk)), (77, 88));

        let _bu = EnvVar::set("AVOCADO_HOST_UID", "not-a-number");
        let _bg = EnvVar::set("AVOCADO_HOST_GID", "-1");
        assert_eq!(resolve_host_uid_gid(Some(&sdk)), (uid, gid));
    }
}
