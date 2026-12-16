//! `avocado ext fetch` and `avocado ext checkout` run as the built binary
//! against the recording fake `docker` in tests/support, with local path and
//! local git fixtures only (no network). Each test asserts the exit code, the
//! message the user sees and the container calls, the lock file or the files
//! the command produced.
//!
//! The git source is checked for real: the script the CLI hands the container is
//! cut out of the recorded call and run with bash against a repository created
//! in a tempdir, so the clone and the sparse-checkout hoisting are observed in
//! the resulting directory rather than in the script text.

#[path = "common/fake_engine.rs"]
mod fake_engine;

use avocado_cli::utils::lockfile::{ExtensionSourceLock, LockFile};
use fake_engine::{Call, FakeEngine};
use std::path::Path;
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const IMAGE: &str = "ghcr.io/avocado-framework/avocado-sdk:latest";
const REPORT_BEGIN: &str = "---avocado-installed-extensions-begin---";
const REPORT_END: &str = "---avocado-installed-extensions-end---";

// ------------------------------------------------------------------ helpers

fn base(extensions: &str) -> String {
    format!(
        "default_target: {TARGET}
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: {IMAGE}
runtimes:
  rt:
    target: {TARGET}
extensions:
{extensions}"
    )
}

fn package_ext(name: &str, version: &str) -> String {
    format!("  {name}:\n    source:\n      type: package\n      version: '{version}'\n")
}

fn git_ext(name: &str, url: &str, extra: &str) -> String {
    format!("  {name}:\n    source:\n      type: git\n      url: {url}\n{extra}")
}

fn project_with(cfg: &str) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("avocado.yaml"), cfg).unwrap();
    project
}

fn run_ext(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut all = vec!["--offline", "--no-stamps", "ext"];
    all.extend_from_slice(args);
    engine
        .command(env!("CARGO_BIN_EXE_avocado"), &all)
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project)
        .output()
        .expect("run avocado ext")
}

fn fetch(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut all = vec!["fetch"];
    all.extend_from_slice(args);
    run_ext(engine, project, &all)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Calls can be read while the fake is half way through writing one; retry.
fn calls_after(engine: &FakeEngine) -> Vec<Call> {
    for _ in 0..20 {
        if let Ok(c) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.calls())) {
            return c;
        }
        thread::sleep(Duration::from_millis(50));
    }
    engine.calls()
}

/// One scripted fake-docker answer; `needle` narrows it to the calls whose
/// arguments (or stdin) contain it.
struct Rule<'a> {
    prefix: &'a str,
    exit: i32,
    stdout: &'a str,
    stderr: &'a str,
    needle: &'a str,
}

fn set_rules(engine: &FakeEngine, rules: &[Rule]) {
    let dir = engine.state_dir();
    let mut body = String::new();
    for (n, r) in rules.iter().enumerate() {
        let field = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("r{n}.{kind}");
            std::fs::write(dir.join(&name), text).unwrap();
            name
        };
        let needle = if r.needle.is_empty() { "-" } else { r.needle };
        body.push_str(&format!(
            "{}\t{}\t{}\t{}\t{needle}\n",
            r.prefix,
            r.exit,
            field("out", r.stdout),
            field("err", r.stderr)
        ));
    }
    std::fs::write(dir.join("rules"), body).unwrap();
}

/// Every `exec` into a session container, as the joined argv.
fn exec_scripts(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("exec"))
        .map(|c| c.argv.join("\n"))
        .collect()
}

/// The package-install scripts (the ones that print the installed report).
fn package_scripts(calls: &[Call]) -> Vec<String> {
    exec_scripts(calls)
        .into_iter()
        .filter(|s| s.contains(REPORT_BEGIN))
        .collect()
}

/// The report the fake container prints after a package transaction.
fn report(lines: &[&str]) -> String {
    format!(
        "dnf chatter that is not part of the report\n{REPORT_BEGIN}\n{}\n{REPORT_END}\n",
        lines.join("\n")
    )
}

/// Answer the package script with `lines` as the installed report.
fn answer_packages(engine: &FakeEngine, lines: &[&str]) {
    let out = report(lines);
    set_rules(
        engine,
        &[Rule {
            prefix: "exec",
            exit: 0,
            stdout: &out,
            stderr: "",
            needle: REPORT_BEGIN,
        }],
    );
}

fn load_lock(project: &Path) -> LockFile {
    LockFile::load(project).expect("load avocado.lock")
}

fn lock_source(project: &Path, ext: &str) -> Option<ExtensionSourceLock> {
    load_lock(project)
        .get_extension_source(TARGET, ext)
        .cloned()
}

fn seed_lock(project: &Path, pins: &[(&str, &str, bool)]) {
    let mut lock = LockFile::new();
    for (name, version, implied) in pins {
        lock.set_extension_source(
            TARGET,
            name,
            ExtensionSourceLock {
                source_type: "package".to_string(),
                package: Some((*name).to_string()),
                version: Some((*version).to_string()),
                implied: *implied,
            },
        );
    }
    lock.save(project).expect("seed avocado.lock");
}

fn lock_bytes(project: &Path) -> Option<Vec<u8>> {
    std::fs::read(project.join("avocado.lock")).ok()
}

// --------------------------------------------------------- local git fixture

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
}

/// A repository with `avocado.yaml` and `ext/payload.txt`, one commit on `main`.
fn git_fixture() -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("avocado.yaml"), "extensions: {}\n").unwrap();
    std::fs::create_dir(repo.path().join("ext")).unwrap();
    std::fs::write(repo.path().join("ext/payload.txt"), "payload\n").unwrap();
    std::fs::write(repo.path().join("other.txt"), "other\n").unwrap();
    git(repo.path(), &["init", "-q", "-b", "main"]);
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);
    repo
}

/// Cut the git fetch script out of the recorded calls and run it against
/// `prefix` as `$AVOCADO_PREFIX`.
fn run_recorded_git_script(calls: &[Call], prefix: &Path) -> Output {
    let all = exec_scripts(calls);
    let call = all
        .iter()
        .find(|s| s.contains("git remote add origin"))
        .expect("a recorded git fetch script");
    let start = call.rfind("\nset -e\nrm -rf").expect("script start");
    let script = &call[start..];
    Command::new("bash")
        .arg("-c")
        .arg(script)
        .env("AVOCADO_PREFIX", prefix)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("run git script")
}

// ------------------------------------------------------------ ext fetch: setup

#[test]
fn fetch_with_no_remote_extensions_says_so_and_never_touches_the_engine() {
    let engine = FakeEngine::new();
    let project = project_with(&base(
        "  local:\n    version: 1.0.0\n    types:\n      - sysext\n",
    ));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("No remote extensions found in configuration."),
        "stdout: {}",
        stdout(&out)
    );
    assert!(engine.calls().is_empty(), "calls: {:?}", engine.calls());
}

#[test]
fn fetch_of_an_undeclared_extension_name_fails_naming_it() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));

    let out = fetch(&engine, project.path(), &["nope"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out)
            .contains("Extension 'nope' not found in configuration or is not a remote extension"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        package_scripts(&calls_after(&engine)).is_empty(),
        "a filtered-out extension must not be fetched"
    );
}

#[test]
fn fetch_with_an_unreadable_config_names_the_path() {
    let engine = FakeEngine::new();
    let project = tempfile::tempdir().unwrap();

    let out = fetch(&engine, project.path(), &["-C", "missing.yaml"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("Failed to load config from missing.yaml"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_without_an_sdk_image_fails_before_any_download() {
    let engine = FakeEngine::new();
    let cfg = format!(
        "default_target: {TARGET}\nruntimes:\n  rt:\n    target: {TARGET}\nextensions:\n{}",
        package_ext("app", "1.0.0")
    );
    let project = project_with(&cfg);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No SDK container image specified in configuration"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(package_scripts(&calls_after(&engine)).is_empty());
}

// ---------------------------------------------------------- ext fetch: path

fn path_ext_project(source_dir: &str) -> tempfile::TempDir {
    let project = project_with(&base(&format!(
        "  pathext:\n    source:\n      type: path\n      path: {source_dir}\n"
    )));
    project
}

#[test]
fn fetch_of_a_path_extension_validates_it_and_reports_the_bindfs_mount() {
    let engine = FakeEngine::new();
    let project = path_ext_project("./src-ext");
    let src = project.path().join("src-ext");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        src.join("avocado.yaml"),
        "extensions:\n  pathext:\n    version: 1.0.0\n    types:\n      - sysext\n",
    )
    .unwrap();

    let out = fetch(&engine, project.path(), &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Fetching 1 remote extension(s) to"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Registering extension 'pathext' from path: ./src-ext"),
        "stdout: {so}"
    );
    let resolved = src.canonicalize().unwrap();
    assert!(
        so.contains(&format!(
            "Extension 'pathext' will be mounted via bindfs at runtime from: {}",
            resolved.display()
        )),
        "stdout: {so}"
    );
    assert!(
        so.contains("Successfully fetched extension 'pathext' to"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );
    assert!(
        !project.path().join("avocado.lock").exists(),
        "a path-only fetch must not write a lock"
    );
}

#[test]
fn fetch_of_a_path_extension_whose_directory_is_missing_reports_where_it_looked() {
    let engine = FakeEngine::new();
    let project = path_ext_project("./gone");

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains("source path './gone' does not exist"),
        "stderr: {se}"
    );
}

#[test]
fn fetch_of_a_path_extension_without_an_avocado_yaml_names_the_directory() {
    let engine = FakeEngine::new();
    let project = path_ext_project("./bare");
    std::fs::create_dir(project.path().join("bare")).unwrap();

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains("Extension source path does not contain an avocado.yaml or avocado.yml file:"),
        "stderr: {se}"
    );
    assert!(se.contains("bare"), "stderr: {se}");
}

#[test]
fn fetch_of_a_path_extension_with_a_misplaced_prefix_suggests_the_real_directory() {
    let engine = FakeEngine::new();
    let project = path_ext_project("./vendor/real-ext");
    let real = project.path().join("real-ext");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("avocado.yml"), "extensions: {}\n").unwrap();

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains("source path './vendor/real-ext' does not exist"),
        "stderr: {se}"
    );
    let hint = format!("did you mean: {}", real.display());
    assert!(se.contains(&hint), "expected {hint:?} in stderr: {se}");
}

// ----------------------------------------------------------- ext fetch: git

fn git_project(repo: &Path, extra: &str) -> tempfile::TempDir {
    project_with(&base(&git_ext(
        "gext",
        &format!("file://{}", repo.display()),
        extra,
    )))
}

#[test]
fn fetch_of_a_git_extension_clones_the_named_branch_into_includes() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let project = git_project(repo.path(), "      ref: main\n");

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Fetching extension 'gext'..."), "stdout: {so}");
    assert!(
        so.contains("Successfully fetched extension 'gext' to"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );

    let prefix = tempfile::tempdir().unwrap();
    let ran = run_recorded_git_script(&calls_after(&engine), prefix.path());
    assert!(ran.status.success(), "git script: {}", stderr(&ran));
    let dest = prefix.path().join("includes/gext");
    assert_eq!(
        std::fs::read_to_string(dest.join("ext/payload.txt")).unwrap(),
        "payload\n"
    );
    assert_eq!(
        std::fs::read_to_string(dest.join("other.txt")).unwrap(),
        "other\n"
    );
    assert!(dest.join("avocado.yaml").is_file());
}

#[test]
fn fetch_of_a_git_extension_without_a_ref_takes_the_remote_head() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let project = git_project(repo.path(), "");

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let calls = calls_after(&engine);
    assert!(
        exec_scripts(&calls)
            .iter()
            .any(|s| s.contains("git fetch --depth 1 origin HEAD\n")),
        "no HEAD fetch recorded"
    );
    let prefix = tempfile::tempdir().unwrap();
    let ran = run_recorded_git_script(&calls, prefix.path());
    assert!(ran.status.success(), "git script: {}", stderr(&ran));
    assert!(prefix.path().join("includes/gext/other.txt").is_file());
}

#[test]
fn fetch_of_a_git_extension_with_sparse_checkout_hoists_only_that_directory() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let project = git_project(
        repo.path(),
        "      ref: main\n      sparse_checkout:\n        - ext\n",
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let calls = calls_after(&engine);
    assert!(
        exec_scripts(&calls)
            .iter()
            .any(|s| s.contains("git config core.sparseCheckout true")),
        "no sparse checkout recorded"
    );
    let prefix = tempfile::tempdir().unwrap();
    let ran = run_recorded_git_script(&calls, prefix.path());
    assert!(ran.status.success(), "git script: {}", stderr(&ran));
    let dest = prefix.path().join("includes/gext");
    assert_eq!(
        std::fs::read_to_string(dest.join("payload.txt")).unwrap(),
        "payload\n",
        "the sparse directory's contents move to the extension root"
    );
    assert!(
        !dest.join("ext").exists(),
        "the wrapper directory is removed"
    );
    assert!(
        !dest.join("other.txt").exists(),
        "files outside the sparse path are not checked out"
    );
}

#[test]
fn fetch_of_a_git_extension_that_fails_with_an_abbreviated_hash_explains_the_hash_rule() {
    let engine = FakeEngine::new();
    let project = git_project(Path::new("/nonexistent/repo"), "      ref: abc1234\n");
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "fatal: couldn't find remote ref abc1234\n",
            needle: "git remote add origin",
        }],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains(
            "Failed to fetch extension 'gext': Failed to fetch extension 'gext' from git repository. \
             A remote only serves a full commit hash: 'abc1234' looks abbreviated, \
             so give all 40 characters (or a branch or tag)"
        ),
        "stderr: {se}"
    );
}

#[test]
fn fetch_of_a_git_extension_that_fails_with_a_branch_gives_no_hash_hint() {
    let engine = FakeEngine::new();
    let project = git_project(Path::new("/nonexistent/repo"), "      ref: release-2026\n");
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "fatal: no such ref\n",
            needle: "git remote add origin",
        }],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    let se = stderr(&out);
    assert!(
        se.contains("Failed to fetch extension 'gext' from git repository"),
        "stderr: {se}"
    );
    assert!(!se.contains("looks abbreviated"), "stderr: {se}");
}

#[test]
fn fetch_of_a_git_extension_with_a_date_like_tag_gives_no_hash_hint() {
    let engine = FakeEngine::new();
    let project = git_project(Path::new("/nonexistent/repo"), "      ref: '20261117'\n");
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "",
            needle: "git remote add origin",
        }],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        !stderr(&out).contains("looks abbreviated"),
        "an all-digit tag is not an abbreviated hash: {}",
        stderr(&out)
    );
}

// ------------------------------------------------- ext fetch: installed skip

fn mark_installed(project: &Path, ext: &str) {
    let dir = project
        .join(".avocado")
        .join(TARGET)
        .join("includes")
        .join(ext);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("avocado.yaml"), "extensions: {}\n").unwrap();
}

#[test]
fn fetch_skips_an_extension_that_is_already_installed_and_says_how_to_force() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let project = git_project(repo.path(), "      ref: main\n");
    mark_installed(project.path(), "gext");

    let out = fetch(&engine, project.path(), &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Extension 'gext' is already installed, skipping (use --force to re-fetch)"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension fetch complete: 1 skipped"),
        "stdout: {so}"
    );
    assert!(
        !exec_scripts(&calls_after(&engine))
            .iter()
            .any(|s| s.contains("git remote add origin")),
        "an installed extension must not be fetched again"
    );
}

#[test]
fn fetch_with_force_refetches_an_installed_extension() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let project = git_project(repo.path(), "      ref: main\n");
    mark_installed(project.path(), "gext");

    let out = fetch(&engine, project.path(), &["--force"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(so.contains("Fetching extension 'gext'..."), "stdout: {so}");
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );
    assert!(!so.contains("skipped"), "stdout: {so}");
}

#[test]
fn fetch_with_a_filter_names_only_the_requested_extension() {
    let engine = FakeEngine::new();
    let repo = git_fixture();
    let url = format!("file://{}", repo.path().display());
    let exts = format!(
        "{}{}",
        git_ext("first", &url, "      ref: main\n"),
        git_ext("second", &url, "      ref: main\n")
    );
    let project = project_with(&base(&exts));

    let out = fetch(&engine, project.path(), &["second"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Fetching extension 'second'..."),
        "stdout: {so}"
    );
    assert!(!so.contains("'first'"), "stdout: {so}");
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );
}

// ------------------------------------------------------- ext fetch: packages

#[test]
fn fetch_of_a_package_extension_installs_it_in_one_transaction_and_locks_the_installed_version() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    answer_packages(&engine, &["app 1.0.0-r0 p:avocado-ext(app) p:app "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Fetching 1 package extension(s) and their dependencies..."),
        "stdout: {so}"
    );
    assert!(
        so.contains("Successfully fetched 1 package extension(s)."),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );

    let scripts = package_scripts(&calls_after(&engine));
    assert_eq!(scripts.len(), 1, "one dnf transaction for the batch");
    assert!(scripts[0].contains("for triple in \"app|app|app-1.0.0\"; do"));
    assert!(scripts[0].contains("if [ \"false\" = \"true\" ]"));
    assert_eq!(
        lock_source(project.path(), "app"),
        Some(ExtensionSourceLock {
            source_type: "package".to_string(),
            package: Some("app".to_string()),
            version: Some("1.0.0-r0".to_string()),
            implied: false,
        }),
        "the lock records the rpmdb version, not the requested one"
    );
}

#[test]
fn fetch_converts_a_config_prerelease_to_its_rpm_form_in_the_package_spec() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0-rc.1")));
    answer_packages(&engine, &["app 1.0.0~rc.1-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert!(
        scripts[0].contains("\"app|app|app-1.0.0~rc.1\""),
        "script: {}",
        scripts[0]
    );
    assert_eq!(
        lock_source(project.path(), "app").and_then(|s| s.version),
        Some("1.0.0~rc.1-r0".to_string())
    );
}

#[test]
fn fetch_of_a_wildcard_version_requests_the_bare_name_and_locks_the_resolved_nevra() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "*")));
    answer_packages(&engine, &["app 3.2.1-r4 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert!(
        scripts[0].contains("\"app|app|app\""),
        "script: {}",
        scripts[0]
    );
    assert_eq!(
        lock_source(project.path(), "app").and_then(|s| s.version),
        Some("3.2.1-r4".to_string()),
        "a wildcard request must not be written back as '*'"
    );
}

#[test]
fn fetch_replays_the_locked_version_instead_of_the_declared_one() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(project.path(), &[("app", "1.0.0-r7", false)]);
    answer_packages(&engine, &["app 1.0.0-r7 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert!(
        scripts[0].contains("\"app|app|app-1.0.0-r7\""),
        "script: {}",
        scripts[0]
    );
}

#[test]
fn fetch_with_force_tells_the_package_script_to_clear_the_set_first() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    mark_installed(project.path(), "app");
    answer_packages(&engine, &["app 1.0.0-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &["--force"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains("if [ \"true\" = \"true\" ]"));
}

#[test]
fn fetch_skips_an_installed_package_extension_without_running_a_transaction() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    mark_installed(project.path(), "app");

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Extension fetch complete: 1 skipped"),
        "stdout: {}",
        stdout(&out)
    );
    assert!(package_scripts(&calls_after(&engine)).is_empty());
    assert!(!project.path().join("avocado.lock").exists());
}

#[test]
fn fetch_locks_a_dependency_the_solver_pulled_in_as_implied() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
            "base 2.0-r0 p:avocado-ext(base) ",
            "zlib 1.3-r0 p:zlib ",
        ],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let base_lock = lock_source(project.path(), "base").expect("base is locked");
    assert!(base_lock.implied, "base was never declared");
    assert_eq!(base_lock.version.as_deref(), Some("2.0-r0"));
    assert!(!lock_source(project.path(), "app").unwrap().implied);
    assert_eq!(
        lock_source(project.path(), "zlib"),
        None,
        "an ordinary rpm dependency without an avocado-ext provide is not an extension"
    );
}

#[test]
fn fetch_names_a_renamed_package_by_its_avocado_ext_provide() {
    let engine = FakeEngine::new();
    let cfg = base(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: pkg-app\n",
    );
    let project = project_with(&cfg);
    answer_packages(&engine, &["pkg-app 1.0.0-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert!(scripts[0].contains("\"app|pkg-app|pkg-app-1.0.0\""));
    let lock = lock_source(project.path(), "app").expect("locked under the extension name");
    assert_eq!(lock.package.as_deref(), Some("pkg-app"));
    assert_eq!(lock.version.as_deref(), Some("1.0.0-r0"));
}

#[test]
fn fetch_replays_a_locked_implied_pin_and_drops_it_once_nothing_requires_it() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("old", "1.0-r0", true)],
    );
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) ",
            "old 1.0-r0 p:avocado-ext(old) ",
        ],
    );

    let out = fetch(&engine, project.path(), &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Pinning locked dependency 'old' to 1.0-r0"),
        "stdout: {}",
        stdout(&out)
    );
    let scripts = package_scripts(&calls_after(&engine));
    assert!(
        scripts[0].contains("\"old|old|old-1.0-r0\""),
        "the pin rides in the same transaction: {}",
        scripts[0]
    );
    assert_eq!(
        lock_source(project.path(), "old"),
        None,
        "an implied entry no installed package requires ages out of the lock"
    );
    assert_eq!(
        lock_source(project.path(), "app").and_then(|s| s.version),
        Some("1.0.0-r0".to_string())
    );
}

#[test]
fn fetch_warns_and_updates_the_lock_when_a_locked_dependency_moved_forward() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
            "base 1.1-r0 p:avocado-ext(base) ",
        ],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains(
            "Updating locked dependency extension(s) in avocado.lock:\n  base: 1.0-r0 -> 1.1-r0\n"
        ),
        "stdout: {so}"
    );
    assert!(
        so.contains("Review the avocado.lock diff before committing."),
        "stdout: {so}"
    );
    assert_eq!(
        lock_source(project.path(), "base").and_then(|s| s.version),
        Some("1.1-r0".to_string())
    );
}

#[test]
fn fetch_refuses_to_downgrade_a_locked_dependency_even_without_locked() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    let before = lock_bytes(project.path());
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
            "base 0.9-r0 p:avocado-ext(base) ",
        ],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains(
            "Refusing to downgrade locked dependency extension(s):\n  base: 1.0-r0 -> 0.9-r0\n"
        ),
        "stderr: {se}"
    );
    assert_eq!(lock_bytes(project.path()), before, "the lock is untouched");
}

#[test]
fn fetch_re_resolves_without_the_pins_when_the_locked_solve_fails() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    let ok = report(&[
        "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
        "base 2.0-r0 p:avocado-ext(base) ",
    ]);
    set_rules(
        &engine,
        &[
            Rule {
                prefix: "exec",
                exit: 1,
                stdout: "",
                stderr: "Error: conflicting requests\n",
                needle: "\"base|base|base-1.0-r0\"",
            },
            Rule {
                prefix: "exec",
                exit: 0,
                stdout: &ok,
                stderr: "",
                needle: REPORT_BEGIN,
            },
        ],
    );

    let out = fetch(&engine, project.path(), &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains(
            "Locked dependency versions could not satisfy current requirements; re-resolving."
        ),
        "stdout: {so}"
    );
    assert!(so.contains("Depsolve error was: "), "stdout: {so}");
    let scripts = package_scripts(&calls_after(&engine));
    assert_eq!(scripts.len(), 2, "the pinned solve, then the unpinned one");
    assert!(scripts[0].contains("\"base|base|base-1.0-r0\""));
    assert!(
        !scripts[1].contains("base-1.0-r0"),
        "the retry drops the pin"
    );
    assert_eq!(
        lock_source(project.path(), "base").and_then(|s| s.version),
        Some("2.0-r0".to_string())
    );
}

#[test]
fn fetch_reports_a_failed_re_resolve_when_the_unpinned_solve_fails_too() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "Error: no match for argument: app\n",
            needle: REPORT_BEGIN,
        }],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains("Re-resolving without locked dependency versions also failed"),
        "stderr: {se}"
    );
    assert!(
        se.contains("Error: no match for argument: app"),
        "stderr: {se}"
    );
}

#[test]
fn fetch_with_locked_fails_when_the_pinned_solve_cannot_be_satisfied_and_leaves_the_lock_alone() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    let before = lock_bytes(project.path());
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "Error: conflicting requests\n",
            needle: REPORT_BEGIN,
        }],
    );

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains(
            "avocado.lock pins dependency versions that cannot satisfy the current requirements."
        ),
        "stderr: {se}"
    );
    assert!(
        se.contains("Re-run without --locked to update the lock, or align the declared versions."),
        "stderr: {se}"
    );
    assert_eq!(package_scripts(&calls_after(&engine)).len(), 1, "no retry");
    assert_eq!(lock_bytes(project.path()), before);
}

#[test]
fn fetch_reports_the_stderr_tail_when_a_package_transaction_fails() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "Error: Unable to find a match: app-1.0.0\n",
            needle: REPORT_BEGIN,
        }],
    );

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains("Failed to fetch package extension(s): app"),
        "stderr: {se}"
    );
    assert!(
        se.contains("Error: Unable to find a match: app-1.0.0"),
        "stderr: {se}"
    );
    assert!(!project.path().join("avocado.lock").exists());
}

// --------------------------------------------------- ext fetch: --locked mode

fn assert_locked_refusal(out: &Output, heading: &str, lines: &str) {
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(out));
    let se = stderr(out);
    assert!(
        se.contains(&format!("{heading}\n{lines}\n")),
        "stderr: {se}"
    );
    assert!(
        se.contains("--locked forbids resolving them. Re-run without --locked to update the lock."),
        "stderr: {se}"
    );
}

#[test]
fn fetch_locked_without_any_lock_refuses_before_the_transaction() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_locked_refusal(
        &out,
        "avocado.lock does not exist, so no declared extension is pinned:",
        "  app",
    );
    assert!(package_scripts(&calls_after(&engine)).is_empty());
    assert!(!project.path().join("avocado.lock").exists());
}

#[test]
fn fetch_locked_with_a_lock_that_misses_the_extension_names_it() {
    let engine = FakeEngine::new();
    let exts = format!(
        "{}{}",
        package_ext("app", "1.0.0"),
        package_ext("zed", "1.0.0")
    );
    let project = project_with(&base(&exts));
    seed_lock(project.path(), &[("other", "1.0-r0", false)]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_locked_refusal(
        &out,
        "avocado.lock does not pin declared extension(s):",
        "  app\n  zed",
    );
    assert!(package_scripts(&calls_after(&engine)).is_empty());
}

#[test]
fn fetch_locked_treats_a_wildcard_pin_as_no_pin() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(project.path(), &[("app", "*", false)]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_locked_refusal(
        &out,
        "avocado.lock does not pin declared extension(s):",
        "  app (locked as \"*\", which pins nothing)",
    );
}

#[test]
fn fetch_locked_with_a_matching_lock_succeeds_and_does_not_rewrite_it() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(project.path(), &[("app", "1.0.0-r0", false)]);
    let before = lock_bytes(project.path());
    answer_packages(&engine, &["app 1.0.0-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Successfully fetched 1 package extension(s)."),
        "stdout: {}",
        stdout(&out)
    );
    assert_eq!(lock_bytes(project.path()), before);
}

#[test]
fn fetch_locked_does_not_skip_an_installed_extension() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    mark_installed(project.path(), "app");
    seed_lock(project.path(), &[("app", "1.0.0-r0", false)]);
    answer_packages(&engine, &["app 1.0.0-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        package_scripts(&calls_after(&engine)).len(),
        1,
        "an installed extension is re-requested under --locked"
    );
}

#[test]
fn fetch_locked_reports_a_version_the_transaction_moved() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(project.path(), &[("app", "1.0.0-r0", false)]);
    let before = lock_bytes(project.path());
    answer_packages(&engine, &["app 1.0.0-r1 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(
        se.contains(
            "avocado.lock is out of date; --locked forbids updating it:\n  app: 1.0.0-r0 -> 1.0.0-r1\n"
        ),
        "stderr: {se}"
    );
    assert_eq!(lock_bytes(project.path()), before);
}

#[test]
fn fetch_locked_reports_a_new_implied_dependency_as_none_to_implied() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(project.path(), &[("app", "1.0.0-r0", false)]);
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
            "base 2.0-r0 p:avocado-ext(base) ",
        ],
    );

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("  base: (none) -> 2.0-r0 (implied)\n"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_locked_reports_a_pruned_implied_dependency_as_implied_to_none() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("old", "1.0-r0", true)],
    );
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) ",
            "old 1.0-r0 p:avocado-ext(old) ",
        ],
    );

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("  old: 1.0-r0 (implied) -> (none)\n"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_locked_shows_the_package_name_when_only_the_package_was_renamed() {
    let engine = FakeEngine::new();
    let cfg = base(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: pkg-app\n",
    );
    let project = project_with(&cfg);
    seed_lock(project.path(), &[("app", "1.0.0-r0", false)]);
    answer_packages(&engine, &["pkg-app 1.0.0-r0 p:avocado-ext(app) "]);

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("  app: app 1.0.0-r0 -> pkg-app 1.0.0-r0\n"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn fetch_locked_reports_drift_in_a_locked_dependency() {
    let engine = FakeEngine::new();
    let project = project_with(&base(&package_ext("app", "1.0.0")));
    seed_lock(
        project.path(),
        &[("app", "1.0.0-r0", false), ("base", "1.0-r0", true)],
    );
    answer_packages(
        &engine,
        &[
            "app 1.0.0-r0 p:avocado-ext(app) r:avocado-ext(base) ",
            "base 1.1-r0 p:avocado-ext(base) ",
        ],
    );

    let out = fetch(&engine, project.path(), &["--locked"]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "avocado.lock is out of date; --locked forbids updating it:\n  base: 1.0-r0 -> 1.1-r0\n"
        ),
        "stderr: {}",
        stderr(&out)
    );
}

// ------------------------------------------- ext fetch: repo groups and checks

fn repo_ext(name: &str, repo: &str, depends_on: &[&str]) -> String {
    let deps = if depends_on.is_empty() {
        String::new()
    } else {
        format!("    depends_on: [{}]\n", depends_on.join(", "))
    };
    format!(
        "  {name}:\n    source:\n      type: package\n      version: '1.0.0'\n      repo_name: {repo}\n{deps}"
    )
}

fn repo_order(scripts: &[String]) -> Vec<String> {
    scripts
        .iter()
        .map(|s| {
            ["--repo=repo-a", "--repo=repo-b"]
                .into_iter()
                .find(|r| s.contains(&format!("{r} \\\n    repoquery")))
                .expect("a --repo restriction")
                .to_string()
        })
        .collect()
}

#[test]
fn fetch_installs_a_declared_cross_repo_provider_before_its_dependent() {
    let engine = FakeEngine::new();
    // `app` (repo-a) is declared first but needs `lib` (repo-b).
    let exts = format!(
        "{}{}",
        repo_ext("app", "repo-a", &["lib"]),
        repo_ext("lib", "repo-b", &[])
    );
    let project = project_with(&base(&exts));
    answer_packages(&engine, &["lib 1.0.0-r0 p:avocado-ext(lib) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert_eq!(scripts.len(), 2, "one transaction per repo group");
    assert_eq!(
        repo_order(&scripts),
        vec!["--repo=repo-b".to_string(), "--repo=repo-a".to_string()],
        "the provider's repo installs first"
    );
}

#[test]
fn fetch_keeps_declaration_order_for_repo_groups_with_a_dependency_cycle() {
    let engine = FakeEngine::new();
    let exts = format!(
        "{}{}",
        repo_ext("app", "repo-a", &["lib"]),
        repo_ext("lib", "repo-b", &["app"])
    );
    let project = project_with(&base(&exts));
    answer_packages(&engine, &["lib 1.0.0-r0 p:avocado-ext(lib) "]);

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let scripts = package_scripts(&calls_after(&engine));
    assert_eq!(
        repo_order(&scripts),
        vec!["--repo=repo-a".to_string(), "--repo=repo-b".to_string()]
    );
}

fn assert_rejected_before_any_script(cfg_ext: &str, message: &str) {
    let engine = FakeEngine::new();
    let project = project_with(&base(cfg_ext));

    let out = fetch(&engine, project.path(), &[]);

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    let se = stderr(&out);
    assert!(se.contains(message), "expected {message:?} in stderr: {se}");
    assert!(
        package_scripts(&calls_after(&engine)).is_empty(),
        "an invalid value must not reach the container script"
    );
}

#[test]
fn fetch_rejects_a_package_name_with_a_shell_metacharacter() {
    assert_rejected_before_any_script(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: 'a;b'\n",
        "Extension package name 'a;b' contains the character ';', which is not valid in an RPM package name or an extension directory name.",
    );
}

#[test]
fn fetch_rejects_a_package_name_that_reads_as_an_option() {
    assert_rejected_before_any_script(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: '-evil'\n",
        "Extension package name '-evil' starts with '-', which would be read as a command-line option.",
    );
}

#[test]
fn fetch_rejects_a_package_name_that_is_a_path_component() {
    assert_rejected_before_any_script(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: '..'\n",
        "Extension package name '..' is a path component, not a name.",
    );
}

#[test]
fn fetch_rejects_a_repo_name_with_a_path_separator() {
    assert_rejected_before_any_script(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      repo_name: 'a/b'\n",
        "Extension repo name 'a/b' contains the character '/'",
    );
}

#[test]
fn fetch_rejects_a_tilde_in_a_package_name() {
    assert_rejected_before_any_script(
        "  app:\n    source:\n      type: package\n      version: '1.0.0'\n      package: 'a~b'\n",
        "Extension package name 'a~b' contains the character '~'",
    );
}

// ------------------------------------------- ext fetch: revealed extensions

#[test]
fn fetch_picks_up_an_extension_that_only_the_fetched_one_declares() {
    let engine = FakeEngine::new();
    let project = git_project(Path::new("/nonexistent/repo"), "      ref: main\n");
    let dep = project.path().join("dep-src");
    std::fs::create_dir(&dep).unwrap();
    std::fs::write(dep.join("avocado.yaml"), "extensions: {}\n").unwrap();
    // The container's copy of the fetched extension's own config.
    let revealed = format!(
        "extensions:\n  gext:\n    version: 1.0.0\n    depends_on: [inner]\n  inner:\n    source:\n      type: path\n      path: {}\n",
        dep.display()
    );
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 0,
            stdout: &revealed,
            stderr: "",
            needle: "includes/gext/avocado.yaml",
        }],
    );

    let out = fetch(&engine, project.path(), &["-v"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Discovered 1 additional remote extension(s) after fetching: inner"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension 'inner' will be mounted via bindfs at runtime from:"),
        "stdout: {so}"
    );
    assert!(
        so.contains("Extension fetch complete: 2 fetched"),
        "stdout: {so}"
    );
}

#[test]
fn fetch_with_a_filter_does_not_pick_up_the_extensions_the_filter_excluded() {
    let engine = FakeEngine::new();
    let url = "file:///nonexistent/repo";
    let exts = format!(
        "{}{}",
        git_ext("wanted", url, "      ref: main\n"),
        git_ext("other", url, "      ref: main\n")
    );
    let project = project_with(&base(&exts));

    let out = fetch(&engine, project.path(), &["wanted"]);

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Fetching extension 'wanted'..."),
        "stdout: {so}"
    );
    assert!(!so.contains("'other'"), "stdout: {so}");
    assert!(
        so.contains("Extension fetch complete: 1 fetched"),
        "stdout: {so}"
    );
}

// ------------------------------------------------------------- ext checkout

const SYSROOT: &str = "/opt/_avocado/x86_64-unknown-linux-gnu/runtimes/rt/extensions/g";

fn checkout_config() -> String {
    base("  g:\n    version: 1.0.0\n    types:\n      - sysext\n")
}

fn checkout(engine: &FakeEngine, project: &Path, args: &[&str]) -> Output {
    let mut all = vec!["checkout", "g"];
    all.extend_from_slice(args);
    run_ext(engine, project, &all)
}

fn cp_calls(calls: &[Call]) -> Vec<&Call> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("cp"))
        .collect()
}

fn probes(calls: &[Call], test_flag: &str) -> Vec<String> {
    calls
        .iter()
        .filter(|c| c.argv.first().map(String::as_str) == Some("exec"))
        .filter(|c| c.argv.get(2).map(String::as_str) == Some("test"))
        .filter(|c| c.argv.get(3).map(String::as_str) == Some(test_flag))
        .map(|c| c.argv[4].clone())
        .collect()
}

#[test]
fn checkout_copies_the_sysroot_path_out_of_the_volume_keeping_its_hierarchy() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/etc/app/conf.json", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out)
            .contains("Successfully checked out '/etc/app/conf.json' from extension 'g' to 'out'"),
        "stdout: {}",
        stdout(&out)
    );
    let calls = calls_after(&engine);
    let cps = cp_calls(&calls);
    assert_eq!(cps.len(), 1, "one docker cp");
    let source = &cps[0].argv[1];
    assert!(
        source.ends_with(&format!(":{SYSROOT}/etc/app/conf.json")),
        "source: {source}"
    );
    let dest = project.path().join("out/etc/app/conf.json");
    assert_eq!(cps[0].argv[2], dest.display().to_string());
    assert!(
        project.path().join("out/etc/app").is_dir(),
        "the parent directories are created for the copy"
    );
    assert_eq!(
        probes(&calls, "-e"),
        vec![format!("{SYSROOT}/etc/app/conf.json")]
    );
    assert_eq!(
        probes(&calls, "-d"),
        vec![format!("{SYSROOT}/etc/app/conf.json")]
    );
}

#[test]
fn checkout_joins_a_relative_ext_path_to_the_sysroot_with_one_slash() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let calls = calls_after(&engine);
    assert_eq!(probes(&calls, "-e"), vec![format!("{SYSROOT}/etc/x")]);
    let dest = project.path().join("out/etc/x");
    assert_eq!(cp_calls(&calls)[0].argv[2], dest.display().to_string());
}

#[test]
fn checkout_of_a_missing_sysroot_path_reports_it_and_copies_nothing() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "",
            needle: "test -e",
        }],
    );

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/nope", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let se = stderr(&out);
    assert!(
        se.contains(
            "Path '/nope' not found in extension 'g' sysroot. Available paths can be listed with 'avocado ext list'."
        ),
        "stderr: {se}"
    );
    let calls = calls_after(&engine);
    assert!(cp_calls(&calls).is_empty(), "nothing is copied");
    assert!(probes(&calls, "-d").is_empty(), "no directory probe either");
    assert!(!project.path().join("out").exists());
}

#[test]
fn checkout_reports_a_failed_docker_cp_with_its_stderr() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());
    set_rules(
        &engine,
        &[Rule {
            prefix: "cp",
            exit: 1,
            stdout: "",
            stderr: "Error: no such container path\n",
            needle: "",
        }],
    );

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("Docker cp failed: Error: no such container path"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        !stdout(&out).contains("Successfully checked out"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn checkout_verbose_prints_each_resolved_path() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());

    let out = checkout(
        &engine,
        project.path(),
        &["-v", "--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("Creating temporary container: avocado-checkout-"),
        "stdout: {so}"
    );
    assert!(
        so.contains(&format!("Extension sysroot path: {SYSROOT}")),
        "stdout: {so}"
    );
    assert!(
        so.contains(&format!("Full source path in volume: {SYSROOT}/etc/x")),
        "stdout: {so}"
    );
    assert!(
        so.contains(&format!(
            "Destination path: {}",
            project.path().join("out").display()
        )),
        "stdout: {so}"
    );
    assert!(so.contains("Docker cp: "), "stdout: {so}");
    assert!(so.contains("Setting ownership to "), "stdout: {so}");
}

#[test]
fn checkout_with_a_cli_target_and_no_runtime_reads_the_legacy_extension_tree() {
    let engine = FakeEngine::new();
    let cfg = format!(
        "default_target: {TARGET}\nsdk:\n  image: {IMAGE}\nextensions:\n  g:\n    version: 1.0.0\n    types:\n      - sysext\n"
    );
    let project = project_with(&cfg);

    let out = checkout(
        &engine,
        project.path(),
        &[
            "-v",
            "--target",
            "qemuarm64",
            "--ext-path",
            "/etc/x",
            "--src-path",
            "out",
        ],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Using target from CLI: qemuarm64"),
        "stdout: {}",
        stdout(&out)
    );
    assert_eq!(
        probes(&calls_after(&engine), "-e"),
        vec!["/opt/_avocado/qemuarm64/extensions/g/etc/x".to_string()]
    );
}

#[test]
fn checkout_takes_the_target_from_the_config_runtime_when_none_is_given() {
    let engine = FakeEngine::new();
    let cfg = format!(
        "sdk:\n  image: {IMAGE}\nruntimes:\n  rt:\n    target: qemuriscv64\nextensions:\n  g:\n    version: 1.0.0\n    types:\n      - sysext\n"
    );
    let project = project_with(&cfg);

    let out = checkout(
        &engine,
        project.path(),
        &["-v", "--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Using target from config: qemuriscv64"),
        "stdout: {}",
        stdout(&out)
    );
    assert_eq!(
        probes(&calls_after(&engine), "-e"),
        vec!["/opt/_avocado/qemuriscv64/runtimes/rt/extensions/g/etc/x".to_string()]
    );
}

fn no_target_config() -> String {
    format!("sdk:\n  image: {IMAGE}\nextensions:\n  g:\n    version: 1.0.0\n    types:\n      - sysext\n")
}

fn listing(engine: &FakeEngine, targets: &str) {
    set_rules(
        engine,
        &[Rule {
            prefix: "exec",
            exit: 0,
            stdout: targets,
            stderr: "",
            needle: "ls -1 /opt/_avocado",
        }],
    );
}

#[test]
fn checkout_discovers_the_single_target_in_the_volume_when_the_config_has_none() {
    let engine = FakeEngine::new();
    let project = project_with(&no_target_config());
    listing(&engine, "qemux86-64\n\n");

    let out = checkout(
        &engine,
        project.path(),
        &["-v", "--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let so = stdout(&out);
    assert!(
        so.contains("No target in config, discovering from volume..."),
        "stdout: {so}"
    );
    assert!(
        so.contains("Auto-detected target from volume: qemux86-64"),
        "stdout: {so}"
    );
    assert_eq!(
        probes(&calls_after(&engine), "-e"),
        vec!["/opt/_avocado/qemux86-64/extensions/g/etc/x".to_string()]
    );
}

#[test]
fn checkout_refuses_to_guess_between_several_targets_in_the_volume() {
    let engine = FakeEngine::new();
    let project = project_with(&no_target_config());
    listing(&engine, "qemuarm64\nqemux86-64\n");

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "Multiple targets found in volume: qemuarm64, qemux86-64. Please specify one with --target"
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert!(cp_calls(&calls_after(&engine)).is_empty());
}

#[test]
fn checkout_fails_when_the_volume_holds_no_target_at_all() {
    let engine = FakeEngine::new();
    let project = project_with(&no_target_config());
    listing(&engine, "");

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains(
            "No targets found in volume. Please specify a target with --target or configure a runtime in your config file."
        ),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn checkout_treats_a_failing_volume_listing_as_no_targets() {
    let engine = FakeEngine::new();
    let project = project_with(&no_target_config());
    set_rules(
        &engine,
        &[Rule {
            prefix: "exec",
            exit: 1,
            stdout: "",
            stderr: "",
            needle: "ls -1 /opt/_avocado",
        }],
    );

    let out = checkout(
        &engine,
        project.path(),
        &["--ext-path", "/etc/x", "--src-path", "out"],
    );

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("No targets found in volume."),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn checkout_stops_before_the_volume_when_the_extension_is_not_installed() {
    let engine = FakeEngine::new();
    let project = project_with(&checkout_config());

    let out = engine
        .command(
            env!("CARGO_BIN_EXE_avocado"),
            &[
                "--offline",
                "ext",
                "checkout",
                "g",
                "--ext-path",
                "/etc/x",
                "--src-path",
                "out",
            ],
        )
        .env("AVOCADO_REPO_URL", "http://127.0.0.1:9")
        .current_dir(project.path())
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("Cannot checkout extension 'g'"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        cp_calls(&calls_after(&engine)).is_empty(),
        "no copy after a failed stamp check"
    );
    assert!(!project.path().join("out").exists());
}
