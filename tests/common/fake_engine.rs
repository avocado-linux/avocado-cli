//! Drives a program against the recording fake `docker` in tests/support.
//!
//! The rule file and recorded call layout are defined at the top of
//! tests/support/fake-docker. [`FakeEngine::command`] returns a `Command` whose
//! environment is closed over a throwaway directory: the fake `docker` first on
//! PATH, `AVOCADO_DOCKER_CLI=1` so the engine spawns it instead of its built-in
//! client, a dead `DOCKER_HOST`, and HOME, XDG_* and TMPDIR inside the tempdir.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

/// One recorded `docker` invocation.
#[derive(Debug, PartialEq, Eq)]
pub struct Call {
    /// Arguments after `docker`, exactly as passed.
    pub argv: Vec<String>,
    /// Bytes piped to the call.
    pub stdin: Vec<u8>,
}

impl Call {
    pub fn stdin_text(&self) -> String {
        String::from_utf8_lossy(&self.stdin).into_owned()
    }
}

/// The process temp directory as it was before any test pointed TMPDIR into an
/// engine's directory. A test that wires the process to an engine sets TMPDIR to
/// a directory that goes away with the engine, so a second engine created
/// meanwhile would otherwise be nested in it and vanish under its feet. Every
/// such wiring needs an engine first, so the first call sees the real value.
fn base_tmp() -> &'static Path {
    static BASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BASE.get_or_init(std::env::temp_dir)
}

pub struct FakeEngine {
    root: TempDir,
    rules: Vec<String>,
}

impl FakeEngine {
    pub fn new() -> Self {
        let root = TempDir::new_in(base_tmp()).expect("create fake engine tempdir");
        for sub in [
            "state",
            "home/.config",
            "home/.local/share",
            "home/.local/state",
            "home/.cache",
            "tmp",
            "binfmt",
        ] {
            fs::create_dir_all(root.path().join(sub)).expect("create fake engine subdir");
        }
        // Both QEMU handlers are "registered", so no test depends on the host's
        // binfmt_misc state; a test of the missing case empties this directory.
        for handler in ["qemu-aarch64", "qemu-x86_64"] {
            fs::write(root.path().join("binfmt").join(handler), "").expect("create binfmt handler");
        }
        Self {
            root,
            rules: Vec::new(),
        }
    }

    /// Directory the fake reads rules from and records calls into.
    pub fn state_dir(&self) -> PathBuf {
        self.root.path().join("state")
    }

    /// Throwaway HOME handed to children.
    pub fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// Throwaway TMPDIR handed to children.
    pub fn tmp(&self) -> PathBuf {
        self.root.path().join("tmp")
    }

    /// Answer calls whose arguments start with `prefix` (e.g. `"volume create"`)
    /// with `exit`, `stdout` and `stderr`. The first rule added that matches wins.
    pub fn rule(&mut self, prefix: &str, exit: i32, stdout: &str, stderr: &str) -> &mut Self {
        assert!(
            !prefix.is_empty() && !prefix.contains(['\t', '\n']),
            "bad rule prefix {prefix:?}"
        );
        let n = self.rules.len();
        let field = |kind: &str, text: &str| {
            if text.is_empty() {
                return "-".to_string();
            }
            let name = format!("rule{n}.{kind}");
            fs::write(self.state_dir().join(&name), text).expect("write rule output");
            name
        };
        let line = format!(
            "{prefix}\t{exit}\t{}\t{}",
            field("out", stdout),
            field("err", stderr)
        );
        self.rules.push(line);
        let mut body = self.rules.join("\n");
        body.push('\n');
        fs::write(self.state_dir().join("rules"), body).expect("write rules");
        self
    }

    /// `program` with `args`, wired to the fake. Stdin is closed unless the
    /// caller overrides it.
    pub fn command(&self, program: impl AsRef<Path>, args: &[&str]) -> Command {
        let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        let path = format!(
            "{}:{}",
            support.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let home = self.home();
        let mut cmd = Command::new(program.as_ref());
        cmd.args(args)
            .env("PATH", path)
            .env("AVOCADO_DOCKER_CLI", "1")
            .env("FAKE_DOCKER_DIR", self.state_dir())
            .env(
                "DOCKER_HOST",
                format!("unix://{}/no-docker.sock", self.root.path().display()),
            )
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("TMPDIR", self.tmp())
            .env("AVOCADO_BINFMT_MISC_DIR", self.root.path().join("binfmt"))
            .stdin(Stdio::null());
        cmd
    }

    /// Every recorded call, in order.
    ///
    /// The fake claims a call directory before it writes `argv` and `stdin`,
    /// so a read that lands in between sees a directory with a file missing.
    /// That is a call still being recorded, not a corrupt one: read again.
    pub fn calls(&self) -> Vec<Call> {
        for _ in 0..200 {
            if let Some(calls) = self.try_calls() {
                return calls;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("a recorded call stayed incomplete (argv or stdin missing)");
    }

    fn try_calls(&self) -> Option<Vec<Call>> {
        let dir = self.state_dir().join("calls");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Some(Vec::new());
        };
        let mut names: Vec<String> = entries
            .map(|e| {
                e.expect("read calls dir")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
            .into_iter()
            .map(|name| {
                let call = dir.join(name);
                let argv_raw = fs::read(call.join("argv")).ok()?;
                let mut argv: Vec<String> = argv_raw
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                // Each argument ends in NUL, so the split leaves one empty tail.
                argv.pop();
                Some(Call {
                    argv,
                    stdin: fs::read(call.join("stdin")).ok()?,
                })
            })
            .collect()
    }
}
