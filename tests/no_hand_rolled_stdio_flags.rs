//! Guard: container stdio flags are decided in exactly one place.
//!
//! `-i` / `-t` must come from `utils::interactivity::ContainerStdio`, which
//! combines what a command *wants* with what the environment can actually
//! provide. A site that pushes them directly has, by construction, skipped the
//! "is stdin even a terminal?" question — and that is the bug this guards:
//!
//! ```text
//! cannot attach stdin to a TTY-enabled container because stdin is not a terminal
//! ```
//!
//! Which makes the command unusable for agents, CI, pipes, and the desktop
//! app driver. Reviewing for this by eye does not scale across ~100
//! `RunConfig` construction sites, so it is checked here instead.
//!
//! If this fails: don't add an exemption. Call `ContainerStdio::decide`
//! with detected capabilities and push `.flags()`.
//!
//! Structural rule guarded: the literals `"-i"` / `"-t"` / `"-it"` appear
//! nowhere under `src/` except `utils/interactivity.rs`. No lint expresses
//! this (clippy has no "forbidden string literal" check, and `disallowed_*`
//! lints only cover paths and methods), and a behavior test cannot reach it
//! because the flags are assembled at ~100 call sites that spawn docker. A
//! failing run means a site hand-rolled a PTY/stdin flag and bypassed the
//! "is stdin a terminal?" check.

use std::fs;
use std::path::{Path, PathBuf};

/// The one module allowed to spell these flags.
/// Compared against the full relative path, not just the file name: a
/// name-only exemption would silently excuse any new `src/**/interactivity.rs`.
const SANCTIONED: &str = "utils/interactivity.rs";

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Opt-out for the handful of places where `-t` legitimately means something
/// else — `docker stop -t <seconds>` is a timeout, not a terminal.
///
/// An explicit marker rather than pattern-matching on `"stop"`: it forces the
/// author to state why, and it cannot silently widen to cover a real PTY flag
/// that happens to sit on the same line.
const ALLOW_MARKER: &str = "stdio-flags-ok";

/// Flag spellings that hand a PTY or stdin to a container.
///
/// Deliberately catches the bare literals, not just `push(...)`. An earlier
/// version only looked for `push("-t"` and `"-it"`, which let
/// `.args(["run", "-i", "-t", img])` through untouched — the guard has to
/// cover every way the argument list can be built, or it just moves the trap
/// one refactor away.
fn offending_snippets(line: &str) -> Option<&'static str> {
    const NEEDLES: [&str; 3] = ["\"-it\"", "\"-t\"", "\"-i\""];
    NEEDLES.into_iter().find(|n| line.contains(n))
}

#[test]
fn container_stdio_flags_come_only_from_the_interactivity_module() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&src, &mut files);
    assert!(
        !files.is_empty(),
        "found no sources under {}",
        src.display()
    );

    let mut violations = Vec::new();

    for file in files {
        let rel = file.strip_prefix(&src).unwrap_or(&file);
        if rel.to_string_lossy().replace('\\', "/") == SANCTIONED {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            // Line and doc comments (`//`, `///`, `//!`) may legitimately
            // discuss the flags. Block comments are not skipped: no site uses
            // them here, and matching them reliably would need real parsing.
            if trimmed.starts_with("//") {
                continue;
            }
            // The marker may sit on the line itself or, more readably, on the
            // line above it.
            let allowed_here = line.contains(ALLOW_MARKER);
            let allowed_above = i
                .checked_sub(1)
                .is_some_and(|p| lines[p].contains(ALLOW_MARKER));
            if allowed_here || allowed_above {
                continue;
            }
            if let Some(needle) = offending_snippets(line) {
                violations.push(format!(
                    "{}:{}: {} — use ContainerStdio::decide(..).flags()",
                    file.display(),
                    i + 1,
                    needle
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "container stdio flags must be decided by utils::interactivity, \
         so that intent is combined with whether stdin is actually a \
         terminal. Offending sites:\n  {}",
        violations.join("\n  ")
    );
}
