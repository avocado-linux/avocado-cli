//! Guard: every `.rs` file under `tests/` is compiled by some test target.
//!
//! A file that sits under `tests/` but that no target reaches through `mod`
//! declarations never compiles, so its tests never run and nothing fails. That
//! is how `tests/commands/runtime/install.rs` went dead. This test walks the
//! `mod` graph the way rustc resolves it and names every file left out.
//!
//! Targets are every top-level `tests/*.rs` plus any `[[test]]` path in
//! `Cargo.toml`. `tests/support/` and `tests/fixtures/` hold no test sources
//! and are ignored.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Directories under `tests/` that are not Rust test sources.
const IGNORED_DIRS: [&str; 2] = ["support", "fixtures"];

/// Every `.rs` file under `dir`, as paths relative to `root`, skipping the
/// ignored top-level directories.
fn list_rs_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read tests dir") {
        let path = entry.expect("dir entry").path();
        let rel = path.strip_prefix(root).expect("under root").to_path_buf();
        if path.is_dir() {
            let top = rel.components().next().expect("component");
            if rel.components().count() == 1 && IGNORED_DIRS.iter().any(|d| top.as_os_str() == *d) {
                continue;
            }
            list_rs_files(root, &path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(rel);
        }
    }
}

/// Resolve `.` and `..` lexically; the files involved may not exist.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The module declarations in `source`: (name, `#[path]` override). Line based:
/// inline `mod x { .. }` blocks declare no file and are skipped.
fn mod_decls(source: &str) -> Vec<(String, Option<String>)> {
    let mut decls = Vec::new();
    let mut pending_path: Option<String> = None;
    for line in source.lines() {
        let line = line.trim();
        if line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#[path") {
            let value = rest.split('"').nth(1);
            pending_path = value.map(str::to_string);
            continue;
        }
        if line.starts_with("#[") {
            continue;
        }
        let mut rest = line;
        if let Some(r) = rest.strip_prefix("pub") {
            rest = match r.trim_start().strip_prefix('(') {
                Some(inner) => inner.split_once(')').map_or(r, |(_, after)| after),
                None => r,
            };
        }
        if let Some(r) = rest.trim_start().strip_prefix("mod ") {
            if let Some(name) = r.trim().strip_suffix(';') {
                decls.push((name.trim().to_string(), pending_path.take()));
                continue;
            }
        }
        pending_path = None;
    }
    decls
}

/// Files under `root` (relative paths in `files`) that no target reaches.
/// `roots` are the target root files, relative to `root`. Result is sorted.
fn unreached(root: &Path, files: &[PathBuf], roots: &[PathBuf]) -> Vec<String> {
    let mut reached: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen: BTreeSet<(PathBuf, PathBuf)> = BTreeSet::new();
    // (file, directory its child modules resolve against)
    let mut stack: Vec<(PathBuf, PathBuf)> = roots
        .iter()
        .map(|r| (r.clone(), r.parent().unwrap_or(Path::new("")).to_path_buf()))
        .collect();
    while let Some((file, base)) = stack.pop() {
        if !seen.insert((file.clone(), base.clone())) {
            continue;
        }
        reached.insert(file.clone());
        let Ok(source) = fs::read_to_string(root.join(&file)) else {
            continue;
        };
        let file_dir = file.parent().unwrap_or(Path::new("")).to_path_buf();
        for (name, path_attr) in mod_decls(&source) {
            if let Some(p) = path_attr {
                // A #[path] file behaves like a mod.rs: children sit beside it.
                let target = normalize(&file_dir.join(p));
                let dir = target.parent().unwrap_or(Path::new("")).to_path_buf();
                stack.push((target, dir));
                continue;
            }
            let flat = base.join(format!("{name}.rs"));
            let nested = base.join(&name).join("mod.rs");
            if files.contains(&flat) {
                let child_base = base.join(&name);
                stack.push((flat, child_base));
            } else {
                let child_base = base.join(&name);
                stack.push((nested, child_base));
            }
        }
    }
    let mut missing: Vec<String> = files
        .iter()
        .filter(|f| !reached.contains(*f))
        .map(|f| f.to_string_lossy().replace('\\', "/"))
        .collect();
    missing.sort();
    missing
}

/// Target roots: top-level `*.rs` plus `[[test]]` paths from a Cargo.toml.
fn target_roots(files: &[PathBuf], cargo_toml: &str) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = files
        .iter()
        .filter(|f| f.components().count() == 1)
        .cloned()
        .collect();
    let mut in_test_table = false;
    for line in cargo_toml.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_test_table = line == "[[test]]";
        } else if in_test_table && line.starts_with("path") {
            if let Some(p) = line.split('"').nth(1) {
                if let Some(rel) = p.strip_prefix("tests/") {
                    roots.push(PathBuf::from(rel));
                }
            }
        }
    }
    roots
}

#[test]
fn every_rs_file_under_tests_is_reached_by_a_target() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tests_dir = manifest.join("tests");
    let mut files = Vec::new();
    list_rs_files(&tests_dir, &tests_dir, &mut files);
    let cargo_toml = fs::read_to_string(manifest.join("Cargo.toml")).expect("read Cargo.toml");
    let roots = target_roots(&files, &cargo_toml);
    let missing = unreached(&tests_dir, &files, &roots);
    assert!(
        missing.is_empty(),
        "these files under tests/ are compiled by no test target (add a `mod` \
         declaration, give them their own top-level target, or delete them):\n  {}",
        missing.join("\n  ")
    );
}

#[cfg(test)]
mod walk {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut rel = Vec::new();
        for (path, body) in files {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, body).unwrap();
            rel.push(PathBuf::from(path));
        }
        (dir, rel)
    }

    fn run(files: &[(&str, &str)]) -> Vec<String> {
        let (dir, rel) = tree(files);
        let roots = target_roots(&rel, "");
        unreached(dir.path(), &rel, &roots)
    }

    #[test]
    fn orphan_is_reported_by_relative_path() {
        let missing = run(&[
            ("a.rs", "mod sub;\n"),
            ("sub/mod.rs", ""),
            ("sub/orphan.rs", ""),
        ]);
        assert_eq!(missing, vec!["sub/orphan.rs".to_string()]);
    }

    #[test]
    fn every_orphan_is_named_sorted() {
        let missing = run(&[("a.rs", ""), ("z/x.rs", ""), ("b/y.rs", "")]);
        assert_eq!(missing, vec!["b/y.rs".to_string(), "z/x.rs".to_string()]);
    }

    #[test]
    fn path_attribute_reaches_file_outside_the_module_tree() {
        let missing = run(&[
            ("a.rs", "#[path = \"common/fake.rs\"]\nmod fake;\n"),
            ("common/fake.rs", ""),
        ]);
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn nested_mod_rs_chain_is_followed() {
        let missing = run(&[
            ("a.rs", "mod x;\n"),
            ("x/mod.rs", "pub mod y;\n"),
            ("x/y/mod.rs", "pub(crate) mod z;\n"),
            ("x/y/z.rs", ""),
        ]);
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn non_mod_rs_file_children_live_under_its_stem() {
        let missing = run(&[
            ("a.rs", "mod x;\n"),
            ("x.rs", "mod y;\n"),
            ("x/y.rs", ""),
            ("y.rs", ""),
        ]);
        // y.rs is a top-level target of its own; x/y.rs is reached via x.rs.
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn commented_out_mod_does_not_count() {
        let missing = run(&[("a.rs", "// mod gone;\n"), ("gone.rs", "mod only;\n")]);
        // gone.rs is top-level so it is a root; its child `only` has no file.
        assert!(missing.is_empty(), "{missing:?}");
        let missing = run(&[("a.rs", "// mod sub;\n"), ("sub/mod.rs", "")]);
        assert_eq!(missing, vec!["sub/mod.rs".to_string()]);
    }

    #[test]
    fn cargo_test_table_path_is_a_root() {
        let (dir, rel) = tree(&[("deep/entry.rs", "")]);
        let toml = "[[test]]\nname = \"entry\"\npath = \"tests/deep/entry.rs\"\n";
        let roots = target_roots(&rel, toml);
        assert!(unreached(dir.path(), &rel, &roots).is_empty());
    }
}
