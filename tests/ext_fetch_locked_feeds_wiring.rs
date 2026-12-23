//! Guard: `ext fetch --locked` materializes its feeds in locked mode.
//!
//! An `org:` feed with no pin is pinned by the first command that materializes
//! feeds, which writes `avocado.lock`. `ext fetch --locked` promises never to
//! write it, so its materialization has to carry the flag, and a refactor back to
//! the plain `materialize_feeds` call leaves every unit test green: the behaviour
//! behind the flag is covered by `utils::config` and `utils::snapshot`, and
//! `ExtFetchCommand` needs a container to run end to end.
//!
//! The scan lives here rather than in a `mod tests` of that file because the
//! needle would then appear in the file it scans (same reason as
//! `feed_preflight_wiring.rs`).
//!
//! ponytail: pins the call's spelling, not its effect. The effect is covered by
//! the `locked_*` unit tests in `utils::snapshot` and `utils::config`.

use std::fs;
use std::path::PathBuf;

/// The module's code with comment lines removed.
fn source(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn ext_fetch_passes_its_locked_flag_to_the_feed_materialization() {
    let src = source("src/commands/ext/fetch.rs");

    assert!(
        !src.contains(".materialize_feeds("),
        "ext fetch must not call the unlocked materialize_feeds: with --locked it would pin an \
         org feed and write avocado.lock"
    );

    let call = src
        .find(".materialize_feeds_for(")
        .expect("ext fetch must materialize its feeds with materialize_feeds_for");
    let args = &src[call..];
    let args = &args[..args.find(')').expect("the call closes")];
    assert!(
        args.contains("self.locked"),
        "materialize_feeds_for must be given self.locked, got: {args}"
    );
}
