//! Dump the RPM database of every sysroot a project installed.
//!
//! Kept apart from its one caller, `avocado sbom`, because the answer to "what
//! is installed" is a single fact about a project: anything else that has to
//! know — an inventory, a package diff between two builds — must reach the same
//! set from the same walk, and differ only in which RPM tags it asks for and
//! what it does with the answer. The query format is therefore the caller's.

use anyhow::Result;
use base64::Engine;

use crate::utils::config::Config;
use crate::utils::container::{RunConfig, SdkContainer};
use crate::utils::lockfile::SysrootType;
use crate::utils::output::{print_info, OutputLevel};

/// Marker separating one sysroot's package list from the next in the container
/// output. Tab-separated so it cannot collide with an RPM package name.
pub const SCOPE_MARKER: &str = "##SCOPE\t";

/// Marker emitted when a scope's `rpm -qa` exited non-zero. The query cannot
/// simply be allowed to fail: the container entrypoint runs under `set -e`, so
/// an unguarded failure would abort the whole script and lose every later
/// scope. Recording the failure keeps the script going and keeps an unreadable
/// sysroot from looking like an empty one.
pub const FAILED_MARKER: &str = "##FAILED\t";

/// One extension component file: scope, file name, base64 of its content.
const FRAGMENT_MARKER: &str = "##FRAGMENT\t";

/// One component file or directory the script refused: scope, name, reason.
const FRAGMENT_SKIP_MARKER: &str = "##FRAGMENT_SKIP\t";

/// Walks every sysroot that can hold installed target packages and dumps its
/// RPM database. `__SDK_QUERY__` is replaced with the host-SDK query, which is
/// the one case that has no `--root` (its database is found through custom
/// RPM_CONFIGDIR macros instead), and `__QUERY_FORMAT__` with the caller's
/// `--qf`.
///
/// Roots are de-duplicated by realpath: `$AVOCADO_PREFIX/extensions` is a compat
/// symlink to the runtime-scoped tree, so it would otherwise be counted twice.
const DISCOVER_SCRIPT: &str = r#"
set -u
SEEN=""

query_root() {
    scope="$1"
    root="$2"
    [ -d "$root" ] || return 0
    # `rpm -qa --root=DIR` *creates* DIR/var/lib/rpm when it finds no database
    # there, so querying a directory that holds none leaves an empty one behind.
    # A reporting command must not write to the state volume, and the scan walks
    # directories it does not own — see the includes loop below, which globs the
    # shared root's own content directories. Checked for the database file
    # rather than its directory so a root already carrying one of these
    # leftovers is not mistaken for a sysroot.
    [ -f "$root/var/lib/rpm/rpmdb.sqlite" ] || [ -f "$root/var/lib/rpm/Packages" ] || return 0
    real=$(readlink -f "$root")
    case " $SEEN " in
        *" $real "*) return 0 ;;
    esac
    SEEN="$SEEN $real"
    printf '##SCOPE\t%s\t%s\n' "$scope" "$real"
    # rpm's exit status is reported rather than discarded: unlike `rpm -q`,
    # which returns non-zero merely because a named package is absent, a
    # failing `rpm -qa` is always a real error. Guarded so the entrypoint's
    # `set -e` does not abort the remaining scopes.
    if ! (unset RPM_ETCCONFIGDIR RPM_CONFIGDIR; rpm -qa --root="$root" __QUERY_FORMAT__); then
        printf '##FAILED\t%s\n' "$scope"
    fi
    case "$scope" in
        ext:*) collect_fragments "$scope" "$root" ;;
    esac
}

# Prints the SBOM fragments an extension ships in usr/share/avocado/sbom.d:
# `##FRAGMENT <scope> <name> <base64>` per file, `##FRAGMENT_SKIP <scope> <name
# or directory> <reason>` per refusal. Only that one directory is read, and
# nothing is ever followed through a symbolic link: the tree is extension
# content, not trusted input. At most 16 names are examined and a file over
# 524288 bytes is never read, so a hostile extension cannot inflate the dump.
collect_fragments() {
    fscope="$1"
    froot="$2"
    fdir="$froot"
    for fcomp in usr share avocado sbom.d; do
        fdir="$fdir/$fcomp"
        if [ -L "$fdir" ]; then
            printf '##FRAGMENT_SKIP\t%s\t%s\t%s\n' "$fscope" "$froot/usr/share/avocado/sbom.d" symlink
            return 0
        fi
        [ -e "$fdir" ] || return 0
    done
    [ -d "$fdir" ] || return 0
    # A glob keeps every name whole, whatever it contains; splitting a listing
    # on newlines would let a crafted name stand for a path outside fdir. The
    # subshell confines the C collation that makes the order deterministic. A
    # pattern that matches nothing stays literal, and is neither a file nor a
    # link, so it is skipped before it is counted.
    (
        LC_ALL=C
        export LC_ALL
        fcount=0
        for fpath in "$fdir"/.*.json "$fdir"/*.json; do
            [ -e "$fpath" ] || [ -L "$fpath" ] || continue
            fname="${fpath##*/}"
            fcount=$((fcount + 1))
            # A name is echoed only when it is plain: anything else could carry a
            # newline and forge records, so it is reported by position instead.
            safe=1
            case "$fname" in
                *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
                    safe=0
                    fname="entry-$fcount" ;;
            esac
            if [ "$fcount" -gt 16 ]; then
                printf '##FRAGMENT_SKIP\t%s\t%s\t%s\n' "$fscope" "$fname" over_limit
                break
            fi
            if [ "$safe" = 0 ]; then
                printf '##FRAGMENT_SKIP\t%s\t%s\t%s\n' "$fscope" "$fname" bad_name
                continue
            fi
            if [ -L "$fpath" ]; then
                printf '##FRAGMENT_SKIP\t%s\t%s\t%s\n' "$fscope" "$fname" symlink
                continue
            fi
            [ -f "$fpath" ] || continue
            fsize=$(stat -c %s "$fpath") || continue
            if [ "$fsize" -gt 524288 ]; then
                printf '##FRAGMENT_SKIP\t%s\t%s\t%s\n' "$fscope" "$fname" too_large
                continue
            fi
            printf '##FRAGMENT\t%s\t%s\t%s\n' "$fscope" "$fname" "$(base64 -w0 "$fpath")"
        done
    )
    return 0
}

sdk_query() {
__SDK_QUERY__
}

# Guarded like every other scope. Without the check an uninstalled project
# reports the SDK as a failed scan rather than as nothing to scan, which buries
# the actionable "run avocado install" message: the SDK database is reached
# through RPM_CONFIGDIR macros, so its absence shows up as an rpm error rather
# than a missing --root.
if [ -d "$AVOCADO_SDK_PREFIX/usr/lib/rpm" ]; then
    printf '##SCOPE\t%s\t%s\n' "sdk" "$AVOCADO_SDK_PREFIX"
    if ! sdk_query; then
        printf '##FAILED\t%s\n' "sdk"
    fi
fi

query_root "rootfs" "$AVOCADO_PREFIX/rootfs"
query_root "initramfs" "$AVOCADO_PREFIX/initramfs"
query_root "target-sysroot" "$AVOCADO_PREFIX/sdk/target-sysroot"
query_root "includes" "$AVOCADO_PREFIX/includes"
# A remote extension advertising `avocado-ext-layout(nested)` installs into the
# shared includes root queried above; one without it gets an installroot, and so
# an RPM database, of its own (utils/ext_fetch.rs). Both layouts land their
# content in includes/<name>/, so the per-extension roots have to be queried too
# or a project whose extensions are all legacy-layout scans nothing here. Nested
# ones hold no database of their own and drop out before being queried.
#
# The glob also matches the shared root's own content directories - etc/, opt/
# and var/ all sit beside the per-extension ones - so an extension is
# identified by the manifest `ext fetch` writes next to its content. Without
# that check the scan reports `includes:etc` as a scope and, worse, names a
# root that rpm would then seed a database into.
for inc_dir in "$AVOCADO_PREFIX"/includes/*/; do
    [ -d "$inc_dir" ] || continue
    [ -f "$inc_dir/avocado.yaml" ] || continue
    query_root "includes:$(basename "$inc_dir")" "$inc_dir"
done

for runtime_dir in "$AVOCADO_PREFIX"/runtimes/*/; do
    [ -d "$runtime_dir" ] || continue
    runtime_name=$(basename "$runtime_dir")
    query_root "runtime:$runtime_name" "$runtime_dir"
    for ext_dir in "$runtime_dir"extensions/*/; do
        [ -d "$ext_dir" ] || continue
        query_root "ext:$runtime_name/$(basename "$ext_dir")" "$ext_dir"
    done
done

for ext_dir in "$AVOCADO_PREFIX"/extensions/*/; do
    [ -d "$ext_dir" ] || continue
    query_root "ext:$(basename "$ext_dir")" "$ext_dir"
done
"#;

/// One sysroot's raw dump: the rows exactly as `--qf` produced them, split on
/// tabs and trimmed but not otherwise interpreted. Each caller knows which tags
/// it asked for, so the mapping to a typed package belongs there.
#[derive(Debug, Default)]
pub struct ScopeDump {
    pub scope: String,
    pub root: String,
    pub rows: Vec<Vec<String>>,
    /// Its `rpm -qa` exited non-zero. Kept rather than dropped: a sysroot that
    /// could not be read must never be indistinguishable from one that holds
    /// no packages.
    pub failed: bool,
    /// Extension component files from `##FRAGMENT` records: file name and
    /// decoded bytes. Only `ext:` scopes carry any.
    pub fragments: Vec<(String, Vec<u8>)>,
    /// Component files or directories the script or the decode refused, from
    /// `##FRAGMENT_SKIP` records (or an undecodable `##FRAGMENT`): name and reason.
    pub fragment_skips: Vec<(String, String)>,
}

/// Split the container output into per-scope dumps.
///
/// A row is kept when its first field is non-empty. Anything before the first
/// `##SCOPE` is entrypoint noise and is discarded.
pub fn parse_scopes(output: &str) -> Vec<ScopeDump> {
    let mut scopes: Vec<ScopeDump> = Vec::new();

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix(SCOPE_MARKER) {
            let mut parts = rest.splitn(2, '\t');
            let scope = parts.next().unwrap_or_default().trim().to_string();
            let root = parts.next().unwrap_or_default().trim().to_string();
            if !scope.is_empty() {
                scopes.push(ScopeDump {
                    scope,
                    root,
                    ..Default::default()
                });
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix(FAILED_MARKER) {
            let scope = rest.trim();
            if let Some(s) = scopes.iter_mut().find(|s| s.scope == scope) {
                s.failed = true;
            }
            continue;
        }

        // Fragment records are never rpm rows, so they are consumed here,
        // before the row logic, whether or not they end up attached.
        let fragment = line.strip_prefix(FRAGMENT_MARKER).map(|r| (true, r));
        let skip = line.strip_prefix(FRAGMENT_SKIP_MARKER).map(|r| (false, r));
        if let Some((is_content, rest)) = fragment.or(skip) {
            let fields: Vec<&str> = rest.splitn(3, '\t').collect();
            let [scope, name, value] = fields[..] else {
                continue;
            };
            // Only the scope being dumped: the script prints a scope's records
            // straight after its rpm rows, and a free-text rpm tag could carry
            // a forged line naming another extension.
            let Some(s) = scopes
                .last_mut()
                .filter(|s| s.scope == scope && s.scope.starts_with("ext:"))
            else {
                continue;
            };
            let name = name.trim().to_string();
            if !is_content {
                s.fragment_skips.push((name, value.trim().to_string()));
            } else {
                match base64::engine::general_purpose::STANDARD.decode(value.trim()) {
                    Ok(bytes) => s.fragments.push((name, bytes)),
                    Err(_) => s.fragment_skips.push((name, "undecodable".to_string())),
                }
            }
            continue;
        }

        let Some(current) = scopes.last_mut() else {
            continue;
        };

        let row: Vec<String> = line.split('\t').map(|f| f.trim().to_string()).collect();
        if row.first().is_some_and(|f| !f.is_empty()) {
            current.rows.push(row);
        }
    }

    scopes
}

/// What `run_discovery` needs from its caller. Gathered into a struct because
/// the two commands pass it through from different shapes of their own.
pub struct ScanRequest<'a> {
    pub config_path: &'a str,
    pub target: &'a str,
    pub verbose: bool,
    pub container_args: Option<&'a Vec<String>>,
    pub sdk_arch: Option<String>,
    /// The `--qf` both the per-root queries and the SDK query are built with.
    pub query_format: &'a str,
}

/// What the scan container produced.
///
/// stderr is carried rather than dropped because the `##FAILED` guard makes the
/// script exit 0 by design: rpm's own diagnosis of an unreadable database is on
/// stderr and nowhere else, so a caller bailing on a failed scope would
/// otherwise have nothing to show for it.
pub struct ScanOutput {
    pub stdout: String,
    pub stderr: String,
}

/// Run the discovery script in the SDK container and return its raw output.
///
/// Uses `run_in_container_capture` rather than `run_in_container_with_output`,
/// which the sibling commands use, for two reasons that both matter to a
/// security artifact:
///
/// - `_with_output` returns `Ok(None)` on a non-zero exit and discards the
///   captured stdout, so docker being down or the entrypoint aborting would
///   arrive as an empty scan — indistinguishable from an uninstalled project,
///   and answered with "run `avocado install`".
/// - it also drops stderr on success, which is where rpm's "cannot open
///   Packages database" lives.
pub async fn run_discovery(config: &Config, req: ScanRequest<'_>) -> Result<ScanOutput> {
    let container_image = config.get_sdk_image().cloned().ok_or_else(|| {
        anyhow::anyhow!("No container image specified in config under 'sdk.image'.")
    })?;

    let sdk_query = SysrootType::Sdk(req.target.to_string())
        .get_rpm_query_config()
        .build_query_all_command(req.query_format);
    let command = DISCOVER_SCRIPT
        .replace("__SDK_QUERY__", &sdk_query)
        .replace("__QUERY_FORMAT__", req.query_format);

    if req.verbose {
        print_info(
            "Querying installed packages in every sysroot.",
            OutputLevel::Normal,
        );
    }

    let container = SdkContainer::from_config(req.config_path, config)?.verbose(req.verbose);
    let run_config = RunConfig {
        container_image,
        target: req.target.to_string(),
        command,
        verbose: req.verbose,
        // The RPM queries need only the entrypoint's base env vars
        // ($AVOCADO_PREFIX, $AVOCADO_SDK_PREFIX), not the full SDK env.
        source_environment: false,
        use_entrypoint: true,
        interactive: false,
        repo_url: config.get_sdk_repo_url(),
        repo_release: config.get_sdk_repo_release(),
        container_args: config.merge_sdk_container_args(req.container_args),
        sdk_arch: req.sdk_arch,
        ..Default::default()
    };

    let out = container.run_in_container_capture(run_config).await?;
    if !out.success {
        let target = req.target;
        anyhow::bail!(
            "Could not query the sysroots of target '{target}': the SDK container exited \
             non-zero. This is a container or SDK failure, not an empty project.{}",
            stderr_tail(&out.stderr)
        );
    }
    Ok(ScanOutput {
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

/// The last few lines of the container's stderr, ready to append to a bail.
///
/// Quoted rather than summarised: rpm's message is the diagnosis, and any
/// paraphrase of it here would be a guess. Empty when there is nothing to show,
/// so the caller's message reads normally in the ordinary case.
pub fn stderr_tail(stderr: &str) -> String {
    const LINES: usize = 10;
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let tail = lines[lines.len().saturating_sub(LINES)..].join("\n  ");
    format!(" rpm reported:\n  {tail}")
}

/// The discovery script, with its placeholders left in. Exposed so tests can
/// assert on its shape without running a container.
#[cfg(test)]
pub fn discover_script() -> &'static str {
    DISCOVER_SCRIPT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_split_and_trimmed_per_scope() {
        let scopes = parse_scopes(concat!(
            "entrypoint noise before any marker\n",
            "##SCOPE\trootfs\t/opt/_avocado/x86_64/rootfs\n",
            "libssl3\t3.5.7-r0.0\tcore2_64\n",
            "##SCOPE\text:dev/app\t/opt/_avocado/x86_64/runtimes/dev/extensions/app\n",
            "##FAILED\text:dev/app\n",
        ));

        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].scope, "rootfs");
        assert_eq!(
            scopes[0].rows,
            vec![vec!["libssl3", "3.5.7-r0.0", "core2_64"]]
        );
        assert!(!scopes[0].failed);
        assert!(scopes[1].rows.is_empty());
        assert!(scopes[1].failed);
    }

    #[test]
    fn the_script_reports_rpm_failures_instead_of_swallowing_them() {
        // Pinned as an absence rather than as a spelling: the guard may be
        // rewritten, but `|| true` must never come back — it is what made a
        // failed query indistinguishable from an empty sysroot.
        assert!(!discover_script().contains("|| true"));
        assert!(discover_script().contains("##FAILED"));
        assert!(discover_script().contains("printf '##FAILED\\t%s\\n'"));
    }

    #[test]
    fn the_script_walks_the_per_extension_includes_roots() {
        // A legacy-layout remote extension gets its own installroot under
        // includes/<name> (utils/ext_fetch.rs), so querying only the shared
        // includes database scans nothing for a project made of those.
        let s = discover_script();
        assert!(s.contains(r#"query_root "includes" "$AVOCADO_PREFIX/includes""#));
        assert!(s.contains(r#"for inc_dir in "$AVOCADO_PREFIX"/includes/*/"#));
        assert!(s.contains(r#"query_root "includes:$(basename "$inc_dir")""#));
        // The same glob matches the shared root's own etc/, opt/ and var/, so
        // the loop must discriminate rather than query everything it lists.
        assert!(s.contains(r#"[ -f "$inc_dir/avocado.yaml" ] || continue"#));
    }

    #[test]
    fn the_scan_never_seeds_a_database_into_what_it_is_reading() {
        // `rpm -qa --root=DIR` creates DIR/var/lib/rpm when none is there, so
        // an unguarded query writes into the state volume - observed leaving
        // empty rpmdbs under includes/etc, includes/opt and includes/var.
        // `avocado sbom` reports; it does not install.
        let s = discover_script();
        let guard = s
            .find(r#"[ -f "$root/var/lib/rpm/rpmdb.sqlite" ]"#)
            .expect("query_root checks for a database before querying");
        // The invocation, not the prose about it a few lines above.
        let query = s
            .find(r#"rpm -qa --root="$root""#)
            .expect("query_root queries rpm");
        assert!(guard < query, "the check has to run before the query");
    }

    #[cfg(target_os = "linux")]
    mod fragment_collector {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::path::Path;
        use std::process::Command;

        /// The text of one top-level shell function of the discovery script.
        fn function(name: &str) -> String {
            let s = discover_script();
            let start = s
                .find(&format!("\n{name}() {{\n"))
                .unwrap_or_else(|| panic!("{name} is defined"))
                + 1;
            let end = s[start..].find("\n}\n").expect("function ends") + start + 3;
            s[start..end].replace("__QUERY_FORMAT__", "")
        }

        /// Runs `query_root <scope> <root>` with a stub `rpm`.
        fn run(scope: &str, root: &Path) -> String {
            run_in(scope, root, None)
        }

        /// Same, with the child's working directory set.
        fn run_in(scope: &str, root: &Path, cwd: Option<&Path>) -> String {
            let script = format!(
                "{}\n{}\nrpm() {{ printf 'pkg\\t1\\n'; }}\nSEEN=\"\"\nquery_root '{}' '{}'\n",
                function("collect_fragments"),
                function("query_root"),
                scope,
                root.display()
            );
            let mut cmd = Command::new("bash");
            cmd.arg("-c").arg(script);
            if let Some(cwd) = cwd {
                cmd.current_dir(cwd);
            }
            let out = cmd.output().expect("bash runs");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        }

        /// A root with an rpm database marker and an `sbom.d` directory.
        fn tree() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("ext");
            fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
            fs::write(root.join("var/lib/rpm/rpmdb.sqlite"), "").unwrap();
            let dir = root.join("usr/share/avocado/sbom.d");
            fs::create_dir_all(&dir).unwrap();
            (tmp, root, dir)
        }

        #[test]
        fn regular_files_print_one_record_with_base64_in_sorted_order() {
            let (_t, root, dir) = tree();
            fs::write(dir.join("b.json"), "{\"b\":1}").unwrap();
            fs::write(dir.join("a.json"), "{\"a\":1}").unwrap();
            fs::write(dir.join("ignored.txt"), "x").unwrap();
            let out = run("ext:app", &root);
            let lines: Vec<&str> = out.lines().collect();
            assert!(lines[0].starts_with("##SCOPE\text:app\t"));
            assert_eq!(lines[1], "pkg\t1");
            assert_eq!(lines[2], "##FRAGMENT\text:app\ta.json\teyJhIjoxfQ==");
            assert_eq!(lines[3], "##FRAGMENT\text:app\tb.json\teyJiIjoxfQ==");
            assert_eq!(lines.len(), 4);
        }

        #[test]
        fn a_tree_without_the_directory_prints_only_the_rpm_output() {
            let (_t, root, dir) = tree();
            fs::remove_dir_all(root.join("usr")).unwrap();
            assert!(!dir.exists());
            let out = run("ext:app", &root);
            assert_eq!(out.lines().count(), 2);
            assert!(!out.contains("##FRAGMENT"));
        }

        #[test]
        fn only_extension_scopes_are_collected() {
            for scope in ["rootfs", "runtime:dev", "includes:x", "initramfs"] {
                let (_t, root, dir) = tree();
                fs::write(dir.join("a.json"), "{}").unwrap();
                let out = run(scope, &root);
                assert!(!out.contains("##FRAGMENT"), "{scope}: {out}");
            }
        }

        #[test]
        fn a_symlinked_file_is_skipped_and_never_read() {
            let (t, root, dir) = tree();
            let target = t.path().join("secret.json");
            fs::write(&target, "{\"secret\":1}").unwrap();
            symlink(&target, dir.join("link.json")).unwrap();
            let out = run("ext:app", &root);
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tlink.json\tsymlink\n"));
            assert!(!out.contains("##FRAGMENT\t"));
        }

        #[test]
        fn a_symlinked_directory_or_ancestor_skips_the_whole_directory() {
            // The directory itself is a link.
            let (t, root, dir) = tree();
            let real = t.path().join("elsewhere");
            fs::create_dir_all(&real).unwrap();
            fs::write(real.join("a.json"), "{}").unwrap();
            fs::remove_dir_all(&dir).unwrap();
            symlink(&real, &dir).unwrap();
            let out = run("ext:app", &root);
            let want = format!("##FRAGMENT_SKIP\text:app\t{}\tsymlink\n", dir.display());
            assert!(out.contains(&want), "{out}");
            assert!(!out.contains("##FRAGMENT\t"));

            // An ancestor of the directory is a link.
            let (t, root, _dir) = tree();
            let real = t.path().join("elsewhere2");
            fs::create_dir_all(real.join("avocado/sbom.d")).unwrap();
            fs::write(real.join("avocado/sbom.d/a.json"), "{}").unwrap();
            fs::remove_dir_all(root.join("usr/share")).unwrap();
            symlink(&real, root.join("usr/share")).unwrap();
            let out = run("ext:app", &root);
            assert!(out.contains("\tsymlink\n"), "{out}");
            assert!(!out.contains("##FRAGMENT\t"));
        }

        #[test]
        fn bad_names_are_skipped() {
            let (_t, root, dir) = tree();
            fs::write(dir.join("we ird.json"), "{}").unwrap();
            fs::write(dir.join("ok-1_x.json"), "{}").unwrap();
            let out = run("ext:app", &root);
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tentry-2\tbad_name\n"));
            assert!(out.contains("##FRAGMENT\text:app\tok-1_x.json\t"));
        }

        #[test]
        fn a_newline_in_a_name_never_reads_a_file_outside_the_directory() {
            let (t, root, dir) = tree();
            fs::write(dir.join("a\nb.json"), "{}").unwrap();
            let cwd = t.path().join("cwd");
            fs::create_dir(&cwd).unwrap();
            fs::write(cwd.join("b.json"), "PLANTED-CONTENT").unwrap();
            let out = run_in("ext:app", &root, Some(&cwd));
            // base64 of the planted file, and its raw text, must both be absent.
            assert!(!out.contains("UExBTlRFRC1DT05URU5U"), "{out}");
            assert!(!out.contains("PLANTED"), "{out}");
            assert!(!out.contains("##FRAGMENT\t"), "{out}");
            assert!(out.contains("\tbad_name\n"), "{out}");
            // The name is not echoed, so it cannot forge a record line.
            assert!(
                out.lines().all(|l| l.starts_with("##") || l == "pkg\t1"),
                "{out}"
            );
        }

        #[test]
        fn the_size_limit_is_checked_before_reading() {
            let (_t, root, dir) = tree();
            fs::write(dir.join("big.json"), vec![b'a'; 524289]).unwrap();
            fs::write(dir.join("edge.json"), vec![b'a'; 524288]).unwrap();
            let out = run("ext:app", &root);
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tbig.json\ttoo_large\n"));
            assert!(out.contains("##FRAGMENT\text:app\tedge.json\t"));
            assert!(out.len() < 1_000_000);
        }

        #[test]
        fn the_seventeenth_name_is_reported_and_nothing_after_it() {
            let (_t, root, dir) = tree();
            for i in 0..19 {
                fs::write(dir.join(format!("f{i:02}.json")), "{}").unwrap();
            }
            let out = run("ext:app", &root);
            assert_eq!(out.matches("##FRAGMENT\t").count(), 16);
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tf16.json\tover_limit\n"));
            assert_eq!(out.matches("over_limit").count(), 1);
            assert!(!out.contains("f17.json"));
        }

        #[test]
        fn an_unsafe_seventeenth_name_cannot_forge_records() {
            let (_t, root, dir) = tree();
            for i in 0..16 {
                fs::write(dir.join(format!("f{i:02}.json")), "{}").unwrap();
            }
            fs::write(
                dir.join("zz\n##SCOPE\text:other\npkg\t1\n##FRAGMENT\text:other\tx\tAAAA.json"),
                "{}",
            )
            .unwrap();
            let out = run("ext:app", &root);
            assert_eq!(out.matches("##FRAGMENT\t").count(), 16, "{out}");
            assert_eq!(out.matches("##SCOPE\t").count(), 1, "{out}");
            assert_eq!(out.matches("pkg\t1").count(), 1, "{out}");
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tentry-17\tover_limit\n"));
            assert_eq!(out.matches("over_limit").count(), 1, "{out}");
            assert!(!out.contains("other"), "{out}");
        }

        #[test]
        fn a_safe_seventeenth_name_is_printed_as_itself() {
            let (_t, root, dir) = tree();
            for i in 0..16 {
                fs::write(dir.join(format!("f{i:02}.json")), "{}").unwrap();
            }
            fs::write(dir.join("zz-last_1.json"), "{}").unwrap();
            let out = run("ext:app", &root);
            assert!(out.contains("##FRAGMENT_SKIP\text:app\tzz-last_1.json\tover_limit\n"));
        }

        #[test]
        fn a_directory_named_like_a_fragment_counts_but_is_not_read() {
            let (_t, root, dir) = tree();
            fs::create_dir(dir.join("d.json")).unwrap();
            fs::write(dir.join("e.json"), "{}").unwrap();
            let out = run("ext:app", &root);
            assert_eq!(out.matches("##FRAGMENT\t").count(), 1);
            assert!(!out.contains("d.json"));
        }
    }

    mod fragment_records {
        use super::*;

        const EXT: &str = "##SCOPE\text:dev/app\t/opt/app\n";

        #[test]
        fn fragment_attaches_to_its_ext_scope() {
            // "aGVsbG8=" is "hello".
            let out = format!(
                "##SCOPE\trootfs\t/r\nlibssl3\t1\tx\n{EXT}##FRAGMENT\text:dev/app\ta.json\taGVsbG8=\n"
            );
            let scopes = parse_scopes(&out);
            assert!(scopes[0].fragments.is_empty());
            assert_eq!(
                scopes[1].fragments,
                vec![("a.json".to_string(), b"hello".to_vec())]
            );
            assert!(scopes[1].rows.is_empty());
        }

        #[test]
        fn fragment_skip_attaches_with_its_reason() {
            let out = format!("{EXT}##FRAGMENT_SKIP\text:dev/app\tentry-3\tbad_name\n");
            let scopes = parse_scopes(&out);
            assert_eq!(
                scopes[0].fragment_skips,
                vec![("entry-3".to_string(), "bad_name".to_string())]
            );
            assert!(scopes[0].rows.is_empty());
        }

        #[test]
        fn undecodable_base64_becomes_a_skip() {
            let out = format!("{EXT}##FRAGMENT\text:dev/app\ta.json\t!!notbase64!!\n");
            let scopes = parse_scopes(&out);
            assert!(scopes[0].fragments.is_empty());
            assert_eq!(
                scopes[0].fragment_skips,
                vec![("a.json".to_string(), "undecodable".to_string())]
            );
        }

        #[test]
        fn a_record_for_a_scope_other_than_the_current_one_is_dropped() {
            // The script prints a scope's records right after that scope's
            // rpm rows, whose free-text tags could carry a forged line.
            let out = format!(
                "{EXT}##SCOPE\text:dev/victim\t/opt/victim\n\
                 ##FRAGMENT\text:dev/app\ta.json\taGVsbG8=\n\
                 ##FRAGMENT_SKIP\text:dev/app\tb.json\tsymlink\n"
            );
            let scopes = parse_scopes(&out);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].fragment_skips.is_empty());
            assert!(scopes[1].fragments.is_empty());
            assert!(scopes[1].fragment_skips.is_empty());
        }

        #[test]
        fn unknown_scope_is_dropped() {
            let out = format!(
                "{EXT}##FRAGMENT\text:other\ta.json\taGVsbG8=\n##FRAGMENT_SKIP\text:other\tb\tsymlink\n"
            );
            let scopes = parse_scopes(&out);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].fragment_skips.is_empty());
            assert!(scopes[0].rows.is_empty());
        }

        #[test]
        fn non_ext_scope_is_dropped() {
            let out = "##SCOPE\trootfs\t/r\n##FRAGMENT\trootfs\ta.json\taGVsbG8=\n##FRAGMENT_SKIP\trootfs\tb\tsymlink\n";
            let scopes = parse_scopes(out);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].fragment_skips.is_empty());
            assert!(scopes[0].rows.is_empty());
        }

        #[test]
        fn too_few_fields_are_dropped() {
            let out = format!(
                "{EXT}##FRAGMENT\text:dev/app\ta.json\n##FRAGMENT\text:dev/app\n##FRAGMENT_SKIP\text:dev/app\tb\n"
            );
            let scopes = parse_scopes(&out);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].fragment_skips.is_empty());
            assert!(scopes[0].rows.is_empty());
        }

        #[test]
        fn fragment_line_is_not_an_rpm_row() {
            let out = format!(
                "{EXT}pkg\t1\tx\n##FRAGMENT\text:dev/app\ta.json\taGVsbG8=\n##FRAGMENT_SKIP\text:dev/app\tb\tsymlink\n"
            );
            let scopes = parse_scopes(&out);
            assert_eq!(scopes[0].rows.len(), 1);
            assert_eq!(scopes[0].rows[0][0], "pkg");
        }

        #[test]
        fn dump_without_fragment_records_is_unchanged() {
            let scopes = parse_scopes(&format!("{EXT}pkg\t1\tx\n##FAILED\text:dev/app\n"));
            assert_eq!(scopes.len(), 1);
            assert_eq!(scopes[0].rows.len(), 1);
            assert!(scopes[0].failed);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].fragment_skips.is_empty());
        }

        #[test]
        fn fragment_before_any_scope_is_dropped() {
            let out = format!("##FRAGMENT\text:dev/app\ta.json\taGVsbG8=\n{EXT}");
            let scopes = parse_scopes(&out);
            assert_eq!(scopes.len(), 1);
            assert!(scopes[0].fragments.is_empty());
            assert!(scopes[0].rows.is_empty());
        }
    }
}
