//! Warn about an extension that builds content (a compile section or an
//! install script) but reports nothing to the SBOM.
//!
//! Scopes are read only through the accessors on `Scope`. They are reached
//! through the `ScopeCounts` trait so the tests can supply scopes without the
//! scope parser, which is private to `generate`.

use std::collections::BTreeMap;

use super::generate::Scope;
use crate::utils::config::ComposedConfig;
use crate::utils::interpolation::interpolate_name;

/// What this module needs to know about a scope.
pub(crate) trait ScopeCounts {
    fn extension_name(&self) -> Option<&str>;
    fn rpm_package_count(&self) -> usize;
    fn component_count(&self) -> usize;
    fn fragment_file_count(&self) -> usize;
}

impl ScopeCounts for Scope {
    fn extension_name(&self) -> Option<&str> {
        Scope::extension_name(self)
    }
    fn rpm_package_count(&self) -> usize {
        Scope::rpm_package_count(self)
    }
    fn component_count(&self) -> usize {
        Scope::component_count(self)
    }
    fn fragment_file_count(&self) -> usize {
        Scope::fragment_file_count(self)
    }
}

/// For each extension of the configuration that has compile or install
/// content, a short description of it, keyed by the interpolated extension
/// name the scan's scopes carry.
pub(crate) fn built_content_of(
    composed: &ComposedConfig,
    target: &str,
) -> BTreeMap<String, String> {
    let Some(extensions) = composed
        .merged_value
        .get("extensions")
        .and_then(|e| e.as_mapping())
    else {
        return BTreeMap::new();
    };
    extensions
        .iter()
        .filter_map(|(k, v)| {
            let name = interpolate_name(k.as_str()?, target);
            // `target-<name>:` and `kernel-<spec>:` blocks are resolved later by
            // `ext install`, so an entry only there still builds content. Only the
            // current target's block counts; any kernel block may apply.
            let own_target = format!("target-{target}");
            let blocks = std::iter::once(v).chain(
                v.as_mapping()?
                    .iter()
                    .filter(|(k, _)| {
                        k.as_str()
                            .is_some_and(|k| k == own_target || k.starts_with("kernel-"))
                    })
                    .map(|(_, block)| block),
            );
            let parts: Vec<String> = blocks
                .filter_map(|b| b.get("packages")?.as_mapping())
                .flat_map(|packages| packages.values())
                .filter_map(|spec| spec.as_mapping())
                .flat_map(|spec| {
                    let section = spec.get("compile").map(|c| ("compile section", c));
                    let script = spec.get("install").map(|i| ("install script", i));
                    [section, script]
                })
                .flatten()
                .map(|(kind, value)| match value.as_str() {
                    Some(s) => format!("{kind} '{s}'"),
                    None => kind.to_string(),
                })
                .collect();
            (!parts.is_empty()).then(|| (name, parts.join(", ")))
        })
        .collect()
}

/// One warning per extension that has built content, is in the scan, and
/// reports nothing in any of its scopes.
pub(crate) fn empty_scope_warnings<S: ScopeCounts>(
    scopes: &[S],
    built: &BTreeMap<String, String>,
) -> Vec<String> {
    // Extension name -> whether every scope seen for it is empty.
    let mut all_empty: BTreeMap<&str, bool> = BTreeMap::new();
    for scope in scopes {
        let Some(name) = scope.extension_name() else {
            continue;
        };
        let empty = scope.rpm_package_count() == 0
            && scope.component_count() == 0
            && scope.fragment_file_count() == 0;
        let entry = all_empty.entry(name).or_insert(true);
        *entry &= empty;
    }
    built
        .iter()
        .filter(|(name, _)| all_empty.get(name.as_str()) == Some(&true))
        .map(|(name, content)| {
            format!(
                "Extension '{name}' has {content}; it builds content but reports no components. \
                 To report them, ship a fragment in usr/share/avocado/sbom.d; ship an empty \
                 one if there is nothing to report."
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::config::Config;
    use std::io::Write;

    mod empty_scope {
        use super::*;

        struct Fake {
            name: &'static str,
            rpm: usize,
            comp: usize,
            frag: usize,
        }

        impl ScopeCounts for Fake {
            fn extension_name(&self) -> Option<&str> {
                let rest = self.name.strip_prefix("ext:")?;
                Some(rest.rsplit_once('/').map_or(rest, |(_, n)| n))
            }
            fn rpm_package_count(&self) -> usize {
                self.rpm
            }
            fn component_count(&self) -> usize {
                self.comp
            }
            fn fragment_file_count(&self) -> usize {
                self.frag
            }
        }

        fn fake(name: &'static str, rpm: usize, comp: usize, frag: usize) -> Fake {
            Fake {
                name,
                rpm,
                comp,
                frag,
            }
        }

        fn composed(yaml: &str) -> ComposedConfig {
            let mut f = tempfile::NamedTempFile::new().unwrap();
            write!(f, "{yaml}").unwrap();
            ComposedConfig {
                config: Config::load(f.path()).unwrap(),
                merged_value: serde_yaml::from_str(yaml).unwrap(),
                config_path: f.path().display().to_string(),
                extension_sources: Default::default(),
                ext_version_sources: Default::default(),
            }
        }

        const CFG: &str = r#"
sdk:
  image: "img"
extensions:
  installer:
    types: [sysext]
    packages:
      app:
        install: "setup.sh"
  compiler:
    types: [sysext]
    packages:
      lib:
        compile: "libsec"
        install: "inst.sh"
  plain:
    types: [sysext]
    packages:
      curl: "*"
  nopkgs:
    types: [sysext]
  "tool-{{ avocado.target }}":
    types: [sysext]
    packages:
      t:
        install: "t.sh"
"#;

        fn built() -> BTreeMap<String, String> {
            built_content_of(&composed(CFG), "qemux86-64")
        }

        #[test]
        fn built_content_names_compile_and_install() {
            let b = built();
            assert!(b["installer"].contains("install script"), "{b:?}");
            assert!(b["installer"].contains("setup.sh"));
            assert!(b["compiler"].contains("compile section"));
            assert!(b["compiler"].contains("libsec"));
            assert!(b["compiler"].contains("inst.sh"));
        }

        #[test]
        fn built_content_skips_plain_and_empty_extensions_and_interpolates() {
            let b = built();
            assert!(!b.contains_key("plain"));
            assert!(!b.contains_key("nopkgs"));
            assert!(b.contains_key("tool-qemux86-64"), "{b:?}");
            assert_eq!(b.len(), 3);
        }

        #[test]
        fn built_content_is_found_under_a_target_or_kernel_override() {
            // `ext install` resolves `target-<name>:` and `kernel-<spec>:` later,
            // so an install entry only there still builds content.
            let cfg = r#"
sdk:
  image: "img"
extensions:
  ovr:
    types: [sysext]
    target-qemux86-64:
      packages:
        x:
          install: "o.sh"
  other-target:
    types: [sysext]
    target-jetson:
      packages:
        y:
          install: "no.sh"
  kern:
    types: [sysext]
    kernel-6.6:
      packages:
        z:
          compile: "kmod"
"#;
            let b = built_content_of(&composed(cfg), "qemux86-64");
            assert!(b["ovr"].contains("o.sh"), "{b:?}");
            assert!(!b.contains_key("other-target"), "{b:?}");
            assert!(b["kern"].contains("kmod"), "{b:?}");
        }

        #[test]
        fn warns_for_install_only_extension_with_empty_scope() {
            let w = empty_scope_warnings(&[fake("ext:dev/installer", 0, 0, 0)], &built());
            assert_eq!(w.len(), 1, "{w:?}");
            assert!(w[0].contains("installer"));
            assert!(w[0].contains("setup.sh"));
            assert!(w[0].contains("builds content but reports no components"));
            assert!(w[0].contains("usr/share/avocado/sbom.d"));
            assert!(w[0].contains("empty"));
        }

        #[test]
        fn no_warning_when_scope_holds_an_rpm_package() {
            let w = empty_scope_warnings(&[fake("ext:dev/installer", 1, 0, 0)], &built());
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn no_warning_when_scope_holds_a_component() {
            let w = empty_scope_warnings(&[fake("ext:dev/installer", 0, 1, 0)], &built());
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn no_warning_for_valid_empty_fragment() {
            let w = empty_scope_warnings(&[fake("ext:dev/installer", 0, 0, 1)], &built());
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn no_warning_for_extension_absent_from_scan() {
            let w = empty_scope_warnings(&[fake("ext:dev/other", 0, 0, 0)], &built());
            assert!(w.is_empty(), "{w:?}");
            let none: [Fake; 0] = [];
            assert!(empty_scope_warnings(&none, &built()).is_empty());
        }

        #[test]
        fn no_warning_for_extension_without_built_content() {
            let w = empty_scope_warnings(&[fake("ext:dev/plain", 0, 0, 0)], &built());
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn one_warning_when_both_scope_forms_are_empty() {
            let w = empty_scope_warnings(
                &[
                    fake("ext:dev/installer", 0, 0, 0),
                    fake("ext:installer", 0, 0, 0),
                ],
                &built(),
            );
            assert_eq!(w.len(), 1, "{w:?}");
        }

        #[test]
        fn no_warning_when_one_scope_form_reports() {
            let w = empty_scope_warnings(
                &[
                    fake("ext:dev/installer", 0, 0, 0),
                    fake("ext:installer", 2, 0, 0),
                ],
                &built(),
            );
            assert!(w.is_empty(), "{w:?}");
            let w = empty_scope_warnings(
                &[
                    fake("ext:installer", 2, 0, 0),
                    fake("ext:dev/installer", 0, 0, 0),
                ],
                &built(),
            );
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn non_extension_scopes_are_ignored() {
            let w = empty_scope_warnings(
                &[fake("rootfs", 0, 0, 0), fake("runtime:dev", 0, 0, 0)],
                &built(),
            );
            assert!(w.is_empty(), "{w:?}");
        }

        #[test]
        fn one_warning_per_extension_in_name_order() {
            let w = empty_scope_warnings(
                &[
                    fake("ext:dev/installer", 0, 0, 0),
                    fake("ext:dev/compiler", 0, 0, 0),
                ],
                &built(),
            );
            assert_eq!(w.len(), 2);
            assert!(w[0].contains("compiler") && w[1].contains("installer"));
        }

        #[test]
        fn real_scope_satisfies_the_trait() {
            fn takes<S: ScopeCounts>(_: &[S]) {}
            takes::<Scope>(&[]);
        }
    }
}
