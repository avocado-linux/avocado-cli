//! Parser for the component files (SBOM fragments) an extension ships in `sbom.d`.

/// One component reported by a component file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub purl: String,
    pub license: Option<String>,
    pub supplier: Option<String>,
    pub homepage: Option<String>,
    /// Name of the file the component came from.
    pub source_file: String,
}

/// Parse format 1 content. The error string names `file_name`.
pub fn parse_component_file(file_name: &str, bytes: &[u8]) -> Result<Vec<Component>, String> {
    let fail = |msg: String| format!("{file_name}: {msg}");
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| fail(format!("not valid JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| fail("top level is not a JSON object".to_string()))?;
    if obj.get("format").and_then(|f| f.as_u64()) != Some(1) {
        return Err(fail("`format` is missing or not the number 1".to_string()));
    }
    let list = obj
        .get("components")
        .and_then(|c| c.as_array())
        .ok_or_else(|| fail("`components` is missing or not an array".to_string()))?;
    list.iter()
        .enumerate()
        .map(|(i, c)| {
            parse_component(file_name, c).map_err(|m| fail(format!("component {i}: {m}")))
        })
        .collect()
}

fn parse_component(file_name: &str, value: &serde_json::Value) -> Result<Component, String> {
    let obj = value.as_object().ok_or("not a JSON object")?;
    let required = |key: &str| match obj.get(key).and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(format!("`{key}` is missing or not a non-empty string")),
    };
    let optional = |key: &str| match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| format!("`{key}` is not a string")),
    };
    let purl = required("purl")?;
    check_purl(&purl)?;
    Ok(Component {
        name: required("name")?,
        version: required("version")?,
        purl,
        license: optional("license")?,
        supplier: optional("supplier")?,
        homepage: optional("homepage")?,
        source_file: file_name.to_string(),
    })
}

/// A purl must look like `pkg:<type>/<rest>`; RPM packages are reported by
/// the generator itself, so a component file may not claim that type.
fn check_purl(purl: &str) -> Result<(), String> {
    // The text is attacker controlled and ends up in a warning on the user's
    // terminal, so it is escaped and cut short wherever it is quoted.
    let shown = shown(purl);
    let rest = purl
        .strip_prefix("pkg:")
        .ok_or_else(|| format!("purl `{shown}` does not start with `pkg:`"))?;
    let (ty, tail) = rest
        .split_once('/')
        .ok_or_else(|| format!("purl `{shown}` has no `/` after the type"))?;
    if ty.is_empty() || tail.is_empty() {
        return Err(format!("purl `{shown}` is not of the form pkg:<type>/..."));
    }
    // The purl grammar: a letter, then letters, digits, `.`, `+` or `-`. A
    // looser comparison would let ` rpm` or `rpm\t` slip past the rpm ban below.
    let mut chars = ty.chars();
    let grammar_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
    if !grammar_ok {
        return Err(format!("purl `{shown}` has an invalid type"));
    }
    if ty.eq_ignore_ascii_case("rpm") {
        return Err(format!("purl `{shown}` has type rpm, which is not allowed"));
    }
    Ok(())
}

/// `s` escaped for a one-line message and cut to 80 characters.
fn shown(s: &str) -> String {
    const LIMIT: usize = 80;
    let cut: String = s.chars().take(LIMIT).flat_map(char::escape_debug).collect();
    if s.chars().count() > LIMIT {
        format!("{cut}...")
    } else {
        cut
    }
}

/// Maximum number of component files read from one scope.
const MAX_FILES: usize = 16;
/// Component files larger than this many bytes are ignored.
const MAX_FILE_BYTES: usize = 524288;
/// Maximum number of components read from one scope. The byte limits above
/// still let short entries declare far more, and each component becomes a
/// package of every document holding the scope.
const MAX_COMPONENTS: usize = 1000;

/// Merge the raw component files of one scope. Returns the components, the
/// warnings (without the scope name) and the number of files that parsed.
pub fn merge_scope_component_files(
    files: &[(String, Vec<u8>)],
) -> (Vec<Component>, Vec<String>, usize) {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut components: Vec<Component> = Vec::new();
    let mut warnings = Vec::new();
    let mut parsed = 0;
    let mut seen = std::collections::HashSet::new();
    if let Some((name, _)) = sorted.get(MAX_FILES) {
        warnings.push(format!(
            "{name}: not read, at most {MAX_FILES} component files are read per extension"
        ));
    }
    for (name, bytes) in sorted.into_iter().take(MAX_FILES) {
        if bytes.len() > MAX_FILE_BYTES {
            warnings.push(format!(
                "{name}: ignored, larger than {MAX_FILE_BYTES} bytes"
            ));
            continue;
        }
        match parse_component_file(name, bytes) {
            Ok(list) => {
                let mut fresh: Vec<Component> = Vec::new();
                let mut in_file = std::collections::HashSet::new();
                for c in list {
                    if !seen.contains(&c.purl) && in_file.insert(c.purl.clone()) {
                        fresh.push(c);
                    }
                }
                if components.len() + fresh.len() > MAX_COMPONENTS {
                    warnings.push(format!(
                        "{name}: ignored, it would take the extension past {MAX_COMPONENTS} components"
                    ));
                    continue;
                }
                parsed += 1;
                seen.extend(fresh.iter().map(|c| c.purl.clone()));
                components.extend(fresh);
            }
            Err(e) => warnings.push(format!("{e}: file ignored")),
        }
    }
    (components, warnings, parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Vec<Component> {
        parse_component_file("a.json", s.as_bytes()).unwrap()
    }

    fn one_purl(purl: &str) -> String {
        format!(
            r#"{{"format":1,"components":[{{"name":"n","version":"1","purl":{}}}]}}"#,
            serde_json::to_string(purl).unwrap()
        )
    }

    #[test]
    fn purl_type_with_a_space_or_control_character_is_refused_even_if_it_spells_rpm() {
        for ty in [" rpm", "rpm\t", "rpm\n", "r pm", "1rpm", "rpm\u{1b}"] {
            let e = err(&one_purl(&format!("pkg:{ty}/x@1")));
            assert!(e.contains("type"), "{ty:?}: {e}");
        }
    }

    #[test]
    fn purl_in_an_error_carries_no_control_characters_and_is_truncated() {
        let hostile = format!("\u{1b}[31mfake\n[WARN] {}", "x".repeat(5000));
        let e = err(&one_purl(&hostile));
        assert!(!e.chars().any(|c| c.is_control()), "{e:?}");
        assert!(e.len() < 400, "{} bytes", e.len());
    }
    fn err(s: &str) -> String {
        parse_component_file("a.json", s.as_bytes()).unwrap_err()
    }

    #[test]
    fn parse_full_component() {
        let c = ok(
            r#"{"format":1,"components":[{"name":"zlib","version":"1.3","purl":"pkg:generic/zlib@1.3","license":"Zlib","supplier":"Acme","homepage":"https://zlib.net"}]}"#,
        );
        assert_eq!(
            c,
            vec![Component {
                name: "zlib".into(),
                version: "1.3".into(),
                purl: "pkg:generic/zlib@1.3".into(),
                license: Some("Zlib".into()),
                supplier: Some("Acme".into()),
                homepage: Some("https://zlib.net".into()),
                source_file: "a.json".into(),
            }]
        );
    }

    #[test]
    fn parse_minimal_component_has_no_optionals() {
        let c =
            ok(r#"{"format":1,"components":[{"name":"x","version":"1","purl":"pkg:cargo/x@1"}]}"#);
        assert_eq!(c.len(), 1);
        assert!(c[0].license.is_none() && c[0].supplier.is_none() && c[0].homepage.is_none());
    }

    #[test]
    fn parse_empty_components_is_valid() {
        assert!(ok(r#"{"format":1,"components":[]}"#).is_empty());
    }

    #[test]
    fn parse_ignores_unknown_members() {
        let c = ok(
            r#"{"format":1,"extra":true,"components":[{"name":"x","version":"1","purl":"pkg:npm/x@1","hashes":[{"alg":"sha256","value":"ab"}]}]}"#,
        );
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn parse_license_stored_as_given() {
        let c = ok(
            r#"{"format":1,"components":[{"name":"x","version":"1","purl":"pkg:npm/x@1","license":"not (a valid) spdx"}]}"#,
        );
        assert_eq!(c[0].license.as_deref(), Some("not (a valid) spdx"));
    }

    #[test]
    fn parse_rejects_rpm_purl() {
        let e =
            err(r#"{"format":1,"components":[{"name":"x","version":"1","purl":"pkg:rpm/x@1"}]}"#);
        assert!(e.contains("a.json"));
        assert!(e.contains("rpm"));
    }

    #[test]
    fn parse_rejects_bad_purls() {
        for p in ["", "x", "pkg:", "pkg:/x", "pkg:npm", "pkg:npm/", "npm/x@1"] {
            let s = format!(
                r#"{{"format":1,"components":[{{"name":"x","version":"1","purl":"{p}"}}]}}"#
            );
            assert!(err(&s).contains("a.json"), "purl {p:?} accepted");
        }
    }

    #[test]
    fn parse_rejects_wrong_format() {
        for s in [
            r#"{"format":2,"components":[]}"#,
            r#"{"components":[]}"#,
            r#"{"format":"1","components":[]}"#,
            r#"{"format":1.5,"components":[]}"#,
        ] {
            assert!(err(s).contains("a.json"), "{s}");
        }
    }

    #[test]
    fn parse_rejects_non_object_and_bad_json() {
        for s in [
            "[]",
            "3",
            "null",
            "not json",
            "",
            r#"{"format":1}"#,
            r#"{"format":1,"components":{}}"#,
        ] {
            assert!(err(s).contains("a.json"), "{s}");
        }
    }

    #[test]
    fn parse_rejects_bad_required_fields() {
        for c in [
            r#"{"version":"1","purl":"pkg:npm/x@1"}"#,
            r#"{"name":"","version":"1","purl":"pkg:npm/x@1"}"#,
            r#"{"name":1,"version":"1","purl":"pkg:npm/x@1"}"#,
            r#"{"name":"x","purl":"pkg:npm/x@1"}"#,
            r#"{"name":"x","version":"","purl":"pkg:npm/x@1"}"#,
            r#"{"name":"x","version":"1"}"#,
            r#"{"name":"x","version":"1","purl":"pkg:npm/x@1","license":5}"#,
            r#"{"name":"x","version":"1","purl":"pkg:npm/x@1","supplier":[]}"#,
            r#"{"name":"x","version":"1","purl":"pkg:npm/x@1","homepage":{}}"#,
            r#"5"#,
        ] {
            let s = format!(r#"{{"format":1,"components":[{c}]}}"#);
            assert!(err(&s).contains("a.json"), "{c}");
        }
    }

    #[test]
    fn parse_one_bad_component_fails_whole_file() {
        let r = parse_component_file(
            "b.json",
            br#"{"format":1,"components":[{"name":"ok","version":"1","purl":"pkg:npm/ok@1"},{"name":"bad","version":"1","purl":"pkg:rpm/bad@1"}]}"#,
        );
        assert!(r.unwrap_err().contains("b.json"));
    }

    mod merge {
        use super::*;

        fn frag(purls: &[&str]) -> Vec<u8> {
            let comps: Vec<String> = purls
                .iter()
                .map(|p| format!(r#"{{"name":"n","version":"1","purl":"{p}"}}"#))
                .collect();
            format!(r#"{{"format":1,"components":[{}]}}"#, comps.join(",")).into_bytes()
        }
        fn f(name: &str, bytes: Vec<u8>) -> (String, Vec<u8>) {
            (name.to_string(), bytes)
        }

        #[test]
        fn merge_duplicate_purl_across_files_first_wins() {
            let files = vec![
                f("b.json", frag(&["pkg:npm/x"])),
                f("a.json", frag(&["pkg:npm/x"])),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].source_file, "a.json");
            assert!(w.is_empty());
            assert_eq!(n, 2);
        }

        #[test]
        fn merge_duplicate_purl_within_one_file_kept_once() {
            let files = vec![f("a.json", frag(&["pkg:npm/x", "pkg:npm/y", "pkg:npm/x"]))];
            let (c, _, _) = merge_scope_component_files(&files);
            let purls: Vec<_> = c.iter().map(|c| c.purl.as_str()).collect();
            assert_eq!(purls, vec!["pkg:npm/x", "pkg:npm/y"]);
        }

        #[test]
        fn merge_reads_at_most_16_files_and_warns_once() {
            let files: Vec<_> = (0..18)
                .map(|i| f(&format!("f{i:02}.json"), frag(&[&format!("pkg:npm/p{i}")])))
                .collect();
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!(c.len(), 16);
            assert_eq!(n, 16);
            assert_eq!(w.len(), 1);
            assert!(w[0].contains("f16.json"), "{w:?}");
            assert!(!w[0].contains("f17.json"), "{w:?}");
        }

        #[test]
        fn merge_exactly_16_files_no_warning() {
            let files: Vec<_> = (0..16)
                .map(|i| f(&format!("f{i:02}.json"), frag(&[&format!("pkg:npm/p{i}")])))
                .collect();
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), w.len(), n), (16, 0, 16));
        }

        #[test]
        fn merge_skips_file_over_limit_with_warning() {
            let mut big = frag(&["pkg:npm/big"]);
            big.resize(524289, b' ');
            let files = vec![f("big.json", big), f("ok.json", frag(&["pkg:npm/ok"]))];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].purl, "pkg:npm/ok");
            assert_eq!(w.len(), 1);
            assert!(w[0].contains("big.json"));
            assert_eq!(n, 1);
        }

        #[test]
        fn merge_file_of_exactly_limit_is_read() {
            let mut b = frag(&["pkg:npm/edge"]);
            b.resize(524288, b' ');
            let (c, w, n) = merge_scope_component_files(&[f("e.json", b)]);
            assert_eq!((c.len(), w.len(), n), (1, 0, 1));
        }

        #[test]
        fn merge_invalid_file_keeps_other_files_and_is_not_counted() {
            let files = vec![
                f("a.json", frag(&["pkg:npm/a"])),
                f("b.json", b"not json".to_vec()),
                f("c.json", frag(&["pkg:npm/c"])),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!(c.len(), 2);
            assert_eq!(n, 2);
            assert_eq!(w.len(), 1);
            assert!(
                w[0].contains("b.json") && w[0].contains("not valid JSON"),
                "{w:?}"
            );
        }

        #[test]
        fn merge_valid_file_with_empty_components_is_counted() {
            let files = vec![f("a.json", br#"{"format":1,"components":[]}"#.to_vec())];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), w.len(), n), (0, 0, 1));
        }

        fn many(prefix: &str, n: usize) -> Vec<u8> {
            let purls: Vec<String> = (0..n).map(|i| format!("pkg:npm/{prefix}{i}")).collect();
            let refs: Vec<&str> = purls.iter().map(String::as_str).collect();
            frag(&refs)
        }

        #[test]
        fn merge_components_exactly_at_the_cap_are_all_read() {
            let files = vec![
                f("a.json", many("a", 600)),
                f("b.json", many("b", MAX_COMPONENTS - 600)),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), w.len(), n), (MAX_COMPONENTS, 0, 2));
        }

        #[test]
        fn merge_file_taking_the_extension_one_past_the_cap_is_skipped_whole() {
            let files = vec![
                f("a.json", many("a", 600)),
                f("b.json", many("b", MAX_COMPONENTS - 600 + 1)),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), n), (600, 1));
            assert!(c.iter().all(|c| c.source_file == "a.json"));
            assert_eq!(w.len(), 1);
            assert!(
                w[0].starts_with("b.json: ignored") && w[0].contains("1000 components"),
                "{w:?}"
            );
        }

        #[test]
        fn merge_files_crossing_the_cap_in_sequence_skip_only_the_crossing_ones() {
            let files = vec![
                f("a.json", many("a", 900)),
                f("b.json", many("b", 200)),
                f("c.json", many("c", 100)),
                f("d.json", many("d", 1)),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            // a fits, b would cross and is skipped, c fills to the cap, d crosses.
            assert_eq!((c.len(), n), (MAX_COMPONENTS, 2));
            assert_eq!(w.len(), 2, "{w:?}");
            assert!(
                w[0].starts_with("b.json:") && w[1].starts_with("d.json:"),
                "{w:?}"
            );
        }

        #[test]
        fn merge_empty_file_at_the_cap_is_still_counted() {
            let files = vec![
                f("a.json", many("a", MAX_COMPONENTS)),
                f("b.json", br#"{"format":1,"components":[]}"#.to_vec()),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), w.len(), n), (MAX_COMPONENTS, 0, 2));
        }

        #[test]
        fn merge_duplicates_do_not_count_toward_the_cap() {
            let files = vec![
                f("a.json", many("a", MAX_COMPONENTS)),
                f("b.json", many("a", 10)),
            ];
            let (c, w, n) = merge_scope_component_files(&files);
            assert_eq!((c.len(), w.len(), n), (MAX_COMPONENTS, 0, 2));
        }

        #[test]
        fn merge_order_independent_of_input_order() {
            let a = f("a.json", frag(&["pkg:npm/x", "pkg:npm/a"]));
            let b = f("b.json", frag(&["pkg:npm/x", "pkg:npm/b"]));
            let fwd = merge_scope_component_files(&[a.clone(), b.clone()]);
            let rev = merge_scope_component_files(&[b, a]);
            assert_eq!(fwd, rev);
            assert_eq!(fwd.0[0].source_file, "a.json");
        }
    }
}
