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
    let rest = purl
        .strip_prefix("pkg:")
        .ok_or_else(|| format!("purl `{purl}` does not start with `pkg:`"))?;
    let (ty, tail) = rest
        .split_once('/')
        .ok_or_else(|| format!("purl `{purl}` has no `/` after the type"))?;
    if ty.is_empty() || tail.is_empty() {
        return Err(format!("purl `{purl}` is not of the form pkg:<type>/..."));
    }
    if ty.eq_ignore_ascii_case("rpm") {
        return Err(format!("purl `{purl}` has type rpm, which is not allowed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Vec<Component> {
        parse_component_file("a.json", s.as_bytes()).unwrap()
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
}
