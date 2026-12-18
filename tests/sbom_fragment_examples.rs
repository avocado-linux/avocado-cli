//! The producer examples in `tests/fixtures/sbom_fragments/examples.json` are
//! documented SBOM fragments. Each one must be accepted by the real parser.

use avocado_cli::commands::sbom::component_files::parse_component_file;

const EXAMPLES: &str = include_str!("fixtures/sbom_fragments/examples.json");
/// Fragments larger than this are ignored by the reader.
const FRAGMENT_CAP_BYTES: usize = 524288;

fn fragments() -> Vec<serde_json::Value> {
    serde_json::from_str::<Vec<serde_json::Value>>(EXAMPLES).expect("examples.json is an array")
}

fn parse(index: usize) -> Vec<avocado_cli::commands::sbom::component_files::Component> {
    let bytes = serde_json::to_vec(&fragments()[index]).unwrap();
    parse_component_file(&format!("example-{index}.json"), &bytes)
        .unwrap_or_else(|e| panic!("example {index} rejected: {e}"))
}

#[test]
fn examples_hold_exactly_three_fragments() {
    assert_eq!(fragments().len(), 3);
}

#[test]
fn ros_example_parses_with_generic_purls() {
    let c = parse(0);
    assert_eq!(c.len(), 3);
    assert!(c.iter().all(|c| c.purl.starts_with("pkg:generic/")));
}

#[test]
fn cargo_example_parses_with_cargo_purls() {
    let c = parse(1);
    assert_eq!(c.len(), 3);
    assert!(c.iter().all(|c| c.purl.starts_with("pkg:cargo/")));
}

#[test]
fn pip_example_parses_with_pypi_purls() {
    let c = parse(2);
    assert_eq!(c.len(), 3);
    assert!(c.iter().all(|c| c.purl.starts_with("pkg:pypi/")));
}

#[test]
fn no_example_uses_an_rpm_purl() {
    let mut seen = 0;
    for i in 0..fragments().len() {
        for c in parse(i) {
            seen += 1;
            let ty = c
                .purl
                .strip_prefix("pkg:")
                .unwrap()
                .split('/')
                .next()
                .unwrap();
            assert!(!ty.eq_ignore_ascii_case("rpm"), "rpm purl {}", c.purl);
        }
    }
    assert_eq!(seen, 9);
}

#[test]
fn every_example_is_far_below_the_size_cap() {
    let all = fragments();
    assert_eq!(all.len(), 3);
    for f in &all {
        let size = serde_json::to_vec(f).unwrap().len();
        assert!(
            size * 10 < FRAGMENT_CAP_BYTES,
            "{size} bytes is not far below the cap"
        );
    }
}
