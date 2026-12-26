use cingulate_grant::canonicalize;

// The six RFC 8785 reference pairs from the cyberphone json-canonicalization
// test data. Each input is non-canonical JSON; each output is the exact
// canonical bytes the shared canonicalization function must produce.
const CASES: &[&str] = &[
    "arrays",
    "french",
    "structures",
    "unicode",
    "values",
    "weird",
];

#[test]
fn rfc8785_reference_pairs_are_byte_exact() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("rfc8785");
    for name in CASES {
        let input = std::fs::read(root.join(format!("{name}-input.json"))).unwrap();
        let expected = std::fs::read(root.join(format!("{name}-output.json"))).unwrap();
        let actual = canonicalize(&input).unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}
