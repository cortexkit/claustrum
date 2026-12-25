//! The pin shared by the phone sample sets under `tests/fixtures`: each set is one
//! `cases.json` and a `SHA256SUMS` line for it.

/// Write `cases.json` and `SHA256SUMS` under `tests/fixtures/<folder>` when the environment
/// variable `emit` is `1`; otherwise compare both files byte for byte.
pub(crate) fn pin(folder: &str, emit: &str, cases: &serde_json::Value) {
    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(folder);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sums = format!("{digest}  cases.json\n");
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var(emit).as_deref() == Ok("1") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                actual == expected.as_bytes(),
                "{} differs from the phone sample producer's output",
                path.display()
            );
        }
    }
}
