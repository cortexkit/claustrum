use serde_json::Value;
use std::{fs, path::Path};

/// Compare one recorded `consent.request` with its sample file byte for byte, or write the
/// file when `CK_EMIT_GRANT_SUBJECT_NAMES_SAMPLES=1`.
pub(crate) fn pin(tag: &str, sample: &Value) {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/grant-subject-names-v1")
    .join(format!("{tag}.json"));
    let mut bytes = serde_json::to_vec_pretty(sample).unwrap();
    bytes.push(b'\n');
    if std::env::var_os("CK_EMIT_GRANT_SUBJECT_NAMES_SAMPLES").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        fs::write(&path, &bytes).unwrap();
    } else {
        assert_eq!(
            bytes,
            fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())),
            "producer sample {tag} changed"
        );
    }
}
