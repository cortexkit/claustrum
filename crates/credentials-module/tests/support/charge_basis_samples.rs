use std::path::Path;

pub(crate) fn pin_charge_basis_sample(name: &str, bytes: &[u8]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/charge-basis-v1");
    let path = root.join(name);
    if std::env::var_os("CK_EMIT_CHARGE_BASIS_V1").is_some() {
        std::fs::write(path, bytes).unwrap();
        return;
    }
    assert_eq!(
        std::fs::read(path).unwrap(),
        bytes,
        "sample changed: {name}"
    );
    let sha256: String = ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    assert!(
        sums.lines().any(|line| line == format!("{sha256}  {name}")),
        "sample checksum changed: {name}"
    );
}
