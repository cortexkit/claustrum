use std::path::Path;

pub(crate) fn pin_charge_basis_sample(name: &str, bytes: &[u8]) {
    pin_sample("charge-basis-v1", name, bytes);
}

pub(crate) fn pin_charge_basis_v1_1_sample(name: &str, bytes: &[u8]) {
    pin_sample("charge-basis-v1.1", name, bytes);
}

fn pin_sample(version: &str, name: &str, bytes: &[u8]) {
    let root = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(version);
    let path = root.join(name);
    if version == "charge-basis-v1" && std::env::var_os("CK_EMIT_CHARGE_BASIS_V1").is_some() {
        std::fs::write(path, bytes).unwrap();
        return;
    }
    let sha256: String = ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let checksum = format!("{sha256}  {name}");
    let sums_path = root.join("SHA256SUMS");
    if version == "charge-basis-v1.1" && std::env::var_os("CK_EMIT_CHARGE_BASIS_V1_1").is_some() {
        std::fs::write(path, bytes).unwrap();
        // The recording commands run serially so each case can update its own line.
        let previous = match std::fs::read_to_string(&sums_path) {
            Ok(sums) => sums,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => panic!("could not read {}: {error}", sums_path.display()),
        };
        let mut lines: Vec<_> = previous
            .lines()
            .filter(|line| line.split_once("  ").unwrap().1 != name)
            .chain(std::iter::once(checksum.as_str()))
            .collect();
        lines.sort_unstable_by_key(|line| line.split_once("  ").unwrap().1);
        std::fs::write(sums_path, format!("{}\n", lines.join("\n"))).unwrap();
        return;
    }
    assert_eq!(
        std::fs::read(path).unwrap(),
        bytes,
        "sample changed: {name}"
    );
    let sums = std::fs::read_to_string(sums_path).unwrap();
    assert!(
        sums.lines().any(|line| line == checksum),
        "sample checksum changed: {name}"
    );
}
