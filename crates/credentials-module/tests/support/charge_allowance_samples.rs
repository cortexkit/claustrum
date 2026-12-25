use std::path::Path;

fn pin_allowance_sample(name: &str, cases: &serde_json::Value) {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/fixtures/charge-allowance-v1");
    let mut bytes = serde_json::to_vec_pretty(cases).unwrap();
    bytes.push(b'\n');
    let digest: String = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = root.join(name);
    let sums_path = root.join("SHA256SUMS");
    let checksum = format!("{digest}  {name}");
    if std::env::var_os("CK_EMIT_CHARGE_ALLOWANCE_V1").is_some() {
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(path, bytes).unwrap();
        let previous = match std::fs::read_to_string(&sums_path) {
            Ok(sums) => sums,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => panic!("could not read {}: {error}", sums_path.display()),
        };
        // Regeneration is serial, so each producer can update its own line.
        let mut lines: Vec<_> = previous.lines().filter(|line| !line.ends_with(&format!("  {name}"))).collect();
        lines.push(&checksum);
        lines.sort_unstable_by_key(|line| line.split_once("  ").unwrap().1);
        std::fs::write(sums_path, format!("{}\n", lines.join("\n"))).unwrap();
        return;
    }
    assert_eq!(std::fs::read(path).unwrap(), bytes, "sample changed: {name}");
    assert!(std::fs::read_to_string(sums_path).unwrap().lines().any(|line| line == checksum));
}
