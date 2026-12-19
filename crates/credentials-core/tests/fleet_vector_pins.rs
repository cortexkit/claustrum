use std::{collections::BTreeMap, fs, path::Path};

use sha2::{Digest, Sha256};

const LOCKFILE: &str = include_str!("../../../Cargo.lock");
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const FIXTURES: [&str; 2] = ["fleet-records-v1", "grant-secrets-v1.3"];

fn fixture_dir(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn locked_registry_crates_match_the_vector_source_pins() {
    for name in FIXTURES {
        let source = fs::read_to_string(fixture_dir(name).join("SOURCE")).unwrap();
        let pins: BTreeMap<_, _> = source
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        let package_name = format!("name = {:?}", pins["crate"]);
        let packages: Vec<_> = LOCKFILE
            .split("[[package]]")
            .filter(|entry| entry.lines().any(|line| line == package_name))
            .collect();
        let [package] = packages.as_slice() else {
            panic!(
                "expected one locked entry for {package_name}, got {}",
                packages.len()
            );
        };
        for (field, expected) in [
            ("version", pins["version"]),
            ("source", REGISTRY),
            ("checksum", pins["crate_sha256"]),
        ] {
            let expected_line = format!("{field} = {expected:?}");
            assert!(
                package.lines().any(|line| line == expected_line),
                "{package_name}: expected {expected_line}"
            );
        }
    }
}

#[test]
fn vendored_vectors_match_their_source_checksums() {
    for name in FIXTURES {
        let dir = fixture_dir(name);
        let source = fs::read_to_string(dir.join("SOURCE")).unwrap();
        let manifest = source
            .lines()
            .find_map(|line| line.strip_prefix("sha256="))
            .unwrap();
        assert_checksum(&dir, manifest);
        let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        for line in sums.lines() {
            assert_checksum(&dir, line);
        }
    }
}

fn assert_checksum(dir: &Path, line: &str) {
    let (digest, file) = line.split_once("  ").unwrap();
    let path = dir.join(file);
    let actual = format!("{:x}", Sha256::digest(fs::read(&path).unwrap()));
    assert_eq!(actual, digest, "{}", path.display());
}

#[test]
fn fleet_vectors_match_the_published_registry_crate() {
    use cortexkit_fleet_records::vectors::{DIR, FILES, SHA256SUMS};

    let dir = fixture_dir(DIR);
    for &(path, bytes) in FILES.iter().chain(&[("SHA256SUMS", SHA256SUMS)]) {
        assert_eq!(
            fs::read(dir.join(path)).unwrap(),
            bytes.as_bytes(),
            "{path}"
        );
    }
}
