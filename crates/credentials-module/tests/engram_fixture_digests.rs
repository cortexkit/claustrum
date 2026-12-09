#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn files_under(root: &Path, dir: &Path, files: &mut BTreeSet<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read Engram fixture directory") {
        let entry = entry.expect("read Engram fixture entry");
        let kind = entry.file_type().expect("read Engram fixture file type");
        let path = entry.path();
        if kind.is_dir() {
            files_under(root, &path, files);
        } else {
            assert!(kind.is_file(), "not a regular fixture: {}", path.display());
            files.insert(path.strip_prefix(root).unwrap().to_path_buf());
        }
    }
}

#[test]
fn every_vendored_engram_fixture_matches_its_source_digest() {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/engram-recover-vault-key-v1");
    let source = fs::read_to_string(root.join("SOURCE")).expect("read Engram fixture provenance");
    let (provenance, sums) = source
        .split_once("\nsha256:\n")
        .expect("SOURCE digest section");
    assert!(provenance.starts_with(concat!(
        "Vendored from Engram (repository engram), tag engram-recover-vault-key-v1.1,\n",
        "commit 86d8cf25a3b1919878ee9fc98a6532a77328aca0."
    )));
    let mut expected = BTreeMap::new();
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ./").expect("SOURCE digest row");
        assert!(
            expected.insert(PathBuf::from(name), digest).is_none(),
            "duplicate fixture in SOURCE: {name}"
        );
    }
    assert!(
        !expected.is_empty(),
        "SOURCE must pin the vendored fixtures"
    );

    let mut files = BTreeSet::new();
    files_under(&root, &root, &mut files);
    // SOURCE is the local digest manifest, not a file copied from Engram.
    assert!(files.remove(Path::new("SOURCE")));
    assert_eq!(files, expected.keys().cloned().collect());
    for (name, digest) in expected {
        let bytes = fs::read(root.join(&name)).expect("read pinned Engram fixture");
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            digest,
            "Engram fixture changed: {}",
            name.display()
        );
    }
}
