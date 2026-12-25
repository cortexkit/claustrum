use std::{fs, path::PathBuf};

use sha2::{Digest, Sha256};

pub fn pin(samples: &[(&str, &[u8])]) {
    pin_set(
        "recovery-key-fleet-v1",
        &["record.json", "status-offline.json", "status-online.json"],
        samples,
    );
}

pub fn pin_v1_1(samples: &[(&str, &[u8])]) {
    pin_set(
        "recovery-key-fleet-v1.1",
        &[
            "record-null.json",
            "status-known-none.json",
            "status-known-one-id.json",
            "status-not-known-yet.json",
        ],
        samples,
    );
}

fn pin_set(set: &str, names: &[&str], samples: &[(&str, &[u8])]) {
    let dir = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(set);
    let digest_line = |name, bytes: &[u8]| format!("{:x}  {name}\n", Sha256::digest(bytes));
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        for (name, bytes) in samples {
            fs::write(dir.join(name), bytes).unwrap();
        }
        let all: Result<String, _> = names
            .iter()
            .map(|name| fs::read(dir.join(name)).map(|bytes| digest_line(name, &bytes)))
            .collect();
        if let Ok(all) = all {
            fs::write(dir.join("SHA256SUMS"), all).unwrap();
        }
    } else {
        let checksums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        for (name, bytes) in samples {
            assert_eq!(fs::read(dir.join(name)).unwrap(), *bytes, "{name} drifted");
            assert!(
                checksums.contains(&digest_line(name, bytes)),
                "{name} checksum drifted"
            );
        }
    }
}
