use std::{fs, path::PathBuf};

use sha2::{Digest, Sha256};

const NAMES: [&str; 3] = ["record.json", "status-offline.json", "status-online.json"];

pub fn pin(samples: &[(&str, &[u8])]) {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/recovery-key-fleet-v1");
    let digest_line = |name, bytes: &[u8]| format!("{:x}  {name}\n", Sha256::digest(bytes));
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        for (name, bytes) in samples {
            fs::write(dir.join(name), bytes).unwrap();
        }
        let all: Result<String, _> = NAMES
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
