use super::{export_file::seal_export_file_with_entropy, wrap_file::seal_wrap_file_with_nonce, *};
use crate::test_support::TestTempDir;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use claustrum_model::key::MasterKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fmt::Write, fs, path::Path};

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

#[test]
fn recovery_key_v1_vectors_are_generated_and_pinned() {
    // Public, patterned fixtures; never install these keys or reuse these nonces.
    let recovery_key = RecoveryKey::new(std::array::from_fn(|i| i as u8));
    let master_key = MasterKey::from_bytes(std::array::from_fn(|i| 0x20 + i as u8));
    let password = Secret::new("  public cúre fixture  ".to_owned());
    let salt = std::array::from_fn(|i| 0x40 + i as u8);
    let wrap_nonce = std::array::from_fn(|i| 0x50 + i as u8);
    let export_nonce = std::array::from_fn(|i| 0x70 + i as u8);

    let engram_key = derive_engram_key(&recovery_key);
    let wrap_key = derive_wrap_key(&recovery_key);
    let wrap = seal_wrap_file_with_nonce(&recovery_key, &master_key, &wrap_nonce);
    let export =
        seal_export_file_with_entropy(&recovery_key, &password, &salt, &export_nonce).unwrap();
    assert_eq!(wrap.len(), 100);
    assert_eq!(export.len(), 123);

    let vector = json!({
        "inputs": {
            "recovery_key_hex": hex(recovery_key.expose()),
            "master_key_hex": hex(master_key.as_bytes()),
            "password_utf8_hex": hex(password.expose().as_bytes()),
            "export_salt_hex": hex(&salt),
            "wrap_nonce_hex": hex(&wrap_nonce),
            "export_nonce_hex": hex(&export_nonce),
        },
        "outputs": {
            "words": encode_words(&recovery_key).expose(),
            "recovery_key_id": recovery_key_id(&recovery_key),
            "master_key_id": master_key.key_id().to_hex(),
            "wrap_key_hex": hex(wrap_key.expose()),
            "engram_key_hex": hex(engram_key.expose()),
            "key_b64url": URL_SAFE_NO_PAD.encode(engram_key.expose()),
            "wrap_file_hex": hex(&wrap),
            "export_file_hex": hex(&export),
        },
    });
    let json_bytes = format!("{}\n", serde_json::to_string_pretty(&vector).unwrap());
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/recovery-key-v1");
    let readme = fs::read(directory.join("README.md")).unwrap();
    let sums = format!(
        "{:x}  README.md\n{:x}  vectors.json\n",
        Sha256::digest(&readme),
        Sha256::digest(&json_bytes)
    );
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    for (name, bytes) in [
        ("vectors.json", json_bytes.as_bytes()),
        ("SHA256SUMS", sums.as_bytes()),
    ] {
        let path = directory.join(name);
        if emit {
            fs::write(&path, bytes).unwrap();
        }
        assert_eq!(
            fs::read(path).unwrap(),
            bytes,
            "recovery vector file {name}"
        );
    }

    let temp = TestTempDir::new(format!("recovery-vector-{}", std::process::id()));
    fs::create_dir(temp.join("recovery")).unwrap();
    let id = master_key.key_id();
    fs::write(
        temp.join(format!("recovery/master-key.{}.wrapped", id.to_hex())),
        wrap,
    )
    .unwrap();
    let WrapRead::Present(file) = read_wrap_file(temp.path(), id).unwrap() else {
        panic!("the pinned wrap must pass preflight");
    };
    assert!(file.open(&recovery_key).unwrap().as_bytes() == master_key.as_bytes());

    let path = temp.join("export");
    fs::write(&path, export).unwrap();
    let file = read_export_file(&path).unwrap();
    assert!(file.open(&password).unwrap().expose() == recovery_key.expose());
}
