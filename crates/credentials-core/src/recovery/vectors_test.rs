use super::{export_file::seal_export_file_with_entropy, wrap_file::seal_wrap_file_with_nonce, *};
use crate::{secret::Secret, test_support::TestTempDir};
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

fn unhex(value: &serde_json::Value) -> Vec<u8> {
    let (pairs, rest) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The published sets under this crate's `tests/vectors`, and the copies that the
/// recovery-file crate ships, must stay the same files.
#[test]
fn recovery_file_crate_ships_the_published_vectors() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    for set in ["recovery-key-v1", "recovery-passkey-v1"] {
        let published = here.join("tests/vectors").join(set);
        let shipped = here.join("../recovery-file/tests/vectors").join(set);
        for name in ["README.md", "SHA256SUMS", "vectors.json"] {
            assert!(
                fs::read(published.join(name)).unwrap() == fs::read(shipped.join(name)).unwrap(),
                "{set}/{name} differs from the copy in crates/recovery-file"
            );
        }
    }
}

/// `cortexkit-recovery-file` computes these vectors in its own test of the same name and
/// ships a copy. This test runs the published files through the vault's file reader.
#[test]
fn recovery_passkey_v1_vectors_are_generated_and_pinned() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let published = here.join("tests/vectors/recovery-passkey-v1");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        let shipped = here.join("../recovery-file/tests/vectors/recovery-passkey-v1");
        for name in ["vectors.json", "SHA256SUMS"] {
            fs::copy(shipped.join(name), published.join(name)).unwrap();
        }
    }
    let json_bytes = fs::read(published.join("vectors.json")).unwrap();
    let vector: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
    let inputs = &vector["inputs"];

    let temp = TestTempDir::new(format!("recovery-passkey-vector-{}", std::process::id()));
    let path = temp.join("passkey");
    assert!(matches!(read_passkey_file(&path), Err(RecoveryFileInvalid)));
    assert!(matches!(
        read_passkey_file(temp.path()),
        Err(RecoveryFileInvalid)
    ));

    let cases = vector["reader_cases"].as_object().unwrap();
    assert_eq!(cases.len(), 11);
    for (name, case) in cases {
        fs::write(&path, unhex(&case["file_hex"])).unwrap();
        let prf_output = case
            .get("prf_output_hex")
            .unwrap_or(&inputs["prf_output_hex"]);
        let prf_output = PrfOutput::new(unhex(prf_output).try_into().unwrap());
        let actual = match read_passkey_file(&path) {
            Err(error) => error.to_string(),
            Ok(file) => match file.open(&prf_output) {
                Err(error) => error.to_string(),
                Ok(key) => {
                    assert!(key.expose()[..] == unhex(&inputs["recovery_key_hex"])[..]);
                    assert_eq!(file.header_id(), vector["outputs"]["recovery_key_id"]);
                    assert_eq!(file.prf_input()[..], unhex(&inputs["prf_input_hex"])[..]);
                    "opened".to_owned()
                }
            },
        };
        assert_eq!(case["outcome"], actual, "reader case {name}");
    }
}
