use super::{
    export_file::seal_export_file_with_entropy,
    passkey_file::{derive_passkey_wrap_key, seal_passkey_file_with_nonce},
    wrap_file::seal_wrap_file_with_nonce,
    *,
};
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

#[test]
fn recovery_passkey_v1_vectors_are_generated_and_pinned() {
    // These patterned inputs are public; use distinct nonces with the fixture PRF output.
    let recovery_key = RecoveryKey::new(std::array::from_fn(|i| i as u8));
    let prf_output = Secret::new(std::array::from_fn(|i| 0x20 + i as u8));
    let prf_input = std::array::from_fn(|i| 0x40 + i as u8);
    let credential_id = [0x00, 0x80, 0xff, 0x43, 0x4b];
    let nonce = std::array::from_fn(|i| 0x60 + i as u8);
    let wrap_key = derive_passkey_wrap_key(&prf_output);
    let id = recovery_key_id(&recovery_key);
    let seal = |credential_id, nonce| {
        seal_passkey_file_with_nonce(&recovery_key, credential_id, &prf_input, &prf_output, nonce)
    };

    let good = seal(&credential_id, &nonce);
    let max_credential_id = [0x5a; 1023];
    let max_nonce = std::array::from_fn(|i| 0x80 + i as u8);
    let good_max = seal(&max_credential_id, &max_nonce);
    assert_eq!(good.len(), 150);
    assert_eq!(good_max.len(), 1168);
    assert_eq!(&good[..23], "ck-recovery-passkey/v1\n".as_bytes());
    assert_eq!(&good[23..25], &[0, 5]);
    assert_eq!(&good[25..30], &credential_id);
    assert_eq!(&good[30..62], &prf_input);
    assert_eq!(hex(&good[62..78]), id);
    assert_eq!(&good[78..102], &nonce);

    let mut wrong_tag = good.clone();
    wrong_tag[0] ^= 1;
    let truncated = &good[..149];
    let mut id_past_eof = good.clone();
    id_past_eof[23..25].copy_from_slice(&255_u16.to_be_bytes());
    let mut empty_id = good.clone();
    empty_id[23..25].copy_from_slice(&0_u16.to_be_bytes());
    empty_id.drain(25..30);
    let mut oversize_id = good_max.clone();
    oversize_id[23..25].copy_from_slice(&1024_u16.to_be_bytes());
    oversize_id.insert(25, 0x5a);
    let mut trailing_byte = good.clone();
    trailing_byte.push(0);
    let mut max_trailing_byte = good_max.clone();
    max_trailing_byte.push(0);
    let wrong_prf_output = Secret::new([0xab; 32]);

    let mismatch_nonce = std::array::from_fn(|i| 0xa0 + i as u8);
    let mut mismatched_id = seal(&credential_id, &mismatch_nonce);
    mismatched_id[62] ^= 1;
    let (aad, tail) = mismatched_id.split_at_mut(78);
    // Authenticate the changed id so the reader must reject it after decryption.
    let sealed = seal_secret(&wrap_key, &mismatch_nonce, aad, recovery_key.expose());
    tail[24..].copy_from_slice(&sealed);
    assert!(
        &*open_secret(&wrap_key, &mismatch_nonce, aad, &sealed).unwrap() == recovery_key.expose()
    );

    let temp = TestTempDir::new(format!("recovery-passkey-vector-{}", std::process::id()));
    let path = temp.join("passkey");
    assert!(matches!(read_passkey_file(&path), Err(RecoveryFileInvalid)));
    assert!(matches!(
        read_passkey_file(temp.path()),
        Err(RecoveryFileInvalid)
    ));

    let invalid_file = "recovery_file_invalid";
    let invalid_input = "recovery_input_invalid";
    let mut reader_cases = serde_json::Map::new();
    for (name, bytes, prf_override, outcome) in [
        ("small_credential_id", good.as_slice(), None, "opened"),
        ("max_credential_id", &good_max, None, "opened"),
        ("wrong_tag", &wrong_tag, None, invalid_file),
        ("truncated", truncated, None, invalid_file),
        ("credential_id_past_eof", &id_past_eof, None, invalid_file),
        ("empty_credential_id", &empty_id, None, invalid_file),
        ("oversize_credential_id", &oversize_id, None, invalid_file),
        ("small_file_plus_byte", &trailing_byte, None, invalid_file),
        ("max_file_plus_byte", &max_trailing_byte, None, invalid_file),
        (
            "wrong_prf_output",
            &good,
            Some(&wrong_prf_output),
            invalid_input,
        ),
        ("mismatched_header_id", &mismatched_id, None, invalid_input),
    ] {
        fs::write(&path, bytes).unwrap();
        let actual = match read_passkey_file(&path) {
            Err(error) => error.to_string(),
            Ok(file) => match file.open(prf_override.unwrap_or(&prf_output)) {
                Err(error) => error.to_string(),
                Ok(key) => {
                    if outcome == "opened" {
                        assert!(key.expose() == recovery_key.expose(), "reader case {name}");
                        assert_eq!(file.header_id(), id);
                        assert_eq!(file.prf_input(), &prf_input);
                        let expected_id: &[u8] = if name == "max_credential_id" {
                            &max_credential_id
                        } else {
                            &credential_id
                        };
                        assert_eq!(file.credential_id(), expected_id);
                    }
                    "opened".to_owned()
                }
            },
        };
        assert_eq!(actual, outcome, "reader case {name}");
        let mut case = json!({"file_hex": hex(bytes), "outcome": outcome});
        if let Some(output) = prf_override {
            case["prf_output_hex"] = json!(hex(output.expose()));
        }
        reader_cases.insert(name.to_owned(), case);
    }

    let vector = json!({
        "inputs": {
            "recovery_key_hex": hex(recovery_key.expose()),
            "prf_output_hex": hex(prf_output.expose()),
            "prf_input_hex": hex(&prf_input),
            "credential_id_hex": hex(&credential_id),
            "nonce_hex": hex(&nonce),
        },
        "outputs": {
            "recovery_key_id": id,
            "wrap_key_hex": hex(wrap_key.expose()),
            "file_hex": hex(&good),
        },
        "reader_cases": reader_cases,
    });
    let json_bytes = format!("{}\n", serde_json::to_string_pretty(&vector).unwrap());
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/recovery-passkey-v1");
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
        assert!(
            fs::read(path).unwrap() == bytes,
            "passkey vector file {name}"
        );
    }
}
