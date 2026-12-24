//! Every published sample set of the recovery file, checked against this crate.

use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, B32};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    aead::{open_secret, seal_secret},
    encoding::hex,
    passkey_file::{derive_passkey_wrap_key, seal_passkey_file_with_nonce},
    *,
};

fn directory(set: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(set)
}

fn json(set: &str, name: &str) -> Value {
    serde_json::from_slice(&fs::read(directory(set).join(name)).unwrap()).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    let (pairs, rest) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn unhex_32(value: &Value) -> [u8; 32] {
    unhex(value).try_into().unwrap()
}

fn b64(value: &Value) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(value.as_str().unwrap())
        .unwrap()
}

/// A changed, missing or extra sample must not pass because a test never reads it.
#[test]
fn shipped_samples_match_their_checksums() {
    for (set, files) in [
        ("recovery-key-v1", 2),
        ("recovery-passkey-v1", 2),
        ("recovery-passkey-phone-v2", 25),
        ("recovery-passkey-phone-v3", 6),
        ("recovery-passkey-phone-android-v1", 7),
    ] {
        let sums = fs::read_to_string(directory(set).join("SHA256SUMS")).unwrap();
        assert_eq!(sums.lines().count(), files, "{set}");
        for line in sums.lines() {
            let (sum, name) = line.split_once("  ").unwrap();
            let bytes = fs::read(directory(set).join(name)).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(bytes)), sum, "{set}/{name}");
        }
        for entry in fs::read_dir(directory(set)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(
                matches!(name.as_str(), "README.md" | "SHA256SUMS") || sums.contains(&name),
                "{set}/{name} has no checksum"
            );
        }
    }
}

#[test]
fn recovery_key_v1_words_and_id_are_the_published_ones() {
    let vector = json("recovery-key-v1", "vectors.json");
    let key = RecoveryKey::new(unhex_32(&vector["inputs"]["recovery_key_hex"]));
    let words = vector["outputs"]["words"].as_str().unwrap();
    assert!(encode_words(&key).expose() == words);
    assert_eq!(parse_words(words), Ok(key.clone()));
    assert_eq!(recovery_key_id(&key), vector["outputs"]["recovery_key_id"]);
}

#[test]
fn recovery_passkey_v1_vectors_are_generated_and_pinned() {
    // These patterned inputs are public; use distinct nonces with the fixture PRF output.
    let recovery_key = RecoveryKey::new(std::array::from_fn(|i| i as u8));
    let prf_output = PrfOutput::new(std::array::from_fn(|i| 0x20 + i as u8));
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
    let wrong_prf_output = PrfOutput::new([0xab; 32]);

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
        let actual = match PasskeyFile::from_bytes(bytes.to_vec()) {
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
            "wrap_key_hex": hex(wrap_key.as_slice()),
            "file_hex": hex(&good),
        },
        "reader_cases": reader_cases,
    });
    let json_bytes = format!("{}\n", serde_json::to_string_pretty(&vector).unwrap());
    let directory = directory("recovery-passkey-v1");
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

/// Follow one recorded exchange from the card to the opened file. The two later sets answer
/// the card of the first set, with another device and another signature.
fn check_exchange(answer_set: &str, fingerprint: &str) {
    const CARD: &str = "recovery-passkey-phone-v2";
    let transport = json(CARD, "transport-vector.json");
    let bytes = fs::read(directory(CARD).join("statement.json")).unwrap();
    let card = json(CARD, "card.filing.json");
    let statement = Statement::decode_for_any_computer(
        card["vault_recovery_passkey"]["statement_b64url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement.encode().unwrap(), bytes);
    let hash = statement_sha256(&bytes);
    assert_eq!(transport["hkdf_salt_hex"], hex(&hash));
    let evaluated = statement.evaluated_prf_input().unwrap();
    assert_eq!(transport["evaluated_prf_input_hex"], hex(&evaluated));

    let params = &json(answer_set, "seal.request.json")["params"];
    let answer = Answer::from_parts(
        b64(&params["credential_id_b64url"]),
        b64(&params["kem_ciphertext_b64url"]).try_into().unwrap(),
        b64(&params["sealed_prf_b64url"]).try_into().unwrap(),
    )
    .unwrap();
    let recorded = fs::read(directory(answer_set).join("envelope.json")).unwrap();
    assert_eq!(b64(&params["envelope_b64url"]), recorded);
    assert_eq!(
        envelope_bytes(&bytes, &answer, fingerprint, statement.issued_at_ms).unwrap(),
        recorded
    );
    let envelope = Envelope::from_bytes(&recorded, fingerprint).unwrap();
    assert_eq!(envelope.payload_sha256, hex(&answer.payload_sha256()));

    // Rebuild the recorded encapsulation from its seed, so the key below is the vault's.
    let seed = unhex(&transport["seed_hex"]);
    let (private, public) = MlKem768::generate_deterministic(
        &B32::try_from(&seed[..32]).unwrap(),
        &B32::try_from(&seed[32..]).unwrap(),
    );
    assert_eq!(
        b64(&json!(statement.kem_public_b64url)),
        public.as_bytes()[..]
    );
    let m = B32::try_from(&unhex(&transport["m_hex"])[..]).unwrap();
    let (ciphertext, _) = public.encapsulate_deterministic(&m).unwrap();
    assert_eq!(answer.kem_ciphertext()[..], ciphertext[..]);

    let prf_output = DecapsulationKey::from_expanded(&private.as_bytes())
        .open(&hash, &answer)
        .unwrap();
    assert_eq!(
        prf_output,
        PrfOutput::new(unhex_32(&transport["prf_output_hex"]))
    );

    let success = json(answer_set, "seal.success.json");
    let file = PasskeyFile::from_bytes(b64(&success["result"]["file_b64url"])).unwrap();
    assert_eq!(file.credential_id(), answer.credential_id());
    assert_eq!(file.prf_input(), &evaluated);
    let key = file.open(&prf_output).unwrap();
    assert_eq!(recovery_key_id(&key), statement.recovery_key_id);
    let desktop = json("recovery-passkey-v1", "vectors.json");
    assert_eq!(
        key,
        RecoveryKey::new(unhex_32(&desktop["inputs"]["recovery_key_hex"]))
    );

    // An answer that this crate makes for the same card opens the same way.
    let ours = seal_answer(&bytes, answer.credential_id(), prf_output.expose()).unwrap();
    let opened = DecapsulationKey::from_expanded(&private.as_bytes()).open(&hash, &ours);
    assert_eq!(opened, Ok(prf_output));
}

/// The fingerprint a paired device's set was recorded with, from its audit row.
fn paired_fingerprint(set: &str) -> String {
    let audit = json(set, "seal.audit.json");
    let actor = audit["actor"].as_str().unwrap();
    actor.strip_prefix("fed-phone:").unwrap().to_owned()
}

#[test]
fn phone_v2_exchange_opens_from_card_to_file() {
    let set = "recovery-passkey-phone-v2";
    check_exchange(set, &paired_fingerprint(set));
}

#[test]
fn local_desktop_v3_exchange_opens_from_card_to_file() {
    let set = "recovery-passkey-phone-v3";
    let envelope = json(set, "envelope.json");
    let fingerprint = envelope["device_fingerprint"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64);
    check_exchange(set, fingerprint);
}

#[test]
fn android_v1_exchange_opens_from_card_to_file() {
    let set = "recovery-passkey-phone-android-v1";
    check_exchange(set, &paired_fingerprint(set));
}
