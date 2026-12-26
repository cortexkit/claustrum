// Verify the recorded phone exchange, including the recovery file it produced.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use aws_lc_rs::{hkdf, kem};
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as B64};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use credentials_core::{
    recovery::{
        passkey_phone::{statement_sha256, Envelope, EnvelopeChecks, SealParams, Statement},
        recovery_key_id, PasskeyFile, PrfOutput, RecoveryKey,
    },
    secret::Secret,
};
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, B32};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const SEED: [u8; 64] = seed();
pub(crate) const M: [u8; 32] = [0x73; 32];
pub(crate) const NONCE: [u8; 24] = [0x24; 24];
pub(crate) const REQUEST_ID: &str = "00112233445566778899aabbccddeeff";
pub(crate) const ELICITATION_ID: &str = "recovery-passkey-phone-sample";
pub(crate) const SEAL: &str = "recovery.passkey_seal_phone";

const fn seed() -> [u8; 64] {
    let mut seed = [0x64; 64];
    let mut i = 32;
    while i < 64 {
        seed[i] = 0x7a;
        i += 1;
    }
    seed
}

pub(crate) fn fixtures() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/recovery-passkey-phone-v2")
}

pub(crate) fn local_desktop_fixtures() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/recovery-passkey-phone-v3")
}

pub(crate) fn android_fixtures() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/recovery-passkey-phone-android-v1")
}

pub(crate) fn desktop_vector() -> Value {
    serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json"
    ))
    .unwrap()
}

pub(crate) fn signer() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

pub(crate) fn local_desktop_signer() -> SigningKey {
    SigningKey::from_slice(&[8; 32]).unwrap()
}

pub(crate) fn android_signer() -> SigningKey {
    SigningKey::from_slice(&[9; 32]).unwrap()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

pub(crate) fn unhex(value: &Value) -> Vec<u8> {
    let hex = value.as_str().unwrap().as_bytes();
    let (pairs, remainder) = hex.as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub(crate) fn b64(value: &Value) -> Vec<u8> {
    B64.decode(value.as_str().unwrap()).unwrap()
}

pub(crate) fn checksums(samples: &BTreeMap<String, Vec<u8>>) -> String {
    let mut sums = String::new();
    for (name, bytes) in samples {
        writeln!(&mut sums, "{:x}  {name}", Sha256::digest(bytes)).unwrap();
    }
    sums
}

pub(crate) struct KemVector {
    pub expanded: Vec<u8>,
    pub public: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub shared: Secret<[u8; 32]>,
}

pub(crate) fn kem_vector(seed: &[u8], m: &[u8]) -> KemVector {
    let seed: &[u8; 64] = seed.try_into().unwrap();
    let (d, z) = seed.split_at(32);
    let (private, public) =
        MlKem768::generate_deterministic(&B32::try_from(d).unwrap(), &B32::try_from(z).unwrap());
    let (ciphertext, shared) = public
        .encapsulate_deterministic(&B32::try_from(m).unwrap())
        .unwrap();
    KemVector {
        expanded: private.as_bytes().to_vec(),
        public: public.as_bytes().to_vec(),
        ciphertext: ciphertext.to_vec(),
        shared: Secret::new(shared.into()),
    }
}

pub(crate) fn transport_key(shared: &[u8], salt: &[u8]) -> Secret<[u8; 32]> {
    let mut key = Secret::new([0; 32]).into_inner();
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(shared)
        .expand(
            &[b"claustrum/passkey-phone-transport/v1"],
            hkdf::HKDF_SHA256,
        )
        .unwrap()
        .fill(key.as_mut())
        .unwrap();
    Secret::new(*key)
}

fn value(samples: &BTreeMap<String, Vec<u8>>, name: &str) -> Value {
    serde_json::from_slice(&samples[name]).unwrap()
}

fn checked_samples(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let samples: BTreeMap<String, Vec<u8>> = fs::read_dir(dir)
        .unwrap()
        .map(Result::unwrap)
        .filter(|file| file.path().extension().is_some_and(|ext| ext == "json"))
        .map(|file| {
            (
                file.file_name().into_string().unwrap(),
                fs::read(file.path()).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        checksums(&samples)
    );
    samples
}

#[test]
fn recorded_phone_exchange_opens_as_one_chain() {
    let samples = checked_samples(&fixtures());
    let audit = value(&samples, "seal.audit.json");
    let fingerprint = audit["actor"]
        .as_str()
        .unwrap()
        .strip_prefix("fed-phone:")
        .unwrap();
    assert_eq!(fingerprint.len(), 32);
    check_exchange(&samples, &samples, &signer(), fingerprint);
}

#[test]
fn recorded_local_desktop_exchange_opens_as_one_chain() {
    let transport_samples = checked_samples(&fixtures());
    let local_samples = checked_samples(&local_desktop_fixtures());
    let signer = local_desktop_signer();
    let public = signer.verifying_key().to_encoded_point(false);
    let fingerprint = hex(&Sha256::digest(public.as_bytes()));
    assert_eq!(
        value(&local_samples, "seal.audit.json")["actor"],
        "operator_app:alfonso-desktop"
    );
    for code in ["approval_invalid", "phone_not_registered"] {
        assert_eq!(
            value(&local_samples, &format!("seal.{code}.json")),
            json!({"result":{"error":{"code":code,"class":"permanent"}}}),
        );
    }
    check_exchange(&transport_samples, &local_samples, &signer, &fingerprint);
}

#[test]
fn recorded_android_exchange_opens_as_one_chain() {
    let transport_samples = checked_samples(&fixtures());
    let android_samples = checked_samples(&android_fixtures());
    let signer = android_signer();
    let audit = value(&android_samples, "seal.audit.json");
    let fingerprint = audit["actor"]
        .as_str()
        .unwrap()
        .strip_prefix("fed-phone:")
        .unwrap();
    for code in ["approval_key_unproven", "phone_not_registered"] {
        assert_eq!(
            value(&android_samples, &format!("seal.{code}.json")),
            json!({"result":{"error":{"code":code,"class":"permanent"}}}),
        );
    }

    let public = signer.verifying_key().to_encoded_point(false);
    let key = hex(&Sha256::digest(public.as_bytes()));
    let rosters = value(&android_samples, "paired-devices.json");
    assert_eq!(rosters.as_object().unwrap().len(), 3);
    let row = |outcome: &str| {
        let row = rosters[outcome]["devices"][0].clone();
        assert_eq!(row["attested_by"], "android_key", "{outcome}");
        assert_eq!(row["fingerprint"], fingerprint, "{outcome}");
        row
    };
    assert_eq!(row("sealed")["approval_key_fingerprint"], key);
    assert_ne!(
        row("approval_key_unproven")["approval_key_fingerprint"],
        key
    );
    assert_ne!(
        row("phone_not_registered")["pairing_id"],
        row("sealed")["pairing_id"]
    );
    check_exchange(&transport_samples, &android_samples, &signer, fingerprint);
}

/// The recovery-file crate packages copies of these sets, because a published crate can't
/// read files outside its own folder.
#[test]
fn recovery_file_crate_ships_the_same_samples() {
    let shipped = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../recovery-file/tests/vectors");
    for dir in [fixtures(), local_desktop_fixtures(), android_fixtures()] {
        let copy = shipped.join(dir.file_name().unwrap());
        assert!(checked_samples(&dir) == checked_samples(&copy), "{copy:?}");
        for name in ["README.md", "SHA256SUMS"] {
            assert!(
                fs::read(dir.join(name)).unwrap() == fs::read(copy.join(name)).unwrap(),
                "{copy:?}/{name}"
            );
        }
    }
}

fn check_exchange(
    samples: &BTreeMap<String, Vec<u8>>,
    seal_samples: &BTreeMap<String, Vec<u8>>,
    signer: &SigningKey,
    fingerprint: &str,
) {
    let vector = value(samples, "transport-vector.json");
    let (seed, m) = (unhex(&vector["seed_hex"]), unhex(&vector["m_hex"]));
    assert!(seed == SEED && m == M, "vector entropy changed");
    let derived = kem_vector(&seed, &m);
    let expanded = unhex(&vector["expanded_decapsulation_key_hex"]);
    let public = unhex(&vector["encapsulation_key_hex"]);
    let ciphertext = unhex(&vector["ciphertext_hex"]);
    let expected_shared = unhex(&vector["shared_secret_hex"]);
    assert!(
        derived.expanded == expanded,
        "seed did not reproduce the expanded key"
    );
    assert_eq!(derived.public, public);
    assert_eq!(derived.ciphertext, ciphertext);
    assert!(
        derived.shared.expose().as_slice() == expected_shared,
        "m did not reproduce the shared secret"
    );

    let raw_statement = &samples["statement.json"];
    let card = value(samples, "card.filing.json");
    assert_eq!(
        card,
        json!({
            "kind": "vault_recovery_passkey",
            "vault_recovery_passkey": {"statement_b64url": B64.encode(raw_statement)},
        })
    );
    assert_eq!(
        value(samples, "card.filed.json"),
        json!({"elicitation_id": ELICITATION_ID})
    );
    let statement = Statement::decode_for_any_computer(
        card["vault_recovery_passkey"]["statement_b64url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement.request_id, REQUEST_ID);
    assert_eq!(b64(&json!(statement.kem_public_b64url)), public);
    let raw_prf_input = B64.decode(&statement.prf_input_b64url).unwrap();
    let evaluated_prf_input = Sha256::digest(
        [
            b"ck-recovery-passkey-phone-prf/v1\0".as_slice(),
            statement.computer.as_bytes(),
            b"\0",
            raw_prf_input.as_slice(),
        ]
        .concat(),
    );
    assert_eq!(vector["evaluated_prf_input_hex"], hex(&evaluated_prf_input));
    let hash = statement_sha256(raw_statement);
    assert_eq!(vector["hkdf_salt_hex"], hex(&hash));

    let seal = value(seal_samples, "seal.request.json");
    assert_eq!(seal["method"], SEAL);
    let params = SealParams::parse(&seal["params"]).unwrap();
    assert_eq!(params.envelope, seal_samples["envelope.json"]);
    let audit = value(seal_samples, "seal.audit.json");
    let approval_pub = signer.verifying_key().to_encoded_point(false);
    let envelope =
        Envelope::verify_for_replay(&params, approval_pub.as_bytes(), fingerprint).unwrap();
    assert_eq!(envelope.request_id, statement.request_id);
    envelope.check_payload(&params.payload).unwrap();
    envelope
        .check_pending(
            &hash,
            statement.issued_at_ms,
            statement.expires_at_ms,
            statement.issued_at_ms as i64,
        )
        .unwrap();

    let credential = params.payload.credential_id();
    assert_eq!(credential, unhex(&vector["credential_id_hex"]));
    assert_eq!(params.payload.kem_ciphertext().as_slice(), ciphertext);
    // AWS-LC cannot export the public key from an imported decapsulation key.
    // The seed checks above tie both keys together; AWS-LC checks decapsulation.
    let key = kem::DecapsulationKey::new(&kem::ML_KEM_768, &expanded).unwrap();
    let shared = key
        .decapsulate(kem::Ciphertext::from(
            params.payload.kem_ciphertext().as_slice(),
        ))
        .unwrap();
    assert!(
        shared.as_ref() == expected_shared,
        "AWS-LC did not recover the recorded shared secret"
    );
    let transport = transport_key(shared.as_ref(), &hash);
    assert!(
        transport.expose().as_slice() == unhex(&vector["transport_key_hex"]),
        "transport key changed"
    );
    let aad = [hash.as_slice(), credential].concat();
    assert_eq!(aad, unhex(&vector["aad_hex"]));
    let sealed = params.payload.sealed_prf();
    let (nonce, body) = sealed.split_at(24);
    assert_eq!(nonce, NONCE);
    assert_eq!(nonce, unhex(&vector["nonce_hex"]));
    assert_eq!(body, unhex(&vector["sealed_prf_hex"]));
    let prf = XChaCha20Poly1305::new(transport.expose().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: body,
                aad: &aad,
            },
        )
        .unwrap();
    let prf = PrfOutput::new(prf.try_into().unwrap());
    assert!(
        prf.expose().as_slice() == unhex(&vector["prf_output_hex"]),
        "recorded ciphertext opened to a different PRF output"
    );

    let success = value(seal_samples, "seal.success.json");
    let file = PasskeyFile::from_bytes(b64(&success["result"]["file_b64url"])).unwrap();
    assert_eq!(file.credential_id(), credential);
    assert_eq!(file.prf_input().as_slice(), evaluated_prf_input.as_slice());
    let recovery = file.open(&prf).unwrap();
    let id = recovery_key_id(&recovery);
    assert_eq!(file.header_id(), id);
    assert_eq!(statement.recovery_key_id, id);
    assert_eq!(success["result"]["recovery_key_id"], id);
    assert_eq!(audit["op"], "recovery_key_passkey_exported");
    assert_eq!(audit["payload_hash"], id);
    let desktop = desktop_vector();
    let fixed_recovery = RecoveryKey::new(
        unhex(&desktop["inputs"]["recovery_key_hex"])
            .try_into()
            .unwrap(),
    );
    assert!(
        recovery.expose() == fixed_recovery.expose(),
        "recorded file opened to a different recovery key"
    );
}
