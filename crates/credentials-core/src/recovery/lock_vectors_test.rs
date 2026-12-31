use super::{derive, lock_entry::*, lock_file::*, RecoveryKey, WrapOpenError};
use crate::{signing, sync_seal, test_support::TestTempDir, MasterKey};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use claustrum_model::key::KeyId;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{ffi::OsStr, fs, path::Path};

const ACCOUNT: &str = "01K00000000000000000000080";
const FILE_TAG: &str = "ck-recovery-lock-file/v1\n";
const MASTER_ID: &[u8] = &[0x8e, 0xa6, 0x1b, 0xc9, 0xf8, 0x74, 0xa5, 0xa6];
const RECOVERY_ID: &[u8] = &[
    0xec, 0x6a, 0x22, 0x4f, 0x51, 0x62, 0x4f, 0xcb, 0x0d, 0xa9, 0xf4, 0xf8, 0xcb, 0x2f, 0xd9, 0xdd,
];

fn recovery_key() -> RecoveryKey {
    RecoveryKey::new([0x42; 32])
}

#[test]
fn lock_derivations_match_rfc_5869_known_answers() {
    // SHA-256 of each output, computed with RFC 5869 extract and expand independently.
    let key = recovery_key();
    assert_eq!(
        encode_hex(&Sha256::digest(derive::derive_lock_x25519(&key).expose())),
        "e9ae5539bfd57e65c5d9516bba8d764fac7fe8e3c8586f6a426a40a8ebc61f54"
    );
    assert_eq!(
        encode_hex(&Sha256::digest(derive::derive_lock_ml_kem(&key).expose())),
        "2394cf761112393e20b0055e8b81bc45a20cce79e42af1882cb73c7e8475a4b6"
    );
    assert_eq!(
        encode_hex(&Sha256::digest(derive::derive_lock_sign(&key).expose())),
        "9e052e41fc67f6edd29401daacf73875d8c5dc9fe6925f299ed0344255f47188"
    );
}

#[test]
fn lock_envelope_checks_members_and_base64_but_not_its_contents() {
    let mut envelope = json!({
        "body_b64url": "",
        "signature_b64url": "",
        "previous_signature_b64url": null,
    });
    let parse = |value| serde_json::from_value::<LockEntry>(value);
    assert!(parse(envelope.clone()).unwrap().validate(ACCOUNT).is_err());
    assert!(parse(json!(["", "", null])).is_err());
    for member in [
        "body_b64url",
        "signature_b64url",
        "previous_signature_b64url",
    ] {
        let mut missing = envelope.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert!(parse(missing).is_err());
        let mut malformed = envelope.clone();
        malformed[member] = json!("AA==");
        assert!(parse(malformed).is_err());
    }
    envelope["extra"] = json!(null);
    assert!(parse(envelope).is_err());
}

#[test]
fn lock_entry_size_accepts_8192_bytes_and_rejects_8193() {
    // The full envelope has a larger budget than any usable v1 body requires.
    // Use legal base64 of arbitrary length to exercise the size gate alone.
    let envelope_at = |size| {
        let mut envelope = json!({
            "body_b64url": "", "signature_b64url": "", "previous_signature_b64url": null,
        });
        let mut body_len = size - serde_json::to_vec(&envelope).unwrap().len();
        if body_len % 4 == 1 {
            envelope["signature_b64url"] = json!("AAA");
            body_len -= 3;
        }
        envelope["body_b64url"] = json!("A".repeat(body_len));
        assert_eq!(serde_json::to_vec(&envelope).unwrap().len(), size);
        serde_json::from_value::<LockEntry>(envelope).unwrap()
    };
    assert!(envelope_at(8192).fits_carried_size());
    assert!(!envelope_at(8193).fits_carried_size());
}

pub(super) fn self_signed_body(key: &RecoveryKey, body: &[u8]) -> LockEntry {
    let input = ["claustrum/recovery-lock/v1\0".as_bytes(), body].concat();
    let seed = derive::derive_lock_sign(key);
    let signature = signing::prepare_ed25519_from_seed(&seed, &input)
        .unwrap()
        .sign_b64url();
    serde_json::from_value(json!({
        "body_b64url": URL_SAFE_NO_PAD.encode(body),
        "signature_b64url": signature,
        "previous_signature_b64url": null,
    }))
    .unwrap()
}

#[test]
fn lock_entry_rejects_self_signed_bad_bodies_and_unusable_recipients() {
    let key = recovery_key();
    let entry = LockEntry::build(ACCOUNT, &key, None, None).unwrap();
    let body = entry.body_bytes();
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert!(self_signed_body(&key, &body).validate(ACCOUNT).is_ok());
    let mut noncanonical = body.clone();
    noncanonical.push(b' ');
    assert!(self_signed_body(&key, &noncanonical)
        .validate(ACCOUNT)
        .is_err());
    for (field, bad) in [
        ("v", json!("ck-recovery-lock/v2")),
        ("number", json!(1)),
        ("account_id", json!("01K00000000000000000000081")),
        ("recovery_key_id", json!("ec6a224f51624fcb0da9f4f8cb2fd9dD")),
        ("sign_ed25519", json!("")),
        ("lock_x25519", json!(URL_SAFE_NO_PAD.encode([0; 31]))),
        ("lock_x25519", json!(URL_SAFE_NO_PAD.encode([0; 32]))),
        (
            "lock_ml_kem_768",
            json!(URL_SAFE_NO_PAD.encode([0xff; 1184])),
        ),
        ("previous_sha256", json!("00".repeat(32))),
    ] {
        let mut changed = parsed.clone();
        changed[field] = bad;
        let canonical = serde_jcs::to_vec(&changed).unwrap();
        assert!(
            self_signed_body(&key, &canonical)
                .validate(ACCOUNT)
                .is_err(),
            "{field}"
        );
    }
    let mut envelope = serde_json::to_value(&entry).unwrap();
    envelope["signature_b64url"] = json!("");
    let empty_signature: LockEntry = serde_json::from_value(envelope).unwrap();
    assert!(empty_signature.validate(ACCOUNT).is_err());
}

#[test]
fn lock_entry_previous_signature_proves_only_the_named_body() {
    let key = recovery_key();
    let old = RecoveryKey::new([0x21; 32]);
    let predecessor = LockEntry::build(ACCOUNT, &old, None, None)
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    let entry = LockEntry::build(ACCOUNT, &key, Some(&predecessor), Some(&old)).unwrap();
    let checked = entry.validate(ACCOUNT).unwrap();
    assert!(checked.verify_previous(&predecessor));
    assert!(predecessor.held_by(&old));
    assert!(!predecessor.held_by(&key));

    // The other entry uses the same signing key, but it doesn't have the named digest.
    let other = LockEntry::build(ACCOUNT, &old, Some(&predecessor), Some(&old))
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    assert!(!checked.verify_previous(&other));

    let mut envelope = serde_json::to_value(&entry).unwrap();
    envelope["previous_signature_b64url"] = json!(URL_SAFE_NO_PAD.encode([0; 64]));
    let entry: LockEntry = serde_json::from_value(envelope).unwrap();
    assert!(!entry
        .validate(ACCOUNT)
        .unwrap()
        .verify_previous(&predecessor));

    let foreign = "01K00000000000000000000081";
    assert!(LockEntry::build(foreign, &key, Some(&predecessor), Some(&old)).is_err());

    let unsigned = LockEntry::build(ACCOUNT, &key, Some(&predecessor), Some(&key)).unwrap();
    assert_eq!(
        unsigned.validate(ACCOUNT).unwrap().link().previous_sha256,
        None
    );
    assert!(serde_json::to_value(unsigned).unwrap()["previous_signature_b64url"].is_null());
}

fn present_lock(path: &Path, id: KeyId) -> LockFile {
    let LockRead::Present(file) = read_lock_file(path, id).unwrap() else {
        panic!("expected a structurally valid lock file");
    };
    file
}

#[test]
fn lock_file_publishes_private_bytes_and_checks_length_tag_and_names() {
    let dir = TestTempDir::new("recovery-lock-publish");
    let key = recovery_key();
    let master = MasterKey::from_bytes([0x65; 32]);
    let entry = LockEntry::build(ACCOUNT, &key, None, None)
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    let id = master.key_id();
    let name = "master-key.8ea61bc9f874a5a6.locked";
    let temp = ".master-key.8ea61bc9f874a5a6.locked.tmp";
    assert_eq!(lock_file_key_id(OsStr::new(name)), Some(id));
    assert_eq!(temporary_lock_file_key_id(OsStr::new(temp)), Some(id));
    assert_eq!(lock_file_key_id(OsStr::new(temp)), None);
    assert_eq!(temporary_lock_file_key_id(OsStr::new(name)), None);
    for bad_name in [
        "master-key.8EA61bc9f874a5a6.locked",
        "master-key.8ea61bc9f874a5a6.wrapped",
        "master-key.8ea61bc9f874a5a.locked",
    ] {
        assert_eq!(lock_file_key_id(OsStr::new(bad_name)), None);
    }
    assert!(matches!(
        read_lock_file(dir.path(), id),
        Ok(LockRead::Absent)
    ));
    let folder = dir.path().join("recovery");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join(temp), b"interrupted write").unwrap();
    let digest = write_lock_file(dir.path(), &entry, &master).unwrap();
    assert!(!folder.join(temp).exists());
    let path = folder.join(name);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 1241);
    assert_eq!(
        &bytes[..49],
        [FILE_TAG.as_bytes(), MASTER_ID, RECOVERY_ID].concat()
    );
    let file = present_lock(dir.path(), id);
    assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
    assert_eq!(file.sha256(), digest);
    assert_eq!(file.header_id(), id);
    assert_eq!(file.recovery_key_id(), "ec6a224f51624fcb0da9f4f8cb2fd9dd");
    assert!(file.open(&key).unwrap().as_bytes() == master.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            path.metadata().unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(
            folder.metadata().unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }
    let mut bad_tag = bytes.clone();
    bad_tag[0] ^= 1;
    let mut extended = bytes.clone();
    extended.push(0);
    for invalid in [&bytes[..1240], &bad_tag, &extended] {
        fs::write(&path, invalid).unwrap();
        assert!(matches!(
            read_lock_file(dir.path(), id),
            Ok(LockRead::Invalid)
        ));
    }
}

#[test]
fn lock_file_checks_recovery_id_after_authenticating_header() {
    let dir = TestTempDir::new("recovery-lock-stale");
    let key = recovery_key();
    let master = MasterKey::from_bytes([0x65; 32]);
    let public = LockPublicHalves::derive(&key).unwrap();
    let id = master.key_id();
    let folder = dir.path().join("recovery");
    fs::create_dir(&folder).unwrap();
    let path = folder.join("master-key.8ea61bc9f874a5a6.locked");
    let mut header = [FILE_TAG.as_bytes(), MASTER_ID, &[0; 16]].concat();
    let sealed = sync_seal::seal(&public.lock, master.as_bytes(), &header).unwrap();
    let write = |header: &[u8]| {
        let bytes = [
            header,
            sealed.encapsulation.as_slice(),
            sealed.ciphertext.as_slice(),
        ]
        .concat();
        fs::write(&path, bytes).unwrap();
    };
    write(&header);
    let file = present_lock(dir.path(), id);
    assert_eq!(file.open(&key).unwrap_err(), WrapOpenError::Stale);
    assert_eq!(
        file.open(&RecoveryKey::new([0x21; 32])).unwrap_err(),
        WrapOpenError::Authentication
    );

    // The header and the name agree, but the sealed key is another vault's.
    let mut right_id = header.clone();
    right_id[33..].copy_from_slice(RECOVERY_ID);
    let foreign = sync_seal::seal(&public.lock, &[0x66; 32], &right_id).unwrap();
    let bytes = [
        right_id.as_slice(),
        foreign.encapsulation.as_slice(),
        foreign.ciphertext.as_slice(),
    ]
    .concat();
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        present_lock(dir.path(), id).open(&key).unwrap_err(),
        WrapOpenError::Stale
    );

    header[33..].copy_from_slice(RECOVERY_ID);
    write(&header);
    assert_eq!(
        present_lock(dir.path(), id).open(&key).unwrap_err(),
        WrapOpenError::Authentication
    );
}

// The body and signatures are for a synthetic [0x42; 32] recovery key, following a
// predecessor made with [0x21; 32]. The lock file was assembled once from the
// fixed header and the raw sync-seal output, without calling the file writer.
const KNOWN_BODY: &str = concat!(
    "{\"account_id\":\"01K00000000000000000000080\",\"lock_ml_kem_768\":\"pEmSh_F7_0N9doypzyDEvPMcN5",
    "wyqZQ24GOaaQAp2QmDEalducsXsGfDceRxwom16oZiZAAFdKJHRZlNeRXJJlUcUAtcwiaBhqmrOrtkKrEMhjx3Ak",
    "LMp8uh7OdnHeqE5By292tMP1Q_vfl8Qyhk_vJU3xBOD3KWaYJ6xFOpTnjI-AZgrAJeGuNSR1C5xXYHJlxD4wG-_d",
    "Gl2OowijsC4zEammq2kVlNzHwaohtyOnGWsFTG5rKsjuFFfDADw1FwqMNrXudbpeA8T_lzhfrIL9wTmrKmTdsshM",
    "qoQOpOUtavK4ENpuw0bQkRUOV0e3rJ08mj3WB7U9kFFlvM55jLakdThLsIVZcQ6BVj4Jass_SMTBkkc4g6K2CV2l",
    "iysknBJRCS67DEM3HBo1aI5rPPmKDLRjezHsgPhFSH3DV4mAkj0ihalcahiTtCJTBhHftwAbRYe7U_9DHPZ6dfTl",
    "REWEXHcqloW0QSFwSTjpIVj3UiK4fOOLauK0RFbwgkzANF2MK86McYlyiHy5A1RzVNQqXNGUeyhZRXUoArWyad3A",
    "VX3lMkS6pzkCa7LUoYt7IzasKN4HdLcXcFSfcdLZyoL3gOs5wA1fzE_aJp98OfB5wNMze4TiCDLOc2Y3CDFCKPTW",
    "IoADFOoFsrQFEJodBQwbyklEWxbXpMZuQCbdSqaeIdOngmHQc2CaO_llxnKsZfCjCqCQNO_oMbpXQmLXeSQDqk3s",
    "EkqrpwpkV9j0muzmCr2XOIJ3I9DwLFuMeZRkunhSaMnbhuLQgIYfF6mAyVQSZNPbcXriZHHRkmn2IHhDZ3H6PJuw",
    "IXVLqSsErOzsaONBvChCIwyGkI5QpZJBS3frJjBGwmaIHE6KsP5wC60EG1pOcHloXJEWVpKgNOQuaCHgWcOneku9",
    "hBVrGhRPha7ulWamhNoaWWRfEzLwoEkDMcINN2uXoPiTGpZcdQNFlvNzcMqfeWLxqCJCvPpQVbMEoqinV-LvWqxj",
    "imnKFtLqInbKGo0lkrQFs8E3F0G5kk2SMnsmK5XxYWtqmTIfBDffCC83taaTl10UhIUINkYiMgHKQ-evqmqVkQWR",
    "JMRuUyW7cmU3SrIbkIpBhF3xyc2saeJxIZ4-ExJaSUHNapSIe_4OQZOKQfHnOfWXCvD7Mcf_S1qWEV63O1yiJv2t",
    "XDHXueHVDDunsYRCpBuScyZhd5jONLYbcqbPMNGYEZGABDVsKHi0ewo0lMoQPJBmeOmnOn8Ft6crCiLcJ6ANGy5n",
    "UewWpewDw38mQ_KSGe8WmhfqTC_7SLEVoE9yeNzUVYkCltfJC8pBl7gRKiT6FPpGOsPyWii8DBGWy9c0zMgAhTk7",
    "ASvrGRwIy6HWNttwgXg9hIvbmI2ZS1peJMoza2QEKSH4AfzPOvXjduRUQ0iYdY8_yF6qmh7sKY09JTWRN2P8UV0F",
    "Q2wvFZeEnMKjvIleU4OACkBnx3dGmfbMZQnLMmE-whE8QY2oh1dpgECPqt5CMoNMogkPtcMPAFBMV81VpTmoK-o8",
    "jN14SUIfwnx_YEANSIu3mFkgkzkE6UHiYrl3ZoZWfZwo48ibozieDQuJI\",\"lock_x25519\":\"u92LqxgxYIo0_p",
    "GhiKZ0-1AO1W0_z9bjxiU7cvILIXI\",\"previous_sha256\":\"a50c3bbc5f52ff8551c64084562ae5bc477c92",
    "c283c7e996aa47c30e12cbd3f1\",\"recovery_key_id\":\"ec6a224f51624fcb0da9f4f8cb2fd9dd\",\"sign_e",
    "d25519\":\"3OE-oO15noY4ciVfRjZ4wCcuXh-ygRg7vqmZKuyuEEI\",\"v\":\"ck-recovery-lock/v1\"}",
);
const KNOWN_LOCK_FILE: &str = concat!(
    "Y2stcmVjb3ZlcnktbG9jay1maWxlL3YxCo6mG8n4dKWm7GoiT1FiT8sNqfT4yy_Z3Wc1DMOo6f-v6deteFJBmB7a",
    "zh4beynWjWEJcZL8A5XCmblV97HWjUVMn1NM0Fwh3YhZRfHISfLRkBjCQ4mVX732sd3dOZ80e-FFT8S9um3J0yLM",
    "TODYPWOtvJGJpltv6y4tiObSWXNVPM-ILMr6_7zV_EP6brvcOA0fURHgbByr3lQl1VnNtgV6L2fMMROUcSs8G6DV",
    "poe_ApWAnmmpE-MiuE37zAzo2gzn9g9ZMeTuFvc8XR3X_Rk5mU7RX0ZhfE1-QDPHZGyQWidDDzp96SX6lA98TdPe",
    "y6pEfm8-FCgu7ngeZUIsUW-VUA77QE3X8yVZI6B-1bcUXwZ27tyG1lCqniMjhXgLpUF3Kgg2lGo2uWnsyg5z8k9I",
    "c_Hkk02A91Tx26GrgaeLMuxDG6ka3OukHjbj4FF1LF2KDzZURCQueCZ82_uJszGEkGfwnQsJFArPgu3ZKqEKecQo",
    "67vb9sUHIRPa1OCP4DpW6NYhXL7H2k4yxKVrmgp2tmwo5MHAtO4MLCg8Sn8RvNyULCeGaS4lsMNwWaEWED2hRWcn",
    "mTlLPymGpb6KCmdb6U29kH2vn0_rZDCATJj7RfZUE1hrsgS9wpxf-NNRzEePy3nfMrt4zg8_mASxXgmWp7wZHuFD",
    "WXKNnvmYgjWNbZsy5aa8ZofiufVJ8DpH5TS9zDXCi5G4oQHNZmWUkzOvjjx9ZxQr2UPMinkeR821rN5aaWHEG-Hf",
    "VbfagthEnuXRxXGd-I42HrnAw3WNmO77IJbJiLcYXxYGFXzU2K_YJtMyE6gaSa-0MX_eR0FauO3VdBJReUn03KWO",
    "7NYzpLwJZy9kNoKmB0yAhHS5HTnvI6Y4flN_y-TtFMrlYcvzgt1SlE9SY-xNVttvnxhFiu34mrzl7CLLEC-DMkK2",
    "CwcFqHeNmaYAorU-NTrfnJUJWPfrBviMI0WW8HE3hkX-yozLunQShceORx4P5O8wQQB2RWZrHLtegSPdYMKal048",
    "-RmYObhjlZ3AOSOHattqZS69vJpw-VnrwrEz73M5MVamPZF7w344PZP19w_07OyF5DBWVhSTWiIkB-msFJ4Xup30",
    "pvVgt_y7QjpsziudUvykYw2DlxTvBZZtoM2wQuYh010_3e6gplG2jJ6u9vlDyQUiG98TsA_xTKI9IBtWio-Esxql",
    "H7eyveLz_qYwy6sdk18e-OnylD9aFcYls4Id7HfE5aw9rfo4853fEkY85evUmWI7IZGinhHBo7ojqPATeFw3bVN5",
    "OjYI5Tl-W-cGx_b2Ylb55ZaYA9HhBMDmse-Yy9z61IrLe0v7DwgJ5-AFK3VeHkaMPEIDfdgLQPnUAVhFzrLsd8Uh",
    "rvZFa9-QS3Te-GK9L3hkG89RigTwjUqSPa3vMF_GkFuTLQuz9Hyz-s5x3gRNhRvThaANy9F1vmyG3UdnaLpYKyAq",
    "BHUzb_qvgWk9TBELzgQXBWe2banAL8k9fWzDQ32rpxcla-ZfpI4PvrqrmtHUFAvEx5VdJk2QdMxVNzDTIrl-mnmy",
    "fkZ13lBa8H2C9VbPfnn9CtWjMhF8l5Ljc5lwG9uPRnU2PeoldW_QDoCQvIrgUsB_4PGEwWs",
);

#[test]
fn lock_entry_known_body_signing_inputs_signatures_and_digests() {
    let old = RecoveryKey::new([0x21; 32]);
    let key = recovery_key();
    let predecessor = LockEntry::build(ACCOUNT, &old, None, None)
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    assert_eq!(
        predecessor.link().body_sha256_hex(),
        "a50c3bbc5f52ff8551c64084562ae5bc477c92c283c7e996aa47c30e12cbd3f1"
    );
    let entry = LockEntry::build(ACCOUNT, &key, Some(&predecessor), Some(&old)).unwrap();
    let body = entry.body_bytes();
    assert_eq!(body, KNOWN_BODY.as_bytes());
    assert_eq!(
        own_signing_input(&body),
        [
            "claustrum/recovery-lock/v1\0".as_bytes(),
            KNOWN_BODY.as_bytes()
        ]
        .concat()
    );
    assert_eq!(
        previous_signing_input(&body),
        [
            "claustrum/recovery-lock-next/v1\0".as_bytes(),
            KNOWN_BODY.as_bytes()
        ]
        .concat()
    );
    let encoded = serde_json::to_value(&entry).unwrap();
    assert_eq!(
        encoded["signature_b64url"],
        "lqDq3vfnsKnBLZlNA9WNUYfwK4AV-TWFoHq7YZ5m4KJzB8cyJVf1H5lrNt_s7-Hwl9adEtXU3N4u7NWz5pLmDg"
    );
    assert_eq!(
        encoded["previous_signature_b64url"],
        "2llow-js7JJNavfUqSzBhYVmmAEbh7m29wS3n275w8rXi8VnSOKxDQIVGLpJNXWYNy859cd15-A2_2CFtLE_Bw"
    );
    let checked = entry.validate(ACCOUNT).unwrap();
    assert_eq!(
        checked.link().body_sha256_hex(),
        "9a7250416dae9736b345edaf43bf4f96b0b149436b38d8658aae4b1697548943"
    );
    assert_eq!(
        checked.halves().halves_sha256(),
        "800d4fafb21af2c0d9f277793dc44cd8705aea48b8c6e67a7975b8ea784984a7"
    );
}

#[test]
fn lock_file_opens_from_pinned_bytes() {
    let dir = TestTempDir::new("recovery-lock-vector");
    let bytes = URL_SAFE_NO_PAD.decode(KNOWN_LOCK_FILE).unwrap();
    assert_eq!(bytes.len(), 1241);
    let folder = dir.path().join("recovery");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("master-key.8ea61bc9f874a5a6.locked"), &bytes).unwrap();
    let id = KeyId::from_hex("8ea61bc9f874a5a6").unwrap();
    let key = recovery_key();
    let master = present_lock(dir.path(), id).open(&key).unwrap();
    assert!(master.as_bytes() == &[0x65; 32]);

    let other_id = KeyId::from_hex("0123456789abcdef").unwrap();
    fs::write(folder.join("master-key.0123456789abcdef.locked"), bytes).unwrap();
    assert_eq!(
        present_lock(dir.path(), other_id).open(&key).unwrap_err(),
        WrapOpenError::Stale
    );
}

#[cfg(unix)]
#[test]
fn a_lock_file_that_is_a_link_is_not_read() {
    let dir = TestTempDir::new("recovery-lock-link");
    let folder = dir.path().join("recovery");
    fs::create_dir(&folder).unwrap();
    let target = dir.path().join("elsewhere");
    fs::write(&target, URL_SAFE_NO_PAD.decode(KNOWN_LOCK_FILE).unwrap()).unwrap();
    let link = folder.join("master-key.8ea61bc9f874a5a6.locked");
    std::os::unix::fs::symlink(&target, link).unwrap();
    let id = KeyId::from_hex("8ea61bc9f874a5a6").unwrap();
    assert!(read_lock_file(dir.path(), id).is_err());
}
