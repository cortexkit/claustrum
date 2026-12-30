//! `secret.approve` with `digests`: one signature over a list that holds the envelope's digest
//! beside the digests of the grant records on the same card.

use super::*;
use crate::store::SignedDesktopApproval;
use cortexkit_fleet_records::{fingerprint, list_signing_input, signing_input, Record, Signer};
use p256::ecdsa::signature::Signer as _;

const DAY: i64 = 86_400_000;
const CARD_EXPIRY: i64 = NOW + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;

/// A device that signs: a P-256 phone or computer, or an RSA-2048 computer.
enum Device {
    P256(SigningKey),
    Rsa(Box<ring::signature::RsaKeyPair>),
}

impl Device {
    fn rsa() -> Self {
        let pkcs8 = include_bytes!(
            "../../credentials-module/tests/fixtures/app-approval-rsa/synthetic-signing-key.pkcs8"
        );
        Self::Rsa(Box::new(
            ring::signature::RsaKeyPair::from_pkcs8(pkcs8).unwrap(),
        ))
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::P256(key) => public(key),
            Self::Rsa(_) => include_bytes!(
                "../../credentials-module/tests/fixtures/app-approval-rsa/public-key.spki"
            )
            .to_vec(),
        }
    }

    fn fingerprint(&self) -> String {
        fingerprint(&self.public())
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(bytes);
                signature.to_der().as_bytes().to_vec()
            }
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public().modulus_len()];
                let random = ring::rand::SystemRandom::new();
                key.sign(
                    &ring::signature::RSA_PKCS1_SHA256,
                    &random,
                    bytes,
                    &mut signature,
                )
                .unwrap();
                signature
            }
        }
    }

    /// Sign the envelope's digest together with `others`.
    fn sign_list(&self, envelope: &[u8], others: &[String]) -> (Vec<String>, Vec<u8>) {
        let mut digests = others.to_vec();
        digests.push(sha256_hex_of_bytes(envelope));
        digests.sort();
        let signature = self.sign(&self.list_text(&digests));
        (digests, signature)
    }

    fn list_text(&self, digests: &[String]) -> Vec<u8> {
        let fingerprint = self.fingerprint();
        list_signing_input(digests, &Signer::Device { fingerprint }).unwrap()
    }

    /// Any text of kind `signature-list/v1`, also one that the library refuses to build.
    fn sign_raw_list(&self, digests: &[String]) -> Vec<u8> {
        let list = json!({"digests":digests, "kind":"signature-list/v1",
            "signer":{"fingerprint":self.fingerprint(), "key":"device"}});
        self.sign(&serde_json::to_vec(&list).unwrap())
    }
}

/// Digests of `count` grant records that could be on the same card.
fn records(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| sha256_hex_of_bytes(format!("record {n}").as_bytes()))
        .collect()
}

fn count_key(store: &EncryptedStore, device: &Device, is_local: bool) {
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state, answer_since_ms)
                 VALUES (?1,?2,100,?3,'counting', 100)",
                rusqlite::params![device.fingerprint(), device.public(), is_local],
            )
        })
        .unwrap();
}

/// Answer on a paired device's route.
fn paired(
    store: &EncryptedStore,
    envelope: &[u8],
    digests: Option<&[String]>,
    signature: &[u8],
    now: i64,
) -> Result<Value, SecretError> {
    store.secret_phone_operation(
        ROUTE_FP,
        Some("pair-A"),
        now,
        &PhoneOperation::Approve {
            envelope: envelope.to_vec(),
            signature: signature.to_vec(),
            digests: digests.map(<[String]>::to_vec),
            card_ref: Some("card-1".into()),
        },
        || true,
        || now,
    )
}

/// Answer on the trusted desktop route of this computer.
fn local(
    store: &EncryptedStore,
    envelope: &[u8],
    digests: &[String],
    signature: &[u8],
    now: i64,
) -> Result<Value, SecretError> {
    let approval = SignedDesktopApproval {
        envelope: envelope.to_vec(),
        signature: signature.to_vec(),
        digests: digests.to_vec(),
        card_ref: Some("card-1".into()),
    };
    store
        .commit_signed_desktop_approval(&approval, || now)
        .map(|reply| reply.expect("desktop approvals are on"))
}

fn once(card: &Value, device: &Device) -> Vec<u8> {
    envelope(vec![item(card)], "once", &device.fingerprint())
}

fn desktop_setup(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = fleet_setup(tag);
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    (root, store)
}

#[test]
fn a_list_that_holds_the_envelope_answers_for_p256_and_rsa_with_2_and_64_digests() {
    let (_root, store) = fleet_setup("list-accepts");
    for (device, others) in [
        (Device::P256(consent()), 1),
        (Device::P256(consent()), 63),
        (Device::rsa(), 1),
        (Device::rsa(), 63),
    ] {
        count_key(&store, &device, false);
        let before = grants(&store);
        let card = file_card(&store, MACHINE, None, &call("worker"));
        let bytes = once(&card, &device);
        let (digests, signature) = device.sign_list(&bytes, &records(others));
        assert_eq!(digests.len(), others + 1);
        assert_eq!(
            paired(&store, &bytes, Some(&digests), &signature, NOW),
            Ok(granted(&[&card]))
        );
        assert_eq!(grants(&store), before + 1);
    }
}

#[test]
fn a_list_without_the_envelope_or_of_a_wrong_shape_is_approval_invalid() {
    let (_root, store) = fleet_setup("list-refuses");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    for device in [Device::P256(consent()), Device::rsa()] {
        count_key(&store, &device, false);
        let bytes = once(&card, &device);
        let own = sha256_hex_of_bytes(&bytes);
        let refuse = |name: &str, digests: Option<&[String]>, signature: &[u8]| {
            assert_eq!(
                paired(&store, &bytes, digests, signature, NOW),
                Err(SecretError::ApprovalInvalid),
                "{name}"
            );
        };

        let strangers = {
            let mut digests = records(2);
            digests.sort();
            digests
        };
        let signature = device.sign(&device.list_text(&strangers));
        refuse("without the envelope", Some(&strangers), &signature);

        let (digests, signature) = device.sign_list(&bytes, &records(1));
        refuse("list signature without its list", None, &signature);
        refuse(
            "single signature with a list",
            Some(&digests),
            &device.sign(&bytes),
        );
        let (more, _) = device.sign_list(&bytes, &records(2));
        refuse("signature over another list", Some(&more), &signature);

        let mut reversed = digests.clone();
        reversed.reverse();
        let mut upper = digests.clone();
        upper[0] = upper[0].to_uppercase();
        let mut long = records(64);
        long.push(own.clone());
        long.sort();
        for (name, digests) in [
            ("empty", vec![]),
            ("one digest", vec![own.clone()]),
            ("65 digests", long),
            ("not ascending", reversed),
            ("a digest twice", vec![own.clone(), own.clone()]),
            ("uppercase", upper),
        ] {
            refuse(name, Some(&digests), &device.sign_raw_list(&digests));
        }
    }
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &card));
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_approval_replies"),
        0
    );
}

/// The signature of a card's other half must not pass for the envelope, and the reverse.
#[test]
fn a_signature_over_a_grant_record_is_none_over_the_envelope() {
    let (_root, store) = fleet_setup("list-record");
    let device = Device::P256(consent());
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let bytes = once(&card, &device);
    let (record, _) = crate::test_support::fleet_records::grant(
        crate::test_support::fleet_records::grant_input("01".repeat(16), MACHINE),
        &"ab".repeat(16),
        1,
        2,
    );
    let signer = Signer::Device {
        fingerprint: device.fingerprint(),
    };
    let signature = device.sign(&signing_input(&record, &signer));
    let (digests, _) = device.sign_list(&bytes, &[record.canonical_digest().unwrap()]);
    assert!(matches!(record, Record::Grant(_)));
    for digests in [None, Some(digests.as_slice())] {
        assert_eq!(
            paired(&store, &bytes, digests, &signature, NOW),
            Err(SecretError::ApprovalInvalid)
        );
    }
}

/// The other checks don't depend on the form of the signature.
#[test]
fn a_removed_or_unknown_key_gets_the_same_answers_with_a_list() {
    let (_root, store) = fleet_setup("list-keys");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let unknown = Device::P256(second_device());
    let bytes = once(&card, &unknown);
    let (digests, signature) = unknown.sign_list(&bytes, &records(1));
    assert_eq!(
        paired(&store, &bytes, Some(&digests), &signature, NOW),
        Ok(refused(&[&card], "approval_key_unknown"))
    );

    remove_consent_key(&store);
    let device = Device::P256(consent());
    let bytes = once(&card, &device);
    let (digests, signature) = device.sign_list(&bytes, &records(1));
    // A signature that doesn't verify leaves the request open; the device's own ends it.
    for (signature, open) in [(device.sign(&bytes), true), (signature, false)] {
        assert_eq!(
            paired(&store, &bytes, Some(&digests), &signature, NOW),
            Ok(refused(&[&card], "pairing_revoked"))
        );
        assert_eq!(card_active(&store, &card), open);
    }
    assert_eq!(grants(&store), 0);
}

/// Before the switch the envelope names the device by its route, so a list has no signer
/// to check against.
#[test]
fn a_list_is_approval_invalid_before_the_switch_to_fleet_permissions() {
    let (_root, store) = setup("list-before-switch");
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    register_phone(&store);
    let request = store
        .secret_use_from(&call("worker"), "", || NOW)
        .unwrap()
        .reply;
    let device = Device::P256(phone_key());
    count_key(&store, &device, true);
    for named in [ROUTE_FP.to_owned(), device.fingerprint()] {
        let bytes = envelope(vec![item(&request)], "once", &named);
        let (digests, signature) = device.sign_list(&bytes, &records(1));
        assert_eq!(
            paired(&store, &bytes, Some(&digests), &signature, NOW),
            Err(SecretError::ApprovalInvalid)
        );
        assert_eq!(
            local(&store, &bytes, &digests, &signature, NOW),
            Err(SecretError::ApprovalInvalid)
        );
    }
    // The same request still takes the signature over the envelope alone.
    let bytes = envelope(vec![item(&request)], "once", ROUTE_FP);
    assert_eq!(
        paired(&store, &bytes, None, &device.sign(&bytes), NOW),
        Ok(granted(&[&request]))
    );
}

#[test]
fn only_this_computers_own_counted_key_answers_on_the_local_desktop_route() {
    let (_root, store) = desktop_setup("list-local");
    let own = Device::rsa();
    count_key(&store, &own, true);
    let paired_device = Device::P256(consent());
    let card = file_card(&store, MACHINE, None, &call("worker"));

    // A paired device's key is right on its own route and wrong on this one.
    let bytes = once(&card, &paired_device);
    let (digests, signature) = paired_device.sign_list(&bytes, &records(1));
    assert_eq!(
        local(&store, &bytes, &digests, &signature, NOW),
        Err(SecretError::ApprovalInvalid)
    );

    let bytes = once(&card, &own);
    let (digests, signature) = own.sign_list(&bytes, &records(1));
    let mut forged = signature.clone();
    forged[17] ^= 1;
    for signature in [own.sign(&bytes), forged] {
        assert_eq!(
            local(&store, &bytes, &digests, &signature, NOW),
            Err(SecretError::ApprovalInvalid)
        );
    }
    assert_eq!((grants(&store), card_active(&store, &card)), (0, true));

    assert_eq!(
        local(&store, &bytes, &digests, &signature, NOW),
        Ok(granted(&[&card]))
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT COUNT(*) FROM audit_log WHERE op='secret_grant_create'
                   AND actor='desktop_signed:fed-computer:{MACHINE}'"
            )
        ),
        1
    );

    // Removed at the next read of Connected Devices, the key answers nothing more.
    execute(
        &store,
        &format!(
            "INSERT INTO fleet_approver_key_removals (fingerprint,public_key,fleet_since_ms,removed_at_ms)
               SELECT fingerprint,public_key,fleet_since_ms,200 FROM fleet_counted_device_keys
                WHERE fingerprint='{0}';
             UPDATE fleet_counted_device_keys SET state='not_counting' WHERE fingerprint='{0}';",
            own.fingerprint()
        ),
    );
    let next = file_card(&store, MACHINE, None, &call("worker"));
    let bytes = once(&next, &own);
    let (digests, signature) = own.sign_list(&bytes, &records(1));
    assert_eq!(
        local(&store, &bytes, &digests, &signature, NOW),
        Ok(refused(&[&next], "pairing_revoked"))
    );
    assert_eq!(grants(&store), 1);
}

#[test]
fn the_local_desktop_route_takes_no_list_while_desktop_approvals_are_off() {
    let (_root, store) = fleet_setup("list-local-off");
    let own = Device::P256(consent());
    count_key(&store, &own, true);
    store
        .set_secret_desktop_confirm_audited(
            false,
            AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
        )
        .unwrap();
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let envelope = once(&card, &own);
    let (digests, signature) = own.sign_list(&envelope, &records(1));
    let approval = SignedDesktopApproval {
        envelope,
        signature,
        digests,
        card_ref: None,
    };
    assert_eq!(
        store.commit_signed_desktop_approval(&approval, || NOW),
        Ok(None)
    );
    assert_eq!(grants(&store), 0);
}

/// The app sends the same bytes again when it got no answer. It learns the first outcome on
/// each route, without a new check of the signature, and nothing is granted twice.
#[test]
fn a_resent_list_gets_its_first_reply_on_each_route_until_a_day_after_the_request() {
    for (route, tag) in [
        ("paired", "list-resend-paired"),
        ("local", "list-resend-local"),
    ] {
        let (_root, store) = desktop_setup(tag);
        let device = Device::P256(consent());
        count_key(&store, &device, route == "local");
        let card = file_card(&store, MACHINE, None, &call("worker"));
        let bytes = once(&card, &device);
        let (digests, signature) = device.sign_list(&bytes, &records(1));
        let send = |signature: &[u8], now| {
            if route == "local" {
                local(&store, &bytes, &digests, signature, now).unwrap()
            } else {
                paired(&store, &bytes, Some(&digests), signature, now).unwrap()
            }
        };
        let first = send(&signature, NOW);
        assert_eq!(first, granted(&[&card]));
        let grant: String = store
            .store
            .with_conn(|c| c.query_row("SELECT grant_id FROM secret_grants", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(
            store
                .secret_permissions_revoke(&grant, "operator", NOW + 1)
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        for now in [NOW + 2, NOW + 121_000, CARD_EXPIRY, CARD_EXPIRY + DAY - 1] {
            assert_eq!(send(&signature, now), first, "{route} at {now}");
            assert_eq!(send(b"no signature", now), first, "{route} at {now}");
        }
        assert_eq!(
            send(&signature, CARD_EXPIRY + DAY),
            refused(&[&card], "approval_invalid")
        );
        assert_eq!(grants(&store), 0, "{route}");
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM audit_log WHERE op='secret_grant_create'"
            ),
            1
        );
    }
}
