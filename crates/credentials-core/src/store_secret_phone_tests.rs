use super::*;
use crate::{
    agent_secret::{SecretMaterial, ValidationError},
    secret::Secret,
    store::taxonomy_tests::rig,
};
use base64::Engine as _;
use std::sync::{Arc, Barrier};

#[path = "store_secret_list_vectors_tests.rs"]
mod list_vectors;

const FP: &str = "11111111111111111111111111111111";
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[test]
fn phone_shown_revoke_keeps_candidate_when_removed_from_account_but_plain_revoke_still_works() {
    use crate::{
        fleet_record_guard::record_shown,
        test_support::{fleet_records, secret_page},
    };
    const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MACHINE: &str = "22222222222222222222222222222222";
    const TARGET: &str = "33333333333333333333333333333333";
    let (_root, store, _sender) = setup("phone-revoke-removed");
    secret_page::switched(&store, FLEET, true);
    let input =
        |id| secret_page::agent_grant_input(id, TARGET, "sample", &scope(), "agent_a", true, None);
    let checked =
        secret_page::keep_inert_copy(&store, FLEET, input("00000000000000000000000000000001"), 10);
    let (key, bytes) = fleet_records::device_grant(
        input("00000000000000000000000000000002"),
        FLEET,
        10,
        11,
        &approval_signer(),
    );
    record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();
    let request = ShownRevokeRequest {
        grant_id: key.id,
        computer: format!("fed-computer:{TARGET}"),
        record_digest: key.digest,
    };
    let old = store
        .shown_revoke_group(&request, Some(MACHINE), 1000)
        .unwrap()
        .unwrap();
    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)", [],
    )).unwrap();
    assert!(store
        .shown_revoke_group(&request, Some(MACHINE), 1000)
        .unwrap()
        .is_none());
    let pairing = ApproverPairing {
        id: "pair-A".into(),
        approval_key_fingerprint: None,
        phone_proof: PhoneProof::Unreported,
    };
    assert_eq!(
        store.secret_approver_operation_with_shown_revoke(
            ApproverDevice {
                class: ApproverClass::Phone,
                fingerprint: FP
            },
            Some(&pairing),
            1000,
            &PhoneOperation::ShownRevoke(request.clone()),
            Some(MACHINE),
            &ShownRevokeEvidence::NotFound,
            || true,
            || 1000,
        ),
        Ok(json!({"outcome":"not_found"}))
    );
    assert_eq!(
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Revoke {
                grant_id: checked.id
            }
        ),
        Ok(json!({"outcome":"revoked"}))
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "DELETE FROM settings WHERE name='fleet.computer_removed_from_account'",
                [],
            )
        })
        .unwrap();
    let after = store
        .shown_revoke_group(&request, Some(MACHINE), 1000)
        .unwrap()
        .unwrap();
    assert!(after.same_candidates(&old));
}

fn approval_signer() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}
fn approval_public() -> Vec<u8> {
    approval_signer()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}
fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    }
}
fn run(
    store: &EncryptedStore,
    pairing: Option<&str>,
    op: &PhoneOperation,
) -> Result<Value, SecretError> {
    store.secret_phone_operation(FP, pairing, 1000, op, || true, || 1000)
}
fn setup(
    tag: &str,
) -> (
    crate::test_support::TestTempDir,
    Arc<EncryptedStore>,
    String,
) {
    let (root, store) = rig(tag, 57);
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let sender = crate::kem::generate_key().unwrap();
    let (public, _) = crate::kem::public_half(&sender).unwrap();
    run(
        &store,
        Some("pair-A"),
        &PhoneOperation::Register {
            deposit_pub: public,
            approval_pub: approval_public(),
        },
    )
    .unwrap();
    (root, Arc::new(store), sender)
}
fn deposit(
    store: &EncryptedStore,
    sender: &str,
    name: &str,
    id: &str,
    scope: SecretScope,
    material: SecretMaterial,
) -> PhoneDeposit {
    let aad = agent_secret::deposit_aad(id, MEMBER, name, &scope).unwrap();
    let body = agent_secret::deposit_plaintext(&material);
    let public = store.secret_deposit_public_key().unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        sender,
        &public.public_key,
        body.expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    PhoneDeposit {
        deposit_id: id.into(),
        member_id: MEMBER.into(),
        name: name.into(),
        scope,
        enc,
        ciphertext,
    }
}
fn key() -> SecretMaterial {
    SecretMaterial::ApiKey(Secret::new(b"secret-canary-fixture".to_vec()))
}
fn snapshot(store: &EncryptedStore) -> (Vec<i64>, String) {
    store
        .store
        .with_conn(|conn| {
            let mut counts = Vec::new();
            for table in [
                "agent_secrets",
                "secret_phone_keys",
                "secret_phone_observations",
                "secret_pending_requests",
                "secret_grants",
                "secret_deposit_tombstones",
                "audit_log",
                "auth_events",
            ] {
                counts.push(
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?,
                );
            }
            Ok((
                counts,
                conn.query_row(
                    "SELECT entry_mac FROM audit_log ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap()
}

#[test]
fn phone_registration_is_create_only_per_pairing_and_conflict_is_phone_diagnostic() {
    let (_root, store, sender) = setup("phone-register");
    let (public, _) = crate::kem::public_half(&sender).unwrap();
    let op = PhoneOperation::Register {
        deposit_pub: public.clone(),
        approval_pub: approval_public(),
    };
    let before = snapshot(&store);
    assert_eq!(
        run(&store, Some("pair-A"), &op).unwrap(),
        json!({"status":"already_stored"})
    );
    assert_eq!(snapshot(&store), before);
    assert_eq!(
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Register {
                deposit_pub: public,
                approval_pub: vec![5; 65]
            }
        ),
        Err(SecretError::PhoneKeyConflict)
    );
    let after = snapshot(&store);
    assert_eq!(before.1, after.1);
    assert_eq!(after.0[7], before.0[7] + 1);
    store.store.with_conn(|conn| {
        let row:(String,String,String,String,String)=conn.query_row("SELECT credential_id,kind,detail,principal_kind,principal_id FROM auth_events ORDER BY seq DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        assert_eq!(row,(format!("secret-phone|{FP}"),"secret_use_refusal".into(),"phone_key_conflict".into(),"phone".into(),format!("fed-phone:{FP}")));
        Ok(())
    }).unwrap();
    for op in [
        PhoneOperation::List,
        PhoneOperation::Approve {
            envelope: vec![],
            signature: vec![],
            digests: None,
            card_ref: None,
        },
        PhoneOperation::Deposit(deposit(&store, &sender, "a", ID, scope(), key())),
    ] {
        assert_eq!(
            run(&store, Some("pair-B"), &op),
            Err(SecretError::PhoneNotRegistered)
        );
    }
    assert_eq!(
        run(&store, Some("pair-B"), &op).unwrap()["status"],
        "stored"
    );
    assert_eq!(
        run(
            &store,
            Some("pair-B"),
            &PhoneOperation::Deposit(deposit(&store, &sender, "a", ID, scope(), key()))
        )
        .unwrap()["status"],
        "stored"
    );
}

#[test]
fn phone_program_only_deposit_stores_the_explicit_empty_scope_and_lists_local_marks() {
    let (_root, store, sender) = setup("phone-program-only");
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let send = |material| {
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Deposit(deposit(
                &store,
                &sender,
                "program-deposit",
                ID,
                SecretScope::ProgramsOnly,
                material,
            )),
        )
    };
    let material = |bytes: &[u8]| SecretMaterial::ApiKey(Secret::new(bytes.to_vec()));
    assert_eq!(send(material(b"x\ny")), Err(SecretError::InvalidParams));
    let stored = send(material(b"x")).unwrap();
    assert_eq!(stored["status"], "stored");
    let canonical = r#"{"rules":[]}"#;
    store.store.with_conn(|conn| {
        let (incarnation, stored_scope, envelope): (String, String, Vec<u8>) = conn.query_row(
            "SELECT incarnation, scope_json, envelope FROM agent_secrets WHERE name='program-deposit'
             AND kind='agent_api_key' AND host IS NULL AND path_prefix IS NULL AND location IS NULL AND origin IS NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(stored_scope, canonical);
        let opened = agent_secret::open(&store.key, &incarnation, "program-deposit", &SecretScope::ProgramsOnly, &envelope).unwrap();
        assert!(matches!(opened, SecretMaterial::ApiKey(bytes) if bytes.expose() == b"x"));
        Ok(())
    }).unwrap();

    let local = store
        .fenced_write(|tx| {
            store.insert_prepared_secret_tx(
                tx,
                "program-local",
                &SecretScope::ProgramsOnly,
                &material(b"y"),
                true,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap();
    crate::test_support::secret_page::agent_secret(
        &store,
        "website",
        "55555555555555555555555555555555",
        &scope(),
    );
    let reply = run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert_eq!(reply["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(reply["secrets"][0]["name"], "website");
    assert_eq!(reply["secrets"][0]["grants"], json!([]));
    assert_eq!(reply["secrets"][0]["flow_grants"], json!([]));
    assert_eq!(
        reply["program_secrets"],
        json!([
            {"name":"program-deposit", "kind":"agent_api_key", "incarnation":stored["incarnation"], "state":"active", "revision":1, "programs":[]},
            {"name":"program-local", "kind":"agent_api_key", "incarnation":local, "state":"active", "revision":1, "programs":[], "this_computer_only":true},
        ])
    );
}

#[test]
fn a_desktop_cannot_get_a_saved_key_replacement_review_even_with_registered_phone_keys() {
    use crate::store::{
        DepositReplaces, PhoneDepositReplacement, SecretEditError, SecretEditOutcome,
    };

    let (_root, store, sender) = setup("phone-replace-not-desktop");
    let existing = deposit(&store, &sender, "service-key", ID, scope(), key());
    let stored = run(&store, Some("pair-A"), &PhoneOperation::Deposit(existing)).unwrap();
    let incarnation = stored["incarnation"].as_str().unwrap();
    let mut replacement = PhoneDeposit {
        deposit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
        member_id: MEMBER.into(),
        name: "service-key".into(),
        scope: scope(),
        enc: vec![],
        ciphertext: vec![],
    };
    let aad = agent_secret::deposit_replace_aad(
        &replacement.deposit_id,
        MEMBER,
        &replacement.name,
        &replacement.scope,
        incarnation,
        1,
        std::iter::empty(),
    )
    .unwrap();
    let new_key = SecretMaterial::ApiKey(Secret::new(b"replacement-fixture".to_vec()));
    (replacement.enc, replacement.ciphertext) = crate::kem::seal_auth(
        &sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&new_key).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    let request = PhoneDepositReplacement::prepare(
        replacement,
        DepositReplaces {
            incarnation: incarnation.into(),
            revision: 1,
            items: None,
        },
    )
    .unwrap();
    let pairing = ApproverPairing {
        id: "pair-A".into(),
        approval_key_fingerprint: None,
        phone_proof: PhoneProof::Unreported,
    };
    let review = |class| {
        store.review_phone_deposit_replacement(
            &request,
            ApproverDevice {
                class,
                fingerprint: FP,
            },
            &pairing,
            || Ok(()),
        )
    };
    assert!(matches!(
        review(ApproverClass::Phone),
        Ok(SecretEditOutcome::Confirm(_))
    ));
    assert!(
        matches!(
            review(ApproverClass::App),
            Err(SecretEditError::Deposit(SecretError::NotFound))
        ),
        "a desktop must not learn about a phone-only replacement, even with the same fingerprint and pairing"
    );
}

#[test]
fn phone_deposit_checks_home_switch_member_and_proof_before_unusable_material() {
    use crate::agent_secret::{SecretRule, UnusableKeyReason};
    let (_root, store, sender) = setup("phone-unusable-order");
    let home = "fed-computer:33333333333333333333333333333333";
    let scope = SecretScope::ApiKeyRules {
        rules: vec![SecretRule {
            port: None,
            host: "x.test".into(),
            path_prefix: None,
        }],
        location: "authorization_bearer".into(),
    };
    let short = SecretMaterial::ApiKey(b"abcdefghijklmno".to_vec().into());
    let new = deposit(&store, &sender, "service-key", ID, scope, short);
    store
        .set_secret_multi_host_audited(false, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    store
        .set_secret_home_audited(Some(home), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    let send = |d| run(&store, Some("pair-A"), &PhoneOperation::Deposit(d));
    assert_eq!(
        send(new.clone()).unwrap()["error"]["code"],
        "secret_home_elsewhere"
    );
    store
        .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_eq!(send(new.clone()), Err(SecretError::SecretMultiHostDisabled));
    store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    let mut wrong_member = new.clone();
    wrong_member.member_id = home.into();
    assert_eq!(send(wrong_member), Err(SecretError::NotFound));
    let mut invalid_proof = new.clone();
    invalid_proof.ciphertext[0] ^= 1;
    assert_eq!(send(invalid_proof), Err(SecretError::NotFound));
    let before = snapshot(&store);
    let refusal = store
        .secret_phone_operation(
            FP,
            Some("pair-A"),
            1001,
            &PhoneOperation::Deposit(new),
            || true,
            || 1001,
        )
        .unwrap_err();
    assert_eq!(
        refusal,
        SecretError::UnusableKey(UnusableKeyReason::TooShort)
    );
    assert_eq!(format!("{refusal:?}"), "UnusableKey(TooShort)");
    assert_eq!(snapshot(&store), before);
    let seen: i64 = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT observed_at_ms FROM secret_phone_observations",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(seen, 1000);
}

#[test]
fn phone_deposit_rebuilds_aad_and_checks_current_member_before_replay() {
    let (_root, store, sender) = setup("phone-aad");
    let d = deposit(&store, &sender, "token", ID, scope(), key());
    let mut tampered = d.clone();
    tampered.scope = SecretScope::ApiKey {
        host: "another.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(tampered)),
        Err(SecretError::NotFound)
    );
    let mut wrong = d.clone();
    wrong.member_id = "fed-computer:33333333333333333333333333333333".into();
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(wrong)),
        Err(SecretError::NotFound)
    );
    let mut wrong_sender = d.clone();
    let other = crate::kem::generate_key().unwrap();
    let aad = agent_secret::deposit_aad(ID, MEMBER, "token", &scope()).unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        &other,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&key()).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    wrong_sender.enc = enc;
    wrong_sender.ciphertext = ciphertext;
    assert_eq!(
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Deposit(wrong_sender)
        ),
        Err(SecretError::NotFound)
    );
    let mut other_member = d.clone();
    other_member.member_id = "fed-computer:33333333333333333333333333333333".into();
    let aad = agent_secret::deposit_aad(ID, &other_member.member_id, "token", &scope()).unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        &sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&key()).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    other_member.enc = enc;
    other_member.ciphertext = ciphertext;
    assert_eq!(
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Deposit(other_member)
        ),
        Err(SecretError::NotFound)
    );
    let result = run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap();
    assert_eq!(result["status"], "stored");
    let lineage = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT lineage FROM agent_secrets WHERE incarnation=?1",
                [result["incarnation"].as_str().unwrap()],
                |row| row.get::<_, Option<String>>(0),
            )
        })
        .unwrap();
    assert!(
        lineage
            .as_deref()
            .is_some_and(crate::federation::is_lower_hex_16_bytes),
        "a website deposit needs a lineage even without sync"
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap(),
        json!({"status":"already_stored"})
    );
    let fresh = deposit(&store, &sender, "token", ID, scope(), key());
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(fresh)),
        Err(SecretError::DepositConflict)
    );
    let another = deposit(
        &store,
        &sender,
        "token",
        "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        scope(),
        key(),
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(another)),
        Err(SecretError::NameExists)
    );
    let bytes = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT envelope FROM agent_secrets WHERE name='token'",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
        })
        .unwrap();
    assert!(!bytes.windows(21).any(|w| w == b"secret-canary-fixture"));
    assert_eq!(
        agent_secret::open(
            &store.key,
            result["incarnation"].as_str().unwrap(),
            "token",
            &scope(),
            &bytes
        )
        .unwrap(),
        key()
    );
    store
        .set_federation_self_member_audited(
            "fed-computer:33333333333333333333333333333333",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)),
        Err(SecretError::DepositConflict)
    );
}

#[test]
fn phone_deposit_concurrency_serializes_all_three_collisions() {
    for case in 0..3 {
        let (_root, store, sender) = setup(&format!("phone-race-{case}"));
        let a = deposit(&store, &sender, "token", ID, scope(), key());
        let b = if case == 0 {
            a.clone()
        } else {
            deposit(
                &store,
                &sender,
                "token",
                if case == 1 {
                    ID
                } else {
                    "01ARZ3NDEKTSV4RRFFQ69G5FAW"
                },
                scope(),
                key(),
            )
        };
        let barrier = Arc::new(Barrier::new(3));
        let joins: Vec<_> = [a, b]
            .into_iter()
            .map(|d| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    run(&store, Some("pair-A"), &PhoneOperation::Deposit(d))
                })
            })
            .collect();
        barrier.wait();
        let mut outcomes: Vec<_> = joins
            .into_iter()
            .map(|j| match j.join().unwrap() {
                Ok(v) => v["status"].as_str().unwrap().to_owned(),
                Err(e) => e.code().to_owned(),
            })
            .collect();
        outcomes.sort();
        let mut expected = vec![
            "stored".to_owned(),
            ["already_stored", "deposit_conflict", "name_exists"][case].to_owned(),
        ];
        expected.sort();
        assert_eq!(outcomes, expected);
    }
}

#[test]
fn phone_deposit_keeps_corrupt_names_and_tombstones_after_removal_and_rolls_back_failed_audit() {
    let (_root, store, sender) = setup("phone-tombstone");
    let d = deposit(&store, &sender, "token", ID, scope(), key());
    store.store.with_conn(|conn|conn.execute_batch("CREATE TRIGGER fail_secret_store BEFORE INSERT ON audit_log WHEN NEW.op='secret_store' BEGIN SELECT RAISE(ABORT,'injected'); END")).unwrap();
    let before = snapshot(&store);
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())),
        Err(SecretError::StoreError)
    );
    assert_eq!(snapshot(&store), before);
    store
        .store
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_secret_store"))
        .unwrap();
    run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap();
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE agent_secrets SET state='corrupt' WHERE name='token'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let new = deposit(
        &store,
        &sender,
        "token",
        "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        scope(),
        key(),
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(new)),
        Err(SecretError::NameExists)
    );
    store
        .fenced_write(|tx| {
            tx.execute("DELETE FROM agent_secrets WHERE name='token'", [])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)),
        Err(SecretError::DepositConflict)
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::List).unwrap(),
        json!({"secrets":[]})
    );
}

#[test]
fn phone_plaintext_failures_leave_deposit_id_reusable() {
    let (_root, store, sender) = setup("phone-plaintext");
    let login_scope = SecretScope::SiteLogin {
        origin: "https://x.test".into(),
    };
    let login = |password: String, uri: Option<String>| SecretMaterial::SiteLogin {
        username: Secret::new("u".into()),
        password: Secret::new(password),
        otpauth: uri.map(Secret::new),
    };
    let bad = [
        (login("p".repeat(1025), None), SecretError::LimitExceeded),
        (
            login(
                "p".into(),
                Some("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=7".into()),
            ),
            SecretError::InvalidParams,
        ),
        (
            login(
                "p".into(),
                Some("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=14".into()),
            ),
            SecretError::InvalidParams,
        ),
        (
            login(
                "p".into(),
                Some("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=121".into()),
            ),
            SecretError::InvalidParams,
        ),
        (
            login(
                "p".into(),
                Some("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1".into()),
            ),
            SecretError::InvalidParams,
        ),
    ];
    for (material, error) in bad {
        let before = snapshot(&store);
        let d = deposit(&store, &sender, "login", ID, login_scope.clone(), material);
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)),
            Err(error)
        );
        assert_eq!(snapshot(&store), before);
    }
    let mut d = deposit(
        &store,
        &sender,
        "login",
        ID,
        login_scope.clone(),
        login("p".into(), None),
    );
    let aad = agent_secret::deposit_aad(ID, MEMBER, "login", &login_scope).unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        &sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        b"truncated",
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    d.enc = enc;
    d.ciphertext = ciphertext;
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)),
        Err(SecretError::InvalidParams)
    );
    let d = deposit(
        &store,
        &sender,
        "login",
        ID,
        login_scope,
        login("p".into(), None),
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)).unwrap()["status"],
        "stored"
    );
}

#[test]
fn phone_deadline_keeps_observation_but_not_mutation_and_admitted_commit_finishes() {
    let (_root, store, sender) = setup("phone-deadline");
    let d = PhoneOperation::Deposit(deposit(&store, &sender, "token", ID, scope(), key()));
    let before = snapshot(&store);
    assert_eq!(
        store.secret_phone_operation(FP, Some("pair-B"), 2000, &d, || false, || 2000),
        Err(SecretError::PairingUnavailable)
    );
    assert_eq!(snapshot(&store), before);
    store.store.with_conn(|conn| {
        let row:(String,i64)=conn.query_row("SELECT pairing_id,observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",[FP],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!(row,("pair-B".into(),2000)); Ok(())
    }).unwrap();
    let admitted = std::sync::atomic::AtomicBool::new(false);
    let result = store
        .secret_phone_operation(
            FP,
            Some("pair-A"),
            3000,
            &d,
            || {
                assert!(!admitted.swap(true, std::sync::atomic::Ordering::SeqCst));
                true
            },
            || 3000,
        )
        .unwrap();
    assert_eq!(result["status"], "stored");
    assert_eq!(
        run(&store, Some("pair-A"), &d).unwrap()["status"],
        "already_stored"
    );
}

/// Everything that a refused take-back has touched goes back, the observation included.
#[test]
fn a_refused_take_back_of_a_bot_key_writes_nothing() {
    let (_root, store, _) = setup("phone-take-back-refused");
    run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    let before = snapshot(&store);
    let observed = || {
        store
            .store
            .with_conn(|conn| {
                let query = "SELECT observed_at_ms FROM secret_phone_observations";
                conn.query_row(query, [], |r| r.get::<_, i64>(0))
            })
            .unwrap()
    };
    let first = observed();
    let take_back = PhoneOperation::KeyTakeBack {
        id: "apikey:telegram-bot".into(),
        incarnation: "0".repeat(32),
        eligible: Box::new(|_| true),
    };
    assert_eq!(
        store.secret_phone_operation(FP, Some("pair-A"), 9999, &take_back, || true, || 9999),
        Err(SecretError::NotFound)
    );
    assert_eq!(snapshot(&store), before);
    assert_eq!(observed(), first);
}

#[test]
fn an_older_phone_pairing_lookup_cannot_replace_a_newer_observation() {
    let (_root, store, _) = setup("phone-observation-order");
    for (pairing, observed_at) in [(None, 3000), (Some("pair-A"), 2000)] {
        let _ = store.secret_phone_operation(
            FP,
            pairing,
            observed_at,
            &PhoneOperation::List,
            || false,
            || 3000,
        );
    }
    let row = store
        .store
        .with_conn(|conn| {
            conn.query_row(
            "SELECT pairing_id,observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",
            [FP],
            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)),
        )
        })
        .unwrap();
    assert_eq!(row, (None, 3000));
}

#[test]
fn phone_list_prepares_grant_statements_once_per_call() {
    // A Windows checkout can have CRLF even though the source is the same.
    let source = include_str!("store_secret_phone.rs").replace("\r\n", "\n");
    let list = source.split("\nfn list(\n").nth(1).unwrap();
    let loop_start = list.find("for secret in &mut secrets").unwrap();
    for statement in ["let mut grants = tx.prepare", "let mut flows = tx.prepare"] {
        let prepare = list.find(statement).unwrap();
        assert!(
            prepare < loop_start,
            "{statement} must precede the secret loop"
        );
        assert_eq!(list.matches(statement).count(), 1);
    }
}

#[test]
fn phone_list_sweeps_only_after_current_registration() {
    let (_root, store, sender) = setup("phone-list-sweep");
    let result = run(
        &store,
        Some("pair-A"),
        &PhoneOperation::Deposit(deposit(&store, &sender, "token", ID, scope(), key())),
    )
    .unwrap();
    let incarnation = result["incarnation"].as_str().unwrap();
    store.fenced_write(|tx| {
        for (id,duration,expiry) in [("expired","hour",1000),("live","hour",1001),("permanent","permanent",0)] {
            tx.execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,
                 scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,covered)
                 VALUES (?1,'token',?2,'prefrontal-core','head','h','scope',?3,?4,0,'hash',
                 (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=?2))",
                rusqlite::params![id, incarnation, duration, expiry],
            )?;
        }
        Ok(())
    }).unwrap();
    let before = snapshot(&store);
    // At the projection's wall clock, both timed permissions have expired. A refused
    // edit leaves those rows in the store but doesn't count them as permissions kept.
    let projected = store
        .secret_edit_listed_row("token", None)
        .unwrap()
        .unwrap();
    assert_eq!(projected["grants"].as_array().unwrap().len(), 3);
    assert_eq!(projected["edit_keeps"]["permissions"], 1);
    let desktop = store
        .secret_desktop_list_snapshot(Default::default(), 1000)
        .unwrap();
    assert_eq!(desktop["secrets"][0]["grants"].as_array().unwrap().len(), 2);
    assert_eq!(desktop["secrets"][0]["edit_keeps"]["permissions"], 2);
    assert_eq!(snapshot(&store), before);
    assert_eq!(
        run(&store, None, &PhoneOperation::List),
        Err(SecretError::PhoneNotRegistered)
    );
    assert_eq!(
        run(&store, Some("pair-B"), &PhoneOperation::List),
        Err(SecretError::PhoneNotRegistered)
    );
    assert_eq!(snapshot(&store), before);
    let listed = store
        .secret_phone_operation(
            FP,
            Some("pair-A"),
            999,
            &PhoneOperation::List,
            || true,
            || 1000,
        )
        .unwrap();
    assert_eq!(listed["secrets"][0]["grants"].as_array().unwrap().len(), 2);
    assert_eq!(listed["secrets"][0]["grants"][0]["grant_id"], "live");
    assert!(listed["secrets"][0]["grants"][1]
        .get("expires_at_ms")
        .is_none());
    assert_eq!(snapshot(&store).0[6], before.0[6] + 1);
    run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert_eq!(snapshot(&store).0[6], before.0[6] + 1);
}

#[test]
fn multi_host_setting_changes_are_persisted_and_audited_once() {
    let (root, store) = rig("multi-host-setting", 59);
    let path = root.join("store.db");
    assert_eq!(secret_multi_host_status_read_only(&path).unwrap(), "off");
    let mut expected_audits = Vec::new();
    for (enabled, changed) in [
        (false, true),
        (false, false),
        (true, true),
        (true, false),
        (false, true),
    ] {
        let op = crate::AdminOpBody::SecretMultiHostSet {
            v: crate::ADMIN_OP_SCHEMA_V2,
            enabled,
        };
        let before = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT value,updated_at_ms FROM settings WHERE name='secret.multi_host'",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()
            })
            .unwrap();
        assert_eq!(
            crate::admin_ops::apply(
                &store,
                op,
                "offline-cli",
                crate::admin_approval::ApprovalContext::Offline
            )
            .unwrap(),
            json!({"multi_host": enabled, "changed": changed}),
        );
        assert_eq!(
            secret_multi_host_status_read_only(&path).unwrap(),
            if enabled { "on" } else { "off" },
        );
        if changed {
            expected_audits.push((
                "offline-cli".to_owned(),
                if enabled {
                    "46d058fc4ef77f3fd874fde10d5335b24dbbb60eb4f66d45d732ab1c5b0d7250"
                } else {
                    "69a57fcf27b39980093d7313846dd4879f4f80d83d4453fa43addc073712c57e"
                }
                .to_owned(),
            ));
        }
        store.store.with_conn(|conn| {
            let after: (String, i64) = conn.query_row(
                "SELECT value,updated_at_ms FROM settings WHERE name='secret.multi_host'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(after.0, if enabled { "true" } else { "false" });
            if !changed {
                assert_eq!(Some(after), before);
            }
            let mut stmt = conn.prepare(
                "SELECT actor,payload_hash FROM audit_log WHERE op='secret_multi_host_set' ORDER BY seq",
            )?;
            let audits = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(audits, expected_audits);
            Ok(())
        }).unwrap();
    }
    drop(store);
    assert_eq!(secret_multi_host_status_read_only(&path).unwrap(), "off");
}

#[test]
fn multi_host_setting_read_only_handles_absence_and_unreadable_values() {
    let (root, store) = rig("multi-host-read-only", 60);
    let missing = root.join("absent.db");
    assert_eq!(secret_multi_host_status_read_only(&missing).unwrap(), "off");
    assert!(!missing.exists());
    let empty = root.join("empty.db");
    let conn = rusqlite::Connection::open(&empty).unwrap();
    assert_eq!(secret_multi_host_status_read_only(&empty).unwrap(), "off");
    conn.execute_batch("CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT)")
        .unwrap();
    assert_eq!(secret_multi_host_status_read_only(&empty).unwrap(), "off");
    for (value, expected) in [
        ("true", "on"),
        ("false", "off"),
        ("TRUE", "unreadable"),
        (" true", "unreadable"),
        ("1", "unreadable"),
        ("", "unreadable"),
    ] {
        conn.execute(
            "INSERT OR REPLACE INTO settings VALUES ('secret.multi_host', ?1)",
            [value],
        )
        .unwrap();
        assert_eq!(
            secret_multi_host_status_read_only(&empty).unwrap(),
            expected
        );
    }
    conn.execute_batch("UPDATE settings SET value=NULL")
        .unwrap();
    assert_eq!(
        secret_multi_host_status_read_only(&empty).unwrap(),
        "unreadable"
    );
    conn.execute_batch("UPDATE settings SET value=x'74727565'")
        .unwrap();
    assert_eq!(
        secret_multi_host_status_read_only(&empty).unwrap(),
        "unreadable"
    );
    assert_eq!(
        secret_multi_host_status_read_only(&root.join("store.db")).unwrap(),
        "off"
    );
    drop(store);
}

#[test]
fn multi_host_setting_unreadable_values_can_be_repaired() {
    let (root, store) = rig("multi-host-repair", 61);
    for value in [
        rusqlite::types::Value::Text("damaged".into()),
        rusqlite::types::Value::Blob(b"true".to_vec()),
    ] {
        store.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO settings(name,value,updated_at_ms) VALUES ('secret.multi_host',?1,0)",
                [value],
            )?;
            Ok(())
        }).unwrap();
        let path = root.join("store.db");
        assert_eq!(
            secret_multi_host_status_read_only(&path).unwrap(),
            "unreadable"
        );
        assert!(store
            .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
            .unwrap());
        assert_eq!(secret_multi_host_status_read_only(&path).unwrap(), "on");
    }
}

#[test]
fn multi_host_admin_schema_and_disabled_errors_are_pinned() {
    let value = json!({"op":"admin.secret_multi_host_set","v":2,"enabled":true});
    let op: crate::AdminOpBody = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&op).unwrap(), value);
    assert_eq!(
        format!("{op:?}"),
        "SecretMultiHostSet { v: 2, enabled: true }"
    );
    assert_eq!(op.op_name(), "admin.secret_multi_host_set");
    assert_eq!(op.lock_id(), None);
    assert!(!op.requires_daemon());
    assert!(op.has_valid_schema_version());
    assert_eq!(
        op.required_schema_version(),
        crate::AdminOpBody::SecretPhoneGateSet {
            v: crate::ADMIN_OP_SCHEMA_V2,
            enabled: true,
        }
        .required_schema_version()
    );
    assert!(!crate::AdminOpBody::SecretMultiHostSet {
        v: crate::ADMIN_OP_SCHEMA_V1,
        enabled: true,
    }
    .has_valid_schema_version());
    assert_eq!(
        SecretError::SecretMultiHostDisabled.body(),
        json!({
            "error":{"code":"secret_multi_host_disabled","class":"permanent"}
        })
    );
    let error = StoreOpError::SecretMultiHostDisabled;
    assert_eq!(error.wire_code(), Some("secret_multi_host_disabled"));
    assert_eq!(error.wire_class(), Some("permanent"));
    assert!(error.to_string().contains("secret.multi_host"));
    assert!(error.to_string().contains("ck auth secret multi-host on"));
}

#[test]
fn phone_gate_persists_and_defaults_off_and_audits_once() {
    let (root, store) = rig("phone-gate", 58);
    assert!(!store.secret_phone_mapping().unwrap());
    assert_eq!(
        store.secret_phone_mapping_gates().unwrap(),
        (false, Some(false))
    );
    let op = crate::AdminOpBody::SecretPhoneGateSet {
        v: crate::ADMIN_OP_SCHEMA_V2,
        enabled: true,
    };
    assert_eq!(
        crate::admin_ops::apply(
            &store,
            op.clone(),
            "offline-cli",
            crate::admin_approval::ApprovalContext::Offline
        )
        .unwrap()["changed"],
        true
    );
    assert_eq!(
        crate::admin_ops::apply(
            &store,
            op,
            "offline-cli",
            crate::admin_approval::ApprovalContext::Offline
        )
        .unwrap()["changed"],
        false
    );
    assert!(store.secret_phone_mapping().unwrap());
    store
        .store
        .with_conn(|conn| {
            let (op, actor, hash): (String, String, String) = conn.query_row(
                "SELECT op,actor,payload_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            assert_eq!(
                (op.as_str(), actor.as_str()),
                ("secret_phone_gate_set", "offline-cli")
            );
            assert_eq!(
                hash,
                "46d058fc4ef77f3fd874fde10d5335b24dbbb60eb4f66d45d732ab1c5b0d7250"
            );
            Ok(())
        })
        .unwrap();
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let reopened = EncryptedStore::open(
        cortexkit_store::open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([58; 32]),
    )
    .unwrap();
    assert!(reopened.secret_phone_mapping().unwrap());
    assert_eq!(
        reopened.secret_phone_mapping_gates().unwrap(),
        (false, Some(true))
    );
    reopened
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    assert_eq!(
        reopened.secret_phone_mapping_gates().unwrap(),
        (true, Some(true))
    );
    reopened
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "UPDATE settings SET value='damaged' WHERE name='secret.phone_mapping'",
            )
        })
        .unwrap();
    assert_eq!(reopened.secret_phone_mapping_gates().unwrap(), (true, None));
}

#[test]
fn phone_gate_cache_loads_unreadable_closed_and_only_publishes_commits() {
    let (root, store) = rig("phone-gate-cache", 60);
    let ctx = AuditCtx::admin(AuditOp::SecretPhoneGateSet);
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store.set_secret_phone_mapping_audited(true, ctx).unwrap();
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(true))));

    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER reject_phone_gate BEFORE INSERT ON main.audit_log
         BEGIN SELECT RAISE(ABORT, 'blocked audit'); END;",
            )
        })
        .unwrap();
    assert!(store.set_secret_phone_mapping_audited(false, ctx).is_err());
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(true))));
    assert!(store.secret_phone_mapping().unwrap());
    store
        .store
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER reject_phone_gate;"))
        .unwrap();

    store.set_secret_phone_mapping_audited(false, ctx).unwrap();
    assert_eq!(store.cached_mapping_gates(), Some((true, Some(false))));

    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "UPDATE settings SET value=X'00' WHERE name='secret.phone_mapping'",
            )?;
            Ok(())
        })
        .unwrap();
    MAPPING_GATE_READS.with(|count| count.set(0));
    for _ in 0..3 {
        assert_eq!(store.cached_mapping_gates(), Some((true, Some(false))));
    }
    MAPPING_GATE_READS.with(|count| assert_eq!(count.get(), 0));

    // Damage to the persisted setting is observed on reopen.
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let reopened = EncryptedStore::open(
        cortexkit_store::open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([60; 32]),
    )
    .unwrap();
    assert_eq!(reopened.cached_mapping_gates(), None);
    MAPPING_GATE_READS.with(|count| assert_eq!(count.get(), 1));
}

#[test]
fn secret_shared_validators_pin_material_and_header_boundaries() {
    for (limit, location) in [(64, "query:"), (256, "json_pointer:/")] {
        for len in [limit, limit + 1] {
            let value = if location == "query:" {
                "x".repeat(len)
            } else {
                format!("/{}", "x".repeat(len - 1))
            };
            let location = if location == "query:" {
                format!("query:{value}")
            } else {
                format!("json_pointer:{value}")
            };
            let scope = SecretScope::ApiKey {
                host: "x.test".into(),
                path_prefix: None,
                location,
            };
            assert_eq!(
                agent_secret::validate_scope(&scope),
                if len == limit {
                    Ok(())
                } else {
                    Err(ValidationError::LimitExceeded)
                }
            );
        }
    }
    for len in [253, 254] {
        let scope = SecretScope::ApiKey {
            host: "x".repeat(len),
            path_prefix: None,
            location: "authorization_bearer".into(),
        };
        assert_eq!(
            agent_secret::validate_scope(&scope),
            if len == 253 {
                Ok(())
            } else {
                Err(ValidationError::LimitExceeded)
            }
        );
    }
    for len in [1024, 1025] {
        let scope = SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some(format!("/{}", "x".repeat(len - 1))),
            location: "authorization_bearer".into(),
        };
        assert_eq!(
            agent_secret::validate_scope(&scope),
            if len == 1024 {
                Ok(())
            } else {
                Err(ValidationError::LimitExceeded)
            }
        );
    }
    for (username, password, expected) in [
        (256, 1024, Ok(())),
        (257, 1024, Err(ValidationError::LimitExceeded)),
        (256, 1025, Err(ValidationError::LimitExceeded)),
    ] {
        let material = SecretMaterial::SiteLogin {
            username: Secret::new("u".repeat(username)),
            password: Secret::new("p".repeat(password)),
            otpauth: None,
        };
        assert_eq!(agent_secret::validate_material(&material), expected);
    }
    for header in ["Host", "COOKIE", "Content-Length", "authorization"] {
        let s = SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: format!("header:{header}"),
        };
        assert_eq!(
            agent_secret::validate_scope(&s),
            Err(ValidationError::InvalidParams)
        );
    }
    for len in [64, 65] {
        let s = SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: format!("header:{}", "X".repeat(len)),
        };
        assert_eq!(
            agent_secret::validate_scope(&s),
            if len == 64 {
                Ok(())
            } else {
                Err(ValidationError::LimitExceeded)
            }
        );
    }
    for len in [8192, 8193] {
        assert_eq!(
            agent_secret::validate_material(&SecretMaterial::ApiKey(Secret::new(vec![1; len]))),
            if len == 8192 {
                Ok(())
            } else {
                Err(ValidationError::LimitExceeded)
            }
        );
    }
    for period in [14, 15, 120, 121] {
        for digits in [5, 6, 7, 8, 9] {
            let m = SecretMaterial::SiteLogin {
                username: Secret::new("u".into()),
                password: Secret::new("p".into()),
                otpauth: Some(Secret::new(format!(
                    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period={period}&digits={digits}"
                ))),
            };
            assert_eq!(
                agent_secret::validate_material(&m),
                if (15..=120).contains(&period) && [6, 8].contains(&digits) {
                    Ok(())
                } else {
                    Err(ValidationError::InvalidParams)
                }
            );
        }
    }
}
#[test]
fn phone_extended_deposit_gate_replay_sent_order_canonical_storage_and_audit() {
    use crate::agent_secret::SecretRule;
    let rules = SecretScope::ApiKeyRules {
        rules: vec![
            SecretRule {
                port: None,
                host: "z.test".into(),
                path_prefix: None,
            },
            SecretRule {
                port: None,
                host: "a.test".into(),
                path_prefix: Some("/v1".into()),
            },
        ],
        location: "authorization_bearer".into(),
    };
    let origins = SecretScope::SiteLoginOrigins {
        origins: vec!["https://z.test".into(), "https://a.test".into()],
    };
    for (scope, canonical_json, material) in [
        (
            rules,
            r#"[{"host":"a.test","path_prefix":"/v1"},{"host":"z.test","path_prefix":""}]"#,
            key(),
        ),
        (
            origins,
            r#"["https://a.test","https://z.test"]"#,
            SecretMaterial::SiteLogin {
                username: Secret::new("u".into()),
                password: Secret::new("p".into()),
                otpauth: None,
            },
        ),
    ] {
        let (_root, store, sender) = setup(&format!("phone-extended-{}", scope.kind()));
        let d = deposit(
            &store,
            &sender,
            "token",
            ID,
            scope.clone(),
            material.clone(),
        );
        for value in [None, Some("false"), Some("unreadable")] {
            store.store.with_conn(|c| {
                c.execute("DELETE FROM settings WHERE name='secret.multi_host'", [])?;
                if let Some(value) = value { c.execute("INSERT INTO settings (name,value,updated_at_ms) VALUES ('secret.multi_host',?1,0)", [value])?; }
                Ok(())
            }).unwrap();
            let before = snapshot(&store);
            assert_eq!(
                run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())),
                Err(SecretError::SecretMultiHostDisabled)
            );
            let mut bad = d.clone();
            bad.member_id = "fed-computer:33333333333333333333333333333333".into();
            bad.ciphertext.clear();
            assert_eq!(
                run(&store, Some("pair-A"), &PhoneOperation::Deposit(bad)),
                Err(SecretError::SecretMultiHostDisabled)
            );
            assert_eq!(snapshot(&store), before);
        }
        store
            .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
            .unwrap();
        let result = run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap();
        assert_eq!(result["status"], "stored");
        let incarnation = result["incarnation"].as_str().unwrap();
        store.store.with_conn(|c| {
            let (scope_json, host, prefix, origin, location, envelope) = c.query_row(
                "SELECT scope_json,host,path_prefix,origin,location,envelope FROM agent_secrets WHERE name='token'", [], |r| Ok((r.get::<_, String>(0)?,r.get::<_, Option<String>>(1)?,r.get::<_, Option<String>>(2)?,r.get::<_, Option<String>>(3)?,r.get::<_, Option<String>>(4)?,r.get::<_, Vec<u8>>(5)?)))?;
            assert_eq!(scope_json, canonical_json);
            assert_eq!((host,prefix,origin), (None,None,None));
            let canonical = SecretScope::from_scope_json(scope.kind(), location.as_deref(), canonical_json).unwrap();
            assert_eq!(agent_secret::open(&store.key, incarnation, "token", &canonical, &envelope).unwrap(), material);
            assert_ne!(agent_secret::deposit_aad(ID, MEMBER, "token", &scope).unwrap(), agent_secret::deposit_aad(ID, MEMBER, "token", &canonical).unwrap());
            let mut preimage = Vec::new();
            for field in [scope.kind().as_bytes(), incarnation.as_bytes(), canonical_json.as_bytes()].into_iter().chain(location.as_ref().map(|v| v.as_bytes())).chain([ID.as_bytes()]) {
                preimage.extend_from_slice(&(field.len() as u64).to_le_bytes());
                preimage.extend_from_slice(field);
            }
            let hash: String = c.query_row("SELECT payload_hash FROM audit_log WHERE op='secret_store'", [], |r| r.get(0))?;
            use sha2::{Digest, Sha256};
            assert_eq!(hash, format!("{:x}", Sha256::digest(&preimage)));
            Ok(())
        }).unwrap();
        store
            .set_secret_multi_host_audited(false, AuditCtx::admin(AuditOp::SecretMultiHostSet))
            .unwrap();
        let before = snapshot(&store);
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap(),
            json!({"status":"already_stored"})
        );
        let mut reordered = d.clone();
        match &mut reordered.scope {
            SecretScope::ApiKeyRules { rules, .. } => rules.reverse(),
            SecretScope::SiteLoginOrigins { origins } => origins.reverse(),
            _ => unreachable!(),
        }
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(reordered)),
            Err(SecretError::DepositConflict)
        );
        let mut fresh = d.clone();
        fresh.deposit_id = "01ARZ3NDEKTSV4RRFFQ69G5FAW".into();
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(fresh)),
            Err(SecretError::SecretMultiHostDisabled)
        );
        assert_eq!(snapshot(&store), before);
    }
}

#[test]
fn phone_extended_deposit_stores_the_rule_and_origin_caps_and_legacy_ignores_gate() {
    use crate::agent_secret::{SecretRule, MAX_SECRET_ORIGINS, MAX_SECRET_RULES};
    let (_root, store, sender) = setup("phone-extended-boundary");
    store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    let rules = SecretScope::ApiKeyRules {
        rules: (0..MAX_SECRET_RULES)
            .map(|i| SecretRule {
                port: None,
                host: format!("h{i}.test"),
                path_prefix: None,
            })
            .collect(),
        location: "authorization_bearer".into(),
    };
    let origins = SecretScope::SiteLoginOrigins {
        origins: (0..MAX_SECRET_ORIGINS)
            .map(|i| format!("https://h{i}.test"))
            .collect(),
    };
    for (i, (scope, material)) in [
        (rules, key()),
        (
            origins,
            SecretMaterial::SiteLogin {
                username: Secret::new("u".into()),
                password: Secret::new("p".into()),
                otpauth: None,
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let d = deposit(
            &store,
            &sender,
            &format!("cap-{i}"),
            &format!("cap-{i}"),
            scope,
            material,
        );
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)).unwrap()["status"],
            "stored"
        );
    }
    for (i, value) in ["false", "true", "unreadable"].into_iter().enumerate() {
        store.store.with_conn(|c| c.execute("INSERT OR REPLACE INTO settings (name,value,updated_at_ms) VALUES ('secret.multi_host',?1,0)", [value])).unwrap();
        let d = deposit(
            &store,
            &sender,
            &format!("legacy-{i}"),
            &format!("legacy-{i}"),
            scope(),
            key(),
        );
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)).unwrap()["status"],
            "stored"
        );
    }
}

#[test]
fn local_program_deposit_off_and_identical_resend_write_nothing() {
    let (_root, store, sender) = setup("local-program-deposit");
    let scope = SecretScope::from_input(
        "local_program",
        &json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
        None,
    )
    .unwrap();
    let material = SecretMaterial::LocalProgram(Secret::new("şifre🔑".into()));
    let d = deposit(&store, &sender, "sudo", ID, scope.clone(), material.clone());
    let before = snapshot(&store);
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())),
        Err(SecretError::SecretLocalProgramsDisabled)
    );
    assert_eq!(snapshot(&store), before);
    // Turning off a switch nobody has set stores the choice once; repeating it writes nothing.
    assert!(store
        .set_secret_local_programs_audited(false, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap());
    let off = snapshot(&store);
    assert_ne!(off, before);
    assert!(!store
        .set_secret_local_programs_audited(false, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap());
    assert_eq!(snapshot(&store), off);
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())),
        Err(SecretError::SecretLocalProgramsDisabled)
    );
    assert_eq!(snapshot(&store), off);
    assert!(store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap());
    let on = snapshot(&store);
    assert!(!store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap());
    assert_eq!(snapshot(&store), on);
    let result = run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap();
    assert_eq!(result["status"], "stored");
    let (incarnation, blob): (String, Vec<u8>) = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT incarnation,envelope FROM agent_secrets WHERE name='sudo'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(
        agent_secret::open(&store.key, &incarnation, "sudo", &scope, &blob).unwrap(),
        material
    );
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())).unwrap(),
        json!({"status":"already_stored"})
    );
    assert!(store
        .set_secret_local_programs_audited(false, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap());
    let before = snapshot(&store);
    assert_eq!(
        store.secret_phone_operation(
            FP,
            Some("pair-A"),
            9999,
            &PhoneOperation::Deposit(d),
            || true,
            || 9999
        ),
        Err(SecretError::SecretLocalProgramsDisabled)
    );
    assert_eq!(snapshot(&store), before);
    let observed: i64 = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",
                [FP],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(observed, 1000);
    let listing = run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert_eq!(listing["secrets"][0]["program"], "sudo");
    assert_eq!(listing["secrets"][0]["use"], "sudo_password");
    let audits: i64 = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM audit_log WHERE op='secret_local_programs_set'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    // Off (stored for the first time), on, off. The repeated "off" and "on" wrote nothing.
    assert_eq!(audits, 3);
}

#[test]
fn local_use_listing_projects_grants_and_omits_ssh_keys_without_grants() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (_root, store, sender) = setup("local-use-listing-phone");
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let scope_fields = json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"},{"user":"admin"}]});
    let local_scope = SecretScope::from_input("local_program", &scope_fields, None).unwrap();
    let deposited = run(
        &store,
        Some("pair-A"),
        &PhoneOperation::Deposit(deposit(
            &store,
            &sender,
            "sudo",
            ID,
            local_scope,
            SecretMaterial::LocalProgram(Secret::new("password-canary".into())),
        )),
    )
    .unwrap();
    let incarnation = deposited["incarnation"].as_str().unwrap();
    let der =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der.as_ref())
    );
    for id in ["signing:z", "signing:a"] {
        store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.as_bytes().to_vec(),
                    None,
                ),
            )
            .unwrap();
        store
            .set_agent_ssh_audited(
                id,
                Some(crate::record::AgentSsh {
                    targets: vec![crate::record::AgentSshTarget {
                        user: None,
                        host: "localhost".into(),
                        port: None,
                    }],
                }),
                "admin",
            )
            .unwrap();
    }
    let listed = run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert!(listed.get("ssh_keys").is_none(), "{listed}");
    assert_eq!(listed["secrets"][0]["program"], "sudo");
    assert_eq!(listed["secrets"][0]["use"], "sudo_password");
    assert_eq!(
        listed["secrets"][0]["targets"],
        json!([{"user":"admin"},{"user":"root"}])
    );
    let sudo = json!({"program":"sudo","use":"sudo_password","target":{"user":"root"}});
    let ssh = json!({"program":"ssh","use":"ssh_sign","target":{"user":"u","host":"localhost","port":22}});
    store.fenced_write(|tx| {
        let mut once = sudo.clone();
        once["command"] = json!("command-canary");
        once["workdir"] = json!("/private");
        once["purpose"] = json!("update");
        once["expects"] = json!("password");
        once["undoable"] = json!("no");
        tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,local_use) VALUES ('sudo-grant','sudo',?1,'owner','head','H','scope','once',2000,1000,'hash',?2)", rusqlite::params![incarnation,once.to_string()])?;
        for (id, key_id, duration, expiry) in [("z-grant","signing:z","hour",2000),("b-grant","signing:a","once",2000),("a-grant","signing:a","session",2000),("expired","signing:a","hour",1000)] {
            let mut local = ssh.clone();
            local["key"] = json!({"credential_id":key_id,"fingerprint":format!("SHA256:{key_id}")});
            if duration == "once" {
                local["command"] = json!("command-canary");
                local["workdir"] = json!("/private");
                local["purpose"] = json!("login");
            }
            tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,local_use,agent_id,last_use_ms) SELECT ?1,credential_id,incarnation,'owner','head','H','scope',?3,?4,1000,'hash',?5,'agent-A',999 FROM credentials WHERE credential_id=?2", rusqlite::params![id,key_id,duration,expiry,local.to_string()])?;
        }
        // Neither listing may rely on decrypting an enrolled key to recover its identity.
        tx.execute("UPDATE credentials SET envelope=x'00' WHERE credential_id GLOB 'signing:*'", [])?;
        Ok(())
    }).unwrap();
    store
        .set_secret_local_programs_audited(false, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let listed = run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert_eq!(listed["secrets"][0]["grants"][0]["local_use"], sudo);
    let keys = listed["ssh_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["credential_id"], "signing:a");
    assert_eq!(keys[1]["credential_id"], "signing:z");
    assert_eq!(keys[0]["fingerprint"], "SHA256:signing:a");
    let key_incarnation: String = store
        .store
        .with_conn(|c| {
            c.query_row(
                "SELECT incarnation FROM credentials WHERE credential_id='signing:a'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(keys[0]["incarnation"], key_incarnation);
    assert_eq!(
        keys[0]["grants"],
        json!([
            {"grant_id":"a-grant","scope":{"owner":"owner","kind":"head","ref":"H"},"coverage":"scope","duration":"session","expires_at_ms":2000,"last_use_ms":999,"agent_id":"agent-A","local_use":ssh},
            {"grant_id":"b-grant","scope":{"owner":"owner","kind":"head","ref":"H"},"coverage":"scope","duration":"once","expires_at_ms":2000,"last_use_ms":999,"agent_id":"agent-A","local_use":ssh},
        ])
    );
    assert!(!listed.to_string().contains("command-canary"));
    assert!(!listed.to_string().contains("password-canary"));
    let permissions = store.secret_permissions_list(None, 1000).unwrap();
    let rows = permissions["grants"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for (row, (id, name, scope, label)) in rows.iter().zip([
        (
            "a-grant",
            "signing:a",
            "local_ssh_sign",
            "sign SSH logins to u@localhost, port 22, with key SHA256:signing:a, for this session",
        ),
        (
            "b-grant",
            "signing:a",
            "local_ssh_sign",
            "sign SSH logins to u@localhost, port 22, with key SHA256:signing:a, once",
        ),
        (
            "sudo-grant",
            "sudo",
            "local_sudo",
            "run sudo as root on this computer, once",
        ),
        (
            "z-grant",
            "signing:z",
            "local_ssh_sign",
            "sign SSH logins to u@localhost, port 22, with key SHA256:signing:z, for one hour",
        ),
    ]) {
        let mut expected = json!({"id":id,"holder":{"kind":"agent","scope_ref":"H"},"module":"claustrum","subject_label":name,"scope":scope,"scope_label":label,"granted_at_ms":1000,"expires_at_ms":2000});
        if scope == "local_ssh_sign" {
            expected["agent_id"] = json!("agent-A");
            expected["holder"]["agent_id"] = json!("agent-A");
        }
        assert_eq!(*row, expected);
    }
    for id in ["a-grant", "b-grant", "z-grant"] {
        run(
            &store,
            Some("pair-A"),
            &PhoneOperation::Revoke {
                grant_id: id.into(),
            },
        )
        .unwrap();
    }
    let listed = run(&store, Some("pair-A"), &PhoneOperation::List).unwrap();
    assert!(listed.get("ssh_keys").is_none(), "{listed}");
    assert_eq!(listed["secrets"][0]["grants"].as_array().unwrap().len(), 1);
}

#[test]
fn basic_auth_setting_defaults_off_and_audits_only_changes() {
    let (root, store) = rig("basic-setting", 59);
    let path = root.join("store.db");
    assert_eq!(
        secret_basic_auth_status_read_only(&root.join("absent.db")).unwrap(),
        "off"
    );
    assert!(!root.join("absent.db").exists());
    // The first "off" has no row to match, so it is stored: only a stored "false" keeps the
    // switch off when the daemon turns on the switches nobody has set.
    for (enabled, changed, audit_count) in [
        (false, true, 1),
        (false, false, 1),
        (true, true, 2),
        (true, false, 2),
        (false, true, 3),
        (false, false, 3),
    ] {
        let op = crate::AdminOpBody::SecretBasicAuthSet {
            v: crate::ADMIN_OP_SCHEMA_V2,
            enabled,
        };
        assert!(op.has_valid_schema_version());
        assert_eq!(op.lock_id(), None);
        assert!(!op.requires_daemon());
        assert_eq!(
            crate::admin_ops::apply(
                &store,
                op,
                "offline-cli",
                crate::admin_approval::ApprovalContext::Offline
            )
            .unwrap(),
            json!({"basic_auth": enabled, "changed": changed})
        );
        assert_eq!(
            secret_basic_auth_status_read_only(&path).unwrap(),
            if enabled { "on" } else { "off" }
        );
        store
            .store
            .with_conn(|conn| {
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM audit_log WHERE op='secret_basic_auth_set'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )?,
                    audit_count
                );
                Ok(())
            })
            .unwrap();
    }
    for value in ["TRUE", "damaged", "1"] {
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE settings SET value=?1 WHERE name='secret.basic_auth'",
                    [value],
                )
            })
            .unwrap();
        assert_eq!(
            secret_basic_auth_status_read_only(&path).unwrap(),
            "unreadable"
        );
        assert!(!store
            .store
            .with_conn(|conn| Ok(basic_auth_enabled(conn)))
            .unwrap());
    }
    let before_repair = store.audit_tip().unwrap();
    assert!(store
        .set_secret_basic_auth_audited(false, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap());
    assert_ne!(store.audit_tip().unwrap(), before_repair);
    assert_eq!(secret_basic_auth_status_read_only(&path).unwrap(), "off");
    assert!(!store
        .set_secret_basic_auth_audited(false, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap());
    assert_eq!(SecretError::SecretBasicAuthDisabled.class(), "permanent");
    assert_eq!(
        StoreOpError::SecretBasicAuthDisabled.wire_code(),
        Some("secret_basic_auth_disabled")
    );
    assert!(StoreOpError::SecretBasicAuthDisabled
        .to_string()
        .contains("ck auth secret basic-auth on"));
}

#[test]
fn basic_auth_setting_off_refuses_deposit_and_put_without_rows_or_audit() {
    let (_root, store, sender) = setup("basic-gate");
    let basic = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_basic:git".into(),
    };
    let password = SecretMaterial::ApiKey(b"p".to_vec().into());
    let d = deposit(&store, &sender, "basic", ID, basic, password.clone());
    let put = agent_secret::SecretPut {
        port: None,
        name: "operator".into(),
        kind: "agent_api_key".into(),
        host: Some("x.test".into()),
        location: Some("authorization_basic:git".into()),
        path_prefix: None,
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(agent_secret::deposit_plaintext(&password).expose()),
    };
    for value in [None, Some("false"), Some("damaged")] {
        store.store.with_conn(|conn| {
            conn.execute("DELETE FROM settings WHERE name='secret.basic_auth'", [])?;
            if let Some(value) = value { conn.execute("INSERT INTO settings (name,value,updated_at_ms) VALUES ('secret.basic_auth',?1,0)", [value])?; }
            Ok(())
        }).unwrap();
        let before = snapshot(&store);
        assert_eq!(
            run(&store, Some("pair-A"), &PhoneOperation::Deposit(d.clone())),
            Err(SecretError::SecretBasicAuthDisabled)
        );
        assert_eq!(snapshot(&store), before);
        assert_eq!(
            store
                .secret_put_audited(&put, "operator")
                .unwrap_err()
                .wire_code(),
            Some("secret_basic_auth_disabled")
        );
        assert_eq!(snapshot(&store), before);
    }
    store
        .set_secret_basic_auth_audited(true, AuditCtx::admin(AuditOp::SecretBasicAuthSet))
        .unwrap();
    assert_eq!(
        run(&store, Some("pair-A"), &PhoneOperation::Deposit(d)).unwrap()["status"],
        "stored"
    );
    assert_eq!(
        store.secret_put_audited(&put, "operator").unwrap()["status"],
        "stored"
    );
}
