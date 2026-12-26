//! A vault whose `secrets.home_member` names another computer (the Remote role) serves the
//! Secrets page, Budgets labels, a secret saved here, and approvals only after its switch to
//! fleet permissions. Before the switch each of them refuses `secret_home_elsewhere`.

use super::*;
use crate::admin_ops::ADMIN_OP_SCHEMA_V2;
use crate::agent_secret::{SecretMaterial, SecretPut};
use crate::gh_manifest::sha256_hex;
use crate::store::store_agent_secrets::{
    DesktopApprovalCheck, DesktopApprovalOp, KeyDeposit, KeyDepositEnvelope,
};
use crate::store::taxonomy_tests::rig;
use crate::store::{AccessRequestFiling, AccessRequestOutcome};
use crate::test_support::TestTempDir;
use crate::AdminOpBody;
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

const FP: &str = "11111111111111111111111111111111";
const PAIRING: &str = "pair-A";
/// This vault's own machine id, the device fingerprint of its confirmed Desktop.
const MACHINE: &str = "22222222222222222222222222222222";
const SELF: &str = "fed-computer:22222222222222222222222222222222";
/// The computer that held the secrets before the switch.
const HOME: &str = "fed-computer:44444444444444444444444444444444";
const NOW: i64 = 10_000_000;

/// A vault that knows its own member id and names `HOME` as the secrets home, still in
/// `"forwarded"` permission mode.
fn remote_vault(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, 57);
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(SELF, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    sql(
        &store,
        &format!(
            "INSERT OR REPLACE INTO settings (name,value,updated_at_ms)
             VALUES ('secrets.home_member','{HOME}',0)"
        ),
    );
    assert_eq!(store.secret_home_role().as_str(), "remote");
    (root, store)
}

fn sql(store: &EncryptedStore, command: &str) {
    store.fenced_write(|tx| tx.execute_batch(command)).unwrap();
}

fn set_mode(store: &EncryptedStore, mode: &str) {
    sql(
        store,
        &format!("UPDATE secret_permission_state SET mode='{mode}'"),
    );
}

fn count(store: &EncryptedStore, table: &str) -> i64 {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        })
        .unwrap()
}

fn card_state(store: &EncryptedStore, request_id: &str) -> String {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT card_state FROM access_requests WHERE request_id=?1",
                [request_id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn elsewhere() -> Value {
    json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME}})
}

fn phone(store: &EncryptedStore, op: &PhoneOperation) -> Result<Value, SecretError> {
    store.secret_phone_operation(FP, Some(PAIRING), NOW, op, || true, || NOW)
}

fn approval_signer() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

fn register(sender: &str) -> PhoneOperation {
    let (deposit_pub, _) = crate::kem::public_half(sender).unwrap();
    PhoneOperation::Register {
        deposit_pub,
        approval_pub: approval_signer()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    }
}

fn deposit(store: &EncryptedStore, sender: &str, name: &str) -> PhoneOperation {
    let id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let material = SecretMaterial::ApiKey(crate::secret::Secret::new(
        b"secret-canary-fixture".to_vec(),
    ));
    let aad = agent_secret::deposit_aad(id, SELF, name, &scope).unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&material).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    PhoneOperation::Deposit(PhoneDeposit {
        deposit_id: id.into(),
        member_id: SELF.into(),
        name: name.into(),
        scope,
        enc,
        ciphertext,
    })
}

fn key_deposit(store: &EncryptedStore, sender: &str) -> PhoneOperation {
    let deposit_id = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
    // The key deposit's associated data is its routing fields as one JSON object with
    // sorted keys; `label` and `connect_ref` are absent here.
    let aad = serde_json::to_vec(&std::collections::BTreeMap::from([
        ("deposit_id", deposit_id),
        ("member_id", SELF),
        ("provider", "elevenlabs"),
    ]))
    .unwrap();
    let (enc, ciphertext) = crate::kem::seal_auth(
        sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        br#"{"key":"fixture-key"}"#,
        b"ck-key-deposit/v1",
        &aad,
    )
    .unwrap();
    let envelope = KeyDepositEnvelope {
        deposit_id: deposit_id.into(),
        member_id: SELF.into(),
        provider: "elevenlabs".into(),
        label: None,
        connect_ref: None,
        enc,
        ciphertext,
    };
    PhoneOperation::KeyDeposit(
        KeyDeposit::prepare(envelope, crate::catalog::PROVIDER_CATALOG).unwrap(),
    )
}

fn budgets_labels() -> PhoneOperation {
    PhoneOperation::ConnectedProviders(
        crate::catalog::PROVIDER_CATALOG,
        vec!["elevenlabs".into()],
        None,
    )
}

/// An access request for approving a new enrollment, filed through `request_access`.
fn access_op(store: &EncryptedStore, proposed: &str) -> AdminOpBody {
    let proposal = store
        .propose_enrollment_with_requested_grants_at(
            proposed,
            &sha256_hex(proposed.as_bytes()),
            NOW,
            Some("Proposed label"),
            None,
        )
        .unwrap();
    AdminOpBody::EnrollApprove {
        v: ADMIN_OP_SCHEMA_V2,
        request_id: proposal.request_id,
        final_name: proposed.into(),
        keep_grants: false,
        display_name: None,
        grant_requested: false,
    }
}

fn filed(outcome: AccessRequestOutcome) -> AccessRequestFiling {
    match outcome {
        AccessRequestOutcome::File(filing) => filing,
        AccessRequestOutcome::Reply(reply) => panic!("expected a card request, got {reply}"),
    }
}

fn refused(outcome: AccessRequestOutcome) -> Value {
    match outcome {
        AccessRequestOutcome::Reply(reply) => reply,
        AccessRequestOutcome::File(filing) => {
            panic!("expected a refusal, got {}", filing.request_id)
        }
    }
}

fn access_envelope(filing: &AccessRequestFiling, fingerprint: &str) -> Vec<u8> {
    let statement = BASE64_URL_SAFE_NO_PAD
        .decode(&filing.statement_b64url)
        .unwrap();
    // Keys in sorted order: the envelope must be canonical JSON.
    serde_json::to_vec(&json!({
        "decision":"allow", "device_fingerprint":fingerprint, "issued_at_ms":NOW,
        "request_id":filing.request_id, "statement_sha256":sha256_hex(&statement),
        "v":"ck-vault-access-envelope/v1"
    }))
    .unwrap()
}

#[test]
fn the_phone_secrets_page_budgets_labels_and_access_approve_serve_on_a_remote_vault_only_after_the_switch(
) {
    let (_root, store) = remote_vault("fleet-page-phone");
    let sender = crate::kem::generate_key().unwrap();
    let malformed_access = PhoneOperation::AccessApprove {
        envelope: vec![],
        signature: vec![],
    };
    let page_ops = [
        ("register", register(&sender)),
        ("deposit keys", PhoneOperation::DepositKeys),
        ("list", PhoneOperation::List),
        ("deposit", deposit(&store, &sender, "token")),
        ("key deposit", key_deposit(&store, &sender)),
        ("budgets labels", budgets_labels()),
        ("access approve", malformed_access),
    ];
    for (name, op) in &page_ops {
        assert_eq!(phone(&store, op), Ok(elsewhere()), "{name}");
    }
    // A refused op records nothing, not even the phone observation.
    for table in [
        "secret_phone_keys",
        "secret_phone_observations",
        "agent_secrets",
    ] {
        assert_eq!(count(&store, table), 0, "{table}");
    }

    set_mode(&store, "fleet");
    // A phone that never registered with this computer registers, then lists, then adds.
    assert_eq!(
        phone(&store, &page_ops[0].1),
        Ok(json!({"status":"stored"}))
    );
    assert_eq!(phone(&store, &page_ops[1].1).unwrap()["member_id"], SELF);
    // The fleet-mode page: no secrets yet, and catch-up is not complete.
    assert_eq!(
        phone(&store, &PhoneOperation::List),
        Ok(json!({"mode":"fleet","catch_up":{"complete":false},"secrets":[]}))
    );
    assert_eq!(phone(&store, &page_ops[3].1).unwrap()["status"], "stored");
    let listed = phone(&store, &PhoneOperation::List).unwrap();
    assert_eq!(listed["secrets"][0]["name"], "token", "{listed}");
    assert_eq!(
        phone(&store, &page_ops[4].1).unwrap()["id"],
        "apikey:elevenlabs"
    );
    let labels = phone(&store, &budgets_labels()).unwrap();
    assert!(
        labels.get("providers").is_some() && labels.get("error").is_none(),
        "{labels}"
    );
    assert_eq!(count(&store, "secret_phone_observations"), 1);

    // Plugin access: the request files here, and the phone's signed answer applies here.
    let filing = filed(
        store
            .request_access(
                "fleet-page-phone-access",
                &access_op(&store, "phone-plugin"),
                || NOW,
            )
            .unwrap(),
    );
    let envelope = access_envelope(&filing, FP);
    let signature: Signature = approval_signer().sign(&envelope);
    let reply = phone(
        &store,
        &PhoneOperation::AccessApprove {
            envelope,
            signature: signature.to_der().as_bytes().to_vec(),
        },
    )
    .unwrap();
    assert_eq!(reply["state"], "approved", "{reply}");
    assert_eq!(count(&store, "enrolled_consumers"), 1);

    // An approval of a saved secret is checked here, too, and not sent to the old home.
    let approve = PhoneOperation::Approve {
        envelope: vec![],
        signature: vec![],
        digests: None,
        card_ref: None,
    };
    assert_ne!(phone(&store, &approve), Ok(elsewhere()));

    // Back in forwarded mode the same computer refuses every page op again.
    set_mode(&store, "forwarded");
    assert_eq!(phone(&store, &approve), Ok(elsewhere()));
    for (name, op) in &page_ops {
        assert_eq!(phone(&store, op), Ok(elsewhere()), "{name}");
    }
}

#[test]
fn the_desktop_secrets_list_and_access_answers_serve_on_a_remote_vault_only_after_the_switch() {
    let (_root, store) = remote_vault("fleet-page-desktop");
    sql(
        &store,
        &format!(
            "INSERT OR REPLACE INTO settings (name,value,updated_at_ms)
             VALUES ('{DESKTOP_CONFIRM_SETTING}','true',0)"
        ),
    );
    let confirm_reply = |store: &EncryptedStore, bytes: Vec<u8>| match store
        .check_desktop_approval(DesktopApprovalOp::Access, bytes, None, NOW)
        .unwrap()
    {
        DesktopApprovalCheck::Reply(reply) => Ok(reply),
        DesktopApprovalCheck::Confirm(plan) => Err(plan),
    };
    assert_eq!(store.secret_desktop_list(|| NOW), Ok(elsewhere()));
    assert_eq!(
        confirm_reply(&store, b"{}".to_vec()).ok(),
        Some(elsewhere())
    );

    set_mode(&store, "fleet");
    assert_eq!(
        store.secret_desktop_list(|| NOW),
        Ok(json!({"mode":"fleet","catch_up":{"complete":false},"secrets":[]}))
    );
    let confirmed = filed(
        store
            .request_access(
                "fleet-page-desktop-confirm",
                &access_op(&store, "desktop-plugin"),
                || NOW,
            )
            .unwrap(),
    );
    let Err(plan) = confirm_reply(&store, access_envelope(&confirmed, MACHINE)) else {
        panic!("the confirmed Desktop must be asked to confirm the access request");
    };
    let reply = store.commit_desktop_approval(plan, || NOW).unwrap();
    assert_eq!(reply["state"], "approved", "{reply}");
    assert_eq!(count(&store, "enrolled_consumers"), 1);

    set_mode(&store, "forwarded");
    assert_eq!(store.secret_desktop_list(|| NOW), Ok(elsewhere()));
    assert_eq!(
        confirm_reply(&store, b"{}".to_vec()).ok(),
        Some(elsewhere())
    );
}

/// Before the switch the setting decides where a new secret may be saved. After it every
/// computer has its own copy, so the setting no longer refuses one saved in the terminal or
/// the desktop app.
#[test]
fn a_secret_saved_at_a_computer_with_an_old_home_setting_is_kept_after_the_switch() {
    let (_root, store) = remote_vault("fleet-page-put");
    let material = SecretMaterial::ApiKey(crate::secret::Secret::new(
        b"secret-canary-fixture".to_vec(),
    ));
    let put = |name: &str| SecretPut {
        kind: "agent_api_key".into(),
        name: name.into(),
        host: Some("x.test".into()),
        path_prefix: None,
        port: None,
        location: Some("authorization_bearer".into()),
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: BASE64_URL_SAFE_NO_PAD
            .encode(agent_secret::deposit_plaintext(&material).expose()),
    };
    let refused = store
        .secret_put_audited(&put("before"), "test")
        .unwrap_err();
    assert!(
        matches!(&refused, StoreOpError::SecretHomeElsewhere { home_member } if home_member == HOME),
        "{refused}"
    );
    assert_eq!(store.secret_serving_role().as_str(), "remote");

    set_mode(&store, "fleet");
    let stored = store.secret_put_audited(&put("after"), "test").unwrap();
    assert_eq!(stored["status"], "stored");
    assert_eq!(count(&store, "agent_secrets"), 1);
    // The person's setting is still what it was; it just doesn't decide any more.
    assert_eq!(store.secret_home_role().as_str(), "remote");
    assert_eq!(store.secret_serving_role().as_str(), "single");

    set_mode(&store, "forwarded");
    assert!(store.secret_put_audited(&put("again"), "test").is_err());
}

/// A recovery file is sealed for a device of the person, on every computer after the switch.
#[test]
fn the_keys_for_a_recovery_file_are_read_on_a_remote_vault_only_after_the_switch() {
    let (_root, store) = remote_vault("fleet-page-recovery");
    let desktop = || store.recovery_passkey_desktop_key().unwrap_err();
    let phone = || {
        let device = ApproverDevice {
            class: ApproverClass::Phone,
            fingerprint: FP,
        };
        let pairing = ApproverPairing {
            id: PAIRING.into(),
            approval_key_fingerprint: None,
            phone_proof: PhoneProof::Unreported,
        };
        store
            .secret_approver_approval_key(device, Some(&pairing), || true)
            .unwrap_err()
    };
    assert_eq!(desktop(), elsewhere());
    assert_eq!(phone(), elsewhere());
    set_mode(&store, "fleet");
    // Neither has a key here yet, which is now the only reason left.
    assert_eq!(desktop()["error"]["code"], "phone_not_registered");
    assert_eq!(phone()["error"]["code"], "phone_not_registered");
}

#[test]
fn access_requests_file_and_keep_their_cards_on_a_remote_vault_only_after_the_switch() {
    let (_root, store) = remote_vault("fleet-page-access-cards");
    // The confirmed Desktop counts as an approver, so requests here can file a card.
    sql(
        &store,
        &format!(
            "INSERT OR REPLACE INTO settings (name,value,updated_at_ms)
             VALUES ('{DESKTOP_CONFIRM_SETTING}','true',0)"
        ),
    );
    let first = access_op(&store, "first-plugin");
    assert_eq!(
        refused(
            store
                .request_access("fleet-page-first-request", &first, || NOW)
                .unwrap()
        ),
        elsewhere()
    );
    assert_eq!(count(&store, "access_requests"), 0);

    set_mode(&store, "fleet");
    let filing = filed(
        store
            .request_access("fleet-page-first-request", &first, || NOW)
            .unwrap(),
    );
    let candidates = store.access_filing_candidates(|| NOW).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].request_id, filing.request_id);
    store
        .record_access_filing(&filing.request_id, "card-1", || NOW)
        .unwrap();
    assert_eq!(card_state(&store, &filing.request_id), "open");
    store.sweep_access_requests(|| NOW).unwrap();
    assert_eq!(card_state(&store, &filing.request_id), "open");
    // A second request stays unfiled across the switch back below.
    let second = access_op(&store, "second-plugin");
    let unfiled = filed(
        store
            .request_access("fleet-page-second-request", &second, || NOW)
            .unwrap(),
    );

    set_mode(&store, "forwarded");
    // Outside fleet mode this computer neither files, resends nor keeps a card open.
    assert!(store.access_filing_candidates(|| NOW).unwrap().is_empty());
    assert_eq!(
        refused(
            store
                .request_access("fleet-page-second-request", &second, || NOW)
                .unwrap()
        ),
        elsewhere()
    );
    store.sweep_access_requests(|| NOW).unwrap();
    assert_eq!(card_state(&store, &filing.request_id), "withdraw_owed");
    store
        .record_access_filing(&unfiled.request_id, "card-2", || NOW)
        .unwrap();
    assert_eq!(card_state(&store, &unfiled.request_id), "withdraw_owed");
}
