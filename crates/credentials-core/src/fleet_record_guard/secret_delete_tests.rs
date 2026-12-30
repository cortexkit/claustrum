//! Deleting a saved secret ends this computer's fleet permissions for it, whichever way the
//! deletion comes: from the operator or an app, from a phone, or from another computer. The
//! question before a deletion counts them, and what earlier versions left behind ends later.

use super::flow_binding_tests::{rows, trust_local_desktop};
use super::secret_listing_tests::seal_sample;
use super::secret_preparation_tests::{saved_key, saved_key_call, signed_preparation};
use super::secret_removal_tests::{
    apply_flow, local_intents, local_removals, put_other_secret, signer_book, versioned, INSTALL,
};
use super::*;
use crate::store::{
    DesktopApprovalCheck, DesktopApprovalOp, FleetPageInputs, PhoneOperation, SyncApplyOutcome,
    SyncReadContext,
};
use crate::test_support::secret_page::local_secret_grant;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::{signature::Signer as _, Signature};
use std::time::Duration;

/// Later than the real clock, which the operator's deletion and the sync read.
const NOW: i64 = 4_000_000_000_000;
const NEXT_INC: &str = "00000000000000000000000000000009";
/// The computer whose list brings the secrets and their deletion in [`Way::Sync`].
const PEER: &str = "dddddddddddddddddddddddddddddddd";
const PHONE: &str = "11111111111111111111111111111111";
/// What `trust_local_desktop` makes of this computer.
const THIS_COMPUTER: &str = "00000000000000000000000000000011";

#[derive(Clone, Copy, Debug)]
enum Way {
    Operator,
    Phone,
    /// Another computer deleted it, or keeps it for itself only from now on.
    Sync,
}

/// A vault with the secrets `sample` and `other`, each with one accepted permission for the
/// same automation.
struct Vault {
    _dir: TestTempDir,
    store: EncryptedStore,
    guard: FleetRecordGuard,
    signer: SigningKey,
    sample: RecordKey,
}

impl Vault {
    async fn new(way: Way) -> Self {
        let (dir, _, store) = secret_rig();
        if matches!(way, Way::Sync) {
            assert!(receive(&store, 1, Some("/repos/a")));
        } else {
            seal_sample(&store);
            put_other_secret(&store);
        }
        let guard = FleetRecordGuard::new(MACHINE.into());
        let signer = key(52);
        let sample = apply_flow(&guard, &store, &versioned("sample", 1), &signer, 2).await;
        apply_flow(&guard, &store, &versioned("other", 1), &signer, 2).await;
        Self {
            _dir: dir,
            store,
            guard,
            signer,
            sample,
        }
    }

    /// Delete `sample`. Returns whether that was done.
    fn delete(&self, way: Way) -> bool {
        match way {
            Way::Operator => self
                .store
                .secret_operator_delete_audited("sample", "operator")
                .is_ok(),
            Way::Phone => delete_by_phone(&self.store),
            Way::Sync => receive(&self.store, 2, None),
        }
    }

    /// The secrets that `permissions.list` names, one entry for each row.
    fn permissions(&self) -> Vec<String> {
        let list = self.store.secret_permissions_list(None, NOW).unwrap();
        let rows = list["grants"].as_array().unwrap();
        rows.iter()
            .map(|row| row["subject_label"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The states of the permissions that `secret.list` shows for the secret, or `None` when
    /// it doesn't list the secret.
    fn listed(&self, name: &str) -> Option<Vec<String>> {
        let page = FleetPageInputs {
            machine: Some(MACHINE),
            ..FleetPageInputs::default()
        };
        let list = self.store.secret_desktop_list_with(page, || NOW).unwrap();
        let secrets = list["secrets"].as_array().unwrap();
        let secret = secrets.iter().find(|secret| secret["name"] == name)?;
        let grants = secret["fleet_grants"].as_array().unwrap();
        Some(
            grants
                .iter()
                .map(|grant| grant["state"].as_str().unwrap().to_owned())
                .collect(),
        )
    }

    /// What `secret.flow_install_status` says about the automation's use of the secret.
    fn status(&self, name: &str) -> Value {
        let status = self
            .store
            .flow_install_status(INSTALL, 1, &"f".repeat(64), || NOW)
            .unwrap();
        let items = status["items"].as_array().unwrap();
        items.iter().find(|item| item["name"] == name).unwrap()["state"].clone()
    }
}

/// Take in the peer's list `generation`. It always holds `other`, and `sample` for the
/// address `sample` if there is one. Returns whether the vault applied it.
fn receive(store: &EncryptedStore, generation: u64, sample: Option<&str>) -> bool {
    let material = crate::agent_secret::SecretMaterial::ApiKey(b"fixture".to_vec().into());
    let frame = crate::agent_secret::deposit_plaintext(&material);
    let item = |item_id: String, name: &str, version: u64, path: &str| {
        json!({"item_id":item_id, "owner":PEER, "name":{"domain":"secret", "id":name},
            "version":version, "created_at_ms":10, "value":{"kind":"agent_api_key",
            "scope":{"host":"x.test", "path_prefix":path, "location":"header:X-Api-Key"},
            "material":STANDARD.encode(frame.expose())}})
    };
    let mut items = vec![item(id(2), "other", 1, "/repos/a")];
    items.extend(sample.map(|path| item(id(1), "sample", generation, path)));
    let list = json!({"kind":"list", "generation":generation.to_string(), "items":items,
        "notes":[], "for_you":{"floor":"0", "held":[], "deleted":[], "regressed":[],
        "notes_done":[]}});
    let context = SyncReadContext {
        fingerprint: PEER,
        stream_key: "pair",
        writer_box: PEER,
        own_box: MACHINE,
        generation,
    };
    let outcome = store.apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap());
    outcome.is_ok_and(|outcome| outcome == SyncApplyOutcome::Applied)
}

/// Delete `sample` with a signed answer from a registered phone. Returns whether that was done.
fn delete_by_phone(store: &EncryptedStore) -> bool {
    let phone = key(7);
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{MACHINE}"),
            crate::audit::AuditCtx::admin(crate::AuditOp::FederationSelfSet),
        )
        .unwrap();
    let call = |op: PhoneOperation| {
        store.secret_phone_operation(PHONE, Some("pair-A"), NOW, &op, || true, || NOW)
    };
    call(PhoneOperation::Register {
        deposit_pub: vec![2; 32],
        approval_pub: public(&phone, None).public_key,
    })
    .unwrap();
    let request = call(PhoneOperation::DeleteRequest {
        name: "sample".into(),
    })
    .unwrap();
    let envelope = delete_envelope(&[request], PHONE);
    let signature: Signature = phone.sign(&envelope);
    let reply = call(PhoneOperation::DeleteCommit {
        envelope,
        signature: signature.to_der().as_bytes().to_vec(),
    });
    reply.is_ok_and(|reply| reply["results"][0]["outcome"] == "granted")
}

/// The answer of the device `fingerprint` that says yes to every one of these requests.
fn delete_envelope(requests: &[Value], fingerprint: &str) -> Vec<u8> {
    let items: Vec<Value> = requests
        .iter()
        .map(|request| {
            let statement = URL_SAFE_NO_PAD
                .decode(request["statement_b64url"].as_str().unwrap())
                .unwrap();
            json!({"request_id":request["request_id"],
                "statement_sha256":crate::store::sha256_hex_of_bytes(&statement)})
        })
        .collect();
    serde_json::to_vec(&json!({"v":"ck-secret-use-envelope/v1", "items":items,
        "decision":"delete", "duration":"none",
        "grant_expires_at_ms":requests[0]["expires_at_ms"], "device_fingerprint":fingerprint,
        "issued_at_ms":NOW}))
    .unwrap()
}

/// Save `sample` again. Every secret gets an incarnation of its own.
fn save_again(store: &EncryptedStore, incarnation: &str) {
    seed_secret(store);
    set_incarnation(store, incarnation);
}

fn set_incarnation(store: &EncryptedStore, incarnation: &str) {
    let changed = store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DELETE FROM agent_secret_rules WHERE incarnation = (SELECT incarnation FROM agent_secrets WHERE name = 'sample')", [])?;
            let changed = tx.test_execute(
                "UPDATE agent_secrets SET incarnation = ?1 WHERE name = 'sample'",
                [incarnation],
            )?;
            let (_, scope) = tx.current_secret_scope("sample")?.expect("seeded secret");
            crate::store::secret_coverage::seed_rules(tx.test_connection(), incarnation, &scope)?;
            Ok(changed)
        })
        .unwrap();
    assert_eq!(changed, 1);
}

/// Whether a commit asked the sender of revokes to look at its queue since the last call.
async fn sender_was_woken(store: &EncryptedStore) -> bool {
    tokio::time::timeout(Duration::ZERO, store.local_fleet_revoke_ready())
        .await
        .is_ok()
}

#[tokio::test]
async fn revoking_a_flow_permission_from_either_page_keeps_the_secret_but_ends_the_grant() {
    for from_secrets in [true, false] {
        let vault = Vault::new(Way::Operator).await;
        let store = &vault.store;
        assert_eq!(vault.status("sample"), "granted");
        assert_eq!(vault.listed("sample").unwrap(), ["live"]);
        let result = if from_secrets {
            let page = FleetPageInputs {
                machine: Some(MACHINE),
                ..FleetPageInputs::default()
            };
            let list = store.secret_desktop_list_with(page, || NOW).unwrap();
            let row = list["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == "sample")
                .unwrap();
            let id = row["fleet_grants"][0]["grant_id"].as_str().unwrap();
            assert_eq!(id, vault.sample.id);
            store
                .secret_operator_revoke_audited(id, "operator")
                .unwrap()
        } else {
            let list = store.secret_permissions_list(None, NOW).unwrap();
            let row = list["grants"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["subject_label"] == "sample")
                .unwrap();
            let id = row["id"].as_str().unwrap();
            assert!(id.starts_with("fleet:"));
            store
                .secret_permissions_revoke(id, "operator", NOW)
                .unwrap()
        };
        assert_eq!(result, json!({"outcome": "revoked"}));
        assert_eq!(vault.status("sample"), "ended");
        assert_eq!(vault.listed("sample").unwrap(), ["removed"]);
        assert_eq!(vault.permissions(), ["other"]);
        assert_eq!(vault.status("other"), "granted");
        assert_eq!(local_intents(store).len(), 1);
    }
}

#[tokio::test]
async fn editing_away_the_last_reviewed_rule_cancels_the_preparation_and_queues_one_revoke() {
    use crate::store::{SecretEdit, SecretEditOutcome};

    let vault = Vault::new(Way::Operator).await;
    let store = &vault.store;
    let incarnation: String = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation FROM agent_secrets WHERE name='sample'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    let scope = json!({"host":"x.test", "path_prefix":"/other"});
    let edit = SecretEdit {
        edit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAZ",
        name: "sample",
        incarnation: &incarnation,
        revision: 1,
        scope: Some(&scope),
        material_b64url: None,
        items: None,
    };
    let admit = |_: &rusqlite::Connection| Ok(());
    let SecretEditOutcome::Confirm(review) =
        store.review_secret_edit(&edit, "operator", &admit).unwrap()
    else {
        panic!("a new rule needs confirming")
    };
    assert_eq!(vault.status("sample"), "granted");
    assert!(local_intents(store).is_empty());
    let reply = store
        .commit_secret_edit(&edit, "operator", &review, &admit)
        .unwrap();
    assert_eq!(reply.incarnation, incarnation);
    assert_eq!(reply.revision, 2);
    assert_eq!(vault.permissions(), ["other"]);
    assert_eq!(
        local_intents(store),
        [(vault.sample.id.clone(), None, "unbuilt".into())]
    );
    store
        .with_raw_conn(|conn| {
            let cancelled: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM secret_prepared_cancellations WHERE record_id=?1)",
                [&vault.sample.id],
                |r| r.get(0),
            )?;
            assert!(
                cancelled,
                "a late signed delivery must not restore this grant"
            );
            let covered: String = conn.query_row(
                "SELECT covered FROM fleet_secret_covered WHERE grant_id=?1",
                [&vault.sample.id],
                |r| r.get(0),
            )?;
            assert_eq!(covered, "[]");
            Ok(())
        })
        .unwrap();
    let SecretEditOutcome::Complete(repeat) =
        store.review_secret_edit(&edit, "operator", &admit).unwrap()
    else {
        panic!("a repeat must not ask again")
    };
    assert!(repeat.already_edited);
    assert_eq!(local_intents(store).len(), 1);
}

#[tokio::test]
async fn deleting_a_secret_each_way_ends_its_permission_and_queues_one_revoke() {
    for way in [Way::Operator, Way::Phone, Way::Sync] {
        let vault = Vault::new(way).await;
        let store = &vault.store;
        assert_eq!(vault.permissions().len(), 2, "{way:?}");
        assert_eq!(vault.listed("sample").unwrap(), ["live"], "{way:?}");
        assert_eq!(vault.status("sample"), "granted", "{way:?}");
        assert!(!sender_was_woken(store).await, "{way:?}");

        assert!(vault.delete(way), "{way:?}");
        assert_eq!(vault.permissions(), ["other"], "{way:?}");
        assert_eq!(vault.listed("sample"), None, "{way:?}");
        assert_eq!(vault.status("sample"), "ended", "{way:?}");
        let queued =
            |state: &str| vec![(vault.sample.id.clone(), None::<String>, state.to_owned())];
        assert_eq!(local_intents(store), queued("unbuilt"), "{way:?}");
        assert!(sender_was_woken(store).await, "{way:?}");

        // The other secret and its permission are as before.
        assert_eq!(vault.listed("other").unwrap(), ["live"], "{way:?}");
        assert_eq!(vault.status("other"), "granted", "{way:?}");

        // A new secret of the same name doesn't show the old permission, not even as one that
        // is being removed.
        save_again(store, NEXT_INC);
        assert_eq!(vault.listed("sample").unwrap(), [""; 0], "{way:?}");
        assert_eq!(vault.permissions(), ["other"], "{way:?}");
        store
            .secret_operator_delete_audited("sample", "operator")
            .unwrap();
        assert_eq!(local_intents(store), queued("unbuilt"), "{way:?}");

        // The revoke then goes the way of every removal.
        store.prepare_local_fleet_revokes(MACHINE).unwrap();
        let pending = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
        let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
            panic!("a queued removal is a revoke")
        };
        assert_eq!(revoke.computers, Computers::Listed(vec![MACHINE.into()]));
        assert_eq!(
            revoke.cancels,
            [Cancel::Grant {
                grant_id: vault.sample.id.clone(),
                row_key: None,
                action_id: None,
            }]
        );
        let bytes = signed(
            &Record::Revoke(revoke),
            None,
            &device(&vault.signer),
            &vault.signer,
        );
        let answer = deliver(
            &vault.guard,
            store,
            &bytes,
            NOW as u64,
            &signer_book(&vault.signer),
            &Reports::default(),
        )
        .await;
        assert_eq!(answer, applied(), "{way:?}");
        assert_eq!(local_intents(store), queued("signed"), "{way:?}");
        assert_eq!(vault.permissions(), ["other"], "{way:?}");
    }
}

/// Every new value from another computer gives the secret here another incarnation, and a
/// permission never counts for another one.
#[tokio::test]
async fn a_changed_secret_from_another_computer_ends_the_permission_for_the_old_one() {
    let vault = Vault::new(Way::Sync).await;
    assert!(receive(&vault.store, 2, Some("/repos/b")));
    assert_eq!(vault.permissions(), ["other"]);
    assert_eq!(vault.listed("sample").unwrap(), [""; 0]);
    assert_eq!(vault.listed("other").unwrap(), ["live"]);
    assert_eq!(local_intents(&vault.store).len(), 1);
}

#[tokio::test]
async fn a_deletion_that_is_rolled_back_leaves_the_permission_and_no_revoke() {
    for way in [Way::Operator, Way::Phone, Way::Sync] {
        let vault = Vault::new(way).await;
        // The secret's own row goes after its permissions have ended.
        vault
            .store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "CREATE TRIGGER keep_sample BEFORE DELETE ON agent_secrets
                     BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
                    [],
                )
            })
            .unwrap();
        assert!(!vault.delete(way), "{way:?}");
        assert!(local_intents(&vault.store).is_empty(), "{way:?}");
        assert_eq!(local_removals(&vault.store), 0, "{way:?}");
        assert_eq!(vault.permissions().len(), 2, "{way:?}");
        assert_eq!(vault.listed("sample").unwrap(), ["live"], "{way:?}");
    }
}

#[tokio::test]
async fn before_the_switch_a_deletion_queues_no_revoke() {
    let vault = Vault::new(Way::Operator).await;
    vault
        .store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("UPDATE secret_permission_state SET mode = 'forwarded'", [])
        })
        .unwrap();
    assert!(vault.delete(Way::Operator));
    assert!(local_intents(&vault.store).is_empty());
    assert_eq!(local_removals(&vault.store), 0);
    assert!(!sender_was_woken(&vault.store).await);
}

#[tokio::test]
async fn a_permission_for_an_earlier_secret_or_a_credential_is_left_alone() {
    let vault = Vault::new(Way::Operator).await;
    set_incarnation(&vault.store, NEXT_INC);
    assert!(vault.delete(Way::Operator));
    assert!(local_intents(&vault.store).is_empty());
    assert_eq!(vault.permissions().len(), 2);

    // A credential's pin holds an incarnation too, and it may even be the same text.
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let (call, provider) = saved_key_call();
    store
        .create(provider.default_id, &saved_key(b"fixture"))
        .unwrap();
    let built = guard
        .prepare_secret_permission(
            &store,
            1,
            SecretPreparation::FlowCredential {
                call: &call,
                credential_id: provider.default_id,
                provider: provider.key,
            },
        )
        .unwrap();
    let (_, bytes) = signed_preparation(&built, &signer);
    let book = signer_book(&signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &Reports::default()).await,
        applied()
    );
    save_again(
        &store,
        &store.credential_incarnation(provider.default_id).unwrap(),
    );
    store
        .secret_operator_delete_audited("sample", "operator")
        .unwrap();
    // Its permission isn't a leftover either, although no saved secret has that incarnation any
    // more.
    assert!(guard
        .end_leftover_secret_permissions(&store, || NOW as u64)
        .unwrap());
    let listed = || {
        let list = store.secret_permissions_list(None, NOW).unwrap();
        list["grants"].as_array().unwrap().len()
    };
    assert_eq!(rows(&store, "fleet_local_revoke_intents"), 0);
    assert_eq!(listed(), 1);

    // It is one when an earlier version removed the credential itself.
    execute(&store, "DELETE FROM credentials");
    assert!(guard
        .end_leftover_secret_permissions(&store, || NOW as u64)
        .unwrap());
    assert_eq!(rows(&store, "fleet_local_revoke_intents"), 1);
    assert_eq!(listed(), 0);
}

/// The person is told how many permissions go. Those that `secret.list` shows for the secret
/// count one each, together with the local ones.
#[tokio::test]
async fn the_question_before_a_deletion_counts_the_fleet_permissions_it_ends() {
    let vault = Vault::new(Way::Operator).await;
    let store = &vault.store;
    trust_local_desktop(store);
    let question = |names: &[&str]| {
        let requests: Vec<Value> = names
            .iter()
            .map(|name| store.secret_desktop_delete_request(name, || NOW).unwrap())
            .collect();
        let envelope = delete_envelope(&requests, THIS_COMPUTER);
        let check = store.check_desktop_approval(DesktopApprovalOp::Delete, envelope, None, NOW);
        let DesktopApprovalCheck::Confirm(plan) = check.unwrap() else {
            panic!("the person is asked before a deletion")
        };
        plan
    };
    assert_eq!(
        question(&["sample"]).summary(),
        "Delete the secret sample and its 1 grants."
    );

    let mut second = versioned("sample", 1);
    second.flow.install_id = "install-two".into();
    apply_flow(&vault.guard, store, &second, &vault.signer, 3).await;
    local_secret_grant(
        store,
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "sample",
        SECRET_INC,
        "session",
        Some(AGENT),
        None,
        NOW + 1,
        None,
    );
    assert_eq!(vault.listed("sample").unwrap().len(), 3);
    assert_eq!(
        question(&["sample", "other"]).summary(),
        "Delete 2 secrets and their 4 grants: sample, other"
    );
    let plan = question(&["sample"]);
    assert_eq!(plan.summary(), "Delete the secret sample and its 3 grants.");
    let reply = store.commit_desktop_approval(plan, || NOW).unwrap();
    assert_eq!(reply["results"][0]["outcome"], "granted", "{reply}");
    assert_eq!(local_intents(store).len(), 2);
    assert_eq!(vault.permissions(), ["other"]);
}

/// Delete the row of `sample` as the versions did that left its permission alone.
fn delete_as_earlier_versions(store: &EncryptedStore) {
    execute(store, "DELETE FROM agent_secrets WHERE name = 'sample'");
}

fn execute(store: &EncryptedStore, sql: &str) {
    let changed = store
        .with_fleet_record_transaction(|tx| tx.test_execute(sql, []))
        .unwrap();
    assert_eq!(changed, 1, "{sql}");
}

#[tokio::test]
async fn what_an_earlier_deletion_left_behind_ends_once() {
    use crate::store::fleet_records::LocalRevokeSubmission;

    let vault = Vault::new(Way::Operator).await;
    let store = &vault.store;
    let end = || {
        vault
            .guard
            .end_leftover_secret_permissions(store, || NOW as u64)
            .unwrap()
    };
    assert!(end());
    assert!(local_intents(store).is_empty(), "every secret is there");

    delete_as_earlier_versions(store);
    // A damaged secret is still there, and the person may repair it.
    execute(
        store,
        "UPDATE agent_secrets SET state = 'corrupt' WHERE name = 'other'",
    );
    assert_eq!(vault.permissions().len(), 2);
    assert!(end());
    let queued = |state: &str| vec![(vault.sample.id.clone(), None::<String>, state.to_owned())];
    assert_eq!(vault.permissions(), ["other"]);
    assert_eq!(vault.status("sample"), "ended");
    assert_eq!(local_intents(store), queued("unsent"));
    assert!(sender_was_woken(store).await);

    // Not again at a later start, also when Connected Devices refused the revoke.
    assert!(end());
    let pending = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    store
        .finish_local_fleet_revoke_fixture(&pending.record_id, LocalRevokeSubmission::Refused)
        .unwrap();
    assert!(end());
    assert_eq!(local_intents(store), queued("refused"));
    assert_eq!(vault.permissions(), ["other"]);
    assert!(!sender_was_woken(store).await);
}

#[tokio::test]
async fn nothing_left_behind_ends_before_the_fleets_records_are_here() {
    for (wait, go_on) in [
        // After a restore or after joining, until the records have arrived.
        (
            "UPDATE fleet_paused_fleets SET paused = 1",
            "UPDATE fleet_paused_fleets SET paused = 0",
        ),
        // After the switch, until the first records of the fleet have arrived.
        (
            "UPDATE secret_switch_runs SET caught_up_receipt_id = NULL",
            "UPDATE secret_switch_runs SET caught_up_receipt_id =
                 (SELECT MAX(receipt_id) FROM fleet_records_caught_up_receipts)",
        ),
        (
            "UPDATE secret_permission_state SET mode = 'forwarded'",
            "UPDATE secret_permission_state SET mode = 'fleet'",
        ),
    ] {
        let vault = Vault::new(Way::Operator).await;
        let end = || {
            vault
                .guard
                .end_leftover_secret_permissions(&vault.store, || NOW as u64)
                .unwrap()
        };
        delete_as_earlier_versions(&vault.store);
        execute(&vault.store, wait);
        assert!(!end(), "{wait}");
        assert!(local_intents(&vault.store).is_empty(), "{wait}");
        assert_eq!(local_removals(&vault.store), 0, "{wait}");
        execute(&vault.store, go_on);
        assert!(end(), "{wait}");
        assert_eq!(local_intents(&vault.store).len(), 1, "{wait}");
        assert_eq!(vault.permissions(), ["other"], "{wait}");
    }
}
