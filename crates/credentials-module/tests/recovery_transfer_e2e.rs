#![cfg(unix)]

mod common;
#[allow(dead_code)]
#[path = "support/recovery_create.rs"]
mod recovery_create;

use credentials_core::{
    audit::{AlarmReason, AuditEntry, AuditOp, AuditRecord},
    resolver,
    store::EncryptedStore,
    test_support::open_ready_sqlite,
};
use recovery_create::{check_reply, request, Daemon, Vault, PREPARE};
use serde_json::{json, Value};
use subc_protocol::FrameType;

const START: &str = "recovery.transfer_start";
const STATUS: &str = "recovery.transfer_status";
const SENDER: &str = "fed-computer:00112233445566778899aabbccddeeff";
const STORED_TARGET: &str = concat!(
    "recovery-transfer|fed-computer:ffeeddccbbaa99887766554433221100|",
    "0123456789abcdef0123456789abcdef|",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|Y2FyZA|local_desktop|",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
);
const STATEMENT_HASH: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn open(vault: &Vault) -> EncryptedStore {
    let sqlite = open_ready_sqlite(&vault.descriptor()).unwrap();
    EncryptedStore::open(sqlite, resolver::resolve(&vault.config, None).unwrap()).unwrap()
}

fn check_giver_row(store: &EncryptedStore) -> AuditEntry {
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    let mut rows = store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "recovery_key_transfer_approved");
    let row = rows.next().expect("the giver row must survive reopening");
    assert!(rows.next().is_none());
    assert_eq!(row.credential_id.as_deref(), Some(STORED_TARGET));
    assert_eq!(row.payload_hash.as_deref(), Some(STATEMENT_HASH));
    assert_eq!(row.actor, "vault");
    assert!(row.alarm);
    assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));
    row
}

#[tokio::test]
async fn recovery_transfer_subprocess_refuses_offline_and_reopens_with_its_own_state() {
    let giver = Vault::bootstrapped("recovery-transfer-process-giver");
    let receiver = Vault::bootstrapped("recovery-transfer-process-receiver");
    let giver_seeded_row = {
        let store = open(&giver);
        // The subprocess supervisor has no hub. Seed just the public row to check
        // persistence across executable restarts, not authorization or release.
        store
            .append_audit(&AuditRecord {
                op: AuditOp::RecoveryKeyTransferApproved,
                credential_id: Some(STORED_TARGET.into()),
                payload_hash: Some(STATEMENT_HASH.into()),
                actor: "vault".into(),
                alarm: Some(AlarmReason::AdminWrite),
            })
            .unwrap()
    };
    let giver_master = resolver::resolve(&giver.config, None).unwrap();
    let receiver_master = resolver::resolve(&receiver.config, None).unwrap();
    assert!(giver_master.key_id() != receiver_master.key_id());

    let mut source = Daemon::start_quiet(&giver).await;
    let source_route = source.bind(7, true).await;
    let mut target = Daemon::start_quiet(&receiver).await;
    let route = target.bind(7, true).await;
    let prepared = source
        .prepare(
            source_route,
            false,
            &request(PREPARE, json!({"replace":false})),
        )
        .await;
    let key_id = prepared.key_id().to_owned();
    check_reply(
        &source.call(source_route, &prepared.confirm_request()).await,
        FrameType::Response,
        &json!({"result":{"recovery_key_id":key_id}}),
        "giver key creation",
    );
    drop(prepared);

    let status = request(STATUS, json!({}));
    let before = target.call(route, &status).await;
    assert_eq!(before.header.ty, FrameType::Response);
    let view: Value = serde_json::from_slice(&before.body).unwrap();
    assert_eq!(view["result"]["offers_reason"], "unknown");
    assert!(view["result"]["progress"].is_null());
    let start = |id| {
        request(
            START,
            json!({"from":SENDER, "expect_id":key_id, "replace":false, "start_id":id}),
        )
    };
    check_reply(
        &target
            .call(route, &start("01010101010101010101010101010101"))
            .await,
        FrameType::Response,
        &json!({"result":{"error":{"code":"transfer_sender_unavailable", "class":"transient", "origin":"sender", "prompt_shown":false}}}),
        "disconnected receiver refuses without prompting",
    );
    assert!(before.body == target.call(route, &status).await.body);
    target.finish().await;
    assert_eq!(open(&receiver).verify_audit_chain().unwrap(), None);

    let old = source.call(source_route, &status).await;
    let old: Value = serde_json::from_slice(&old.body).unwrap();
    source.finish().await;
    let mut reopened = Daemon::start_quiet(&giver).await;
    let route = reopened.bind(7, true).await;
    let new = reopened.call(route, &status).await;
    let new: Value = serde_json::from_slice(&new.body).unwrap();
    let old_boot = old["result"]["boot_id"].as_str().unwrap();
    let new_boot = new["result"]["boot_id"].as_str().unwrap();
    assert_ne!(old_boot, new_boot);
    check_reply(
        &reopened
            .call(route, &start("02020202020202020202020202020202"))
            .await,
        FrameType::Response,
        &json!({"result":{"result":"already_kept", "recovery_key_id":key_id}}),
        "reopened giver still keeps its key",
    );
    reopened.finish().await;
    assert_eq!(check_giver_row(&open(&giver)), giver_seeded_row);
}
