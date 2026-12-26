//! The desktop app changes the groups of a saved key.

use super::sync_conflict_fixture::{apply_copy, KEY_ID};
use super::*;
use credentials_core::settings::{SafetySettings, TerminalWidening};

const GROUP: &str = "embedding-provider";

fn change(rig: &Rig, mode: &str, group: &str) -> Value {
    json!({"op":"admin.set_category","v":2,"credential_id":KEY_ID,"mode":mode,
        "categories":[group],
        "items":rig.store.sync_items_for("credential", KEY_ID).unwrap().expect("synced")})
}

async fn result(rig: &Rig, op: Value) -> Value {
    let reply = rig.request(OP_OPERATOR_OP, op).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
}

#[tokio::test]
async fn the_desktop_asks_to_give_a_key_a_group_but_not_to_take_one_away() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    rig.db()
        .execute_batch(
            "DELETE FROM sync_state;
             INSERT INTO sync_state (singleton, seeded, current_box)
             VALUES (1, 1, 'cccccccccccccccccccccccccccccccc');",
        )
        .unwrap();
    // The key came from another computer, so a change needs its reviewed items.
    apply_copy(&rig.store, 0);
    rig.store
        .record_safety_raises(SafetySettings {
            terminal_widening: TerminalWidening::Approve,
            ..SafetySettings::default()
        })
        .unwrap();
    rig.store
        .create_read_grant_audited(
            "reserved",
            "searcher",
            SelectorKind::Category,
            GROUP,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let before = rig.store.categories(KEY_ID).unwrap();
    assert!(!before.iter().any(|group| group == GROUP));
    let person = StandIn::attach(
        &rig.admin,
        Ok(refused(
            subc_protocol::error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        )),
        None,
    );
    let asked = || person.requests.lock().unwrap().len();

    let mut unreviewed = change(&rig, "add", GROUP);
    unreviewed.as_object_mut().unwrap().remove("items");
    let reply = result(&rig, unreviewed).await;
    assert_eq!(reply["error"]["code"], "statement_outdated");
    assert_eq!(asked(), 0, "nobody confirms a change that can't be made");

    let reply = result(&rig, change(&rig, "add", GROUP)).await;
    assert_eq!(reply["error"]["code"], "approval_declined");
    assert_eq!(rig.store.categories(KEY_ID).unwrap(), before);
    let question = person.requests.lock().unwrap()[0].summary.clone();
    assert_eq!(
        question,
        format!(
            "Add {KEY_ID} to the group \"Embedding model keys\". \
             reserved:searcher can then read it"
        )
    );
    crate::operator_admission::assert_portable_summary(&question);

    person.set_reply(Ok(confirmed()));
    let reply = result(&rig, change(&rig, "add", GROUP)).await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert!(rig
        .store
        .categories(KEY_ID)
        .unwrap()
        .iter()
        .any(|group| group == GROUP));
    assert_eq!(asked(), 2);

    let reply = result(&rig, change(&rig, "remove", GROUP)).await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(rig.store.categories(KEY_ID).unwrap(), before);
    assert_eq!(asked(), 2, "taking a group away gives nobody access");
}
