use credentials_core::{admin_approval::ApprovalContext, admin_ops};
use serde_json::Value;

include!("charge_allowance_samples.rs");

const KEY: &str = "apikey:openai:charge-allowance-sample";

fn set(rig: &Rig, allowance: Option<Value>) {
    let mut op = json!({"op":"admin.set_charge_basis", "v":3, "credential_id":KEY, "charge_basis":"metered_api"});
    if let Some(allowance) = allowance {
        op["allowance"] = allowance;
    }
    admin_ops::apply(&rig.store, serde_json::from_value(op).unwrap(), "fixture", ApprovalContext::Exempt).unwrap();
}

async fn scoped_list(rig: &mut Rig, corr: u64) -> Value {
    rig.dispatch(2, corr, FrameType::Request, OP_LIST_SCOPED, json!({})).await;
    let frame = rig.next().await;
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!((frame.header.channel, frame.header.corr), (2, corr));
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

#[tokio::test]
async fn charge_allowance_sample_scoped_watch_moves_on_allowance_only() {
    let mut rig = Rig::new();
    rig.store.create(KEY, &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture".to_vec(), None)).unwrap();
    rig.store.force_credential_incarnation_for_test(KEY, "00000000000000000000000000000001");
    rig.grant("charge-allowance-reader", KEY);
    rig.bind(1, reserved("charge-allowance-reader"));
    rig.bind(2, reserved("charge-allowance-reader"));

    set(&rig, None);
    rig.open(1, 1, json!({})).await;
    let initial = rig.notice(1, 1, 1).await;
    let before = scoped_list(&mut rig, 2).await;
    assert_eq!(before["view"], initial["view"]);
    assert_eq!(before["credentials"][0]["charge_basis"], "metered_api");
    assert!(before["credentials"][0].get("charge_allowance").is_none());

    let first = json!({"amount":"1000", "unit":"request"});
    set(&rig, Some(first.clone()));
    let mut added = rig.notice(1, 1, 2).await;
    let listed = scoped_list(&mut rig, 3).await;
    assert_ne!(added["view"], initial["view"]);
    assert_eq!(added["keys"], initial["keys"]);
    assert_eq!(added["view"], listed["view"]);
    let row = &listed["credentials"][0];
    assert_eq!(row["id"], KEY);
    assert_eq!(row["charge_allowance"], first);
    assert_eq!(row["charge_basis"], before["credentials"][0]["charge_basis"]);
    assert_eq!(row["charge_basis_source"], before["credentials"][0]["charge_basis_source"]);
    added["epoch"] = json!("00000000000000000000000000000000");

    for (seq, allowance) in [
        (3, json!({"amount":"999", "unit":"request"})),
        (4, json!({"amount":"999", "unit":"result"})),
    ] {
        set(&rig, Some(allowance.clone()));
        let changed = rig.notice(1, 1, seq).await;
        let listing = scoped_list(&mut rig, seq + 1).await;
        assert_eq!(listing["credentials"][0]["charge_allowance"], allowance);
        assert_eq!(changed["view"], listing["view"]);
        assert_eq!(changed["keys"], initial["keys"]);
    }
    set(&rig, None);
    let cleared = rig.notice(1, 1, 5).await;
    let after = scoped_list(&mut rig, 6).await;
    assert_eq!(after, before);
    assert_eq!(cleared["view"], initial["view"]);
    pin_allowance_sample("scoped.json", &json!({"list_scoped_row":row, "watch_changed":added}));
}
