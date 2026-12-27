use credentials_core::federation::{NewRemoteRecord, VAULT_TRANSFER_ID};
use credentials_core::gateway::{GatewayAuth, GatewaySettings};

use super::*;

pub(crate) fn sample(frame: &Frame) -> Value {
    let (kind, body) = match frame.header.ty {
        FrameType::Error => ("Error", serde_json::from_slice(&frame.body).unwrap()),
        FrameType::Response => ("Response", serde_json::from_slice(&frame.body).unwrap()),
        FrameType::StreamData => ("StreamData", serde_json::from_slice(&frame.body).unwrap()),
        FrameType::StreamEnd => {
            assert!(frame.body.is_empty());
            ("StreamEnd", Value::Null)
        }
        other => panic!("unexpected sample frame type: {other:?}"),
    };
    json!({"frame":kind, "body":body})
}

pub(crate) async fn capture_operator() -> Value {
    let mut successes = serde_json::Map::new();
    check_operator_parity(|op, frame| {
        if op == "admin.status" {
            // Capture status separately on a vault with fixed record incarnations and
            // no condition or grant timestamps.
            return;
        }
        let mut captured = sample(&frame);
        if op == "admin.enroll_revoke" {
            let timestamp = &mut captured["body"]["result"]["removed_grants"][0]["created_at_ms"];
            assert!(timestamp.is_u64());
            *timestamp = json!(1_700_000_000_000_u64);
        }
        assert!(successes.insert(op.into(), captured).is_none());
    })
    .await;

    let rig = Rig::new(vec![]);
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let status = json!({"op":"admin.status", "v":1});
    let unadmitted = rig.request(OP_OPERATOR_OP, status.clone()).await;
    assert_operator_carrier_required(unadmitted.header.ty, &unadmitted.body, OP_OPERATOR_OP);

    let status_rig = Rig::new(vec![]);
    for (id, incarnation) in [
        ("apikey:active", "11111111111111111111111111111111"),
        ("apikey:dead", "22222222222222222222222222222222"),
    ] {
        assert_eq!(
            status_rig
                .db()
                .execute(
                    "UPDATE credentials SET incarnation = ?1 WHERE credential_id = ?2",
                    [incarnation, id],
                )
                .unwrap(),
            1
        );
    }
    status_rig.bind_desktop().await;
    let frame = status_rig.request(OP_OPERATOR_OP, status).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut captured = sample(&frame);
    assert!(captured["body"]["result"].get("error").is_none());
    historical_status_projection(&mut captured["body"]["result"]);
    successes.insert("admin.status".into(), captured);

    let refused = status_rig.request(OP_OPERATOR_OP, json!({"op":"admin.enroll_approve","v":2,"request_id":"fixture","final_name":"fixture"})).await;
    let mut refusals = serde_json::Map::new();
    refusals.insert("unadmitted".into(), sample(&unadmitted));
    insert_refusal(&mut refusals, "operator_op_not_allowed", &refused);

    // Keep only one request per refusal code; both malformed bodies return invalid_params.
    check_operator_failures(|code, frame| {
        if !refusals.contains_key(code) {
            insert_refusal(&mut refusals, code, frame);
        }
    })
    .await;
    capture_additional_failures(&mut refusals).await;
    json!({"successes":successes,"refusals":refusals})
}

pub(crate) async fn capture_operator_remove() -> Value {
    let mut cases = serde_json::Map::new();
    for (name, daemon_reply, result) in [
        (
            "confirmed",
            confirmed(),
            json!({"removed":true,"handles_deleted":0}),
        ),
        (
            "declined",
            refused("operator_declined", json!({"reason":"person"})),
            json!({"error":{"code":"approval_declined","class":"permanent","reason":"person",
                "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}}),
        ),
        (
            "unavailable",
            refused(
                "operator_presence_unavailable",
                json!({"reason":"no_presence"}),
            ),
            json!({"error":{"code":"approval_unavailable","class":"transient","reason":"no_presence",
                "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}}),
        ),
    ] {
        let rig = Rig::new(vec![]);
        StandIn::attach(&rig.admin, Ok(daemon_reply), None);
        rig.put_key();
        rig.bind_desktop().await;
        let captured = sample(&rig.request(OP_OPERATOR_OP, remove(ID)).await);
        assert_eq!(
            captured,
            json!({"frame":"Response","body":{"result":result}})
        );
        cases.insert(name.into(), captured);
    }
    Value::Object(cases)
}

fn insert_refusal(refusals: &mut serde_json::Map<String, Value>, code: &str, frame: &Frame) {
    assert_eq!(frame.header.ty, FrameType::Response);
    let captured = sample(frame);
    assert_eq!(captured["body"]["result"]["error"]["code"], code);
    assert!(refusals.insert(code.into(), captured).is_none());
}

async fn capture_additional_failures(refusals: &mut serde_json::Map<String, Value>) {
    const GATEWAY: &str = "apikey:anthropic-gw-acme:eu";
    const REMOTE: &str = "antigravity:google:copy";
    let rig = Rig::new(vec![]);
    StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.bind_desktop().await;
    rig.store
        .gateway_create_audited(
            GATEWAY,
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None),
            &GatewaySettings {
                base_url: "http://localhost:4000/v1".into(),
                auth: GatewayAuth {
                    header: "authorization".into(),
                    scheme: "bearer".into(),
                },
                headers: vec![],
            },
            &["anthropic-gw-acme".into()],
            AuditCtx::admin(AuditOp::Login),
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    rig.store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: vec![],
            credential_id: REMOTE.into(),
            home_member: "fed-computer:0123456789abcdef0123456789abcdef".into(),
            refresh_adapter: Some("antigravity".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    rig.store
        .create(
            VAULT_TRANSFER_ID,
            &VaultRecord::new_static(CredentialKind::KemKey, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
    let grant = |principal_kind: &str, selector_kind: &str, selector: &str| {
        json!({
            "op":"admin.grant_revoke_v2","v":2,"principal_kind":principal_kind,
            "principal_id":"fixture","selector_kind":selector_kind,"selector":selector,"operation":"read",
        })
    };
    let before = store_rows(&rig, false);
    let audit = rig.store.read_audit(None).unwrap();
    for (code, body) in [
        (
            "gateway_fixed",
            json!({"op":"admin.set_providers","v":2,"credential_id":GATEWAY,"mode":"add","provider_ids":["openai"]}),
        ),
        (
            "condition_home_owned",
            json!({"op":"admin.clear_condition","v":1,"credential_id":REMOTE}),
        ),
        ("transfer_key_protected", remove(VAULT_TRANSFER_ID)),
        (
            "invalid_category_name",
            grant("reserved", "category", "not a category"),
        ),
        ("invalid_principal", grant("unrecognized", "exact", ID)),
        (
            "transfer_key_reserved",
            grant("reserved", "exact", VAULT_TRANSFER_ID),
        ),
        (
            "fleet_key_reserved",
            grant("reserved", "exact", "kem:fleet-epoch-wrap:1"),
        ),
        (
            "bus_key_reserved",
            grant(
                "reserved",
                "exact",
                credentials_core::signing::BUS_SIGNING_KEY_IDS[0],
            ),
        ),
    ] {
        insert_refusal(refusals, code, &rig.request(OP_OPERATOR_OP, body).await);
    }
    assert!(store_rows(&rig, false) == before);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);

    rig.put_key();
    rig.db()
        .execute("UPDATE cortexkit_fence SET epoch = 999", [])
        .unwrap();
    insert_refusal(
        refusals,
        "fenced",
        &rig.request(OP_OPERATOR_OP, remove(ID)).await,
    );
}
