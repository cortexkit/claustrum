use super::*;
use crate::operator_op_tests::{reserved, Rig};
use credentials_core::{
    audit::{AuditCtx, AuditOp, AuthEventKind},
    enrollment::enrollment_secret_hash,
    record::{CredentialKind, VaultRecord},
    store::{AccessRequestOutcome, GrantOperation, SelectorKind},
};
use subc_protocol::{FrameType, Principal};

const GRANTED: &str = "apikey:plugin-read";
const PLUGIN: &str = "plugin-a";

fn result(frame: Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

/// A desktop-bound rig with one enrolled plugin that may read [`GRANTED`]. Returns the
/// plugin's enrollment token.
async fn plugin_rig() -> (Rig, String) {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    rig.store
        .create(
            GRANTED,
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
    let token = rig.enroll(PLUGIN);
    rig.store
        .create_read_grant_audited(
            "enrolled",
            PLUGIN,
            SelectorKind::Exact,
            GRANTED,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    (rig, token)
}

async fn plugins(rig: &Rig) -> Value {
    result(rig.request(OP_ENROLLMENT_LIST, json!({})).await)
}

async fn last_used(rig: &Rig) -> Value {
    let list = plugins(rig).await;
    assert_eq!(list["enrolled"][0]["name"], PLUGIN);
    list["enrolled"][0]["last_used_ms"].clone()
}

async fn read(rig: &Rig, token: &str, id: &str) -> Value {
    result(
        rig.request(
            "credential.get_scoped",
            json!({"credential_id": id, "enrollment_token": token}),
        )
        .await,
    )
}

fn set_last_used(rig: &Rig, value: i64) {
    rig.db()
        .execute("UPDATE enrolled_consumers SET last_used_ms = ?1", [value])
        .unwrap();
}

#[tokio::test]
async fn a_successful_scoped_call_records_last_use_once_a_minute() {
    let (rig, token) = plugin_rig().await;
    assert_eq!(last_used(&rig).await, Value::Null);

    // A refused call is not a use.
    assert_eq!(
        read(&rig, &token, "apikey:not-granted").await["error"]["code"],
        "not_found"
    );
    assert_eq!(last_used(&rig).await, Value::Null);

    let before = wall_now_ms();
    let served = read(&rig, &token, GRANTED).await;
    assert_eq!(served["credential_id"], GRANTED, "{served}");
    let first = last_used(&rig)
        .await
        .as_i64()
        .expect("a successful scoped call records its use");
    assert!(first >= before);

    // Within a minute the stored time stays as it is.
    read(&rig, &token, GRANTED).await;
    assert_eq!(last_used(&rig).await, first);

    // Once the stored time is a minute old, the next call moves it forward.
    set_last_used(&rig, first - 60_000);
    read(&rig, &token, GRANTED).await;
    assert!(last_used(&rig).await.as_i64().unwrap() >= first);

    // Any granted operation counts, not only a read.
    set_last_used(&rig, 1);
    let listed = result(
        rig.request("credential.list_scoped", json!({"enrollment_token": token}))
            .await,
    );
    assert!(listed.get("error").is_none(), "{listed}");
    assert!(last_used(&rig).await.as_i64().unwrap() >= first);
}

#[tokio::test]
async fn a_failed_last_use_write_still_returns_the_call_and_its_first_use() {
    let (rig, token) = plugin_rig().await;
    rig.db()
        .execute_batch(
            "CREATE TRIGGER refuse_last_use BEFORE UPDATE OF last_used_ms ON enrolled_consumers \
             BEGIN SELECT RAISE(ABORT, 'last use refused'); END;",
        )
        .unwrap();
    let served = read(&rig, &token, GRANTED).await;
    assert_eq!(served["credential_id"], GRANTED, "{served}");
    assert!(served.get("error").is_none());
    assert_eq!(last_used(&rig).await, Value::Null);
    let first_uses: i64 = rig
        .db()
        .query_row(
            "SELECT COUNT(*) FROM auth_events WHERE kind = ?1 AND credential_id = ?2 \
             AND principal_kind = 'enrolled' AND principal_id = ?3",
            [AuthEventKind::ScopedFirstUse.as_str(), GRANTED, PLUGIN],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(first_uses, 1);
}

#[tokio::test]
async fn the_plugins_list_shows_a_pending_request_and_no_secret() {
    let (rig, token) = plugin_rig().await;
    let secret = "be".repeat(32);
    let pending = rig
        .store
        .propose_enrollment("plugin-b", &enrollment_secret_hash(&secret).unwrap())
        .unwrap();
    rig.store
        .set_secret_dev_desktop_approvals_audited(
            true,
            AuditCtx::admin(AuditOp::SecretDevDesktopApprovalsSet),
        )
        .unwrap();
    let op = json!({"op":"admin.enroll_approve","v":credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2,
        "request_id":pending.request_id,"final_name":"plugin-b"});
    let AccessRequestOutcome::File(filing) = rig
        .store
        .request_access(
            "plugin-list-key-01",
            &serde_json::from_value(op).unwrap(),
            wall_now_ms,
        )
        .unwrap()
    else {
        panic!("expected a request awaiting its card");
    };
    let list = plugins(&rig).await;
    assert_eq!(list["pending"].as_array().unwrap().len(), 1);
    let row = &list["pending"][0];
    assert_eq!(row["request_id"], pending.request_id.as_str());
    assert_eq!(row["proposed_name"], "plugin-b");
    assert_eq!(row["requested_grants"], json!([]));
    assert_eq!(
        row["access_request"],
        json!({"request_id": filing.request_id, "card": "unavailable"})
    );
    assert_eq!(list["enrolled"].as_array().unwrap().len(), 1);
    let text = list.to_string();
    for secret in [secret, token] {
        assert!(!text.contains(&secret));
        assert!(!text.contains(&enrollment_secret_hash(&secret).unwrap()));
    }
}

#[tokio::test]
async fn plugin_reads_share_the_connectors_admission_and_take_no_params() {
    let rig = Rig::new(vec![]);
    for (principal, app) in [
        (Principal::Unverified, None),
        (reserved("prefrontal-core"), None),
        (Principal::Direct, Some("alfonso-desktop")),
    ] {
        rig.bind(1, principal, app, None).await;
        let connectors = rig.request("connectors.list", json!({})).await;
        for method in [OP_ENROLLMENT_LIST, OP_LOGIN_PROVIDERS] {
            let reply = rig.request(method, json!({})).await;
            assert_eq!(reply.header.ty, connectors.header.ty, "{method}");
            if connectors.header.ty == FrameType::Response {
                assert!(result(reply).is_object());
            } else {
                assert_eq!(reply.body, connectors.body, "{method}");
            }
        }
    }
    for method in [OP_ENROLLMENT_LIST, OP_LOGIN_PROVIDERS] {
        let reply = rig.request(method, json!({"extra": true})).await;
        assert_eq!(reply.header.ty, FrameType::Error, "{method}");
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap()["code"],
            "invalid_params"
        );
    }
}
