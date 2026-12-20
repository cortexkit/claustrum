//! Cingulate's permissions replies for a fleet connection entry before and after revocation.

use super::{
    approve_phone, ask_entry, assert_statement, connection_request, count_key, device_key,
    grant_reply, id, init, register, Rig, Value, CONNECT_V2, MEMBER, MIGRATION_MACHINE, NOW,
};
use crate::operator_op_tests::reserved;
use credentials_core::{
    agent_secret::SecretScope,
    catalog::PROVIDER_CATALOG,
    test_support::secret_page::{agent_secret, local_secret_grant},
};
use serde_json::json;
use subc_protocol::FrameType;

const SET: &str = "permissions-entry-row-v1";
const ENTRY_ID: &str = "01MCC5RM000000000000000001";
const ORDINARY_ID: &str = "01MCC5RM000000000000000002";

async fn grant_connection(rig: &Rig) {
    init(rig, true);
    let consent = device_key(0x5a);
    let fingerprint = count_key(rig, &consent);
    register(rig).await;
    let entry = ask_entry(rig, &connection_request("anthropic"), 1);
    assert_statement(&entry, CONNECT_V2, Some("fleet"));
    let approval =
        approve_phone(rig, &entry, &fingerprint, &consent, grant_reply(id(&entry))).await;
    assert_eq!(approval["vault_after"]["flow_entry_grants"], 1);

    // The approval allocates a random row ID. Fix it in the test store before serving list,
    // so the captured ID (and the ID used to revoke) both come from the real route.
    assert_eq!(
        rig.db()
            .execute(
                "UPDATE flow_entry_grants SET grant_id=?1 WHERE connect_ref IS NOT NULL",
                [ENTRY_ID],
            )
            .unwrap(),
        1
    );
}

fn seed_ordinary_grant(rig: &Rig) {
    const NAME: &str = "review-key";
    const INCARNATION: &str = "00000000000000000000000000000001";
    let host = PROVIDER_CATALOG.api_key_provider("openai").unwrap().hosts[0];
    agent_secret(
        &rig.store,
        NAME,
        INCARNATION,
        &SecretScope::ApiKey {
            host: host.into(),
            path_prefix: Some("/v1".into()),
            location: "authorization_bearer".into(),
        },
    );
    // A permanent permission has no expiry to compare to the route's wall clock.
    local_secret_grant(
        &rig.store,
        ORDINARY_ID,
        NAME,
        INCARNATION,
        "permanent",
        Some("review-agent"),
        None,
        0,
        None,
    );
}

async fn permissions_case(rig: &Rig, name: &str, method: &str, params: Value) -> Value {
    let response = rig.request(method, params.clone()).await;
    assert_eq!(response.header.ty, FrameType::Response, "{name}");
    let reply: Value = serde_json::from_slice(&response.body).unwrap();
    // The compact encoding of the fixture's reply must reproduce the served payload bytes.
    assert_eq!(serde_json::to_vec(&reply).unwrap(), response.body, "{name}");
    json!({"case":name, "request":{"method":method, "params":params}, "reply":reply})
}

#[tokio::test]
async fn permissions_entry_row_samples_are_pinned() {
    let rig = Rig::on_machine(MIGRATION_MACHINE);
    grant_connection(&rig).await;
    seed_ordinary_grant(&rig);
    rig.bind(1, reserved("cingulate"), None, None).await;

    let list = permissions_case(&rig, "list-with-entry-row", "permissions.list", json!({})).await;
    let rows = list["reply"]["result"]["grants"].as_array().unwrap();
    let [ordinary, entry] = rows.as_slice() else {
        panic!("expected one ordinary grant and one connection entry grant, got {rows:?}");
    };
    assert_eq!(ordinary["id"], ORDINARY_ID);
    assert_eq!(entry["holder"]["kind"], "flow");
    assert_eq!(entry["id"], ENTRY_ID);
    let params = json!({"id":entry["id"]});

    let mut revoke = permissions_case(
        &rig,
        "revoke-entry-row",
        "permissions.revoke",
        params.clone(),
    )
    .await;
    assert_eq!(revoke["reply"]["result"]["outcome"], "revoked");
    let entry_count: i64 = rig
        .db()
        .query_row("SELECT count(*) FROM flow_entry_grants", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(entry_count, 0);
    revoke["vault_after"] = json!({"flow_entry_grants":entry_count});

    let after = permissions_case(&rig, "list-after-revoke", "permissions.list", json!({})).await;
    assert_eq!(after["reply"]["result"]["grants"], json!([ordinary]));
    let again = permissions_case(&rig, "revoke-again", "permissions.revoke", params).await;
    assert_eq!(again["reply"]["result"]["outcome"], "not_found");

    let samples = json!({"samples":SET, "approval_at_ms":NOW, "vault":"fleet", "vault_member_id":MEMBER,
        "route":{"principal":"reserved:cingulate"}, "cases":[list, revoke, after, again]});
    crate::phone_sample_pin::pin(SET, "CK_EMIT_SECRET_VECTORS", &samples);
}
