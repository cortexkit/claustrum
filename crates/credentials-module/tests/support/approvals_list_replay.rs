//! The `secret.approve` calls that Approvals' samples show beside an install card with a
//! connection. One signature covers the envelope in the call and the card's records.
//!
//! `tests/fixtures/cingulate/README.md` says where the samples come from. They have no reply
//! for these calls, because Approvals never sees them. The statement in them is this vault's
//! own, so the vault can file the same request again and answer the recorded bytes.

use super::*;
use crate::{
    app_approval_samples::Fixture,
    operator_confirmation::{confirmed, StandIn},
};

/// The vault's own statement and record are recorded with this computer's member id and
/// these inputs, see `fleet_phone_cases`.
const SERIAL: u8 = 1;

fn part(answer: &Value) -> &Value {
    let call = &answer["vault_part"]["call"];
    assert_eq!(call["method"], "secret.approve");
    &call["params"]
}

/// The request that the recorded envelope answers, filed again by `rig`'s vault.
fn file_again(rig: &Rig, card: &Value) -> Value {
    let entry = sample_entry(rig, &connection_request("anthropic"), SERIAL);
    let recorded = card["filing"]["params"]["flow_install"]["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|item| item.get("statement_b64url"))
        .unwrap();
    assert_eq!(&entry["reply"]["statement_b64url"], recorded);
    entry
}

#[tokio::test]
async fn the_vault_grants_the_recorded_secret_approve_beside_an_install_card() {
    let one_key: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/flow-install-grants-v2/one-key-and-connection.json"
    ))
    .unwrap();
    let two_keys: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/flow-install-grants-v2/two-keys-and-connection.json"
    ))
    .unwrap();
    let rsa: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/flow-install-grants-v2/rsa-answer.json"
    ))
    .unwrap();
    let signing_input: Value = serde_json::from_str(include_str!(
        "../fixtures/cingulate/flow-install-grants-v2/signing-input.json"
    ))
    .unwrap();

    let mut calls = 0;
    for (name, card, answers) in [
        ("one-key-and-connection", &one_key, &one_key["approve"]),
        ("two-keys-and-connection", &two_keys, &two_keys["approve"]),
        ("two-keys-and-connection", &two_keys, &rsa),
    ] {
        for (device, answer) in answers.as_object().unwrap() {
            if device == "card" {
                continue;
            }
            let label = format!("{name}, {device}");
            let app = if device == "local-desktop" {
                let app = Fixture::new().await;
                app.rig.bind_desktop().await;
                app.rig
                    .store
                    .set_secret_desktop_confirm_audited(
                        true,
                        AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
                    )
                    .unwrap();
                app
            } else {
                Fixture::with_approval_key().await.0
            };
            let rig = &app.rig;
            let questions = StandIn::attach(&rig.admin, Ok(confirmed()), None);
            init(rig, true);
            let public = decoded(&signing_input[name][device]["public_key_b64url"]);
            rig.db()
                .execute(
                    "INSERT INTO fleet_counted_device_keys (fingerprint, public_key, fleet_since_ms, is_local, state, answer_since_ms)
                     VALUES (?1, ?2, 100, ?3, 'counting', 100)",
                    rusqlite::params![sha256_hex(&public), public, device == "local-desktop"],
                )
                .unwrap();
            let entry = file_again(rig, card);
            let params = part(answer);
            assert_eq!(
                params["digests"].as_array().unwrap().len(),
                if name == "one-key-and-connection" {
                    2
                } else {
                    3
                },
                "{label}"
            );

            let granted = grant_reply(id(&entry));
            // The second time the app sends the same bytes because the reply was lost.
            for _ in 0..2 {
                let reply = if device == "paired-phone" {
                    phone(rig, "secret.approve", params).await
                } else {
                    let reply = app
                        .send("secret.approve", params, NOW, FrameType::Response)
                        .await;
                    reply["result"].clone()
                };
                assert_eq!(reply, granted, "{label}");
                assert_eq!(
                    vault_after(rig, id(&entry)),
                    json!({"request_consumed":true, "flow_entry_grants":1, "saved_approval_replies":1}),
                    "{label}"
                );
            }
            assert_eq!(questions.requests.lock().unwrap().len(), 0, "{label}");
            calls += 1;
        }
    }
    assert_eq!(calls, 7);
}
