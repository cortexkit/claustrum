//! The recorded replies that Service Connections builds its reader from.

use std::{fs, path::Path};

use super::*;

#[derive(Default)]
struct Recorder(Vec<Value>);

impl Recorder {
    async fn call(&mut self, rig: &Rig, case: &str) {
        self.call_as(rig, case, ("reserved:plexus", plexus()), GROUPS, json!({}))
            .await;
    }

    async fn call_as(
        &mut self,
        rig: &Rig,
        case: &str,
        (who, caller): (&str, RouteCaller),
        method: &str,
        params: Value,
    ) {
        let (kind, body) = rig.call_as(caller, method, params.clone()).await;
        let cards: Vec<_> = rig
            .open_cards()
            .into_iter()
            .map(|(id, _)| {
                let payload = rig.payload(&id);
                let rows: Vec<_> = payload["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| {
                        json!({
                            "holder":row["holder"], "subject":row["subject"],
                            "resource":row["resource"], "groups":row["groups"],
                        })
                    })
                    .collect();
                json!({"card_id":id, "rows":rows})
            })
            .collect();
        self.0.push(json!({
            "case":case,
            "caller":who,
            "request":{"method":method, "params":params},
            "frame":match kind {
                FrameType::Response => "Response",
                FrameType::Error => "Error",
                other => panic!("unexpected frame {other:?}"),
            },
            "body":body,
            "open_cards_after":cards,
        }));
    }
}

impl Rig {
    fn payload(&self, card: &str) -> Value {
        let approvals = self.approvals.lock().unwrap();
        let payload = URL_SAFE_NO_PAD
            .decode(&approvals.card(card).payload)
            .unwrap();
        serde_json::from_slice(&payload).unwrap()
    }
}

#[tokio::test]
async fn manifest_propose_groups_pins_producer_samples() {
    let mut record = Recorder::default();

    let rig = Rig::new().await;
    record.call(&rig, "nothing-to-ask").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA]), (TWO, &[BETA]), (THREE, &[GAMMA])]).await;
    record.call(&rig, "one-card-for-three-bots").await;
    record.call(&rig, "same-call-keeps-the-open-card").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.groups().await;
    rig.at(NOW);
    rig.with_old_permission(TWO, &[BETA]).await;
    rig.set_actions(TWO, "write");
    rig.at(LATER + 1);
    record.call(&rig, "added-bot-replaces-the-card").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    record.call(&rig, "before-the-no").await;
    rig.settle("card-2", "answered", Some("decline"));
    rig.pass().await;
    record.call(&rig, "after-the-no").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    record.call(&rig, "before-the-yes").await;
    rig.settle("card-2", "answered", Some("allow"));
    rig.pass().await;
    record
        .call(&rig, "answered-card-waits-for-its-record")
        .await;
    rig.deliver("card-2").await;
    record.call(&rig, "after-the-yes").await;
    record
        .call_as(
            &rig,
            "bot-grants-active-after-the-yes",
            ("reserved:plexus", plexus()),
            "bot_grants.active",
            json!({}),
        )
        .await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.set_actions(ONE, "read");
    record
        .call(&rig, "installation-without-actions-write")
        .await;

    let rig = seventy_four_rows().await;
    record.call(&rig, "more-than-64-rows").await;
    rig.approve("card-3").await;
    record.call(&rig, "the-rest-after-the-first-64").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.approvals.lock().unwrap().lose_replies = true;
    record.call(&rig, "approvals-has-not-taken-the-card").await;

    let rig = Rig::upgraded(&[(ONE, &[ALPHA])]).await;
    rig.store.grant_revoke_barrier().arm();
    record.call(&rig, "refused-grant-revocations-pending").await;

    let rig = Rig::new().await;
    record
        .call_as(
            &rig,
            "refused-another-caller",
            ("reserved:aft", reserved("aft")),
            GROUPS,
            json!({}),
        )
        .await;
    let params = json!({"agent_id":ONE.agent});
    record
        .call_as(
            &rig,
            "refused-invalid-params",
            ("reserved:plexus", plexus()),
            GROUPS,
            params,
        )
        .await;
    rig.store.set_authorization_mode_for_test("policy").unwrap();
    record.call(&rig, "refused-not-found-in-policy-mode").await;

    pin("manifest-propose-groups-v1", "samples.json", &record.0);
}

fn pin(folder: &str, file: &str, cases: &[Value]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!(
        "{}  {file}\n",
        credentials_core::agent_policy::policy_sha256(bytes.as_bytes())
    );
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(dir.join(file), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join(file)).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
