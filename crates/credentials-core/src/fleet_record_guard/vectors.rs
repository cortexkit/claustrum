use super::*;

// fleet-records-v1/vectors.json supplies signed wire bytes for the reconciled
// KeyBook and effective-set cases for the guard. Settings and signed result
// verification aren't guard delivery paths. The evaluator's abstract subject
// and action names are mapped to one vault bot and two real vocabulary actions.
// The evaluator allows grant and revoke ids to overlap, so the revoke ids use
// a disjoint prefix when carried as signed vault records.
// grant-payload-v1/valid.json supplies vault-bot for grant payload admission;
// the other payload/card shapes and decoder-specific refusals aren't vault
// policy cases. Connected Devices snapshots are replayed in the carrier tests.
#[tokio::test]
async fn published_vectors_replay_through_fleet_record_adapters() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/fleet-records-v1/vectors.json"
    ))
    .unwrap();
    verify_published_wire(&vectors);
    deliver_published_payload().await;
    replay_published_effective_sets(&vectors).await;
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn verify_published_wire(vectors: &Value) {
    use crate::store::fleet_records::{
        DesktopKeyChange, DeviceSnapshot, LocalDeviceObservation, PeerKey,
    };

    let (_dir, _, store) = rig();
    // The signer in the computer vector is a peer in this book, not the vault's own key.
    let machine = text(&vectors["machine_id"]);
    let guard = FleetRecordGuard::new(OTHER.into());
    let cases = vectors["wire"].as_array().unwrap();
    let find = |name| cases.iter().find(|row| row["name"] == name).unwrap();
    let fingerprint = text(&find("grant_p256")["signer"]["fingerprint"]);
    let public = URL_SAFE_NO_PAD
        .decode(text(&vectors["keys"]["devices"][fingerprint]))
        .unwrap();
    let now = vectors["now_ms"].as_u64().unwrap();
    let registered_at = vectors["registered_at_ms"].as_u64().unwrap();
    let snapshot = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![],
            self_app: Some(LocalDeviceObservation {
                approval_key_fingerprint: fingerprint.into(),
                fleet_since_ms: registered_at,
            }),
        },
        paired_boxes: [machine.to_owned()].into(),
        peer_versions: vectors["keys"]["computers"][machine]
            .as_array()
            .unwrap()
            .iter()
            .map(|encoded| PeerKey {
                box_id: machine.into(),
                public_key: URL_SAFE_NO_PAD
                    .decode(text(encoded))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                first_seen_at_ms: registered_at,
            })
            .collect(),
        observed_at_ms: now,
    };
    let (proved, keys) = snapshot
        .change_desktop_key(
            &store,
            Some(&guard),
            DesktopKeyChange::Register(&public),
            || registered_at,
        )
        .unwrap();
    assert!(proved);
    for (name, kind) in [
        ("grant_p256", records::Kind::Grant),
        ("grant_p256_high_s", records::Kind::Grant),
        ("revoke_ed25519", records::Kind::Revoke),
        ("revoke_device", records::Kind::Revoke),
    ] {
        let case = find(name);
        let raw = text(&case["container"]).as_bytes();
        let verified = records::verify(
            raw,
            &records::Context {
                expected_kinds: &[kind],
                fleet_id: text(&vectors["fleet_id"]),
                machine_id: machine,
                now_ms: now,
                keys: &keys,
                first_apply: true,
            },
        )
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let canonical = text(&case["canonical_record"]).as_bytes();
        assert_eq!(
            verified.record.canonical_bytes().unwrap(),
            canonical,
            "{name}"
        );
        let decoded = delivery::Delivery::decode(raw).unwrap();
        assert_eq!(decoded.header.kind, kind, "{name}");
        assert_eq!(
            decoded.header.key.digest,
            records::fingerprint(canonical),
            "{name}"
        );
    }
}

async fn deliver_published_payload() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/grant-payload-v1/valid.json"
    ))
    .unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "vault-bot")
        .unwrap();
    let facts = &case["record"];
    let original = text(&case["payload_utf8"]);
    assert_eq!(
        records::fingerprint(original.as_bytes()),
        text(&facts["payload_digest"])
    );
    let adapted = original.replacen(
        "\"issuer\":\"example-guard\"",
        "\"issuer\":\"claustrum\"",
        1,
    );
    let issued_at_ms = facts["issued_at_ms"].as_u64().unwrap();
    let computers = serde_json::from_value(facts["computers"].clone()).unwrap();
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let secret = key(3);
    let signer = device(&secret);
    let calls = Cell::new(0);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &calls,
    };
    let mut record = records::Grant {
        id: text(&facts["id"]).into(),
        fleet_id: FLEET.into(),
        issuer: "example-guard".into(),
        computers: Computers::Listed(computers),
        payload_digest: text(&facts["payload_digest"]).into(),
        issued_at_ms,
        deliver_until_ms: issued_at_ms + 100,
    };
    let bytes = signed(
        &Record::Grant(record.clone()),
        Some(original.as_bytes()),
        &signer,
        &secret,
    );
    assert_eq!(
        deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await,
        answer("issuer_invalid")
    );
    record.issuer = "claustrum".into();
    let bytes = signed(
        &Record::Grant(record.clone()),
        Some(original.as_bytes()),
        &signer,
        &secret,
    );
    assert_eq!(
        deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await,
        answer("payload_mismatch")
    );
    assert_eq!(calls.get(), 0);

    record.payload_digest = records::fingerprint(adapted.as_bytes());
    let bytes = signed(
        &Record::Grant(record),
        Some(adapted.as_bytes()),
        &signer,
        &secret,
    );
    assert_eq!(
        deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await,
        answer("vocabulary_unknown")
    );
    let grants = store
        .with_fleet_record_transaction(|tx| tx.accepted_grants(FLEET))
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].rows.len(), 1);
    let row = &grants[0].rows[0];
    let card: Value = serde_json::from_str(text(&case["renders"][0]["card_jcs"])).unwrap();
    let card_row = &card["expert"]["rows"][0];
    assert_eq!(row.row_key, text(&card_row["row_key"]));
    let stored: Vec<_> = row
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action.definition_digest.as_str()))
        .collect();
    let published: Vec<_> = card_row["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| (text(&action["id"]), text(&action["definition_digest"])))
        .collect();
    assert_eq!(stored, published);
}

fn repo(row: &str) -> String {
    format!(
        "github:example-org/demo-{}",
        row.strip_prefix("holder|test:subject|").unwrap()
    )
}

fn row_key(row: &str) -> String {
    format!(
        "agent:{AGENT}|bot:github_app:20418|repository:{}",
        repo(row)
    )
}

fn action_id(name: &str) -> &str {
    match name {
        "read" => "github.actions.job_log",
        "write" => "close",
        _ => panic!("unknown vector action: {name}"),
    }
}

async fn replay_published_effective_sets(vectors: &Value) {
    for case in vectors["effective"].as_array().unwrap() {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let guard = FleetRecordGuard::new(MACHINE.into());
        let reports = Reports::default();
        let secret = key(3);
        let signer = device(&secret);
        let calls = Cell::new(0);
        let book = Book {
            keys: vec![public(&secret, None)],
            calls: &calls,
        };
        let now = case["now_ms"].as_u64().unwrap();
        for g in case["grants"].as_array().unwrap() {
            let mut input = grant_input(1);
            input.grant_id = text(&g["grant_id"]).into();
            input.expires_at_ms = g["expires_at_ms"].as_i64();
            input.replaces = serde_json::from_value(g["replaces"].clone()).unwrap();
            let prototype = input.rows.pop().unwrap();
            for row in g["rows"].as_array().unwrap() {
                assert_eq!(row["subject"], "test:subject");
                let mut mapped = prototype.clone();
                let resource = mapped.resource.as_mut().unwrap();
                resource.key = repo(text(&row["row_key"]));
                resource.label = resource.key.strip_prefix("github:").unwrap().into();
                mapped.actions = row["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| action(action_id(text(name)), "v1"))
                    .collect();
                input.rows.push(mapped);
            }
            let (record, payload) = grant(input, g["issued_at_ms"].as_u64().unwrap(), now + 100);
            let bytes = signed(&record, Some(&payload), &signer, &secret);
            deliver(&guard, &store, &bytes, now, &book, &reports).await;
            assert_eq!(
                store
                    .fleet_held_record(&record_key(&record))
                    .unwrap()
                    .unwrap()
                    .phase,
                RecordPhase::Accepted,
                "{}",
                case["name"]
            );
        }
        for removal in case["removals"].as_array().unwrap() {
            let mut cancels = removal["cancels"].clone();
            for cancel in cancels.as_array_mut().unwrap() {
                if let Some(row) = cancel.get_mut("row_key") {
                    *row = row_key(text(row)).into();
                }
                if let Some(action) = cancel.get_mut("action_id") {
                    *action = action_id(text(action)).into();
                }
                if let Some(subject) = cancel.get_mut("subject") {
                    assert_eq!(*subject, "test:subject");
                    *subject = "bot:github_app:20418".into();
                }
            }
            let id = text(&removal["id"]).strip_prefix('0').unwrap();
            let record = Record::Revoke(Revoke {
                id: format!("f{id}"),
                fleet_id: FLEET.into(),
                issuer: "claustrum".into(),
                computers: Computers::Fleet,
                issued_at_ms: removal["issued_at_ms"].as_u64().unwrap(),
                cancels: serde_json::from_value(cancels).unwrap(),
            });
            let bytes = signed(&record, None, &signer, &secret);
            assert_eq!(
                deliver(&guard, &store, &bytes, now, &book, &reports).await,
                applied(),
                "{}",
                case["name"]
            );
        }
        let effective = guard
            .recheck(
                &store,
                || now,
                Recheck::LocalChange,
                unexpected_keybook(),
                &reports,
            )
            .await
            .unwrap();
        let expected = case["expected"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(row, actions)| {
                (
                    row_key(row),
                    actions
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(name, ids)| {
                            (
                                action_id(name).into(),
                                serde_json::from_value(ids.clone()).unwrap(),
                            )
                        })
                        .collect(),
                )
            })
            .collect();
        assert_eq!(effective, EffectiveSet(expected), "{}", case["name"]);
    }
}
