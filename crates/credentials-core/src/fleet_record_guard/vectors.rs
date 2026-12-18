use super::*;

// fleet-records-v1/vectors.json supplies signed wire bytes for the reconciled
// KeyBook and effective-set cases for the guard. Settings and signed result
// verification aren't guard delivery paths. The evaluator's abstract subject
// and action names are mapped to one vault bot and two real vocabulary actions.
// The evaluator allows grant and revoke ids to overlap, so the revoke ids use
// a disjoint prefix when carried as signed vault records.
#[tokio::test]
async fn published_vectors_replay_through_fleet_record_adapters() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/fleet-records-v1/vectors.json"
    ))
    .unwrap();
    verify_published_wire(&vectors);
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

#[tokio::test]
async fn cingulate_grant_card_v23_containers_replay_without_issuer_rewrites() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/cingulate/grant-card-v2.3/cases.json"
    ))
    .unwrap();
    let mut issuers = (0, 0);
    for case in vectors["cases"].as_array().unwrap() {
        let Some(container) =
            case["requester_get"]["reply"]["result"]["grant_container_b64url"].as_str()
        else {
            continue;
        };
        let name = text(&case["case"]);
        let bytes = URL_SAFE_NO_PAD.decode(container).unwrap();
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        let record = &wire["record"];
        let issuer = text(&record["issuer"]);
        let current_fleet = text(&record["fleet_id"]);
        let guard = FleetRecordGuard::new(text(&record["computers"][0]).into());
        let (_dir, storage, store) = rig_at_schema(Some(76));
        fleet(&store, current_fleet);
        let reports = Reports::default();
        let calls = Cell::new(0);
        let book = Book {
            keys: case["signer_public_key_sec1_b64url"]
                .as_str()
                .map(|key| DeviceKey {
                    public_key: URL_SAFE_NO_PAD.decode(key).unwrap(),
                    registered_at_ms: 0,
                    removed_after: None,
                })
                .into_iter()
                .collect(),
            calls: &calls,
        };
        let issued_at_ms = record["issued_at_ms"].as_u64().unwrap();
        if issuer == "plexus" {
            issuers.0 += 1;
            assert_eq!(
                deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await,
                answer("issuer_invalid"),
                "{name}"
            );
            continue;
        }
        assert_eq!(issuer, "claustrum", "{name}");
        issuers.1 += 1;

        let observed = if name == "keep-existing-37-rows" {
            assert_eq!(
                deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await,
                answer("keep_existing_not_covered")
            );
            // Admit the publisher's exact batch id without claiming that the
            // publisher's 37 rows came from this vault's local policy.
            let filed = &case["file"]["params"]["grant"];
            store
                .with_fleet_record_transaction(|tx| {
                    tx.test_execute(
                        "INSERT INTO agent_policy_migration
                     (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
                      payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms)
                     VALUES (1, 'frozen', 1, ?1, ?2, ?3, ?4, ?5, 'filed', 'open', ?6)",
                        rusqlite::params![
                            "00".repeat(32),
                            text(&record["id"]),
                            URL_SAFE_NO_PAD
                                .decode(text(&filed["record_b64url"]))
                                .unwrap(),
                            URL_SAFE_NO_PAD
                                .decode(text(&filed["payload_b64url"]))
                                .unwrap(),
                            record["deliver_until_ms"].as_i64().unwrap(),
                            record["issued_at_ms"].as_i64().unwrap(),
                        ],
                    )
                })
                .unwrap();
            let result = deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await;
            assert_eq!(result.reason.as_deref(), Some("migration_held"), "{name}");
            assert_eq!(
                store
                    .migration_status((issued_at_ms + 1) as i64)
                    .unwrap()
                    .delivery_state
                    .as_deref(),
                Some("received, held: policy_changed")
            );
            result
        } else {
            app(&store, "demo", "20418", Some("agent-example"));
            let result = deliver(&guard, &store, &bytes, issued_at_ms + 1, &book, &reports).await;
            assert_eq!(result.state, ResultState::Applied, "{name}: {result:?}");
            result
        };
        assert!(calls.get() > 0, "{name}: {observed:?}");
        if observed.state == ResultState::Applied {
            drop(store);
            let sqlite = open_sqlite(&storage).unwrap();
            EncryptedStore::migrate(&sqlite).unwrap();
            drop(sqlite);
            let migrated = reopen(&storage);
            let replay = guard
                .deliver(
                    &migrated,
                    &bytes,
                    || issued_at_ms + 2,
                    unexpected_keybook(),
                    &reports,
                )
                .await
                .unwrap();
            assert_eq!(replay.state, ResultState::Applied, "{name}: {replay:?}");
        }
    }
    assert_eq!(issuers, (3, 4));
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
