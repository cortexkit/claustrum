use super::*;
use crate::{fleet::RECORD_KEY_ID, signing::ed25519_public_bytes};
use cortexkit_fleet_records::{Deny, DenyLift, Kind, LiftedDeny, Setting, SettingSubject};
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::params;

const NOW: u64 = 1_700_000_000_000;

fn as_revoke(record: Record) -> Revoke {
    let Record::Revoke(revoke) = record else {
        panic!("expected a revoke record");
    };
    revoke
}

fn other_issuer_revoke() -> Revoke {
    Revoke {
        issuer: "plexus".into(),
        ..as_revoke(revoke(2, NOW, vec![cancel(1)]))
    }
}

fn deny() -> Deny {
    Deny {
        id: id(3),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        payload_digest: records::fingerprint(DENY_PAYLOAD),
        issued_at_ms: NOW,
    }
}

const DENY_PAYLOAD: &[u8] = br#"{"forbids":"test-only"}"#;

fn public_key(store: &EncryptedStore) -> [u8; 32] {
    let key = store.get(RECORD_KEY_ID).unwrap();
    ed25519_public_bytes(std::str::from_utf8(key.payload.expose()).unwrap()).unwrap()
}

fn verify_computer_signature(
    store: &EncryptedStore,
    record: &Record,
    machine: &str,
    signed: &SignedRecord,
) {
    assert_eq!(
        signed.signer,
        Signer::Computer {
            box_id: machine.into()
        }
    );
    let input = records::signing_input(record, &signed.signer);
    let signature = URL_SAFE_NO_PAD.decode(&signed.signature_b64url).unwrap();
    let verifying_key = UnparsedPublicKey::new(&ED25519, public_key(store));
    assert!(verifying_key.verify(&input, &signature).is_ok());
    assert!(verifying_key
        .verify(&record.canonical_bytes().unwrap(), &signature)
        .is_err());
}

#[test]
fn revoke_sign_checks_machine_address_fleet_time_and_intent_in_order() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let check = |guard, revoke, code, class| {
        assert_eq!(
            sign_record(
                &store,
                guard,
                &record_sign_input(&Record::Revoke(revoke)),
                NOW
            )
            .unwrap_err(),
            RecordSignRefusal { code, class },
        );
    };

    let mut revoke = as_revoke(revoke(2, NOW + 300_001, vec![cancel(1)]));
    revoke.computers = Computers::Listed(vec![OTHER.into()]);
    check(None, revoke.clone(), "machine_id_unavailable", "transient");
    check(
        Some(&guard),
        revoke.clone(),
        "revoke_not_addressed",
        "permanent",
    );
    revoke.computers = Computers::Listed(vec![MACHINE.into(), OTHER.into()]);
    check(
        Some(&guard),
        revoke.clone(),
        "revoke_not_addressed",
        "permanent",
    );
    revoke.computers = Computers::Listed(vec![MACHINE.into()]);
    check(
        Some(&guard),
        revoke.clone(),
        "no_current_fleet",
        "permanent",
    );
    fleet(&store, FLEET_B);
    check(Some(&guard), revoke.clone(), "fleet_mismatch", "permanent");
    fleet(&store, FLEET);
    check(
        Some(&guard),
        revoke.clone(),
        "issued_in_future",
        "permanent",
    );
    revoke.issued_at_ms = NOW;
    check(Some(&guard), revoke, "revoke_not_requested", "permanent");
}

#[test]
fn revoke_sign_accepts_five_minutes_ahead_and_refuses_one_ms_more() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let sign = |issued_at_ms| {
        let revoke = Revoke {
            issued_at_ms,
            ..other_issuer_revoke()
        };
        sign_record(
            &store,
            Some(&guard),
            &record_sign_input(&Record::Revoke(revoke)),
            NOW,
        )
    };
    assert!(sign(NOW + 300_000).is_ok());
    assert_eq!(
        sign(NOW + 300_001).unwrap_err(),
        RecordSignRefusal {
            code: "issued_in_future",
            class: "permanent",
        }
    );
}

#[test]
fn deny_sign_checks_machine_address_fleet_time_and_issuer_in_order() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let check = |guard, deny: &Deny, code, class| {
        assert_eq!(
            sign_record(
                &store,
                guard,
                &record_sign_input(&Record::Deny(deny.clone())),
                NOW
            )
            .unwrap_err(),
            RecordSignRefusal { code, class },
        );
    };

    let mut deny = Deny {
        issuer: "claustrum".into(),
        computers: Computers::Listed(vec![OTHER.into()]),
        issued_at_ms: NOW + 300_001,
        ..deny()
    };
    check(None, &deny, "machine_id_unavailable", "transient");
    check(Some(&guard), &deny, "deny_not_addressed", "permanent");
    deny.computers = Computers::Listed(vec![MACHINE.into(), OTHER.into()]);
    check(Some(&guard), &deny, "deny_not_addressed", "permanent");
    deny.computers = Computers::Listed(vec![MACHINE.into()]);
    check(Some(&guard), &deny, "no_current_fleet", "permanent");
    fleet(&store, FLEET_B);
    check(Some(&guard), &deny, "fleet_mismatch", "permanent");
    fleet(&store, FLEET);
    check(Some(&guard), &deny, "issued_in_future", "permanent");
    deny.issued_at_ms = NOW;
    check(Some(&guard), &deny, "deny_not_requested", "permanent");
}

#[test]
fn deny_sign_accepts_five_minutes_ahead_and_refuses_one_ms_more() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let sign = |issued_at_ms| {
        let deny = Deny {
            issued_at_ms,
            ..deny()
        };
        let input = record_sign_input(&Record::Deny(deny));
        sign_record(&store, Some(&guard), &input, NOW)
    };
    assert!(sign(NOW + 300_000).is_ok());
    assert_eq!(sign(NOW + 300_001).unwrap_err().code, "issued_in_future");
}

/// The published verifier, with this vault's record key as the only trusted key.
struct ThisComputer([u8; 32]);

impl records::KeyBook for ThisComputer {
    fn device(&self, _: &str) -> Option<DeviceKey> {
        None
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        (box_id == MACHINE).then_some(self.0).into_iter().collect()
    }
}

#[test]
fn a_signed_deny_verifies_on_every_computer_it_names() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let keys = ThisComputer(public_key(&store));

    for (computers, elsewhere) in [
        (Computers::Fleet, true),
        (Computers::Listed(vec![MACHINE.into()]), false),
    ] {
        let record = Record::Deny(Deny {
            computers,
            ..deny()
        });
        let signed = sign_record(&store, Some(&guard), &record_sign_input(&record), NOW).unwrap();
        let signature = URL_SAFE_NO_PAD.decode(&signed.signature_b64url).unwrap();
        let container =
            records::encode_container(&record, &signed.signer, &signature, Some(DENY_PAYLOAD))
                .unwrap();
        let verified = |machine_id| {
            records::verify(
                &container,
                &records::Context {
                    expected_kinds: &[Kind::Deny],
                    fleet_id: FLEET,
                    machine_id,
                    now_ms: NOW,
                    keys: &keys,
                    first_apply: true,
                },
            )
            .is_ok_and(|verified| verified.record == record)
        };
        assert!(verified(MACHINE));
        assert_eq!(verified(OTHER), elsewhere);
    }
}

#[test]
fn a_computer_never_signs_a_lift_or_another_kind_that_gives_access() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let lifted = Record::Deny(deny());
    let lift = Record::DenyLift(DenyLift {
        id: id(4),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        lifts: vec![LiftedDeny {
            deny_id: id(3),
            deny_digest: lifted.canonical_digest().unwrap(),
        }],
        issued_at_ms: NOW,
    });
    let setting = Record::Setting(Setting {
        id: id(5),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        subject: SettingSubject {
            guard: "plexus".into(),
            key: "/example".into(),
        },
        value_digest: "11".repeat(32),
        supersedes: None,
        generation: 1,
        issued_at_ms: NOW,
    });
    let (grant, _) = grant(grant_input(1), NOW, NOW + 100);
    for record in [lift, setting, grant] {
        assert_eq!(
            sign_record(&store, Some(&guard), &record_sign_input(&record), NOW).unwrap_err(),
            RecordSignRefusal {
                code: "record_kind_not_signable",
                class: "permanent",
            },
            "{:?}",
            record.kind(),
        );
    }
}

/// Before the library knew these kinds, a delivery of one was refused as an unknown kind.
#[tokio::test]
async fn a_delivered_deny_or_lift_is_no_kind_of_this_guard_and_changes_nothing() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    fleet(&store, FLEET);
    let secret = key(3);
    let deny = Record::Deny(Deny {
        issuer: "claustrum".into(),
        ..deny()
    });
    let lift = Record::DenyLift(DenyLift {
        id: id(4),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: Computers::Fleet,
        lifts: vec![LiftedDeny {
            deny_id: id(3),
            deny_digest: deny.canonical_digest().unwrap(),
        }],
        issued_at_ms: NOW,
    });
    for (record, payload) in [(deny, Some(DENY_PAYLOAD)), (lift, None)] {
        let bytes = signed(&record, payload, &device(&secret), &secret);
        let reply = guard
            .deliver(&store, &bytes, || NOW, unexpected_keybook(), &reports)
            .await
            .unwrap();
        assert_eq!(reply.reason.as_deref(), Some("kind_invalid"));
    }
    assert!(reports.sent().is_empty());
    assert!(guard.records_held(&store, NOW).unwrap().is_empty());
}

#[test]
fn revoke_sign_matches_intent_bytes_even_after_queue_completion() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let row_key = "ab".repeat(32);
    let revoke = Revoke {
        computers: Computers::Listed(vec![MACHINE.into()]),
        cancels: vec![Cancel::Grant {
            grant_id: id(1),
            row_key: Some(row_key.clone()),
            action_id: None,
        }],
        ..as_revoke(revoke(2, NOW, vec![cancel(1)]))
    };
    let sign = |record| sign_record(&store, Some(&guard), &record_sign_input(record), NOW);
    let record = Record::Revoke(revoke.clone());
    let not_requested = RecordSignRefusal {
        code: "revoke_not_requested",
        class: "permanent",
    };
    assert_eq!(sign(&record).unwrap_err(), not_requested);

    store.with_fleet_record_transaction(|tx| tx.test_execute(
        "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, row_key, fleet_id, issued_at_ms, state)
         VALUES (?1, ?2, ?3, ?4, ?5, 'unbuilt')",
        params![revoke.id, id(1), row_key, FLEET, NOW as i64],
    )).unwrap();
    assert_eq!(sign(&record).unwrap_err(), not_requested);

    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let different_bytes = Record::Revoke(Revoke {
        issued_at_ms: NOW - 1,
        ..revoke.clone()
    });
    assert_eq!(sign(&different_bytes).unwrap_err(), not_requested);
    verify_computer_signature(&store, &record, MACHINE, &sign(&record).unwrap());

    for state in ["accepted", "refused", "signed"] {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE fleet_local_revoke_intents SET state = ?2 WHERE record_id = ?1",
                    params![revoke.id, state],
                )
            })
            .unwrap();
        verify_computer_signature(&store, &record, MACHINE, &sign(&record).unwrap());
    }
    assert_eq!(sign(&different_bytes).unwrap_err(), not_requested);
    fleet(&store, FLEET_B);
    assert_eq!(sign(&record).unwrap_err().code, "fleet_mismatch");
}

#[test]
fn revoke_sign_refuses_an_exact_record_if_its_intent_belongs_to_another_fleet() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let record_id = id(2);
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(FLEET, &id(1), &[], record_id.clone(), Some(MACHINE), NOW)
        })
        .unwrap();
    let queued = store.next_local_fleet_revoke(MACHINE, "").unwrap().unwrap();
    assert_eq!(queued.record_id, record_id);
    let input = URL_SAFE_NO_PAD.encode(&queued.record);
    let sign = || sign_record(&store, Some(&guard), &input, NOW);
    assert!(sign().is_ok());

    // Keep the record bytes intact so the request still names the current fleet. The
    // inconsistent queue row must not authorize it just because the bytes match.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_local_revoke_intents SET fleet_id = ?1 WHERE record_id = ?2",
                params![FLEET_B, record_id],
            )
        })
        .unwrap();
    assert_eq!(
        sign().err(),
        Some(RecordSignRefusal {
            code: "revoke_not_requested",
            class: "permanent",
        })
    );
}

#[test]
fn record_sign_commits_history_before_signing_and_never_signs_if_it_fails() {
    use super::super::record_sign::sign_record_with;

    let records = [
        Record::Revoke(other_issuer_revoke()),
        Record::Deny(deny()),
        Record::Result(ResultRecord {
            guard: "subc".into(),
            ..unreported_result()
        }),
    ];
    for record in records {
        let (dir, _, store) = rig();
        let guard = FleetRecordGuard::new(MACHINE.into());
        fleet(&store, FLEET);
        store.ensure_fleet_keys(1).unwrap();
        let public = public_key(&store);
        let db = rusqlite::Connection::open_with_flags(
            dir.join("store.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let history = || {
            db.query_row(
                "SELECT machine_id, public_key FROM fleet_own_key_history",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
        };
        assert!(matches!(
            history(),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
        let input = record_sign_input(&record);
        let signed = sign_record_with(&store, Some(&guard), &input, NOW, |prepared| {
            assert_eq!(
                history().expect("history must be committed before signing"),
                (MACHINE.into(), public.to_vec())
            );
            prepared.sign_b64url()
        })
        .unwrap();
        assert_eq!(
            sign_record(&store, Some(&guard), &input, NOW)
                .unwrap()
                .signature_b64url,
            signed.signature_b64url
        );

        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "CREATE TRIGGER reject_own_key_history BEFORE INSERT ON fleet_own_key_history
             BEGIN SELECT RAISE(ABORT, 'history unavailable'); END;",
                    [],
                )
            })
            .unwrap();
        assert_eq!(
            sign_record_with(&store, Some(&guard), &input, NOW, |_| panic!(
                "must not sign without the history write"
            ))
            .unwrap_err(),
            RecordSignRefusal {
                code: "store_error",
                class: "transient"
            },
        );
    }
}

#[test]
fn revoke_sign_replays_connected_devices_fleet_revoke_sign_v1() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/callosum/fleet-revoke-sign-v1/cases.json"
    ))
    .unwrap();
    assert_eq!(vectors["version"], "fleet-revoke-sign-v1");
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let machine = "0000000000000000000000000000000a";
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(machine.into());
    fleet(&store, "fixture-fleet");
    store.ensure_fleet_keys(1).unwrap();
    let mut first_signature = None;
    let mut first_key = None;

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let request = &case["request"];
        if name == "status_queued" {
            // Status is served by Connected Devices; the fixture links it to the first record.
            assert_eq!(request["method"], "callosum.fleet_record_status");
            let key: RecordKey = first_key.take().unwrap();
            let target = &case["reply"]["records"][0];
            assert_eq!(
                request["params"]["records"][0],
                serde_json::json!({"id":key.id,"digest":key.digest})
            );
            assert_eq!(
                target["targets"][0],
                serde_json::json!({"machine_id":machine,"state":"queued"})
            );
            continue;
        }
        assert_eq!(request["method"], "callosum.fleet_revoke_sign");
        let bytes = serde_json::to_vec(&request["params"]["record"]).unwrap();
        let record = Record::decode(&bytes).unwrap_or_else(|error| panic!("{name}: {error:?}"));

        let refusal = match name {
            "fleet_accepted" | "self_accepted" | "replay_same" | "old_time_accepted" => None,
            "wrong_scope" => Some("revoke_not_addressed"),
            "future_time" => Some("issued_in_future"),
            "wrong_kind" => Some("record_kind_not_signable"),
            // Connected Devices checks the originating guard before forwarding a record.
            "wrong_issuer" => {
                assert_eq!(case["error"]["message"], "issuer_mismatch");
                assert_ne!(
                    case["caller"],
                    format!(
                        "reserved:{}",
                        request["params"]["record"]["issuer"].as_str().unwrap()
                    )
                );
                continue;
            }
            "unknown_caller" => {
                assert_eq!(case["error"]["code"], "fed_not_authorized");
                assert_eq!(case["caller"], "reserved:unknown-module");
                continue;
            }
            _ => panic!("unexpected case: {name}"),
        };

        let result = sign_record(&store, Some(&guard), &URL_SAFE_NO_PAD.encode(bytes), NOW);
        if let Some(code) = refusal {
            assert_eq!(
                result.unwrap_err(),
                RecordSignRefusal {
                    code,
                    class: "permanent"
                },
                "{name}"
            );
        } else {
            let signed = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
            let key = record_key(&record);
            assert_eq!(
                case["reply"],
                serde_json::json!({"queued":true,"record_id":key.id})
            );
            verify_computer_signature(&store, &record, machine, &signed);
            if name == "fleet_accepted" {
                first_signature = Some(signed.signature_b64url);
                first_key = Some(key);
            } else if name == "replay_same" {
                assert_eq!(Some(signed.signature_b64url), first_signature);
                assert_eq!(Some(key), first_key);
            }
        }
    }
}

#[test]
fn deny_sign_replays_connected_devices_fleet_deny_v1() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/callosum/fleet-deny-v1/cases.json"
    ))
    .unwrap();
    assert_eq!(samples["version"], "fleet-deny-v1");
    let machine = "0000000000000000000000000000000a";
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(machine.into());
    fleet(&store, "fixture-fleet");
    store.ensure_fleet_keys(1).unwrap();
    let sign = |record: &Value| {
        let bytes = serde_json::to_vec(record).unwrap();
        sign_record(&store, Some(&guard), &URL_SAFE_NO_PAD.encode(bytes), NOW)
    };
    let find = |list: &str, name: &str| {
        let cases = samples[list].as_array().unwrap();
        cases.iter().find(|case| case["name"] == name).unwrap()
    };

    assert_eq!(samples["sign"].as_array().unwrap().len(), 14);
    for case in samples["sign"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let record = &case["request"]["params"]["record"];
        let refusal = match name {
            "fleet_accepted" | "self_accepted" | "replay_same" => None,
            "wrong_scope" => Some("deny_not_addressed"),
            "future_time" => Some("issued_in_future"),
            "lift_refused" => Some("record_kind_not_signable"),
            // Connected Devices refuses these itself, before it asks the vault: the caller,
            // the issuer, the payload and an id in use are nothing the vault can see.
            "other_record_same_id"
            | "wrong_issuer"
            | "payload_other_digest"
            | "payload_not_canonical"
            | "unknown_caller"
            | "replay_never_signed" => {
                assert!(case.get("error").is_some(), "{name}");
                continue;
            }
            "status_queued" | "status_never_signed" => {
                assert_eq!(case["request"]["method"], "callosum.fleet_record_status");
                continue;
            }
            _ => panic!("unexpected case: {name}"),
        };
        assert_eq!(case["request"]["method"], "callosum.fleet_deny_sign");
        let result = sign(record);
        if let Some(code) = refusal {
            let expected = RecordSignRefusal {
                code,
                class: "permanent",
            };
            assert_eq!(result.unwrap_err(), expected, "{name}");
            continue;
        }
        let record = Record::decode(&serde_json::to_vec(record).unwrap()).unwrap();
        verify_computer_signature(&store, &record, machine, &result.unwrap());
        assert_eq!(case["reply"]["record_id"], record_key(&record).id);
    }
    // The code that Connected Devices passes on when the vault never signs a record.
    let mut own = find("sign", "fleet_accepted")["request"]["params"]["record"].clone();
    own["issuer"] = "claustrum".into();
    let never = &find("sign", "status_never_signed")["reply"]["records"][0]["targets"][0];
    assert_eq!(never["reason"], sign(&own).unwrap_err().code);

    // The container that Connected Devices delivers is made from the vault's reply.
    let asked = &find("lift_first", "sign_deny")["request"]["params"];
    let signed = sign(&asked["record"]).unwrap();
    let record = Record::decode(&serde_json::to_vec(&asked["record"]).unwrap()).unwrap();
    verify_computer_signature(&store, &record, machine, &signed);
    let container = records::encode_container(
        &record,
        &signed.signer,
        &URL_SAFE_NO_PAD.decode(&signed.signature_b64url).unwrap(),
        Some(
            &URL_SAFE_NO_PAD
                .decode(asked["payload_b64url"].as_str().unwrap())
                .unwrap(),
        ),
    )
    .unwrap();
    let mut container: Value = serde_json::from_slice(&container).unwrap();
    let delivered = &find("lift_first", "deliver_own_deny")["request"]["params"];
    let delivered = URL_SAFE_NO_PAD
        .decode(delivered["container_b64url"].as_str().unwrap())
        .unwrap();
    let mut delivered: Value = serde_json::from_slice(&delivered).unwrap();
    // The samples' signature was made with another test key, so only the rest can match.
    for container in [&mut container, &mut delivered] {
        assert!(container["signature"].take().is_string());
    }
    assert_eq!(container, delivered);
}

#[test]
fn a_removed_computer_signs_no_record_of_any_kind() {
    let (_dir, _, store) = rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    fleet(&store, FLEET);
    store.ensure_fleet_keys(1).unwrap();
    let (grant, _) = grant(grant_input(1), NOW, NOW + 100);
    let records = [
        Record::Result(unreported_result()),
        Record::Revoke(other_issuer_revoke()),
        Record::Deny(deny()),
        grant,
    ];
    let sign = |guard: Option<&FleetRecordGuard>, input: &str| {
        sign_record(&store, guard, input, NOW)
            .map(|_| ())
            .map_err(|refusal| (refusal.code, refusal.class))
    };
    let usual = || {
        records
            .each_ref()
            .map(|record| sign(Some(&guard), &record_sign_input(record)))
    };
    let before = usual();
    assert_eq!(before[1..3], [Ok(()), Ok(())]);

    store.record_removal_from_account(true).unwrap();
    for record in &records {
        for guard in [Some(&guard), None] {
            assert_eq!(
                sign(guard, &record_sign_input(record)),
                Err(("computer_removed", "permanent")),
                "{:?}",
                record.kind(),
            );
        }
    }
    assert_eq!(
        sign(Some(&guard), "e30"),
        Err(("record_invalid", "permanent"))
    );

    store.record_removal_from_account(false).unwrap();
    assert_eq!(usual(), before);
}
