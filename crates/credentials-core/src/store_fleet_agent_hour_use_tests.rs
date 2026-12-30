use super::*;
use crate::store::fleet_records::{
    discard_for_recovery, RecordKey, RecordPhase, SecretCatchUpStatus,
};

const DAY_31: i64 = 31 * DAY;
const REMOTE: &str = "44444444444444444444444444444444";
const FONSO: &str = "agent-A";

struct SignedHour {
    card: OpenCard,
    key: RecordKey,
    answer: Value,
    bytes: Vec<u8>,
    start: i64,
}

impl SignedHour {
    fn for_card(store: &EncryptedStore, mode: FleetCardMode, workers: bool) -> Self {
        // The daemon records the verified stamp before it asks the store for a card.
        store
            .record_secret_head_stamp(VerifiedAgentStamp::Head {
                scope: &asking(),
                agent_id: Some(FONSO),
            })
            .unwrap();
        let (card, body) = filed(store, workers, mode);
        Self::from_filed(card, &body, mode)
    }

    fn from_filed(card: OpenCard, body: &Value, mode: FleetCardMode) -> Self {
        let (record, bytes, start) = if mode == FleetCardMode::Old {
            let (record, payload) = alternative(body, 0);
            let bytes = sign_filed_grant(&record, &payload, &approver());
            (record, bytes, NOW)
        } else {
            let start = NOW + 23 * HOUR;
            let (record, _, bytes) = signed_hour(body, start);
            (record, bytes, start)
        };
        let key = RecordKey {
            id: grant(&record).id,
            digest: fingerprint(&record),
        };
        let answer = choice(body, &key.id, &bytes);
        Self {
            card,
            key,
            answer,
            bytes,
            start,
        }
    }

    async fn accept(&self, guard: &FleetRecordGuard, store: &EncryptedStore, at: i64) {
        page(store, &self.answer, at).unwrap();
        let result = deliver(guard, store, &self.bytes, at, Some(book())).await;
        assert_eq!(result.state, ResultState::Applied, "{result:?}");
        assert!(self.accepted(store));
    }

    fn accepted(&self, store: &EncryptedStore) -> bool {
        store
            .fleet_held_record(&self.key)
            .unwrap()
            .is_some_and(|row| row.phase == RecordPhase::Accepted)
    }

    fn visible(&self, store: &EncryptedStore, at: i64) -> bool {
        store.secret_permissions_list(Some(FONSO), at).unwrap()["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["fleet"]["grant_id"] == self.key.id)
    }

    fn serves(&self, store: &EncryptedStore, machine: &str, at: i64) -> bool {
        store
            .with_fleet_record_transaction(|tx| {
                Ok(FleetRecordGuard::new(machine.into())
                    .fleet_secret_use_candidates(tx, at as u64, |grant, _| grant.key == self.key)?
                    .len()
                    == 1)
            })
            .unwrap()
    }
}

fn roll_epoch(store: &EncryptedStore) {
    let mut scope = asking();
    scope.epoch += 1;
    store
        .record_secret_head_stamp(VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: Some(FONSO),
        })
        .unwrap();
}

fn recover_records(root: &TestTempDir, store: EncryptedStore, restored_at: i64) -> EncryptedStore {
    // Use the record transaction that recovery runs, with a fixed restore clock.
    store
        .fenced_write(|tx| discard_for_recovery(tx, restored_at))
        .unwrap();
    let store = reopen(root, store);
    store.fleet_records_caught_up(FLEET, 9).unwrap();
    store
}

fn sweep_after_close(store: &EncryptedStore, hour: &SignedHour, cleanup: bool) {
    let after = hour.card.expires_at_ms.max(hour.start + HOUR);
    store
        .sweep_agent_card_filings(after + if cleanup { DAY_31 } else { 0 }, false)
        .unwrap();
    assert_eq!(rows(store, "secret_pending_answers"), 0);
}

#[tokio::test]
async fn rollback_uses_the_kept_card_to_distinguish_hours_before_and_after_recovery() {
    for mode in [FleetCardMode::Old, FleetCardMode::GrantHour] {
        for cleanup in [false, true] {
            let (root, store) = vault("hour-use-rollback");
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let hour = SignedHour::for_card(&store, mode, false);
            let start = hour.start;
            hour.accept(&guard, &store, start + 1).await;
            let early = mode == FleetCardMode::Old;
            assert!(state(&store, &hour.card).active);
            assert_eq!(hour.serves(&store, SSH_MACHINE, start - 1), early);
            assert_eq!(hour.visible(&store, start - 1), early);
            assert!(hour.serves(&store, SSH_MACHINE, start));

            roll_epoch(&store);
            assert!(!state(&store, &hour.card).active);
            assert_eq!(hour.serves(&store, SSH_MACHINE, start - 1), early);
            sweep_after_close(&store, &hour, cleanup);
            let cards = i64::from(!cleanup);
            assert_eq!(rows(&store, "secret_agent_cards"), cards);
            let early = early && !cleanup;
            assert_eq!(hour.serves(&store, SSH_MACHINE, start - 1), early);
            assert_eq!(hour.visible(&store, start - 1), early);
            assert!(hour.serves(&store, SSH_MACHINE, start));

            let store = recover_records(&root, store, start + 2);
            assert!(!hour.accepted(&store));
            assert!(store
                .fleet_card_answer_containers(start - 1)
                .unwrap()
                .is_empty());
            deliver(&guard, &store, &hour.bytes, start - 1, Some(book())).await;
            assert!(hour.accepted(&store));
            assert_eq!(rows(&store, "secret_agent_cards"), cards);
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_agent_cards WHERE active=1"
                ),
                0
            );
            assert_eq!(hour.serves(&store, SSH_MACHINE, start - 1), early);
            assert_eq!(hour.visible(&store, start - 1), early);
            assert!(hour.serves(&store, SSH_MACHINE, start));
        }
    }
}

#[tokio::test]
async fn recovered_hours_obey_the_verifier_bound_and_keep_both_signed_endpoints() {
    for cleanup in [false, true] {
        for ahead in [1, 300_000, 300_001] {
            let (root, store) = vault("hour-use-recovery-bound");
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, true);
            let start = hour.start;
            // Delayed receipt must not make the grant last later than the signed hour.
            hour.accept(&guard, &store, start + 701).await;
            assert!(hour.serves(&store, SSH_MACHINE, start + HOUR - 1));
            assert!(!hour.serves(&store, SSH_MACHINE, start + HOUR));
            roll_epoch(&store);
            sweep_after_close(&store, &hour, cleanup);
            let store = recover_records(&root, store, start + 702);
            let cards = i64::from(!cleanup);
            assert!(!hour.accepted(&store));
            let first = deliver(&guard, &store, &hour.bytes, start - ahead, Some(book())).await;
            assert!(!hour.serves(&store, SSH_MACHINE, start - 1));
            if ahead > 300_000 {
                assert_eq!(first.reason.as_deref(), Some("issued_in_future"));
                assert_eq!(
                    deliver(&guard, &store, &hour.bytes, start, None).await,
                    first
                );
                assert!(!hour.accepted(&store));
                assert!(!hour.serves(&store, SSH_MACHINE, start));
            } else {
                assert!(hour.accepted(&store));
                assert!(hour.serves(&store, SSH_MACHINE, start));
                assert!(hour.serves(&store, SSH_MACHINE, start + HOUR - 1));
                assert!(!hour.serves(&store, SSH_MACHINE, start + HOUR));
            }
            assert_eq!(rows(&store, "secret_agent_cards"), cards);
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_agent_cards WHERE active=1"
                ),
                0
            );
        }
    }
}

fn use_from(
    store: &EncryptedStore,
    machine: &str,
    scope: AskingScope,
    agent: &str,
    at: i64,
) -> bool {
    let mut call = agent_call(scope.clone(), api_target("/v1/models"));
    call.agent_id = Some(agent.into());
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(agent),
    };
    match store
        .fleet_agent_use(Some(machine), stamp, &call, || at)
        .unwrap()
    {
        FleetAgentUse::Released(_) => true,
        FleetAgentUse::ApprovalRequired { .. } => false,
        FleetAgentUse::ForwardedMode => panic!("expected a fleet vault"),
    }
}

fn competing_card(store: &EncryptedStore, at: i64) -> OpenCard {
    let mut scope = asking();
    scope.scope_ref = "competing-chat".into();
    let call = agent_call(scope.clone(), api_target("/v1/models"));
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some(FONSO),
    };
    waiting(
        store
            .fleet_agent_use_with_card_mode(
                SSH_MACHINE,
                stamp,
                &scope,
                &call,
                true,
                FleetCardMode::GrantHour,
                || at,
            )
            .unwrap(),
    )
}

#[tokio::test]
async fn competing_questions_and_epoch_changes_only_cancel_before_acceptance() {
    for by_epoch in [true, false] {
        for stage in 0..4 {
            let (root, store) = vault("hour-use-closing-order");
            let guard = FleetRecordGuard::new(SSH_MACHINE.into());
            let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, false);
            let at = hour.start + 1;
            let close = |store: &EncryptedStore, now| {
                if by_epoch {
                    roll_epoch(store);
                } else {
                    assert_ne!(competing_card(store, now), hour.card);
                }
                assert!(
                    !state(store, &hour.card).active,
                    "epoch change: {by_epoch}, stage: {stage}"
                );
            };

            // Opening an unrelated chat does not cancel the original question.
            let mut unrelated = asking();
            unrelated.scope_ref = "unrelated-chat".into();
            unrelated.epoch += 1;
            store
                .record_secret_head_stamp(VerifiedAgentStamp::Head {
                    scope: &unrelated,
                    agent_id: Some(FONSO),
                })
                .unwrap();
            ask_for(&store, "unrelated-fonso", hour.start - 2, 1);
            assert!(state(&store, &hour.card).active);
            if stage == 0 {
                close(&store, hour.start - 1);
            }
            if stage == 1 {
                let result = deliver(&guard, &store, &hour.bytes, hour.start, Some(book())).await;
                assert_eq!(result.reason.as_deref(), Some("answer_pending"));
                close(&store, at);
            }
            page(&store, &hour.answer, at).unwrap();
            if stage >= 2 {
                let result = deliver(&guard, &store, &hour.bytes, at, None).await;
                assert_eq!(result.reason.as_deref(), Some("keybook_unavailable"));
                assert!(state(&store, &hour.card).pinned.is_some());
            }
            assert!(!hour.accepted(&store));
            let store = reopen(&root, store);
            if stage == 2 {
                close(&store, at + 1);
            }
            recheck(&guard, &store, at + 2, book()).await;
            if stage == 3 {
                assert!(hour.accepted(&store));
                close(&store, at + 3);
            }
            page(&store, &hour.answer, at + 4).unwrap();
            deliver(&guard, &store, &hour.bytes, at + 4, Some(book())).await;
            assert_eq!(hour.accepted(&store), stage == 3);
            let mut other = asking();
            other.scope_ref = "third-chat".into();
            assert_eq!(
                use_from(&store, SSH_MACHINE, other, FONSO, at + 4),
                stage == 3
            );
            assert!(!state(&store, &hour.card).active);
        }
    }
}

#[tokio::test]
async fn a_press_timed_hour_serves_its_fonso_on_this_computer_and_does_not_replace_permanent() {
    let (_root, store) = vault("hour-use-reach");
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, true);
    let at = hour.start + 1;
    hour.accept(&guard, &store, at).await;

    let mut other = asking();
    other.scope_ref = "another-chat".into();
    assert!(use_from(&store, SSH_MACHINE, other.clone(), FONSO, at));
    assert!(!use_from(&store, REMOTE, other.clone(), FONSO, at));
    let mut different_agent = other.clone();
    different_agent.scope_ref = "different-fonso".into();
    assert!(!use_from(
        &store,
        SSH_MACHINE,
        different_agent,
        "agent-B",
        at
    ));

    store
        .record_secret_head_stamp(VerifiedAgentStamp::Head {
            scope: &other,
            agent_id: Some(FONSO),
        })
        .unwrap();
    let mut worker = other.clone();
    worker.scope_ref = "worker-chat".into();
    worker.kind = "worker".into();
    let mut call = agent_call(worker.clone(), api_target("/v1/models"));
    call.worker_parent = Some(other.clone());
    let stamp = VerifiedAgentStamp::Worker {
        scope: &worker,
        linked_parent: Some(&other),
        on_behalf_of_agent: Some(FONSO),
    };
    assert!(matches!(
        store
            .fleet_agent_use(Some(SSH_MACHINE), stamp, &call, || at)
            .unwrap(),
        FleetAgentUse::ApprovalRequired { .. }
    ));

    // Test coexistence on a vault where the permanent choice has already been accepted.
    let (_permanent_root, store) = vault("hour-use-permanent");
    let first = competing_card(&store, NOW - 10);
    let first_body = store
        .claim_agent_card_filing(&first.request_id, NOW - 10, false, false)
        .unwrap()
        .unwrap()
        .body;
    store
        .record_agent_card_filing(&first.request_id, Some("permanent-question"), false, false)
        .unwrap();
    let (record, payload) = alternative(&first_body, 0);
    let bytes = sign_filed_grant(&record, &payload, &approver());
    let mut permanent_answer = choice(&first_body, &grant(&record).id, &bytes);
    permanent_answer["elicitation_id"] = json!("permanent-question");
    permanent_answer["answered_at_ms"] = json!(NOW - 9);
    page(&store, &permanent_answer, NOW - 9).unwrap();
    assert_eq!(
        deliver(&guard, &store, &bytes, NOW - 9, Some(book()))
            .await
            .state,
        ResultState::Applied
    );
    let card = competing_card(&store, NOW);
    assert_ne!(card, first);
    let body = file(&store, &card, false);
    let hour = SignedHour::from_filed(card, &body, FleetCardMode::GrantHour);
    hour.accept(&guard, &store, hour.start + 1).await;
    assert!(hour.serves(&store, SSH_MACHINE, hour.start + HOUR - 1));
    assert!(!hour.serves(&store, SSH_MACHINE, hour.start + HOUR));
    assert!(use_from(
        &store,
        SSH_MACHINE,
        other,
        FONSO,
        hour.start + HOUR
    ));
    let accepted = store
        .with_fleet_record_transaction(|tx| tx.accepted_grants(FLEET))
        .unwrap();
    assert_eq!(accepted.len(), 2);
    assert!(accepted.iter().all(|grant| grant.replaces.is_empty()));
}

#[tokio::test]
async fn the_same_fleet_account_move_pauses_an_hour_without_ending_or_extending_it() {
    let (_root, store) = vault("hour-use-account-move");
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, false);
    let at = hour.start + 1;
    hour.accept(&guard, &store, at).await;
    store
        .record_confirmed_account("fixture-account-alpha")
        .unwrap();
    assert!(hour.serves(&store, SSH_MACHINE, at));

    store.record_removal_from_account(true).unwrap();
    assert!(!hour.serves(&store, SSH_MACHINE, at + 1));
    assert!(hour.accepted(&store));
    assert!(hour.visible(&store, at + 1));

    store
        .record_confirmed_account("fixture-account-beta")
        .unwrap();
    store.record_removal_from_account(false).unwrap();
    assert!(hour.serves(&store, SSH_MACHINE, at + 2));
    assert!(hour.serves(&store, SSH_MACHINE, hour.start + HOUR - 1));
    assert!(!hour.serves(&store, SSH_MACHINE, hour.start + HOUR));
}

#[tokio::test]
async fn a_clock_rollback_holds_an_accepted_hour_instead_of_confirming_its_removal() {
    let (_root, store) = vault("hour-use-held");
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, false);
    hour.accept(&guard, &store, hour.start + 1).await;
    let state = |time| {
        store
            .fleet_secret_grant_states(SSH_MACHINE, std::slice::from_ref(&hour.key), time)
            .unwrap()[0]["state"]
            .clone()
    };
    assert_eq!(state(hour.start + 1), "live");
    assert_eq!(state(hour.start - 1), "held");
    assert_eq!(state(hour.start - HOUR), "held");
    assert_eq!(state(hour.start), "live");
    assert_eq!(state(hour.start + HOUR), "absent");
}

#[tokio::test]
async fn an_accepted_hour_can_be_revoked_while_the_clock_is_before_its_signed_start() {
    for by_deletion in [false, true] {
        let (_root, store) = vault("hour-use-revoke-before-start");
        let guard = FleetRecordGuard::new(SSH_MACHINE.into());
        let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, false);
        let start = hour.start;
        hour.accept(&guard, &store, start + 1).await;
        assert!(!hour.visible(&store, start - 1));
        if by_deletion {
            store
                .with_fleet_record_transaction(|tx| {
                    crate::fleet_record_guard::remove_deleted_secret_grants(
                        tx,
                        AGENT_SECRET_INCARNATION,
                        Some(SSH_MACHINE),
                        (start - 1) as u64,
                    )
                })
                .unwrap();
        } else {
            assert_eq!(
                store
                    .secret_permissions_revoke_on_machine(
                        &hour.key.id,
                        "operator",
                        start - 1,
                        Some(SSH_MACHINE)
                    )
                    .unwrap(),
                json!({"outcome":"revoked"})
            );
        }
        let pending = store
            .next_local_fleet_revoke(SSH_MACHINE, "")
            .unwrap()
            .unwrap();
        let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
            panic!("expected a revoke")
        };
        assert_eq!(
            revoke.cancels,
            [cortexkit_fleet_records::Cancel::Grant {
                grant_id: hour.key.id.clone(),
                row_key: None,
                action_id: None
            }]
        );
        assert!(!hour.serves(&store, SSH_MACHINE, start));
        assert!(!hour.visible(&store, start));
    }
}

struct RemoteBook([u8; 32]);

impl KeyBook for RemoteBook {
    fn device(&self, id: &str) -> Option<DeviceKey> {
        book().device(id)
    }

    fn computer(&self, id: &str) -> Vec<[u8; 32]> {
        if id == REMOTE {
            vec![self.0]
        } else {
            Vec::new()
        }
    }
}

#[tokio::test]
async fn another_vault_can_list_and_remove_an_exact_hour_copy_but_cannot_serve_it() {
    use crate::fleet_record_guard::sign_record;
    use cortexkit_fleet_records::{encode_container, Cancel};

    let (_root, store) = vault("hour-use-copy-original");
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let hour = SignedHour::for_card(&store, FleetCardMode::GrantHour, false);
    let at = hour.start + 1;
    hour.accept(&guard, &store, at).await;
    let remote_guard = FleetRecordGuard::new(REMOTE.into());
    for knows_approver in [false, true] {
        let (_remote_root, remote) = rig("hour-use-copy-receiver", 71);
        remote.fenced_write(|tx| {
            tx.execute_batch("UPDATE secret_permission_state SET mode='fleet';
                INSERT INTO secret_switch_runs
                    (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
                    VALUES ('fixture-run', 'single', x'00', 1, 1);")?;
            tx.execute("INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)", [FLEET])
        }).unwrap();
        assert_eq!(
            remote
                .with_fleet_record_transaction(|tx| tx.current_fleet())
                .unwrap(),
            FLEET
        );
        assert_eq!(
            remote.fleet_secret_inert_listing().unwrap().catch_up,
            SecretCatchUpStatus::Complete
        );
        let keys = if knows_approver {
            book()
        } else {
            Book(Vec::new())
        };
        let reply = deliver(&remote_guard, &remote, &hour.bytes, at, Some(keys)).await;
        assert_eq!(reply.reason.as_deref(), Some("wrong_computer"));
        let copies = remote.fleet_secret_inert_listing().unwrap().copies;
        assert!(hour.serves(&store, SSH_MACHINE, at));
        assert!(!hour.serves(&remote, REMOTE, at));
        assert!(!hour.visible(&remote, at));
        if !knows_approver {
            assert!(copies.is_empty());
            assert!(remote_guard.recheck_work(&remote, at as u64).unwrap().retry);
            continue;
        }
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].key, hour.key);
        assert_eq!(copies[0].fleet_id, FLEET);
        assert_eq!(copies[0].target_computer_id, SSH_MACHINE);
        assert_eq!(copies[0].expires_at_ms, Some(hour.start + HOUR));
        assert!(!copies[0].removed);

        remote.ensure_fleet_keys(at).unwrap();
        assert_eq!(
            remote
                .secret_permissions_revoke_on_machine(
                    &hour.key.id,
                    "operator",
                    at + 1,
                    Some(REMOTE)
                )
                .unwrap(),
            json!({"outcome":"revoked"})
        );
        assert!(hour.serves(&store, SSH_MACHINE, at + 1));
        let pending = remote.next_local_fleet_revoke(REMOTE, "").unwrap().unwrap();
        let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
            panic!("expected a revoke")
        };
        assert_eq!(revoke.computers, Computers::Fleet);
        assert_eq!(
            revoke.cancels,
            [Cancel::Grant {
                grant_id: hour.key.id.clone(),
                row_key: None,
                action_id: None
            }]
        );
        let signed = sign_record(
            &remote,
            Some(&remote_guard),
            &URL_SAFE_NO_PAD.encode(&pending.record),
            (at + 2) as u64,
        )
        .unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signed.signature_b64url).unwrap();
        let bytes =
            encode_container(&Record::Revoke(revoke), &signed.signer, &signature, None).unwrap();
        let key = remote.get(crate::fleet::RECORD_KEY_ID).unwrap();
        let public = crate::signing::ed25519_public_bytes(
            std::str::from_utf8(key.payload.expose()).unwrap(),
        )
        .unwrap();
        let answer = guard
            .deliver(
                &store,
                &bytes,
                || (at + 2) as u64,
                ready(Some(RemoteBook(public))),
                &IgnoreReports,
            )
            .await
            .unwrap();
        assert_eq!(answer.state, ResultState::Applied);
        assert!(!hour.serves(&store, SSH_MACHINE, at + 2));
        assert!(!use_from(&store, SSH_MACHINE, asking(), FONSO, at + 2));
    }
}
