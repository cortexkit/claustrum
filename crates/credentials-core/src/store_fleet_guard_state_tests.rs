use super::*;
use crate::{store, CredentialKind, MasterKey, VaultRecord};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::json;

#[path = "store_fleet_guard_first_book_tests.rs"]
mod first_book_tests;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BOX: &str = "vault-box";

fn open(descriptor: &StorageDescriptor) -> EncryptedStore {
    let vault = reopen_unchecked(descriptor);
    vault.prepare_fleet_guard_startup(true, || Ok(())).unwrap();
    vault
}

fn reopen_unchecked(descriptor: &StorageDescriptor) -> EncryptedStore {
    EncryptedStore::open_for_recovery(
        crate::test_support::open_ready_sqlite(descriptor).unwrap(),
        MasterKey::from_bytes([61; 32]),
    )
    .unwrap()
}

fn fixture(label: &str) -> (crate::test_support::TestTempDir, StorageDescriptor) {
    let dir = crate::test_support::TestTempDir::new(label);
    let descriptor = StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    (dir, descriptor)
}

fn rig(
    label: &str,
) -> (
    crate::test_support::TestTempDir,
    StorageDescriptor,
    EncryptedStore,
) {
    let (dir, descriptor) = fixture(label);
    let db = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    let key = MasterKey::from_bytes([61; 32]);
    EncryptedStore::migrate_with_key(&db, &key).unwrap();
    let store = EncryptedStore::open(db, key).unwrap();
    store.fleet_name_current(A).unwrap();
    store.prepare_fleet_guard_startup(true, || Ok(())).unwrap();
    (dir, descriptor, store)
}

/// The order on a computer that starts a new fleet: key, name, and only then a named book.
/// The books are Connected Devices' recording of such a computer.
#[test]
fn a_first_computer_mints_its_first_key_before_the_book_can_name_the_fleet() {
    const MYSELF: &str = "fed-computer:11111111111111111111111111111111";
    let (_dir, descriptor) = fixture("guard-first-computer");
    let db = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    let key = MasterKey::from_bytes([61; 32]);
    EncryptedStore::migrate_with_key(&db, &key).unwrap();
    let vault = EncryptedStore::open(db, key).unwrap();
    vault.learn_federation_self_member_if_unset(MYSELF).unwrap();
    vault.ensure_fleet_keys(1).unwrap();
    vault.prepare_fleet_guard_startup(true, || Ok(())).unwrap();
    let mint = || vault.fleet_epoch_mint(&[MYSELF.into()], &[]);
    let commit = |minted: crate::fleet::FleetMint| {
        vault
            .fleet_epoch_commit(minted.epoch, &minted.mint_id)
            .unwrap();
    };

    let recorded: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/callosum/key-book-first-computer-v1/cases.json"
    ))
    .unwrap();
    let submit_recorded = |name: &str| {
        let cases = recorded["cases"].as_array().unwrap();
        let reply = &cases.iter().find(|case| case["name"] == name).unwrap()["reply"];
        let book = GuardBook::decode(reply, reply["box_id"].as_str().unwrap()).unwrap();
        vault
            .submit_fleet_guard_book(&book, || vault.retry_fleet_guard_mark())
            .unwrap();
        book
    };

    submit_recorded("before_the_vault_answers");
    submit_recorded("no_group_yet");
    commit(mint().unwrap());
    // A key that is replaced before the fleet has its name doesn't stop it either.
    commit(mint().unwrap());
    vault.fleet_name_current(A).unwrap();
    let named = submit_recorded("group_named_by_the_first_key");
    assert_eq!(named.fleet().named(), Some(A));
    let third = mint().unwrap();
    assert_eq!(third.epoch, 3);
    commit(third);

    // From now on a book without a name says that this computer left the fleet.
    submit(&vault, json!({"fleet_id": null}));
    assert_eq!(
        mint().unwrap_err(),
        crate::fleet::FleetError::EpochUnavailable
    );
}

#[test]
fn a_named_fleet_without_a_key_can_mint_its_first_one_under_a_book_without_a_name() {
    const MYSELF: &str = "fed-computer:11111111111111111111111111111111";
    let (_dir, _, vault) = rig("guard-named-without-key");
    vault.learn_federation_self_member_if_unset(MYSELF).unwrap();
    vault.ensure_fleet_keys(1).unwrap();
    let mint = || vault.fleet_epoch_mint(&[MYSELF.into()], &[]);

    submit(&vault, json!({"fleet_id": B}));
    assert_eq!(
        mint().unwrap_err(),
        crate::fleet::FleetError::EpochUnavailable,
        "the book names another fleet"
    );
    submit(&vault, json!({"fleet_id": null}));
    assert_eq!(mint().unwrap().epoch, 1);
    assert_eq!(
        mint().unwrap_err(),
        crate::fleet::FleetError::EpochPending,
        "a mint that was never confirmed can be found and discarded"
    );
}

fn book(fields: Value) -> GuardBook {
    let mut value = json!({"box_id": BOX, "devices": [], "computers": []});
    value
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    GuardBook::decode(&value, BOX).expect("valid synthetic book")
}

fn submit(vault: &EncryptedStore, fields: Value) -> BookTransition {
    vault
        .submit_fleet_guard_book(&book(fields), || vault.retry_fleet_guard_mark())
        .unwrap()
}

// Test the eligibility predicate by seeding the row a qualifying catch-up answer stores.
fn caught(vault: &EncryptedStore, fleet: &str, membership: Option<&str>) {
    vault.fenced_write(|tx| {
        tx.execute(
            "INSERT OR IGNORE INTO fleet_guard_state (singleton, mark_number) VALUES (1, randomblob(32))",
            [],
        )?;
        tx.execute(
            "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through, membership, mark_number)
             SELECT ?1, 0, '10', ?2, mark_number FROM fleet_guard_state WHERE singleton = 1
             ON CONFLICT(fleet_id) DO UPDATE SET paused = 0, last_through = '10',
               membership = excluded.membership, mark_number = excluded.mark_number, invalidation_cause = NULL",
            params![fleet, membership],
        )?;
        Ok(())
    }).unwrap();
}

fn allowed(vault: &EncryptedStore, fleet: &str) -> bool {
    vault
        .store
        .with_conn(|conn| vault.shared_fleet_allowed_in(&conn.unchecked_transaction()?, fleet))
        .unwrap()
}

fn former_list(vault: &EncryptedStore, fleet: &str) -> bool {
    vault
        .store
        .with_conn(|conn| vault.former_fleet_list_allowed_in(&conn.unchecked_transaction()?, fleet))
        .unwrap()
}

fn cause(vault: &EncryptedStore, fleet: &str) -> Option<String> {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = ?1",
                [fleet],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
        })
        .unwrap()
}

fn mark(vault: &EncryptedStore) -> Vec<u8> {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT mark_number FROM fleet_guard_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn standing(vault: &EncryptedStore) -> Option<StandingHold> {
    vault.store.with_conn(StandingHold::read).unwrap()
}

fn seed_question(vault: &EncryptedStore) {
    vault
        .fenced_write(|tx| {
            tx.execute_batch(
                "INSERT INTO fleet_guard_question VALUES (1, 'ask', 'fleet', 'M');
         INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('fleet.caught_up_kept_back', '{}', 0);",
            )
        })
        .unwrap();
}

fn question_counts(vault: &EncryptedStore) -> (i64, i64) {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM fleet_guard_question),
                (SELECT count(*) FROM settings WHERE name = 'fleet.caught_up_kept_back')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

fn checked(vault: &EncryptedStore) {
    vault
        .fleet_guard_rechecked(vault.fleet_guard_book_epoch().unwrap())
        .unwrap();
}

fn ask(vault: &EncryptedStore) -> String {
    vault
        .fleet_guard_catch_up_request()
        .unwrap()
        .expect("an open catch-up wait")
}

fn answer(vault: &EncryptedStore, request: Option<&str>) {
    vault.record_fleet_caught_up(Some(A), 42, request).unwrap();
}

#[test]
fn shared_use_checks_a_standing_hold_even_with_an_eligible_row() {
    let (_dir, _, vault) = rig("guard-hold-predicate");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    // Keep book and eligibility constant to test the independent durable hold check.
    vault
        .fenced_write(|tx| {
            tx.execute("UPDATE fleet_guard_state SET hold = 'standing'", [])?;
            Ok(())
        })
        .unwrap();
    assert!(!allowed(&vault, A));
}

#[test]
fn shared_use_requires_the_book_to_name_the_fleet_even_with_an_eligible_row() {
    let (_dir, _, vault) = rig("guard-fleet-predicate");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    submit(&vault, json!({"fleet_id": B, "membership": "M"}));
    // Restore only the stored eligibility; the live book still names B.
    caught(&vault, A, Some("M"));
    assert!(!allowed(&vault, A));
}

#[test]
fn shared_use_requires_the_membership_the_book_names_even_with_an_eligible_row() {
    let (_dir, _, vault) = rig("guard-membership-predicate");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    caught(&vault, A, Some("N"));
    assert!(!allowed(&vault, A));
}

#[test]
fn an_ended_watch_cannot_open_shared_use_when_its_book_finishes_publication() {
    let (_dir, _, vault) = rig("guard-ended-watch-predicate");
    let book = book(json!({"fleet_id": A, "membership": "M"}));
    vault
        .submit_fleet_guard_book(&book, || {
            vault.fleet_guard_watch_ended(true);
            // Isolate the startup gate from any pause caused by the book's transition.
            caught(&vault, A, Some("M"));
            Ok(())
        })
        .unwrap();
    assert!(!allowed(&vault, A));
    vault.submit_fleet_guard_book(&book, || Ok(())).unwrap();
    assert!(allowed(&vault, A));
}

#[test]
fn a_book_and_an_uncorrelated_notice_cannot_open_shared_use_or_release_a_hold() {
    let (_dir, _, vault) = rig("guard-notice-without-question");
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    answer(&vault, None);
    assert!(!allowed(&vault, A));
    submit(
        &vault,
        json!({"fleet_id": A, "membership": "M", "hold": "hold"}),
    );
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    answer(&vault, Some("unknown"));
    assert_eq!(standing(&vault).unwrap().id, "hold");
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    answer(&vault, None);
    assert!(!allowed(&vault, A));
    checked(&vault);
    answer(&vault, Some(&ask(&vault)));
    assert!(allowed(&vault, A));
}

#[test]
fn catch_up_belongs_to_the_membership_and_tokenless_state_is_per_process() {
    for (stored, offered) in [
        (Some("M"), Some("M")),
        (Some("M"), Some("N")),
        (None, Some("M")),
        (Some("M"), None),
        (None, None),
    ] {
        let (_dir, descriptor, vault) = rig("guard-membership-questions");
        caught(&vault, A, stored);
        drop(vault);
        let vault = open(&descriptor);
        let mut fields = json!({"fleet_id": A});
        if let Some(token) = offered {
            fields["membership"] = json!(token);
        }
        submit(&vault, fields.clone());
        if stored.is_some() && stored == offered {
            assert!(allowed(&vault, A));
            assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
            continue;
        }
        assert!(!allowed(&vault, A));
        let request = ask(&vault);
        submit(&vault, fields.clone());
        assert_eq!(
            ask(&vault),
            request,
            "a repeated book and a retry keep the question"
        );
        checked(&vault);
        answer(&vault, Some(&request));
        assert!(allowed(&vault, A));
        assert_eq!(
            vault
                .store
                .with_conn(|conn| conn.query_row(
                    "SELECT membership FROM fleet_paused_fleets WHERE fleet_id = ?1",
                    [A],
                    |r| r.get::<_, Option<String>>(0),
                ))
                .unwrap()
                .as_deref(),
            offered
        );
        vault.fleet_guard_watch_ended(false);
        submit(&vault, fields.clone());
        assert!(allowed(&vault, A));
        assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
        if offered.is_none() {
            drop(vault);
            let vault = open(&descriptor);
            submit(&vault, fields);
            assert!(!allowed(&vault, A));
            assert_ne!(ask(&vault), request);
        }
    }
}

#[test]
fn a_current_tokenless_answer_is_retired_by_a_token_before_it_can_count() {
    let (_dir, _, vault) = rig("guard-first-token");
    submit(&vault, json!({"fleet_id": A}));
    let tokenless = ask(&vault);
    answer(&vault, Some(&tokenless));
    assert_eq!(question_counts(&vault), (1, 1));
    let stale_book = vault.fleet_guard_book_epoch().unwrap();
    submit(&vault, json!({"membership": "M"}));
    assert_eq!(question_counts(&vault), (0, 0));
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    let current = ask(&vault);
    assert_ne!(current, tokenless);
    answer(&vault, Some(&tokenless));
    assert_eq!(ask(&vault), current);
    answer(&vault, Some(&current));
    vault.fleet_guard_rechecked(stale_book).unwrap();
    assert!(!allowed(&vault, A));
    checked(&vault);
    assert!(allowed(&vault, A));
}

#[test]
fn unknown_names_retire_only_the_unanswered_question_and_reopen_asks_anew() {
    let (_dir, _, vault) = rig("guard-unknown-question");
    let fields = json!({"fleet_id": A, "membership": "M"});
    submit(&vault, fields.clone());
    checked(&vault);
    let initial = ask(&vault);
    answer(&vault, None);
    let second = ask(&vault);
    assert_ne!(second, initial);
    answer(&vault, Some("foreign-question"));
    let third = ask(&vault);
    assert_ne!(third, second);
    answer(&vault, Some(&initial));
    assert_eq!(ask(&vault), third);
    vault.fleet_guard_watch_ended(false);
    answer(&vault, Some(&third));
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    submit(&vault, fields);
    let reopened = ask(&vault);
    assert_ne!(third, reopened);
    answer(&vault, Some(&third));
    assert_eq!(ask(&vault), reopened);
    assert!(!allowed(&vault, A));
    checked(&vault);
    answer(&vault, Some(&reopened));
    assert!(allowed(&vault, A));
}

#[test]
fn an_unreadable_book_keeps_the_answer_until_a_current_recheck_commits() {
    let (_dir, _, vault) = rig("guard-unreadable-answer");
    let fields = json!({"fleet_id": A, "membership": "M"});
    submit(&vault, fields.clone());
    checked(&vault);
    let stale = vault.fleet_guard_book_epoch().unwrap();
    let question = ask(&vault);
    assert!(vault.fleet_guard_request_is_current(&question).unwrap());
    vault.fleet_guard_book_unreadable();
    answer(&vault, Some(&question));
    assert_eq!(question_counts(&vault), (1, 1));
    assert_eq!(vault.fleet_guard_catch_up_request().unwrap(), None);
    assert!(!allowed(&vault, A));
    submit(&vault, fields);
    vault.fleet_guard_rechecked(stale).unwrap();
    assert!(!allowed(&vault, A));
    checked(&vault);
    assert_eq!(question_counts(&vault), (0, 0));
    assert!(!vault.fleet_guard_request_is_current(&question).unwrap());
    assert!(allowed(&vault, A));
}

#[test]
fn a_foreign_book_cannot_mint_a_question_for_the_current_fleet() {
    let (_dir, _, vault) = rig("guard-foreign-question");
    submit(&vault, json!({"fleet_id": B, "membership": "M"}));
    assert_eq!(vault.fleet_guard_catch_up_request().unwrap(), None);
    assert_eq!(question_counts(&vault), (0, 0));
}

#[test]
fn a_question_with_an_old_epoch_or_other_membership_cannot_count() {
    for wrong_epoch in [true, false] {
        let (_dir, _, vault) = rig("guard-invalid-question-binding");
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        checked(&vault);
        let request = ask(&vault);
        if wrong_epoch {
            // Leave the cached request in place to isolate the epoch check.
            vault.fleet_guard_gate.live().question_epoch += 1;
        } else {
            vault
                .fenced_write(|tx| {
                    tx.execute("UPDATE fleet_guard_question SET membership = NULL", [])
                })
                .unwrap();
        }
        assert!(!vault.fleet_guard_request_is_current(&request).unwrap());
        answer(&vault, Some(&request));
        assert!(!allowed(&vault, A));
        assert_eq!(question_counts(&vault), (1, 0));
    }
}

#[test]
fn an_unchecked_removal_blocks_a_direct_and_a_deferred_answer() {
    use crate::store::fleet_records::{RecordHeader, RecordKey};
    use cortexkit_fleet_records::{result::State, Kind};
    for reason in ["keybook_unavailable", "fleet_mismatch", "no_current_fleet"] {
        let (_dir, _, vault) = rig("guard-answer-blocked-by-unchecked-removal");
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        checked(&vault);
        let question = ask(&vault);
        let header = RecordHeader {
            key: RecordKey {
                id: "unchecked".into(),
                digest: "digest".into(),
            },
            kind: Kind::Revoke,
            fleet_id: A.into(),
            deliver_until_ms: None,
        };
        vault
            .with_fleet_record_transaction(|tx| {
                tx.hold(
                    &header,
                    b"synthetic",
                    &store::fleet_records::RecordAnswer {
                        state: State::Waiting,
                        reason: Some(reason.into()),
                        superseded_by: None,
                    },
                )
            })
            .unwrap();
        answer(&vault, Some(&question));
        assert_eq!(question_counts(&vault), (1, 1), "{reason}");
        checked(&vault);
        assert!(!allowed(&vault, A), "{reason}");
        assert_eq!(question_counts(&vault), (1, 1), "{reason}");
        vault
            .with_fleet_record_transaction(|tx| {
                tx.update_answer(
                    &header.key,
                    &store::fleet_records::RecordAnswer {
                        state: State::Waiting,
                        reason: Some("signer_unknown".into()),
                        superseded_by: None,
                    },
                )
            })
            .unwrap();
        checked(&vault);
        assert!(allowed(&vault, A), "{reason}");
    }
}

#[test]
fn the_startup_mark_must_be_ready_before_accepting_a_book_or_allowing_shared_use() {
    let (_dir, descriptor, vault) = rig("guard-mark-not-ready");
    drop(vault);
    let vault = reopen_unchecked(&descriptor);
    let fields = json!({"fleet_id": A, "membership": "M"});
    caught(&vault, A, Some("M"));
    assert!(matches!(
        vault.submit_fleet_guard_book(&book(fields.clone()), || Ok(())),
        Err(GuardTransitionError::StillPending)
    ));
    vault.prepare_fleet_guard_startup(true, || Ok(())).unwrap();
    submit(&vault, fields);
    assert!(allowed(&vault, A));
    // Keep an otherwise eligible book and row to isolate the mark publication check.
    vault.fleet_guard_gate.live().startup_mark = StartupMark::Unpublished;
    assert!(!allowed(&vault, A));
}

fn refused_own_removal(vault: &EncryptedStore, fleet: &str, off_target: bool) {
    vault.fenced_write(|tx| {
        if off_target {
            tx.execute(
                "INSERT INTO fleet_secret_off_target_removal_intents
                   (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, completed_at_ms, refused)
                 VALUES (?1, 'other', 'removal', 'digest', x'00', 'grant', 1, 1)", [fleet],
            )?;
        } else {
            tx.execute(
                "INSERT INTO fleet_local_revoke_intents
                   (fleet_id, record_id, grant_id, row_key, issued_at_ms, state, refused)
                 VALUES (?1, 'removal', 'grant', 'row', 1, 'refused', 1)", [fleet],
            )?;
        }
        Ok(())
    }).unwrap();
}

#[test]
fn unresolved_refused_own_removals_delay_each_start_but_not_its_catch_up() {
    for off_target in [false, true] {
        let (_dir, descriptor, vault) = rig("guard-unsigned-start");
        caught(&vault, A, Some("M"));
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        assert!(allowed(&vault, A));
        refused_own_removal(&vault, A, off_target);
        drop(vault);
        for _ in 0..2 {
            let vault = open(&descriptor);
            submit(&vault, json!({"fleet_id": A, "membership": "M"}));
            assert!(!allowed(&vault, A));
            assert_eq!(cause(&vault, A).as_deref(), Some("unresolved_own_removal"));
            checked(&vault);
            answer(&vault, Some(&ask(&vault)));
            assert!(allowed(&vault, A));
        }
    }
}

#[test]
fn retained_evidence_must_match_the_removal_id_and_digest_to_avoid_a_startup_wait() {
    let (_dir, descriptor, vault) = rig("guard-start-signed-removal");
    caught(&vault, A, Some("M"));
    refused_own_removal(&vault, A, true);
    vault
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO fleet_retained_signed_returns
            (fleet_id, record_id, record_digest, container_hash, container)
            VALUES (?1, 'removal', 'other-digest', 'hash', x'01')",
                [A],
            )?;
            assert!(has_unresolved_own_removal(tx, A)?);
            tx.execute(
                "UPDATE fleet_retained_signed_returns SET record_digest = 'digest'",
                [],
            )?;
            assert!(!has_unresolved_own_removal(tx, A)?);
            Ok(())
        })
        .unwrap();
    drop(vault);
    let vault = open(&descriptor);
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
}

#[test]
fn own_removal_count_deduplicates_readable_ids_and_requires_legacy_container_evidence() {
    let (_dir, _, vault) = rig("own-removal-count");
    let count = || {
        vault
            .with_fleet_record_read(|tx| tx.unresolved_own_removal_count(A))
            .unwrap()
    };
    vault.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO fleet_local_revoke_intents
             (fleet_id, record_id, grant_id, issued_at_ms, state, refused, record_digest, record)
             VALUES (?1, 'overlap', 'g', 1, 'refused', 1, 'd', X'01'),
                    (?1, X'FF', 'g', 1, 'refused', 1, NULL, NULL)",
            [A],
        )?;
        tx.execute(
            "INSERT INTO fleet_secret_off_target_removal_intents
             (fleet_id, target_computer_id, record_id, record_digest, record, grant_id, completed_at_ms, refused)
             VALUES (?1, 'target', 'overlap', 'd', X'01', 'g', 2, 1),
                    (?1, 'target', X'FF', 'd', X'01', 'g', 2, 1),
                    (?1, 'target', CAST(X'FF' AS TEXT), 'd', X'01', 'g', 2, 1),
                    (?1, 'target', 'no-container', 'd', X'01', 'g', 2, 1)",
            [A],
        )?;
        tx.execute(
            "INSERT INTO fleet_secret_off_target_revokes (fleet_id, record_id, record_digest, record)
             VALUES (?1, 'no-container', 'd', X'01')", [A],
        )?;
        Ok(())
    }).unwrap();
    assert_eq!(count(), 5);

    vault.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO fleet_held_records (fleet_id, record_id, record_digest, kind, phase, answer)
             VALUES (?1, 'overlap', 'd', ?2, 'held', '{}')",
            params![A, store::fleet_records::encode(&cortexkit_fleet_records::Kind::Revoke)?],
        )?;
        tx.execute(
            "INSERT INTO fleet_record_containers (record_id, record_digest, container_hash, container)
             VALUES ('overlap', 'd', 'hash', X'01')", [],
        )?;
        Ok(())
    }).unwrap();
    assert_eq!(count(), 5);
    // Older accepted rows have the container, but no hash on the intent itself.
    vault
        .fenced_write(|tx| tx.execute("UPDATE fleet_held_records SET phase = 'accepted'", []))
        .unwrap();
    assert_eq!(count(), 4);
}

#[test]
fn held_fleet_builds_its_refused_unbuilt_removal_without_reopening_it() {
    use cortexkit_fleet_records::{Cancel, Computers, Record};
    let (_dir, descriptor, vault) = rig("own-removal-build");
    let id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let grant = "ffffffffffffffffffffffffffffffff";
    let machine = "cccccccccccccccccccccccccccccccc";
    vault.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO fleet_local_revoke_intents
             (fleet_id, record_id, grant_id, issued_at_ms, state) VALUES (?1, ?2, ?3, 10, 'unbuilt')",
            params![A, id, grant],
        )?;
        tx.execute(
            "INSERT INTO fleet_local_revoke_intents
             (fleet_id, record_id, grant_id, issued_at_ms, state) VALUES (?1, X'FF', ?2, 10, 'unbuilt')",
            params![A, "dddddddddddddddddddddddddddddddd"],
        )?;
        store::fleet_records::pause_adopted_fleet(tx, A, B)?;
        // The adopted fleet has since returned to A, leaving its refused intent behind.
        store::fleet_records::pause_adopted_fleet(tx, B, A)
    }).unwrap();
    drop(vault);
    let vault = open(&descriptor);
    let state = || {
        vault
            .store
            .with_conn(|conn| {
                conn.query_row(
        "SELECT state, refused, record FROM fleet_local_revoke_intents WHERE record_id = ?1", [id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?, r.get::<_, Option<Vec<u8>>>(2)?)),
    )
            })
            .unwrap()
    };
    vault.prepare_local_fleet_revokes(machine).unwrap();
    assert_eq!(state(), ("refused".into(), true, None));
    submit(
        &vault,
        json!({"fleet_id": A, "membership": "M", "hold": "H"}),
    );
    vault.prepare_local_fleet_revokes(machine).unwrap();
    let (state, refused, bytes) = state();
    assert_eq!(state, "refused");
    assert!(refused);
    let Record::Revoke(revoke) = Record::decode(&bytes.unwrap()).unwrap() else {
        panic!("expected a revoke")
    };
    assert_eq!(revoke.id, id);
    assert_eq!(revoke.computers, Computers::Listed(vec![machine.into()]));
    assert_eq!(revoke.issued_at_ms, 10);
    assert_eq!(
        revoke.cancels,
        [Cancel::Grant {
            grant_id: grant.into(),
            row_key: None,
            action_id: None
        }]
    );
    assert!(vault
        .next_local_fleet_revoke(machine, "")
        .unwrap()
        .is_none());
    assert_eq!(
        vault
            .with_fleet_record_read(|tx| tx.unresolved_own_removal_count(A))
            .unwrap(),
        2
    );
}

#[test]
fn former_fleet_removals_dont_delay_start_but_adoption_requires_a_new_answer() {
    let (_dir, descriptor, vault) = rig("guard-former-removal");
    caught(&vault, A, Some("M"));
    caught(&vault, B, Some("M"));
    refused_own_removal(&vault, B, true);
    drop(vault);
    let vault = open(&descriptor);
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    vault
        .fenced_write(|tx| {
            assert!(has_unresolved_own_removal(tx, B)?);
            store::fleet_records::pause_adopted_fleet(tx, A, B)?;
            tx.execute(
                "UPDATE settings SET value = ?1 WHERE name = ?2",
                [B, CURRENT_FLEET_SETTING],
            )?;
            Ok(())
        })
        .unwrap();
    vault.fleet_guard_gate.fleet_changed(B);
    submit(&vault, json!({"fleet_id": B, "membership": "M"}));
    assert!(!allowed(&vault, B));
    checked(&vault);
    vault
        .record_fleet_caught_up(Some(B), 1, Some(&ask(&vault)))
        .unwrap();
    assert!(allowed(&vault, B));
}

#[test]
fn startup_publishes_a_mark_mismatch_pause_before_catch_up() {
    let (_dir, descriptor, vault) = rig("guard-mark-start");
    caught(&vault, A, Some("M"));
    let original = mark(&vault);
    drop(vault);
    let vault = reopen_unchecked(&descriptor);
    let result = vault.prepare_fleet_guard_startup(false, || {
        assert_eq!(cause(&vault, A).as_deref(), Some("mark_mismatch"));
        assert_ne!(mark(&vault), original);
        Err(StoreOpError::Store("cannot publish".into()))
    });
    assert!(matches!(result, Err(GuardTransitionError::Publish(_))));
    let rotated = mark(&vault);
    assert!(vault.fleet_guard_catch_up_request().unwrap().is_none());
    vault
        .prepare_fleet_guard_startup(false, || {
            assert_eq!(mark(&vault), rotated);
            Ok(())
        })
        .unwrap();
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(!allowed(&vault, A));
    checked(&vault);
    answer(&vault, Some(&ask(&vault)));
    assert!(allowed(&vault, A));
}

#[test]
fn a_pre_switch_question_cannot_advance_the_switch_directly_or_after_recheck() {
    use store::fleet_records::SecretCatchUpStatus;
    for defer in [false, true] {
        let (_dir, descriptor, vault) = rig("guard-switch-question");
        let fields = json!({"fleet_id": A, "membership": "M"});
        submit(&vault, fields.clone());
        let old = ask(&vault);
        if defer {
            answer(&vault, Some(&old));
            assert_eq!(question_counts(&vault), (1, 1));
        } else {
            checked(&vault);
        }
        vault
            .with_fleet_record_transaction(|tx| {
                tx.test_execute("UPDATE secret_permission_state SET mode = 'fleet'", [])?;
                tx.test_execute(
                    "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline)
                VALUES ('switch', 'home', x'00')",
                    [],
                )?;
                tx.commit_secret_catch_up("switch", 1)
            })
            .unwrap();
        assert_eq!(question_counts(&vault), (0, 0));
        assert_eq!(cause(&vault, A).as_deref(), Some("secret_switch"));
        checked(&vault);
        answer(&vault, Some(&old));
        assert_eq!(
            vault.secret_catch_up_status().unwrap(),
            SecretCatchUpStatus::Pending
        );
        assert!(!allowed(&vault, A));
        let during_switch = ask(&vault);
        vault
            .submit_fleet_guard_book(
                &book(json!({"fleet_id": A, "membership": "M", "hold": "hold"})),
                || {
                    answer(&vault, Some(&during_switch));
                    assert_eq!(
                        vault.secret_catch_up_status().unwrap(),
                        SecretCatchUpStatus::Pending
                    );
                    Ok(())
                },
            )
            .unwrap();
        drop(vault);
        let vault = open(&descriptor);
        answer(&vault, Some(&old));
        submit(&vault, fields);
        let after_restart = ask(&vault);
        assert_ne!(during_switch, after_restart);
        assert_eq!(
            vault.secret_catch_up_status().unwrap(),
            SecretCatchUpStatus::Pending
        );
        checked(&vault);
        answer(&vault, Some(&after_restart));
        assert_eq!(
            vault.secret_catch_up_status().unwrap(),
            SecretCatchUpStatus::Complete
        );
    }
}

#[test]
fn decodes_absent_null_and_named_fleet_without_interpreting_key_rows() {
    assert_eq!(book(json!({})).fleet(), &BookFleet::Absent);
    assert_eq!(
        book(json!({"fleet_id": null, "hold": null})).fleet(),
        &BookFleet::Null
    );
    let value = json!({"box_id": BOX, "fleet_id": A, "devices": [43], "computers": [{}],
        "hold": "hold", "membership": "M"});
    let decoded = GuardBook::decode(&value, BOX).unwrap();
    assert_eq!(decoded.fleet().named(), Some(A));
    assert_eq!(decoded.hold(), Some("hold"));
    assert_eq!(decoded.membership(), Some("M"));

    assert!(GuardBook::decode(&json!([]), BOX).is_none());
    for (field, invalid_values) in [
        ("fleet_id", vec![json!(""), json!(6)]),
        (
            "hold",
            vec![json!(""), json!([]), json!("é".repeat(32) + "x")],
        ),
        ("membership", vec![json!(""), json!(false), Value::Null]),
        ("box_id", vec![json!("another-box"), json!(1), Value::Null]),
        ("devices", vec![json!({}), Value::Null]),
        ("computers", vec![json!({}), Value::Null]),
    ] {
        for invalid in invalid_values {
            let mut unreadable = value.clone();
            unreadable[field] = invalid;
            assert!(
                GuardBook::decode(&unreadable, BOX).is_none(),
                "{field}: {unreadable}"
            );
        }
    }
    for missing in ["box_id", "devices", "computers"] {
        let mut unreadable = value.clone();
        unreadable.as_object_mut().unwrap().remove(missing);
        assert!(
            GuardBook::decode(&unreadable, BOX).is_none(),
            "missing {missing}"
        );
    }
}

#[test]
fn guard_book_hold_accepts_64_bytes_and_refuses_65() {
    let token = "é".repeat(32);
    assert_eq!(book(json!({"hold": token})).hold().unwrap(), token);
    let book = json!({"box_id": BOX, "devices": [], "computers": [], "hold": token + "x"});
    assert!(GuardBook::decode(&book, BOX).is_none());
}

#[test]
fn startup_watch_refusal_and_missing_catch_up_do_not_authorize() {
    let (_dir, _, vault) = rig("guard-startup");
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(!allowed(&vault, A), "a book is not catch-up");
    caught(&vault, A, Some("M"));
    assert!(allowed(&vault, A));
    let epoch = vault.fleet_guard_question_epoch();
    vault.fleet_guard_watch_ended(false);
    assert!(allowed(&vault, A));
    assert_ne!(vault.fleet_guard_question_epoch(), epoch);
    vault.fleet_guard_watch_ended(true);
    submit(&vault, json!({"membership": "M"}));
    assert!(!allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "M"})),
        BookTransition::Unchanged
    );
    assert!(allowed(&vault, A));
    assert!(!allowed(&vault, B));
    vault
        .fenced_write(|tx| {
            tx.execute("DELETE FROM fleet_paused_fleets WHERE fleet_id = ?1", [A])?;
            Ok(())
        })
        .unwrap();
    assert!(!allowed(&vault, A), "the open gate needs a durable row");
}

#[test]
fn absent_fleet_hold_survives_restart_and_a_second_current_fleet() {
    let (_dir, descriptor, vault) = rig("guard-held-restart");
    caught(&vault, A, Some("M"));
    assert!(!allowed(&vault, A));
    submit(&vault, json!({"hold": "before-membership"}));
    assert_eq!(
        standing(&vault),
        Some(StandingHold {
            id: "before-membership".into(),
            fleet: None
        })
    );
    assert_eq!(submit(&vault, json!({})), BookTransition::Unchanged);
    drop(vault);

    let vault = open(&descriptor);
    submit(
        &vault,
        json!({"fleet_id": A, "hold": "before-membership", "membership": "M"}),
    );
    assert!(!allowed(&vault, A));
    assert!(!former_list(&vault, A));
    assert_eq!(standing(&vault).unwrap().fleet.as_deref(), Some(A));
    // Use the adoption transaction's pause and current-fleet write with a synthetic fleet.
    vault
        .fenced_write(|tx| {
            store::fleet_records::pause_adopted_fleet(tx, A, B)?;
            tx.execute(
                "UPDATE settings SET value = ?1 WHERE name = ?2",
                [B, CURRENT_FLEET_SETTING],
            )?;
            Ok(())
        })
        .unwrap();
    vault.fleet_guard_gate.fleet_changed(B);
    submit(
        &vault,
        json!({"fleet_id": B, "hold": "second", "membership": "X"}),
    );
    assert!(!allowed(&vault, A));
    assert!(!allowed(&vault, B));
    assert_eq!(standing(&vault).unwrap().fleet.as_deref(), Some(B));
    submit(
        &vault,
        json!({"fleet_id": B, "hold": null, "membership": "Y"}),
    );
    assert_eq!(standing(&vault), None);
    assert!(!allowed(&vault, B), "release is not catch-up");
    caught(&vault, B, Some("Y"));
    assert!(allowed(&vault, B));
}

#[test]
fn null_and_foreign_books_invalidate_across_restart_without_erasing_the_former_list() {
    for (label, other) in [("guard-null", Value::Null), ("guard-foreign", json!(B))] {
        let (_dir, descriptor, vault) = rig(label);
        caught(&vault, A, Some("M"));
        assert_eq!(
            submit(&vault, json!({"fleet_id": A, "membership": "M"})),
            BookTransition::Unchanged
        );
        assert!(allowed(&vault, A));
        submit(&vault, json!({"fleet_id": other, "membership": "ignored"}));
        assert_eq!(vault.fleet_current_id().unwrap(), A);
        assert!(!allowed(&vault, A));
        assert!(!allowed(&vault, B));
        assert!(former_list(&vault, A));
        assert_eq!(cause(&vault, A).as_deref(), Some("book_fleet"));
        assert_eq!(
            submit(&vault, json!({"membership": "foreign-token"})),
            BookTransition::Unchanged
        );
        drop(vault);

        let vault = open(&descriptor);
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        assert!(!allowed(&vault, A));
        assert!(former_list(&vault, A));
        caught(&vault, A, Some("M"));
        assert!(allowed(&vault, A));
        submit(&vault, json!({"membership": "N"}));
        submit(&vault, json!({"fleet_id": null}));
        assert_eq!(cause(&vault, A).as_deref(), Some("membership"));
        assert!(!former_list(&vault, A));
    }
}

#[test]
fn membership_change_without_a_fleet_retires_once_and_tokenless_catch_up_does_not_survive_restart()
{
    let (_dir, descriptor, vault) = rig("guard-membership");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    seed_question(&vault);
    let epoch = vault.fleet_guard_question_epoch();
    assert_eq!(
        submit(&vault, json!({"membership": "N"})),
        BookTransition::Published
    );
    let next = vault.fleet_guard_question_epoch();
    assert_ne!(next, epoch);
    assert_eq!(question_counts(&vault), (0, 0));
    assert!(!allowed(&vault, A));

    seed_question(&vault);
    let number = mark(&vault);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "N"})),
        BookTransition::Unchanged
    );
    assert_eq!(mark(&vault), number);
    assert_eq!(question_counts(&vault), (1, 1));
    assert_eq!(vault.fleet_guard_question_epoch(), next);
    caught(&vault, A, Some("N"));
    assert!(allowed(&vault, A));

    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Unchanged
    );
    caught(&vault, A, None);
    vault.fleet_guard_watch_ended(false);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Unchanged
    );
    assert!(allowed(&vault, A));
    assert_eq!(
        submit(&vault, json!({"fleet_id": A, "membership": "P"})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
    submit(&vault, json!({"fleet_id": A}));
    caught(&vault, A, None);
    drop(vault);

    let vault = open(&descriptor);
    assert_eq!(
        submit(&vault, json!({"fleet_id": A})),
        BookTransition::Published
    );
    assert!(!allowed(&vault, A));
}

#[test]
fn unpublished_hold_cannot_be_skipped_and_retry_does_not_rewrite_it() {
    let (_dir, descriptor, vault) = rig("guard-hold-fence");
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    assert!(allowed(&vault, A));
    seed_question(&vault);
    let old_number = mark(&vault);
    let hold = book(json!({"fleet_id": A, "membership": "N", "hold": "H"}));
    let release = book(json!({"fleet_id": A, "membership": "P"}));
    let block_writer = |sql| {
        vault
            .store
            .with_conn(|conn| conn.execute_batch(sql))
            .unwrap();
    };
    block_writer(
        "CREATE TEMP TRIGGER fail_guard BEFORE UPDATE ON fleet_guard_state
                  BEGIN SELECT RAISE(ABORT, 'guard test writer failure'); END",
    );
    assert!(matches!(
        vault.submit_fleet_guard_book(&hold, || panic!("writer failed")),
        Err(GuardTransitionError::Store(_))
    ));
    assert_eq!(mark(&vault), old_number);
    assert_eq!(question_counts(&vault), (1, 1));
    assert_eq!(standing(&vault), None);
    assert_eq!(vault.fleet_guard_question_epoch(), None);
    assert!(
        !allowed(&vault, A),
        "the live fence precedes the failed writer"
    );
    assert!(matches!(
        vault.submit_fleet_guard_book(&release, || panic!("hold is pending")),
        Err(GuardTransitionError::StillPending)
    ));

    let local = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"fixture".to_vec(), None);
    vault.create("apikey:local", &local).unwrap();
    assert_eq!(
        vault.get("apikey:local").unwrap().payload.expose(),
        b"fixture"
    );
    assert!(vault
        .with_fleet_record_transaction(|tx| {
            tx.queue_durable_local_revoke(A, B, ("row", None), true, A, 1)
        })
        .unwrap());

    block_writer("DROP TRIGGER fail_guard");
    assert!(matches!(
        vault.retry_fleet_guard_transition(|| {
            assert_eq!(
                standing(&vault).unwrap().id,
                "H",
                "commit precedes publication"
            );
            Err(StoreOpError::Store("mark test failure".into()))
        }),
        Err(GuardTransitionError::Publish(_))
    ));
    let hold_number = mark(&vault);
    assert_ne!(hold_number, old_number);
    assert_eq!(question_counts(&vault), (0, 0));
    vault.fleet_guard_watch_ended(false);
    assert!(matches!(
        vault.submit_fleet_guard_book(&release, || panic!("hold mark is pending")),
        Err(GuardTransitionError::StillPending)
    ));
    assert_eq!(
        vault
            .retry_fleet_guard_transition(|| {
                assert_eq!(mark(&vault), hold_number);
                assert!(!allowed(&vault, A));
                Ok(())
            })
            .unwrap(),
        Some(BookTransition::Published)
    );
    assert!(vault
        .retry_fleet_guard_transition(|| panic!("no transition"))
        .unwrap()
        .is_none());
    drop(vault);

    let vault = open(&descriptor);
    assert_eq!(standing(&vault).unwrap().id, "H");
    assert!(!allowed(&vault, A));
    assert_eq!(
        vault.submit_fleet_guard_book(&release, || Ok(())).unwrap(),
        BookTransition::Published
    );
    assert_eq!(standing(&vault), None);
    assert!(!allowed(&vault, A));
}

#[test]
fn restart_is_closed_with_an_unwritten_or_unpublished_transition() {
    for (label, commit) in [
        ("guard-crash-before-write", false),
        ("guard-crash-before-mark", true),
    ] {
        let (_dir, descriptor, vault) = rig(label);
        caught(&vault, A, Some("M"));
        submit(&vault, json!({"fleet_id": A, "membership": "M"}));
        assert!(allowed(&vault, A));
        if !commit {
            vault
                .store
                .with_conn(|conn| {
                    conn.execute_batch(
                        "CREATE TEMP TRIGGER fail_guard BEFORE UPDATE ON fleet_guard_state
                 BEGIN SELECT RAISE(ABORT, 'guard test writer failure'); END",
                    )
                })
                .unwrap();
        }
        let result = vault.submit_fleet_guard_book(
            &book(json!({"fleet_id": A, "membership": "N", "hold": "H"})),
            || Err(StoreOpError::Store("mark test failure".into())),
        );
        assert!(matches!(
            (commit, result),
            (true, Err(GuardTransitionError::Publish(_)))
                | (false, Err(GuardTransitionError::Store(_)))
        ));
        drop(vault);

        let vault = open(&descriptor);
        assert!(!allowed(&vault, A));
        assert_eq!(standing(&vault).is_some(), commit);
        submit(
            &vault,
            json!({"fleet_id": A, "membership": "N", "hold": "H"}),
        );
        assert_eq!(standing(&vault).unwrap().id, "H");
        assert!(!allowed(&vault, A));
    }
}

#[tokio::test]
async fn fleet_guard_pause_fences_a_join_reader_waiting_to_take_its_connection() {
    use crate::store::fleet_records::JoinStep;
    use std::sync::Arc;
    use tokio::sync::oneshot;

    let (_dir, _, vault) = rig("guard-fence-join-reader");
    let vault = Arc::new(vault);
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    vault
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO fleet_join (singleton, fleet_id, joined_at_ms) VALUES (1, ?1, 0)",
                [A],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(vault.fleet_join_step(1).unwrap(), JoinStep::Due);
    assert!(vault.fleet_join_card_due(1).unwrap());

    let (waiting_tx, waiting_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let reader = tokio::task::spawn_blocking({
        let vault = Arc::clone(&vault);
        move || {
            waiting_tx.send(()).unwrap();
            resume_rx.blocking_recv().unwrap();
            (
                vault.fleet_join_step(1).unwrap(),
                vault.fleet_join_card_due(1).unwrap(),
            )
        }
    });
    waiting_rx.await.unwrap();
    vault
        .store
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER fail_guard BEFORE UPDATE ON fleet_guard_state
         BEGIN SELECT RAISE(ABORT, 'guard test writer failure'); END",
            )
        })
        .unwrap();
    assert!(matches!(
        vault.submit_fleet_guard_book(&book(json!({"fleet_id": A, "membership": "N"})), || Ok(())),
        Err(GuardTransitionError::Store(_)),
    ));
    assert!(
        former_list(&vault, A),
        "the stored eligibility row must still be valid"
    );

    resume_tx.send(()).unwrap();
    assert_eq!(reader.await.unwrap(), (JoinStep::AwaitingRecords, false));
}

#[tokio::test]
async fn reader_of_the_old_rows_checks_the_live_fence_in_its_transaction() {
    use std::sync::Arc;
    use tokio::sync::oneshot;

    let (_dir, _, vault) = rig("guard-live-fence-reader");
    let vault = Arc::new(vault);
    caught(&vault, A, Some("M"));
    submit(&vault, json!({"fleet_id": A, "membership": "M"}));
    let mut writes = vault.subscribe_writes();
    let (reader_started_tx, reader_started_rx) = oneshot::channel();
    let (fenced_tx, fenced_rx) = oneshot::channel();
    let reader = tokio::task::spawn_blocking({
        let vault = Arc::clone(&vault);
        move || {
            vault
                .store
                .with_conn(|conn| {
                    let tx = conn.unchecked_transaction()?;
                    assert!(vault.shared_fleet_allowed_in(&tx, A)?);
                    reader_started_tx.send(()).unwrap();
                    fenced_rx.blocking_recv().unwrap();
                    assert!(!vault.shared_fleet_allowed_in(&tx, A)?);
                    Ok(())
                })
                .unwrap()
        }
    });
    reader_started_rx.await.unwrap();
    let (publish_tx, publish_rx) = oneshot::channel();
    let writer = tokio::task::spawn_blocking({
        let vault = Arc::clone(&vault);
        move || {
            vault
                .submit_fleet_guard_book(&book(json!({"fleet_id": A, "membership": "N"})), || {
                    publish_rx.blocking_recv().unwrap();
                    Ok(())
                })
                .unwrap()
        }
    });
    writes.changed().await.unwrap();
    fenced_tx.send(()).unwrap();
    let read = reader.await;
    publish_tx.send(()).unwrap();
    read.unwrap();
    assert_eq!(writer.await.unwrap(), BookTransition::Published);
    assert!(!allowed(&vault, A));
}

#[test]
fn recovery_invalidates_every_fleet_and_keeps_hold_and_retained_return() {
    let (_dir, _, vault) = rig("guard-recover");
    caught(&vault, A, Some("M"));
    caught(&vault, B, Some("N"));
    submit(
        &vault,
        json!({"fleet_id": A, "membership": "M", "hold": "H"}),
    );
    seed_question(&vault);
    vault.fenced_write(|tx| tx.execute_batch(
        "INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state)
            VALUES ('queued', 'grant', 'fleet', 1, 'unbuilt');
         INSERT INTO fleet_secret_off_target_removal_intents
            (fleet_id, target_computer_id, record_id, record_digest, record, grant_id,
             signed_container_hash, completed_at_ms)
            VALUES ('fleet', 'other', 'ordinary', 'digest', X'01', 'grant', 'hash3', 1),
                   ('fleet', 'other', 'kept', 'digest', X'01', 'grant', 'hash1', 1);
         INSERT INTO fleet_retained_signed_returns (fleet_id, record_id, record_digest, container_hash, container)
            VALUES ('fleet', 'kept', 'digest', 'hash1', X'0102'),
                   ('fleet', 'another', 'digest', 'hash2', X'0304');",
    )).unwrap();
    let old_number = mark(&vault);
    vault
        .fenced_write(|tx| store::fleet_records::discard_for_recovery(tx, 5))
        .unwrap();
    assert_eq!(question_counts(&vault), (0, 0));
    assert_ne!(mark(&vault), old_number);
    assert_eq!(standing(&vault).unwrap().id, "H");
    for fleet in [A, B] {
        assert_eq!(cause(&vault, fleet).as_deref(), Some("recovery"));
        assert!(!former_list(&vault, fleet));
    }
    vault
        .store
        .with_conn(|conn| {
            assert_eq!(
                conn.query_row("SELECT count(*) FROM fleet_local_revoke_intents", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            let intents = conn
                .prepare(
                    "SELECT record_id, signed_container_hash, completed_at_ms
            FROM fleet_secret_off_target_removal_intents ORDER BY record_id",
                )?
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(
                intents,
                [
                    ("kept".into(), Some("hash1".into()), 1),
                    ("ordinary".into(), None, 1)
                ]
            );
            let returns = conn
                .prepare(
                    "SELECT container FROM fleet_retained_signed_returns ORDER BY retention_order",
                )?
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(returns, [vec![1, 2], vec![3, 4]]);
            Ok(())
        })
        .unwrap();
}

#[test]
fn guard_migration_pins_columns_and_old_reader_refuses_on_each_open() {
    use store::{migrate_through_for_test, read_schema_version, refuse_store_ahead_of_binary};
    let (_dir, descriptor) = fixture("guard-schema");
    let previous = store::COPILOT_USAGE_SCHEMA_VERSION;
    let db = open_sqlite(&descriptor).unwrap();
    migrate_through_for_test(&db, previous).unwrap();
    db.with_conn(|conn| conn.execute_batch(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through) VALUES ('old-fleet', 0, '10');
         INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('fleet.caught_up_kept_back', '{}', 0);
         INSERT INTO fleet_local_revoke_intents (record_id, grant_id, fleet_id, issued_at_ms, state)
            VALUES ('refused', 'grant', 'old-fleet', 1, 'refused');
         INSERT INTO fleet_secret_off_target_removal_intents
            (fleet_id, target_computer_id, record_id, record_digest, record, grant_id)
            VALUES ('old-fleet', 'other', 'pending', 'digest', X'01', 'grant');",
    )).unwrap();
    refuse_store_ahead_of_binary(db.with_conn(read_schema_version).unwrap(), previous).unwrap();
    EncryptedStore::migrate(&db).unwrap();
    db.with_conn(|conn| {
        for (table, columns) in [
            ("fleet_guard_state", "singleton hold hold_fleet mark_number"),
            ("fleet_guard_question", "singleton request fleet_id membership"),
            ("fleet_waiting_containers", "container_hash record_id record_digest signer bytes received_at_ms"),
            ("fleet_record_containers", "delivery_order record_id record_digest container_hash container key_checked"),
            ("fleet_paused_fleets", "fleet_id paused last_through membership mark_number invalidation_cause"),
            ("fleet_retained_signed_returns", "retention_order fleet_id record_id record_digest container_hash container"),
            ("fleet_secret_off_target_removal_intents", "fleet_id target_computer_id record_id record_digest record grant_id row_key completed_at_ms refused latest_offer_result signed_container_hash open_request"),
        ] {
            let actual = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
                .query_map([table], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(actual, columns.split_whitespace().collect::<Vec<_>>(), "{table}");
        }
        assert_eq!(conn.query_row("SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = 'old-fleet'", [], |r| r.get::<_, String>(0))?, "missing_catch_up");
        assert_eq!(conn.query_row("SELECT refused FROM fleet_local_revoke_intents", [], |r| r.get::<_, i64>(0))?, 1);
        assert_eq!(conn.query_row("SELECT open_request FROM fleet_secret_off_target_removal_intents", [], |r| r.get::<_, String>(0))?, "pending");
        assert_eq!(conn.query_row("SELECT count(*) FROM settings WHERE name = 'fleet.caught_up_kept_back'", [], |r| r.get::<_, i64>(0))?, 0);
        assert_eq!(conn.query_row("SELECT count(*) FROM fleet_guard_state", [], |r| r.get::<_, i64>(0))?, 0);
        conn.execute("INSERT INTO fleet_guard_state (singleton, hold, mark_number) VALUES (1, 'H', randomblob(32))", [])?;
        Ok(())
    }).unwrap();
    drop(db);

    // The production open path compares against the newest migration in its binary.
    // Use the previous binary's ceiling against the same on-disk database twice.
    for _ in 0..2 {
        let old_open = open_sqlite(&descriptor).unwrap();
        let recorded = old_open.with_conn(read_schema_version).unwrap();
        assert!(refuse_store_ahead_of_binary(recorded, previous).is_err());
        assert_eq!(
            old_open.with_conn(StandingHold::read).unwrap().unwrap().id,
            "H"
        );
    }
}
