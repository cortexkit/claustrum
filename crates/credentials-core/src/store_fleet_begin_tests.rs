//! The store rules of `fleet.begin`, and the way back from it.
use super::super::fleet_guard_state::GuardBook;
use super::tests::*;
use super::*;

const RUN: &str = "restore-run-1";

fn begun(begun: bool) -> Result<FleetBegin, FleetError> {
    Ok(FleetBegin { begun })
}

fn sealed(store: &EncryptedStore, text: &[u8]) -> FleetSealed {
    store
        .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", text)
        .unwrap()
}

/// A computer that has been alone in `FLEET_A` for a while: its key was changed once.
fn alone(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(label, 1);
    commit(&store, &[id(1)], &[]);
    store.fleet_name_current(FLEET_A).unwrap();
    commit(&store, &[id(1)], &[]);
    (root, store)
}

fn listed(store: &EncryptedStore) -> Vec<(Option<String>, Option<u32>, Vec<u32>)> {
    store
        .fleet_list()
        .unwrap()
        .fleets
        .into_iter()
        .map(|entry| (entry.fleet, entry.current_epoch, entry.epochs))
        .collect()
}

#[test]
fn fleet_begin_sets_the_named_fleet_aside_and_the_new_one_starts_at_epoch_one() {
    let (_root, store) = alone("fleet-begin");
    let old = sealed(&store, b"old");
    let before = audit_len(&store);
    assert_eq!(store.fleet_begin(FLEET_A, RUN), begun(true));
    assert_fleet_audit(&store, before, "fleet_begin");
    let former = (Some(FLEET_A.to_owned()), Some(2), vec![1, 2]);
    assert_eq!(listed(&store), [(None, None, vec![]), former.clone()]);
    assert_eq!(
        opened(&store, &old).unwrap_err(),
        FleetError::EpochUnavailable
    );

    // The reply can get lost at each of the next steps, and the request comes again.
    assert_no_fleet_write(&store, begun(false), || store.fleet_begin(FLEET_A, RUN));
    assert_no_fleet_write(&store, begun(false), || store.fleet_begin(FLEET_A, "other"));
    assert_eq!(commit(&store, &[id(1)], &[]).epoch, 1);
    assert_no_fleet_write(&store, begun(false), || store.fleet_begin(FLEET_A, "other"));
    assert!(store.fleet_name_current(FLEET_B).unwrap().named);
    assert_no_fleet_write(&store, begun(false), || store.fleet_begin(FLEET_A, RUN));

    let new = sealed(&store, b"new");
    assert_eq!(opened(&store, &new).unwrap().expose(), b"new");
    let successor = (Some(FLEET_B.to_owned()), Some(1), vec![1]);
    assert_eq!(listed(&store), [successor, former]);
    let old = store
        .fleet_epoch_open_in(
            Some(FLEET_A),
            FleetSealer::Entorhinal,
            old.epoch,
            &decode(&old.nonce, 24).unwrap(),
            &decode(&old.ciphertext, MAX_BYTES + 16).unwrap(),
            b"context",
        )
        .unwrap();
    assert_eq!(old.expose(), b"old");
}

#[test]
fn fleet_begin_refuses_without_a_write_and_drops_nothing_by_itself() {
    let (_root, store) = rig("fleet-begin-refusals", 1);
    let begin = |fleet, key| move |store: &EncryptedStore| store.fleet_begin(fleet, key);
    let refuses = |store: &EncryptedStore, expected, fleet, key| {
        assert_no_fleet_write(store, expected, || begin(fleet, key)(store));
    };
    refuses(&store, Err(FleetError::InvalidParams), "A", RUN);
    refuses(&store, Err(FleetError::InvalidParams), FLEET_A, "");
    refuses(&store, begun(false), FLEET_A, RUN);
    let first = commit(&store, &[id(1)], &[]);
    assert_eq!(first.epoch, 1);
    refuses(&store, Err(FleetError::Unnamed), FLEET_A, RUN);
    store.fleet_name_current(FLEET_A).unwrap();
    refuses(&store, Err(FleetError::NameConflict), FLEET_B, RUN);

    let pending = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
    refuses(&store, Err(FleetError::EpochPending), FLEET_A, RUN);
    store
        .fleet_epoch_discard(pending.epoch, &pending.mint_id)
        .unwrap();
    seed_held(&store, FLEET_C, 1, &[id(1)]);
    refuses(&store, Err(FleetError::EpochCapacity), FLEET_A, RUN);
    assert_eq!(listed(&store).len(), 2);

    assert!(store.fleet_drop(FLEET_C).unwrap().dropped);
    assert_eq!(store.fleet_begin(FLEET_A, RUN), begun(true));
}

/// The restore is undone at any step: before the new fleet has a key, with a prepared or a
/// current one, or after its naming.
#[test]
fn adopting_the_former_fleet_undoes_fleet_begin_at_every_step() {
    for (step, label) in ["begun", "pending", "committed", "named"]
        .iter()
        .enumerate()
    {
        let (_root, store) = alone(&format!("fleet-begin-undo-{label}"));
        let old = sealed(&store, b"old");
        let first_keys_named = fleet_setting(&store, UNNAMED_NAMED_SETTING).map(|(name, _)| name);
        assert_eq!(first_keys_named.as_deref(), Some(FLEET_A));
        store.fleet_begin(FLEET_A, RUN).unwrap();
        if step == 1 {
            store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        } else if step > 1 {
            commit(&store, &[id(1)], &[]);
        }
        if step == 3 {
            store.fleet_name_current(FLEET_B).unwrap();
        } else {
            // Only the fleet that was set aside can come back to an unnamed one.
            assert_no_fleet_write(&store, Err(FleetError::Unnamed), || {
                store.fleet_adopt(FLEET_C)
            });
        }
        let before = audit_len(&store);
        assert!(store.fleet_adopt(FLEET_A).unwrap().adopted, "{label}");
        assert_fleet_audit(&store, before, "fleet_adopt");
        assert_eq!(opened(&store, &old).unwrap().expose(), b"old", "{label}");
        let mut expected = vec![(Some(FLEET_A.to_owned()), Some(2), vec![1, 2])];
        if step == 3 {
            expected.push((Some(FLEET_B.to_owned()), Some(1), vec![1]));
        }
        assert_eq!(listed(&store), expected, "{label}");
        assert_eq!(
            fleet_setting(&store, UNNAMED_NAMED_SETTING).map(|(name, _)| name),
            first_keys_named,
            "{label}"
        );

        // A second restore is another run.
        assert_no_fleet_write(&store, begun(false), || store.fleet_begin(FLEET_A, RUN));
        if step == 3 {
            store.fleet_drop(FLEET_B).unwrap();
        }
        assert_eq!(store.fleet_begin(FLEET_A, "restore-run-2"), begun(true));
        assert_eq!(commit(&store, &[id(1)], &[]).epoch, 1);
    }
}

/// The key book repeats the name that the vault gives, so it is late after each change.
#[test]
fn the_first_key_after_fleet_begin_does_not_wait_for_the_key_book() {
    let (_root, store) = alone("fleet-begin-book");
    let book = |fleet: serde_json::Value| {
        let body = serde_json::json!({
            "box_id": "test", "devices": [], "computers": [],
            "fleet_id": fleet, "membership": "test",
        });
        let mark = || store.retry_fleet_guard_mark();
        store.prepare_fleet_guard_startup(true, mark).unwrap();
        store
            .submit_fleet_guard_book(&GuardBook::decode(&body, "test").unwrap(), mark)
            .unwrap();
    };
    let mint = || store.fleet_epoch_mint(&[id(1)], &[]);
    let discard = |mint: FleetMint| {
        store
            .fleet_epoch_discard(mint.epoch, &mint.mint_id)
            .unwrap();
    };
    book(FLEET_C.into());
    assert_eq!(mint().unwrap_err(), FleetError::EpochUnavailable);
    book(FLEET_A.into());
    store.fleet_begin(FLEET_A, RUN).unwrap();
    discard(mint().unwrap());
    book(FLEET_C.into());
    assert_eq!(mint().unwrap_err(), FleetError::EpochUnavailable);
    book(serde_json::Value::Null);
    commit(&store, &[id(1)], &[]);
    store.fleet_name_current(FLEET_B).unwrap();
    // A key after the first one needs a book that names the new fleet, as always.
    assert_eq!(mint().unwrap_err(), FleetError::EpochUnavailable);
    book(FLEET_A.into());
    assert_eq!(mint().unwrap_err(), FleetError::EpochUnavailable);
    book(FLEET_B.into());
    discard(mint().unwrap());
}

/// What belongs to the former fleet ends with it, and what belongs to the unnamed one is gone
/// after the undo.
#[tokio::test]
async fn nothing_waits_for_a_fleet_that_fleet_begin_or_its_undo_left() {
    let (_root, store) = alone("fleet-begin-left-over");
    store
        .fenced_write(|tx| {
            tx.execute_batch(&format!(
                "INSERT INTO fleet_local_revoke_intents
                   (record_id, grant_id, row_key, fleet_id, issued_at_ms, state)
                   VALUES ('revoke', 'grant', 'row', '{FLEET_A}', 1, 'unbuilt');
                 INSERT INTO fleet_guard_question (singleton, request, fleet_id, membership)
                   VALUES (1, 'ask', '{FLEET_A}', 'M');"
            ))
        })
        .unwrap();
    let text = |sql: &str| {
        store
            .with_raw_conn(|conn| conn.query_row(sql, [], |row| row.get::<_, String>(0)))
            .unwrap()
    };
    // A wake that came earlier is stored, so looking takes no time.
    let woken = || async {
        tokio::time::timeout(
            std::time::Duration::ZERO,
            store.grant_revoke_finalization_ready(),
        )
        .await
        .is_ok()
    };
    while woken().await {}

    assert!(store.fleet_begin(FLEET_A, RUN).unwrap().begun);
    assert!(woken().await);
    assert_eq!(
        text("SELECT state FROM fleet_local_revoke_intents"),
        "refused"
    );
    assert_eq!(
        text("SELECT CAST(count(*) AS TEXT) FROM fleet_guard_question"),
        "0"
    );

    let removal = FleetRemoval {
        member_id: id(9),
        removal_id: "while-unnamed".into(),
    };
    store.fleet_record_removals(&[removal], 1).unwrap();
    let unnamed = "SELECT CAST(count(*) AS TEXT) FROM fleet_removals WHERE fleet = ''";
    assert_eq!(text(unnamed), "1");
    assert!(store.fleet_adopt(FLEET_A).unwrap().adopted);
    assert_eq!(text(unnamed), "0");
}
