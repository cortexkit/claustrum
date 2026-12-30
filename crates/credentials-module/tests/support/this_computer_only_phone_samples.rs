//! Producer for the `manage-this-computer-only-v1` sample set: the two this-computer-only
//! operations of the phone route, recorded from the real handler with the
//! `manage-phone-v1` recorder. The README beside the samples says who reads them and how
//! to regenerate them.

use super::*;

const SET: &str = "manage-this-computer-only-v1";
/// Recorded for the sync item this computer made for the value it saved itself.
const OWN_ITEM: &str = "<item_id:own>";
/// Recorded for the sync item this computer made when it took over the value of a
/// computer that has been removed.
const TAKEN_OVER_ITEM: &str = "<item_id:taken-over>";

/// The successes, in the order the README lists them.
async fn record_successes(record: &mut Recorder, kind: Kind) {
    let op = kind.op();
    let shared = rig(40);
    received(&shared.store);
    record.remember(&kind.incarnation(&shared.store));
    let keep = kind.request(&shared.store, true);
    let given = "Another computer saved the row and this one has a copy; the phone confirms. The \
                 other computer deletes its original.";
    let case = from_phone(&shared, given, op, keep.clone()).await;
    record.success(op, "set.copies_elsewhere", case);
    let given = "The same request again, as after a lost reply: the row is already kept here, so \
                 the phone isn't asked and nothing changes.";
    let case = from_phone(&shared, given, op, keep).await;
    assert!(case.get("confirm").is_none(), "{case}");
    record.success(op, "set.already_set", case);
    let given = "The row is kept on this computer only; the phone confirms sharing it.";
    let share = kind.request(&shared.store, false);
    let case = from_phone(&shared, given, op, share.clone()).await;
    record.success(op, "clear", case);
    let given = "The row is already shared, so the phone isn't asked.";
    let case = from_phone(&shared, given, op, share).await;
    assert!(case.get("confirm").is_none(), "{case}");
    record.success(op, "clear.already_shared", case);

    let differing = rig(41);
    apply_copy_generation(&differing.store, ID, 0, 1);
    apply_copy_generation(&differing.store, ID, 1, 1);
    record.remember(&kind.incarnation(&differing.store));
    let given =
        "Two other computers saved different values under this name, and this one uses the \
                 first; the phone confirms. The other computers keep theirs.";
    let keep = kind.request(&differing.store, true);
    let case = from_phone(&differing, given, op, keep).await;
    record.success(op, "set.other_values_elsewhere", case);

    let local = rig(42);
    kind.save(&local.store);
    record.remember(&kind.incarnation(&local.store));
    let given = "The row never synced, so the body has no items; the phone confirms.";
    let keep = kind.request(&local.store, true);
    let case = from_phone(&local, given, op, keep).await;
    record.success(op, "set.never_synced", case);

    let paused = rig(43);
    received(&paused.store);
    record.remember(&kind.incarnation(&paused.store));
    paused.store.record_secrets_sync(false).unwrap();
    let given = "This computer's secrets_sync is off; the phone confirms. The other computer \
                 deletes its original once sync is on again.";
    let keep = kind.request(&paused.store, true);
    let case = from_phone(&paused, given, op, keep).await;
    record.success(op, "set.sync_off", case);
}

/// The refusals of a request whose row or reviewed set isn't what this vault has.
async fn record_row_refusals(record: &mut Recorder, kind: Kind) {
    let op = kind.op();
    let shared = rig(44);
    received(&shared.store);
    never_shared(&shared.store);
    record.remember(&kind.incarnation(&shared.store));
    let before = state(&shared, kind);
    let keep = kind.request(&shared.store, true);

    let mut absent = keep.clone();
    let (field, name) = match kind {
        Kind::Key => ("credential_id", ABSENT),
        Kind::Secret => ("name", "absent-secret"),
    };
    absent[field] = json!(name);
    let given = "No row with this name is held on this computer.";
    let case = from_phone(&shared, given, op, absent).await;
    record.refusal(op, "not_found.target", "not_found", case);
    let mut stale = keep.clone();
    stale["items"][0]["version"] = json!(9);
    let given = "The items name a version that isn't the row's current one.";
    let case = from_phone(&shared, given, op, stale).await;
    record.refusal(op, "reviewed_set.stale", "not_found", case);
    let mut other_row = keep.clone();
    other_row["incarnation"] = json!(STALE);
    let given = "The row's incarnation differs from the one in the request.";
    let case = from_phone(&shared, given, op, other_row).await;
    record.refusal(op, "row_changed", "row_changed", case);
    let mut clearing = keep.clone();
    clearing["this_computer_only"] = json!(false);
    let given = "Sharing the row, with items: only keeping it here reviews a set.";
    let case = from_phone(&shared, given, op, clearing).await;
    record.refusal(
        op,
        "invalid_params.items_when_clearing",
        "invalid_params",
        case,
    );
    let mut unreviewed = keep.clone();
    unreviewed.as_object_mut().unwrap().remove("items");
    let given = "The row is synced and the body has no items.";
    let case = from_phone(&shared, given, op, unreviewed).await;
    record.refusal(op, "invalid_params.items", "invalid_params", case);
    let body = never_shared_body(&shared.store, kind, true);
    record.remember(body["incarnation"].as_str().unwrap());
    let given = match kind {
        Kind::Key => "The row is a sign-in made in the browser, which sync never shares.",
        Kind::Secret => "The secret is for a program on this computer, which sync never shares.",
    };
    let case = from_phone(&shared, given, op, body).await;
    record.refusal(
        op,
        "this_computer_only_not_applicable",
        "this_computer_only_not_applicable",
        case,
    );
    if let Kind::Key = kind {
        let incarnation = record.remember(&copy(&shared.store));
        let body =
            json!({"credential_id":COPY,"incarnation":incarnation,"this_computer_only":true});
        let given = "The id is a copy of a sign-in made on another computer.";
        let case = from_phone(&shared, given, op, body).await;
        record.refusal(op, "manage_home_elsewhere", "manage_home_elsewhere", case);
    }
    record_confirm_refusals(record, &shared, op, &keep).await;
    let after = state(&shared, kind);
    assert_eq!((after.marked, after.items), (before.marked, before.items));
    // The rest of the admission refusals don't depend on the direction, and sync being off
    // refuses only sharing.
    let share = kind.request(&shared.store, false);
    record_admission(record, &shared, op, &share).await;
    record_sync_not_ready(record, &shared, op, &share).await;
}

/// The refusals that come from the state of sync.
async fn record_sync_refusals(record: &mut Recorder, kind: Kind) {
    let op = kind.op();
    let becomes_synced = rig_with(45, Some(Ok(confirmed())), |store, _| {
        Some(Box::new(move || received(&store)) as Hook)
    });
    kind.save(&becomes_synced.store);
    record.remember(&kind.incarnation(&becomes_synced.store));
    let keep = kind.request(&becomes_synced.store, true);
    let given =
        "The row wasn't synced when the phone read it, so the body has no items. While the \
                 question was open, sync brought another computer's row of that name.";
    let case = from_phone(&becomes_synced, given, op, keep).await;
    record.refusal(op, "statement_outdated", "statement_outdated", case);

    let later = rig(46);
    apply_copy(&later.store, 0);
    let (id, incarnation) = match kind {
        Kind::Key => (KEY_ID, local_incarnation(&later.store, KEY_ID)),
        Kind::Secret => (SECRET_NAME, kind.incarnation(&later.store)),
    };
    let incarnation = record.remember(&incarnation);
    let mut body = kind.body(&incarnation, true, None);
    body["items"] =
        serde_json::to_value(later.store.sync_items_for(kind.domain(), id).unwrap()).unwrap();
    if let Kind::Key = kind {
        body["credential_id"] = json!(KEY_ID);
    }
    super::super::super::sync_fixture::apply_later_version(&later.store);
    let given = "A newer vault on another computer changed the row in a way this one can't read.";
    let case = from_phone(&later, given, op, body).await;
    record.refusal(op, "sync_update_needed", "sync_update_needed", case);

    let inherited = rig(47);
    kind.save(&inherited.store);
    received(&inherited.store);
    take_over_removed_computer(&inherited);
    record.remember(&kind.incarnation(&inherited.store));
    let given = "This computer saved a value of its own and also looks after a different one, \
                 taken over from a computer that was removed. Neither is chosen yet.";
    let keep = kind.request(&inherited.store, true);
    assert_eq!(keep["items"].as_array().unwrap().len(), 2, "{keep}");
    let mut case = from_phone(&inherited, given, op, keep).await;
    name_own_items(&inherited, &mut case);
    record.refusal(
        op,
        "sync_conflict_unresolved",
        "sync_conflict_unresolved",
        case,
    );
}

/// The computer that published the rows is removed, so this one takes over its values.
fn take_over_removed_computer(rig: &Rig) {
    // A vault takes nothing over until the check it runs after each start has finished.
    rusqlite::Connection::open(&rig.db)
        .unwrap()
        .execute("UPDATE sync_state SET recovery_id = NULL", [])
        .unwrap();
    let targets = rig.store.sync_removal_targets().unwrap();
    let [target] = targets.as_slice() else {
        panic!("one other computer is known");
    };
    assert!(rig
        .store
        .confirm_sync_removal(OWN_BOX, target, || true)
        .unwrap());
}

/// Replace the random ids this vault drew for its own sync items, and list the items in
/// the order of the recorded names.
fn name_own_items(rig: &Rig, case: &mut Value) {
    let db = rusqlite::Connection::open(&rig.db).unwrap();
    for (taken_over, placeholder) in [(false, OWN_ITEM), (true, TAKEN_OVER_ITEM)] {
        let ids: Vec<String> = db
            .prepare("SELECT item_id FROM sync_owned_items WHERE (from_item_id IS NOT NULL) = ?1")
            .unwrap()
            .query_map([taken_over], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        scrub(case, &ids, placeholder);
    }
    let items = case["request"]["params"]["items"].as_array_mut().unwrap();
    items.sort_by(|a, b| a["item_id"].as_str().cmp(&b["item_id"].as_str()));
    let ids: Vec<&Value> = items.iter().map(|item| &item["item_id"]).collect();
    assert_eq!(ids, [OWN_ITEM, TAKEN_OVER_ITEM]);
}

#[tokio::test]
async fn this_computer_only_phone_samples_are_producer_generated_and_pinned() {
    let mut record = Recorder::default();
    for kind in KINDS {
        record_successes(&mut record, kind).await;
        record_row_refusals(&mut record, kind).await;
        record_sync_refusals(&mut record, kind).await;
    }
    let mut corpus = json!({
        "v": "ck-manage-this-computer-only-samples/v1",
        "capability": THIS_COMPUTER_ONLY_CAPABILITY,
        "manifest": manifest_entries(SET_OPS.end..SET_OPS.end + KINDS.len()),
        "ops": record.ops,
    });
    scrub(&mut corpus, &record.incarnations, INCARNATION);
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert_no_material(&bytes);
    assert!(!bytes.contains(std::str::from_utf8(KEY_CANARY).unwrap()));
    assert!(!bytes.contains(TOKEN_CANARY));
    pin_set(
        SET,
        &[
            (
                "README.md",
                include_bytes!("../fixtures/manage-this-computer-only-v1/README.md"),
            ),
            ("samples.json", bytes.as_bytes()),
        ],
    );
}
