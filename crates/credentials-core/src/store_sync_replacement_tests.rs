use super::*;

const THIRD: &str = "00000000000000000000000000000008";
const ABANDON: &str = "00000000000000000000000000000009";

fn apply(
    store: &EncryptedStore,
    owner: &str,
    stream: &str,
    generation: u64,
    wire: &Value,
) -> SyncApplyOutcome {
    let bytes = serde_json::to_vec(wire).unwrap();
    let mut ctx = listen(owner, generation);
    ctx.stream_key = stream;
    let (outcome, _) = store
        .fenced_write(|tx| {
            store.apply_verified_sync_list_tx(
                tx,
                &ctx,
                &bytes,
                Some(&mut |tx, retained, prior, continued| {
                    super::super::super::handover::copy_live(
                        tx, &store.key, retained, prior, continued,
                    )
                }),
            )
        })
        .unwrap();
    outcome
}

fn entry(held: &str, lineage: &str, owner: &str, successor: &str) -> Value {
    json!({"item_id":held,"lineage":lineage,"by":{"owner":owner,"item_id":successor}})
}

fn former(generation: u64) -> Value {
    let mut list = wire(generation, &[]);
    list["continued"] = json!([entry(ITEM, &anchor(), OTHER, CHOICE)]);
    list
}

fn ordinary(owner: &str, id: &str) -> Value {
    json!({"owner":owner,"item_id":id,"version":1})
}

fn successor(generation: u64, content: &[u8]) -> Value {
    let mut list = wire(
        generation,
        &[with_members(
            item(CHOICE, OTHER, 1, content, false),
            &anchor(),
            json!([null]),
        )],
    );
    list["notes"] = json!([ordinary(PEER, ITEM)]);
    list
}

fn seed(store: &EncryptedStore) -> Snapshot {
    receive(
        store,
        PEER,
        1,
        with_members(
            item(ITEM, PEER, 1, b"sample", false),
            &anchor(),
            json!([null]),
        ),
    );
    reviews(store, false, false);
    snapshot(store)
}

fn waiting(store: &EncryptedStore) -> bool {
    count(store, "SELECT count(*) FROM sync_secret_replacement_waits") == 1
}

fn assert_deleted(store: &EncryptedStore) {
    assert!(!waiting(store));
    assert_eq!(count(store, "SELECT count(*) FROM agent_secrets"), 0);
    assert_eq!(count(store, "SELECT count(*) FROM secret_grants"), 0);
}

#[test]
fn former_owner_first_keeps_serving_until_the_successor_arrives() {
    let (_root, store) = rig("replacement-former-first", SEED);
    let before = seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    assert!(
        waiting(&store),
        "the held incarnation must survive omission"
    );
    assert_eq!(snapshot(&store), before);
    assert_eq!(use_at(&store, "a.test"), "released");

    // The successor's list from before the replacement does not indicate deletion.
    apply_list(&store, OTHER, 1, &wire(1, &[]));
    assert!(waiting(&store));
    apply_list(&store, OTHER, 2, &successor(2, REPLACEMENT));
    assert!(!waiting(&store));
    let after = snapshot(&store);
    assert_eq!(after.incarnation, before.incarnation);
    assert_eq!(after.revision, before.revision + 1);
    assert_eq!(after.held, (CHOICE.into(), 1));
    assert_eq!(use_at(&store, "a.test"), "released");
}

#[test]
fn saved_secret_lists_show_the_successor_while_waiting_and_the_new_revision_afterwards() {
    let (_root, store) = rig("replacement-list-status", SEED);
    seed(&store);
    let row = || store.secret_desktop_list(|| 1000).unwrap()["secrets"][0].clone();
    let before = row();
    assert!(before.get("awaits").is_none());
    let continuation = former(2);
    assert_eq!(
        continuation["continued"][0]["by"]
            .as_object()
            .unwrap()
            .len(),
        2
    );
    apply_list(&store, PEER, 2, &continuation);
    let paired = [(OTHER.to_owned(), THIRD.to_owned())].into_iter().collect();
    let member = format!("fed-computer:{THIRD}");
    store
        .record_computer_names(
            &[(member.clone(), "Travel vault".to_owned())]
                .into_iter()
                .collect(),
        )
        .unwrap();
    let waiting = store
        .secret_desktop_list_with(
            crate::store::FleetPageInputs {
                paired: Some(&paired),
                ..Default::default()
            },
            || 1000,
        )
        .unwrap()["secrets"][0]
        .clone();
    assert_eq!(
        waiting["awaits"],
        json!({"computer": member, "name": "Travel vault"})
    );
    assert_eq!(waiting["edit_keeps"]["at_least"], true);
    assert_eq!(waiting["revision"], 1);
    apply_list(&store, OTHER, 1, &successor(1, REPLACEMENT));
    let replaced = row();
    assert!(replaced.get("awaits").is_none());
    assert_eq!(replaced["revision"], 2);
    let projected = |row: &Value| {
        let mut row = row.clone();
        row.as_object_mut().unwrap().retain(|field, _| {
            ["name", "kind", "revision", "edit_keeps", "awaits"].contains(&field.as_str())
        });
        row
    };
    use crate::test_support::secret_page::record_secret_edit_sample;
    record_secret_edit_sample("sync-continued.json", continuation);
    record_secret_edit_sample(
        "list-awaits.json",
        json!({
            "method":"secret.list", "before":projected(&before), "waiting":projected(&waiting),
            "after":projected(&replaced),
        }),
    );
}

#[test]
fn saved_secret_lists_show_behind_until_feedback_holds_the_owned_version() {
    let (_root, store) = rig("replacement-list-feedback", SEED);
    let public = store.ensure_sync_key().unwrap();
    store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(
                tx,
                crate::federation::MEMBER_MAPPING_SETTING,
                "true",
            )?;
            if let Some(token) = recovery_id_tx(tx)? {
                assert!(end_sync_recovery_tx(tx, &token)?);
            }
            store.insert_prepared_secret_tx(
                tx,
                NAME,
                &scope(false),
                &SecretMaterial::ApiKey(b"sample".to_vec().into()),
                false,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap();
    let initial = owned_item(&store, OWN);
    let target = SyncWriteTarget {
        fingerprint: PEER,
        stream_key: "pair",
        box_id: PEER,
        key: &public,
    };
    store
        .record_verified_sync_target(&target, None, || true)
        .unwrap();
    let row = || store.secret_desktop_list(|| 1000).unwrap()["secrets"][0].clone();
    let behind = json!([{"computer":format!("fed-computer:{PEER}")}]);
    let before = row();
    assert_eq!(before["behind"], behind);
    apply_list(&store, PEER, 1, &wire(1, &[]));
    assert_eq!(row()["behind"], behind);
    let mut feedback = wire(2, &[]);
    feedback["for_you"]["held"] =
        json!([{"item_id":initial["item_id"],"version":initial["version"]}]);
    apply_list(&store, PEER, 2, &feedback);
    let after = row();
    assert!(after.get("behind").is_none());
    assert_eq!(after["edit_keeps"]["at_least"], true);
    let projected = |mut row: Value| {
        row.as_object_mut().unwrap().retain(|field, _| {
            ["name", "kind", "revision", "edit_keeps", "behind"].contains(&field.as_str())
        });
        row
    };
    crate::test_support::secret_page::record_secret_edit_sample(
        "list-behind.json",
        json!({
            "method":"secret.list", "before":projected(before), "after":projected(after),
        }),
    );
}

#[test]
fn successor_first_never_waits_even_when_the_former_owner_omits_its_item() {
    let (_root, store) = rig("replacement-successor-first", SEED);
    let before = seed(&store);
    apply_list(&store, OTHER, 1, &successor(1, REPLACEMENT));
    let after = snapshot(&store);
    assert_eq!(after.incarnation, before.incarnation);
    assert_eq!(after.held.0, CHOICE);
    apply_list(&store, PEER, 2, &former(2));
    assert!(!waiting(&store));
    assert_eq!(snapshot(&store), after);
    assert_eq!(use_at(&store, "a.test"), "released");
}

#[test]
fn wait_rejects_bad_frames_and_ignores_an_unknown_entry_member() {
    let (_root, store) = rig("replacement-malformed", SEED);
    let before = seed(&store);
    let good = entry(ITEM, &anchor(), OTHER, CHOICE);
    let mut unexpected_by = good.clone();
    unexpected_by["by"]["version"] = json!(1);
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("lineage");
    let mut bad_item = good.clone();
    bad_item["item_id"] = json!("no-id");
    let cases = [
        json!([unexpected_by]),
        json!([missing]),
        json!([bad_item]),
        json!([good, good]),
    ];
    for (generation, during_wait) in [(2, false), (3, true)] {
        for continued in &cases {
            let mut list = wire(generation, &[]);
            list["continued"] = continued.clone();
            assert_eq!(
                apply(&store, PEER, "pair", generation, &list),
                SyncApplyOutcome::Rejected(SyncRejection::InvalidList)
            );
            assert_eq!(snapshot(&store), before);
            assert_eq!(waiting(&store), during_wait);
        }
        let mut list = former(generation);
        list["continued"][0]["future"] = json!(true);
        apply_list(&store, PEER, generation, &list);
        assert!(waiting(&store));
    }
    assert_eq!(use_at(&store, "a.test"), "released");
}

#[test]
fn a_continuation_must_have_a_valid_lineage_and_omit_the_old_item() {
    let (_root, store) = rig("replacement-invalid-notices", SEED);
    let before = seed(&store);
    let mut invalid_lineage = former(2);
    invalid_lineage["continued"][0]["lineage"] = json!("not-a-lineage");
    let mut still_listed = former(2);
    still_listed["items"] = json!([with_members(
        item(ITEM, PEER, 1, b"sample", false),
        &anchor(),
        json!([null]),
    )]);
    for (reason, list) in [
        ("invalid lineage", invalid_lineage),
        ("still listed", still_listed),
    ] {
        assert_eq!(
            apply(&store, PEER, "pair", 2, &list),
            SyncApplyOutcome::Rejected(SyncRejection::InvalidList),
            "{reason}"
        );
        assert_eq!(snapshot(&store), before);
        assert!(!waiting(&store));
    }
    apply_list(&store, PEER, 2, &former(2));
    assert!(waiting(&store));
}

#[test]
fn only_the_old_items_writer_can_continue_its_lineage() {
    let (_root, store) = rig("replacement-other-writer", SEED);
    let before = seed(&store);
    apply_list(&store, THIRD, 1, &former(1));
    assert!(!waiting(&store));
    assert_eq!(snapshot(&store), before);

    apply_list(&store, PEER, 2, &wire(2, &[]));
    assert_deleted(&store);
}

#[test]
fn a_notice_for_another_lineage_does_not_keep_the_old_row() {
    let (_root, store) = rig("replacement-other-lineage", SEED);
    seed(&store);
    let mut list = former(2);
    list["continued"][0]["lineage"] = json!(NEW_LINEAGE);
    apply_list(&store, PEER, 2, &list);
    assert_deleted(&store);
}

#[test]
fn rereading_the_generation_that_started_the_wait_cannot_withdraw_it() {
    let (_root, store) = rig("replacement-reread", SEED);
    let before = seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    assert!(waiting(&store));
    store
        .fenced_write(super::super::super::request_reread_tx)
        .unwrap();

    // Even if the writer sends different content for a generation already seen,
    // it has not advanced past the list that started the wait.
    apply_list(&store, PEER, 2, &wire(2, &[]));
    assert!(waiting(&store));
    assert_eq!(snapshot(&store), before);

    apply_list(&store, PEER, 3, &wire(3, &[]));
    assert_deleted(&store);
}

#[test]
fn a_legacy_equal_item_starts_a_fresh_row_instead_of_inheriting_a_waiting_rows_grants() {
    let (_root, store) = rig("replacement-legacy-arrival", SEED);
    let before = seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    assert!(waiting(&store));
    assert_eq!(use_at(&store, "a.test"), "released");

    let mut arrival = successor(1, b"sample");
    let value = arrival["items"][0]["value"].as_object_mut().unwrap();
    value.remove("lineage");
    value.remove("rule_ids");
    apply_list(&store, OTHER, 1, &arrival);

    assert!(!waiting(&store));
    let after = snapshot(&store);
    assert_eq!(after.held, (CHOICE.into(), 1));
    assert_ne!(after.incarnation, before.incarnation);
    assert_eq!(use_at(&store, "a.test"), "approval_required");
}

#[test]
fn a_continued_item_is_remembered_as_moved_not_omitted() {
    let (_root, store) = rig("replacement-remember-moved", SEED);
    seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    let cause: String = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT cause FROM sync_deletion_memory WHERE item_id=?1 AND version=1",
                [ITEM],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(cause, "handover");
}

#[test]
fn deletion_signals_end_the_wait_and_do_not_restore_permissions() {
    for ending in [
        "no continuation",
        "withdrawal",
        "successor withdrew",
        "ordinary note",
        "remembered note",
        "local delete",
    ] {
        let (_root, store) = rig("replacement-deletion", SEED);
        let before = seed(&store);
        if ending == "no continuation" {
            apply_list(&store, PEER, 2, &wire(2, &[]));
            assert_deleted(&store);
            continue;
        }
        let mut note = wire(1, &[]);
        note["notes"] = json!([ordinary(OTHER, CHOICE)]);
        if ending == "remembered note" {
            apply_list(&store, THIRD, 1, &note);
            apply_list(&store, THIRD, 2, &wire(2, &[]));
        }
        apply_list(&store, PEER, 2, &former(2));
        if ending != "remembered note" {
            assert!(waiting(&store), "{ending}");
        }
        match ending {
            "withdrawal" => apply_list(&store, PEER, 3, &wire(3, &[])),
            "successor withdrew" => {
                let mut withdrawn = wire(1, &[]);
                withdrawn["notes"] = json!([ordinary(PEER, ITEM)]);
                apply_list(&store, OTHER, 1, &withdrawn);
            }
            "ordinary note" => apply_list(&store, THIRD, 1, &note),
            "local delete" => {
                store
                    .secret_operator_delete_reviewed(
                        NAME,
                        "operator",
                        SyncChangeReview::Person(None),
                    )
                    .unwrap();
            }
            "remembered note" => {}
            _ => unreachable!(),
        }
        assert_deleted(&store);
        if ending == "local delete" {
            apply_list(&store, OTHER, 1, &successor(1, REPLACEMENT));
            assert_ne!(snapshot(&store).incarnation, before.incarnation);
            assert_eq!(use_at(&store, "a.test"), "approval_required");
        }
    }
}

#[test]
fn waiting_does_not_extend_permission_lifetimes() {
    for ending in ["revoke", "expiry", "once"] {
        let (_root, store) = rig("replacement-permission-lifetime", SEED);
        let before = seed(&store);
        if ending != "revoke" {
            let duration = if ending == "once" { "once" } else { "hour" };
            store.fenced_write(|tx| tx.execute(
                "UPDATE secret_grants SET duration=?1, expires_at_ms=2000 WHERE grant_id='reviewed'",
                [duration],
            )).unwrap();
        }
        apply_list(&store, PEER, 2, &former(2));
        let request = SecretUse {
            name: NAME.into(),
            sender: SecretSender::Aft,
            scope: AskingScope {
                owner: "reserved:prefrontal-core".into(),
                kind: "head".into(),
                scope_ref: "H".into(),
                epoch: 1,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: None,
            target: UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "a.test".into(),
                port: 443,
                path: "/".into(),
            },
        };
        assert_eq!(
            store.secret_use(&request, || 1000).unwrap().reply["status"],
            "released"
        );
        if ending == "revoke" {
            assert_eq!(
                store
                    .secret_operator_revoke_audited("reviewed", "operator")
                    .unwrap()["outcome"],
                "revoked"
            );
        }
        let now = if ending == "expiry" { 2000 } else { 1000 };
        assert_eq!(
            store.secret_use(&request, || now).unwrap().reply["status"],
            "approval_required",
            "{ending}"
        );
        assert!(waiting(&store));
        assert_eq!(snapshot(&store), before);
    }
}

#[test]
fn waits_do_not_follow_another_notice_or_end_on_handover_ended_or_removal() {
    let (_root, store) = rig("replacement-no-chasing", SEED);
    let before = seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    let mut skipped = wire(1, &[]);
    skipped["continued"] = json!([entry(CHOICE, &anchor(), THIRD, NEW_LINEAGE)]);
    apply_list(&store, OTHER, 1, &skipped);
    let mut handover = wire(1, &[]);
    handover["notes"] = json!([{"owner":OTHER,"item_id":CHOICE,"version":1,"handover":true}]);
    apply_list(&store, THIRD, 1, &handover);
    assert_eq!(
        apply(&store, PEER, "pair", 3, &json!({"kind":"ended"})),
        SyncApplyOutcome::Ended
    );
    assert!(waiting(&store));
    store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(
                tx,
                crate::federation::MEMBER_MAPPING_SETTING,
                "true",
            )?;
            if let Some(token) = recovery_id_tx(tx)? {
                assert!(end_sync_recovery_tx(tx, &token)?);
            }
            Ok(())
        })
        .unwrap();
    let former = SyncRemovalTarget {
        fingerprint: PEER.into(),
        stream_key: "pair".into(),
        box_id: PEER.into(),
        public: None,
    };
    assert!(store.confirm_sync_removal(OWN, &former, || true).unwrap());
    assert!(waiting(&store));
    assert_eq!(snapshot(&store), before);
    let mut deletion = wire(2, &[]);
    deletion["notes"] = json!([ordinary(OTHER, CHOICE)]);
    apply_list(&store, THIRD, 2, &deletion);
    assert_deleted(&store);
}

#[test]
fn the_successors_first_list_is_its_starting_point_even_with_an_abandon_id() {
    let (_root, store) = rig("replacement-first-successor-list", SEED);
    seed(&store);
    apply_list(&store, PEER, 2, &former(2));
    assert!(waiting(&store));
    let mut list = wire(1, &[]);
    list["abandon_id"] = json!(ABANDON);
    list["notes"] = json!([ordinary(PEER, ITEM)]);
    assert_eq!(
        apply(&store, OTHER, "pair", 1, &list),
        SyncApplyOutcome::Applied
    );
    assert_deleted(&store);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Publication {
    Direct,
    Competing,
    CompetingWithUnrelatedNote,
    Handover,
    BeforeRetirement,
    MarkedLocal,
}

fn former_owner_publishes(case: Publication) {
    let (_root, store) = rig("replacement-publisher", SEED);
    let public = store.ensure_sync_key().unwrap();
    store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(
                tx,
                crate::federation::MEMBER_MAPPING_SETTING,
                "true",
            )?;
            if let Some(token) = recovery_id_tx(tx)? {
                assert!(end_sync_recovery_tx(tx, &token)?);
            }
            store.insert_prepared_secret_tx(
                tx,
                NAME,
                &scope(false),
                &SecretMaterial::ApiKey(b"sample".to_vec().into()),
                false,
                AuditCtx::admin(AuditOp::SecretStore),
            )
        })
        .unwrap();
    let initial = owned_item(&store, PEER);
    let old = initial["item_id"].as_str().unwrap();
    let lineage = initial["value"]["lineage"].as_str().unwrap();
    let target = SyncWriteTarget {
        fingerprint: OWN,
        stream_key: "pair",
        box_id: OWN,
        key: &public,
    };
    store
        .record_verified_sync_target(&target, None, || true)
        .unwrap();
    let receive = |owner: &str, list: &Value| {
        let mut ctx = listen(owner, 1);
        ctx.own_box = PEER;
        assert_eq!(
            store
                .apply_verified_sync_list(&ctx, &serde_json::to_vec(list).unwrap())
                .unwrap(),
            SyncApplyOutcome::Applied
        );
    };
    let send = || {
        let sent = store
            .prepare_sync_write(&target, PEER, "own-key", true, true)
            .unwrap()
            .unwrap();
        serde_json::from_slice::<Value>(sent.plaintext()).unwrap()
    };
    let declare_capable = || {
        store
            .record_sync_peer_features(
                vec![(
                    OWN.into(),
                    "pair".into(),
                    vec![SECRET_EDIT_CAPABILITY.into()],
                )],
                || true,
            )
            .unwrap();
    };
    let content = if case == Publication::Handover {
        b"sample".as_slice()
    } else {
        REPLACEMENT
    };
    let mut takeover = wire(
        1,
        &[with_members(
            item(CHOICE, OTHER, 1, content, false),
            lineage,
            json!([null]),
        )],
    );
    takeover["notes"] = json!([ordinary(PEER, old)]);
    if case == Publication::Handover {
        takeover["notes"][0]["handover"] = json!(true);
        takeover["items"][0]["from"] = ordinary(PEER, old);
    }
    let earlier_equal_candidate = matches!(
        case,
        Publication::Competing | Publication::CompetingWithUnrelatedNote
    );
    if earlier_equal_candidate {
        let mut earlier = with_members(
            item(NEW_LINEAGE, THIRD, 1, REPLACEMENT, false),
            lineage,
            json!([null]),
        );
        earlier["created_at_ms"] = json!(5);
        let mut competing = wire(1, &[earlier]);
        if case == Publication::CompetingWithUnrelatedNote {
            competing["notes"] = json!([ordinary(PEER, ADDED)]);
        }
        receive(THIRD, &competing);
        assert_eq!(snapshot(&store).held.0, old);
    }
    receive(OTHER, &takeover);
    if case == Publication::BeforeRetirement {
        declare_capable();
        assert_eq!(
            count(&store, "SELECT count(*) FROM sync_secret_continuations"),
            1
        );
        assert_eq!(count(&store, "SELECT count(*) FROM sync_retired_items"), 0);
        assert!(
            send().get("continued").is_none(),
            "the publisher has not retired the old item yet"
        );
    }
    assert!(store
        .prepare_sync_publish(&[(OWN, "pair", OWN)], |_, _, _| true, || true)
        .unwrap());
    if case != Publication::BeforeRetirement {
        let legacy = send();
        assert_eq!(legacy["items"], json!([]));
        assert!(legacy.get("continued").is_none());
        declare_capable();
    }
    if earlier_equal_candidate {
        assert_eq!(snapshot(&store).held.0, NEW_LINEAGE);
        let mut removed = send();
        assert!(removed.get("continued").is_none());

        let (_root, reader) = rig("replacement-competing-candidate-reader", SEED);
        super::receive(&reader, PEER, 1, initial);
        reviews(&reader, false, false);
        assert_eq!(use_at(&reader, "a.test"), "released");
        removed["generation"] = json!("2");
        apply_list(&reader, PEER, 2, &removed);
        assert_deleted(&reader);
        apply_list(&reader, OTHER, 1, &takeover);
        assert_eq!(use_at(&reader, "a.test"), "approval_required");
        return;
    }
    if case == Publication::Handover {
        assert_eq!(snapshot(&store).held.0, CHOICE);
        assert!(send().get("continued").is_none());
        return;
    }
    let expected = json!([entry(old, lineage, OTHER, CHOICE)]);
    assert_eq!(send()["continued"], expected);

    if case == Publication::MarkedLocal {
        let before = snapshot(&store);
        let reviewed = store.sync_items_for("secret", NAME).unwrap().unwrap();
        store
            .set_secret_this_computer_only_approved(
                NAME,
                crate::store::this_computer_only::ReviewedRow {
                    incarnation: Some(&before.incarnation),
                    ..Default::default()
                },
                true,
                Some(&reviewed),
                "operator",
                ApprovalGuard::EXEMPT,
            )
            .unwrap();
        let (incarnation, new_lineage): (String, String) = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT incarnation, lineage FROM agent_secrets WHERE name=?1",
                    [NAME],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(incarnation, before.incarnation);
        assert_ne!(new_lineage, lineage);
        assert_eq!(
            count(&store, "SELECT count(*) FROM sync_secret_continuations"),
            0
        );
        assert!(send().get("continued").is_none());
        return;
    }

    let mut next = wire(
        1,
        &[with_members(
            item(NEW_LINEAGE, THIRD, 1, b"next", false),
            lineage,
            json!([null]),
        )],
    );
    next["notes"] = json!([ordinary(OTHER, CHOICE)]);
    receive(THIRD, &next);
    assert_eq!(snapshot(&store).held.0, NEW_LINEAGE);
    assert_eq!(send()["continued"], expected);
    store
        .secret_operator_delete_audited(NAME, "operator")
        .unwrap();
    assert!(send().get("continued").is_none());
}

#[test]
fn former_owner_publishes_only_the_direct_successor_and_only_to_capable_peers() {
    former_owner_publishes(Publication::Direct);
}

#[test]
fn an_equal_competing_candidate_does_not_name_an_indirect_successor() {
    former_owner_publishes(Publication::Competing);
}

#[test]
fn an_unrelated_replacement_note_does_not_name_an_indirect_successor() {
    former_owner_publishes(Publication::CompetingWithUnrelatedNote);
}

#[test]
fn a_handover_note_does_not_publish_a_replacement_notice() {
    former_owner_publishes(Publication::Handover);
}

#[test]
fn a_replacement_notice_is_not_published_before_the_old_item_is_retired() {
    former_owner_publishes(Publication::BeforeRetirement);
}

#[test]
fn marking_a_row_local_discards_notices_for_its_old_lineage() {
    former_owner_publishes(Publication::MarkedLocal);
}

fn started_over(writer: &str, new_stream: bool, ends_with_note: bool) {
    let (root, store) = rig("replacement-start-over", SEED);
    let before = seed(&store);
    apply_list(&store, OTHER, 1, &wire(1, &[]));
    apply_list(&store, PEER, 2, &former(2));
    let generation = if writer == PEER { 3 } else { 2 };
    let mut empty = wire(generation, &[]);
    let stream = if new_stream { "new-pair" } else { "pair" };
    if !new_stream {
        empty["abandon_id"] = json!(ABANDON);
    }
    assert_eq!(
        apply(&store, writer, stream, generation, &empty),
        SyncApplyOutcome::Applied
    );
    assert!(waiting(&store));
    drop(store);

    let store = reopen(&root, SEED);
    let mut next = wire(generation + 1, &[]);
    if !new_stream {
        next["abandon_id"] = json!(ABANDON);
    }
    assert_eq!(
        apply(&store, writer, stream, generation + 1, &next),
        SyncApplyOutcome::Applied
    );
    assert!(waiting(&store));
    if writer == OTHER {
        next["generation"] = json!((generation + 2).to_string());
        next["notes"] = json!([ordinary(PEER, ITEM)]);
        assert_eq!(
            apply(&store, writer, stream, generation + 2, &next),
            SyncApplyOutcome::Applied
        );
        assert!(
            waiting(&store),
            "absence of by after starting over is not proof of deletion"
        );
    }
    assert_eq!(snapshot(&store), before);
    assert_eq!(use_at(&store, "a.test"), "released");

    if ends_with_note {
        let mut gone = wire(1, &[]);
        gone["notes"] = json!([ordinary(OTHER, CHOICE)]);
        apply_list(&store, THIRD, 1, &gone);
        assert_deleted(&store);
    } else {
        let stream = if writer == OTHER { stream } else { "pair" };
        let received = successor(6, REPLACEMENT);
        assert_eq!(
            apply(&store, OTHER, stream, 6, &received),
            SyncApplyOutcome::Applied
        );
        assert!(!waiting(&store));
        assert_eq!(snapshot(&store).incarnation, before.incarnation);
        assert_eq!(use_at(&store, "a.test"), "released");
    }
}

#[test]
fn successor_starting_over_does_not_withdraw_the_wait_across_restart() {
    started_over(OTHER, false, false);
    started_over(OTHER, false, true);
    started_over(OTHER, true, false);
}

#[test]
fn former_owner_starting_over_does_not_withdraw_the_wait_across_restart() {
    started_over(PEER, false, false);
    started_over(PEER, false, true);
    started_over(PEER, true, true);
}

#[test]
fn waiting_edit_and_mark_refuse_on_read_and_recheck_after_confirmation() {
    let (_root, store) = rig("replacement-local-operation", SEED);
    let before = seed(&store);
    let items = store.sync_items_for("secret", NAME).unwrap();
    let scope = json!({"rules":[{"host":"a.test"},{"host":"b.test"}]});
    store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    let edit = SecretEdit {
        edit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        name: NAME,
        incarnation: &before.incarnation,
        revision: 1,
        scope: Some(&scope),
        material_b64url: None,
        items: items.as_deref(),
    };
    let admit = |_: &Connection| Ok(());
    let SecretEditOutcome::Confirm(review) =
        store.review_secret_edit(&edit, "operator", &admit).unwrap()
    else {
        panic!("the edit should have reached confirmation");
    };
    assert!(!store
        .check_secret_this_computer_only_target(NAME, Some(&before.incarnation), true)
        .unwrap());
    apply_list(&store, PEER, 2, &former(2));
    let audit = store.read_audit(None).unwrap();
    let refusal = |error: &StoreOpError| {
        matches!(error,
            StoreOpError::SyncReplacementPending { computer, name: None }
            if *computer == format!("fed-computer:{OTHER}")
        )
    };
    assert!(
        matches!(store.review_secret_edit(&edit, "operator", &admit), Err(SecretEditError::Store(error)) if refusal(&error))
    );
    assert!(
        matches!(store.commit_secret_edit(&edit, "operator", &review, &admit), Err(SecretEditError::Store(error)) if refusal(&error))
    );
    assert!(store
        .check_secret_this_computer_only_target(NAME, Some(&before.incarnation), true)
        .is_err_and(|error| refusal(&error)));
    assert!(store
        .set_secret_this_computer_only_approved(
            NAME,
            crate::store::this_computer_only::ReviewedRow {
                incarnation: Some(&before.incarnation),
                ..Default::default()
            },
            true,
            items.as_deref(),
            "operator",
            ApprovalGuard::EXEMPT,
        )
        .is_err_and(|error| refusal(&error)));
    assert_eq!(snapshot(&store), before);
    assert_eq!(store.read_audit(None).unwrap(), audit);
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_edit_receipts"),
        0
    );
}
