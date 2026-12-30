use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use cingulate_grant::{Effect, Group};

use super::*;
use crate::agent_policy::github_vocabulary::V1_2;

const JOB_LOG: &str = "github.actions.job_log";
const READ: &str = "github.group.read";
const CHANGE: &str = "github.group.change";

static WITHOUT_GROUPS: LazyLock<Vocabulary> = LazyLock::new(|| Vocabulary::new(&[V1, V1_1]));
static PUBLISHED: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.2/github-vocabulary.json"
    ))
    .unwrap()
});

static PUBLISHED_V1_3: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.3/github-vocabulary.json"
    ))
    .unwrap()
});

fn published_group(id: &str) -> &Value {
    group_in(&PUBLISHED, id)
}

fn group_in<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == id)
        .unwrap()
}

pub(super) fn group(id: &str) -> Group {
    grant_group(id, published_group(id))
}

pub(super) fn group_v1_3(id: &str) -> Group {
    grant_group(id, group_in(&PUBLISHED_V1_3, id))
}

fn grant_group(id: &str, entry: &Value) -> Group {
    Group {
        id: id.into(),
        digest: entry["digest"].as_str().unwrap().into(),
        label: entry["label"].as_str().unwrap().into(),
        effect: match entry["effect"].as_str().unwrap() {
            "read" => Effect::Read,
            "change" => Effect::Change,
            "send" => Effect::Send,
            other => panic!("unexpected effect: {other}"),
        },
    }
}

fn with_read_group(n: u8) -> GrantInput {
    let mut input = grant_input(n);
    input.rows[0].groups.push(group(READ));
    input
}

fn add_repository(input: &mut GrantInput) {
    let mut row = input.rows[0].clone();
    let resource = row.resource.as_mut().unwrap();
    resource.key = "github:example-org/second".into();
    resource.label = "example-org/second".into();
    input.rows.push(row);
}

pub(super) fn guard_without_groups() -> FleetRecordGuard {
    FleetRecordGuard {
        secret_action: None,
        vocabulary: &WITHOUT_GROUPS,
        ..FleetRecordGuard::new(MACHINE.into())
    }
}

async fn recheck(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    now: u64,
    book: &Book<'_>,
    reports: &Reports,
) -> EffectiveSet {
    guard
        .recheck(
            store,
            || now,
            Recheck::Startup,
            ready(Some(Book {
                keys: book.keys.clone(),
                calls: book.calls,
            })),
            reports,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn unresolved_group_holds_the_entire_grant_without_applying_replacements() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (prior, bytes) = fixtures::device_grant(grant_input(10), FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );
    let before = recheck(&guard, &store, 10, &book, &reports).await;
    assert!(!before.0.is_empty());

    let mut unknown = group(CHANGE);
    unknown.id = "github.group.unknown".into();
    let mut wrong_digest = group(CHANGE);
    wrong_digest.digest = "0".repeat(64);
    for (n, bad) in [(11, unknown), (12, wrong_digest)] {
        let mut input = with_read_group(n);
        add_repository(&mut input);
        input.rows[1].groups.push(bad);
        input.replaces.push(prior.id.clone());
        let (held, bytes) = fixtures::device_grant(input, FLEET, 11, 100, &secret);
        let answer = deliver(&guard, &store, &bytes, 11, &book, &reports).await;
        assert_eq!(answer.state, ResultState::Waiting);
        assert_eq!(answer.reason, reason("vocabulary_unknown"));
        store
            .with_fleet_record_transaction(|tx| {
                assert_eq!(tx.held(&held)?.unwrap().phase, RecordPhase::Held);
                assert_eq!(tx.reserved_digest(&held.id)?, None);
                assert_eq!(tx.held(&prior)?.unwrap().answer, applied());
                assert_eq!(tx.accepted_grants(FLEET)?.len(), 1);
                Ok(())
            })
            .unwrap();
        assert!(reports.sent().iter().any(|report| {
            report.key == held
                && report.answer.state == ResultState::Waiting
                && report.answer.reason == reason("guard_unavailable")
        }));
    }
    assert_eq!(recheck(&guard, &store, 11, &book, &reports).await, before);
    assert_eq!(recheck(&guard, &store, 101, &book, &reports).await, before);
}

#[tokio::test]
async fn group_label_and_effect_are_checked_before_loading_the_keybook() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let mut wrong_label = group(READ);
    wrong_label.label = "Something else".into();
    let mut wrong_effect = group(READ);
    wrong_effect.effect = Effect::Send;
    for (n, group) in [(13, wrong_label), (14, wrong_effect)] {
        let mut input = with_read_group(n);
        input.rows[0].groups = vec![group];
        let (key, bytes) = fixtures::device_grant(input, FLEET, 10, 100, &key(3));
        let answer = guard
            .deliver(&store, &bytes, || 10, unexpected_keybook(), &reports)
            .await
            .unwrap();
        assert_eq!(answer.state, ResultState::Refused);
        assert_eq!(answer.reason, reason("display_mismatch"));
        assert!(store
            .with_fleet_record_transaction(|tx| tx.held(&key))
            .unwrap()
            .is_none());
    }
    assert!(reports.sent().is_empty());
}

#[tokio::test]
async fn accepted_groups_keep_replacements_during_vocabulary_withdrawal_and_restoration() {
    let (_dir, descriptor, store) = rig();
    store.set_authorization_mode_for_test("policy").unwrap();
    fleet(&store, FLEET);
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let mut prior = grant_input(10);
    add_repository(&mut prior);
    let (prior, bytes) = fixtures::device_grant(prior, FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );
    assert_eq!(
        recheck(&guard, &store, 10, &book, &reports).await.0.len(),
        2
    );

    let mut replacement = with_read_group(11);
    replacement.replaces.push(prior.id.clone());
    let (replacement, bytes) = fixtures::device_grant(replacement, FLEET, 11, 100, &secret);
    let withdrawn = guard_without_groups();
    assert_eq!(
        deliver(&withdrawn, &store, &bytes, 11, &book, &reports)
            .await
            .reason,
        reason("vocabulary_unknown")
    );
    drop(store);

    let store = reopen(&descriptor);
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    let expected = recheck(&guard, &store, 12, &book, &reports).await;
    assert_eq!(expected.0.len(), 1);
    assert!(expected.0.values().all(|row| {
        row.len() == published_group(READ)["members"].as_array().unwrap().len()
            && row
                .values()
                .all(|grants| grants == &BTreeSet::from([replacement.id.clone()]))
    }));
    let check_answers = |store: &EncryptedStore, replacement_answer: RecordAnswer| {
        store
            .with_fleet_record_transaction(|tx| {
                let old = tx.held(&prior)?.unwrap();
                assert_eq!(old.answer.state, ResultState::Superseded);
                assert_eq!(old.answer.superseded_by.as_ref(), Some(&replacement.id));
                let new = tx.held(&replacement)?.unwrap();
                assert_eq!(new.answer, replacement_answer);
                assert_eq!(new.phase, RecordPhase::Accepted);
                let grants = tx.accepted_grants(FLEET)?;
                let stored = grants
                    .iter()
                    .find(|grant| grant.key == replacement)
                    .unwrap();
                assert_eq!(stored.rows[0].groups[0].id, READ);
                assert_eq!(stored.rows[0].groups[0].digest, group(READ).digest);
                assert_eq!(
                    stored.rows[0].actions.len(),
                    1,
                    "member pairs must not be stored"
                );
                Ok(())
            })
            .unwrap();
    };
    check_answers(&store, applied());
    drop(store);

    let store = reopen(&descriptor);
    assert!(recheck(&withdrawn, &store, 13, &book, &reports)
        .await
        .0
        .is_empty());
    check_answers(&store, answer("vocabulary_unknown"));
    drop(store);

    let store = reopen(&descriptor);
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    assert_eq!(recheck(&guard, &store, 14, &book, &reports).await, expected);
    check_answers(&store, applied());
    drop(store);

    let mode: String = open_sqlite(&descriptor)
        .unwrap()
        .with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM settings WHERE name = 'authorization.mode'",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(mode, "policy");
}

type Pairs = BTreeSet<(String, String)>;

fn inventory_pairs(
    store: &EncryptedStore,
    vocabulary: &Vocabulary,
    target: &RecordKey,
    now: u64,
) -> BTreeMap<String, Pairs> {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(
                inventory::inventory_with_vocabulary(tx, FLEET, now, vocabulary)?
                    .into_iter()
                    .filter(|pair| &pair.key == target)
                    .map(|pair| {
                        let n = pair.row.actions.len();
                        let actions: Pairs = pair
                            .row
                            .actions
                            .into_iter()
                            .map(|action| (action.id, action.definition_digest))
                            .collect();
                        assert_eq!(n, actions.len(), "duplicate inventory pair");
                        (pair.row.row_key, actions)
                    })
                    .collect(),
            )
        })
        .unwrap()
}

#[tokio::test]
async fn inventory_pairs_union_and_filter_by_exact_digest_and_row() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();

    let mut input = with_read_group(11);
    let duplicate = action("github.actions.job.get", "v1.1");
    let outside_group = action(
        published_group(CHANGE)["members"][0].as_str().unwrap(),
        "v1.1",
    );
    input.rows[0]
        .actions
        .extend([duplicate, outside_group.clone()]);
    add_repository(&mut input);
    let (target, bytes) = fixtures::device_grant(input, FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );

    let expected_current: Pairs = published_group(READ)["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            let entry = PUBLISHED["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| &entry["id"] == member)
                .unwrap();
            (
                member.as_str().unwrap().to_owned(),
                entry["definition_digest"].as_str().unwrap().to_owned(),
            )
        })
        .chain([(outside_group.id, outside_group.definition_digest)])
        .collect();
    let v1_pair = (JOB_LOG.to_owned(), action(JOB_LOG, "v1").definition_digest);
    assert!(!expected_current.contains(&v1_pair));
    let mut expected = expected_current.clone();
    expected.insert(v1_pair);
    let all = inventory_pairs(&store, guard.vocabulary, &target, 10);
    assert_eq!(all.len(), 2);
    assert!(all.values().all(|pairs| pairs == &expected));

    let v1_2_only = Vocabulary::new(&[V1_2]);
    let suspended = inventory_pairs(&store, &v1_2_only, &target, 10);
    assert_eq!(suspended.len(), 2);
    assert!(suspended.values().all(|pairs| pairs == &expected_current));

    let demo = all.keys().find(|key| key.contains("demo")).unwrap().clone();
    let other = all.keys().find(|key| key.contains("second")).unwrap();
    for (n, action_id) in [(12, JOB_LOG), (13, "github.actions.job.get")] {
        let removal = revoke(
            n,
            u64::from(n),
            vec![Cancel::Grant {
                grant_id: target.id.clone(),
                row_key: Some(demo.clone()),
                action_id: Some(action_id.into()),
            }],
        );
        let bytes = signed(&removal, None, &device(&secret), &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, u64::from(n), &book, &reports).await,
            applied()
        );
    }
    let after = inventory_pairs(&store, guard.vocabulary, &target, 14);
    assert_eq!(after[other], expected);
    expected.retain(|(id, _)| id != JOB_LOG && id != "github.actions.job.get");
    assert_eq!(after[&demo], expected);

    let (separate, bytes) = fixtures::device_grant(grant_input(14), FLEET, 14, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 14, &book, &reports).await,
        applied()
    );
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    assert_eq!(
        recheck(&guard, &store, 14, &book, &reports).await.0[&demo][JOB_LOG],
        BTreeSet::from([separate.id])
    );
}

#[tokio::test]
async fn github_test_runs_grant_cancels_each_action_and_releases_the_repository() {
    const GROUP: &str = "github.group.test_runs";
    const ACTIONS: [&str; 5] = [
        "github.actions.job.rerun",
        "github.actions.run.cancel",
        "github.actions.run.force_cancel",
        "github.actions.run.rerun",
        "github.actions.run.rerun_failed",
    ];
    let document = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/github-vocabulary-v1.5/github-vocabulary.json"
    ))
    .unwrap();
    let mut input = grant_input(10);
    input.rows[0].actions.clear();
    input.rows[0].groups = vec![grant_group(GROUP, group_in(&document, GROUP))];

    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    app(&store, "demo", "20418", Some(AGENT));
    let guard = FleetRecordGuard::new(MACHINE.into());
    let secret = key(3);
    let book = Book {
        keys: vec![public(&secret, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let (target, bytes) = fixtures::device_grant(input, FLEET, 10, 100, &secret);
    assert_eq!(
        deliver(&guard, &store, &bytes, 10, &book, &reports).await,
        applied()
    );
    let before = inventory_pairs(&store, guard.vocabulary, &target, 10);
    assert_eq!(before.len(), 1);
    let (row, pairs) = before.first_key_value().unwrap();
    let mut expected = BTreeSet::from(ACTIONS.map(str::to_owned));
    let ids = |pairs: &Pairs| {
        pairs
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(ids(pairs), expected);

    for (n, id) in (11u8..).zip(ACTIONS) {
        let now = u64::from(n);
        let removal = revoke(
            n,
            now,
            vec![Cancel::Grant {
                grant_id: target.id.clone(),
                row_key: Some(row.clone()),
                action_id: Some(id.into()),
            }],
        );
        let bytes = signed(&removal, None, &device(&secret), &secret);
        assert_eq!(
            deliver(&guard, &store, &bytes, now, &book, &reports).await,
            applied()
        );
        assert!(expected.remove(id));
        let inventory = inventory_pairs(&store, guard.vocabulary, &target, now);
        if expected.is_empty() {
            assert!(inventory.is_empty());
        } else {
            assert_eq!(ids(&inventory[row]), expected);
        }
        store
            .with_fleet_record_transaction(|tx| {
                let incoming = BTreeMap::from([("github:example-org/demo", "another-agent")]);
                let reserved = effect::has_holder_conflict(tx, FLEET, now, &incoming)?;
                let eligible = effect::reviewable_revoke_pairs(tx, FLEET, row, now)?;
                assert_eq!(
                    reserved,
                    !expected.is_empty(),
                    "reservation after cancelling {id}"
                );
                assert_eq!(
                    eligible.len(),
                    usize::from(!expected.is_empty()),
                    "revoke candidates after cancelling {id}"
                );
                Ok(())
            })
            .unwrap();
    }
}
