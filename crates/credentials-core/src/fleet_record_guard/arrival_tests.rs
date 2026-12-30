//! The delivery window is judged by the first arrival of a grant, however long the vault then
//! needs until it can check it.

use super::*;
use super::{secret_preparation_tests::signed_preparation, secret_recovery_tests::recover};
use crate::fleet_record_guard::note_early_arrival;
use crate::store::fleet_records::TIMED_START_GRACE_MS;

const DAY: u64 = 86_400_000;
/// When the grants of these tests are signed, and the last moment to deliver them.
const SIGNED: u64 = 1_700_000_000_000;
const LAST: u64 = SIGNED + DAY;
/// A look at the held records long after the window.
const LATER: u64 = LAST + 30 * DAY;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Missing {
    Vocabulary,
    KeyBook,
    Signer,
    Fleet,
}

impl Missing {
    fn code(self) -> &'static str {
        match self {
            Self::Vocabulary => "vocabulary_unknown",
            Self::KeyBook => "keybook_unavailable",
            Self::Signer => "signer_unknown",
            Self::Fleet => "no_current_fleet",
        }
    }
}

fn signer() -> SigningKey {
    key(52)
}

fn arrivals(store: &EncryptedStore) -> i64 {
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_query("SELECT count(*) FROM fleet_record_arrivals", [], |r| {
                r.get(0)
            })
        })
        .unwrap()
}

fn sql(store: &EncryptedStore, sql: &str) {
    store
        .with_fleet_record_transaction(|tx| tx.test_execute(sql, []))
        .unwrap();
}

fn held(store: &EncryptedStore, key: &RecordKey) -> RecordAnswer {
    store.fleet_held_record(key).unwrap().unwrap().answer
}

/// Deliver at `now` while `missing` keeps the vault from checking the record.
async fn arrives_without(
    store: &EncryptedStore,
    bytes: &[u8],
    now: u64,
    missing: Missing,
) -> RecordAnswer {
    let guard = if missing == Missing::Vocabulary {
        super::super::group_tests::guard_without_groups()
    } else {
        FleetRecordGuard::new(MACHINE.into())
    };
    if missing == Missing::Fleet {
        fleet(store, "");
    }
    let calls = Cell::new(0);
    let keys = match missing {
        Missing::Signer => vec![],
        _ => vec![public(&signer(), None)],
    };
    let book = (missing != Missing::KeyBook).then_some(Book {
        keys,
        calls: &calls,
    });
    let answer = guard
        .deliver(store, bytes, || now, ready(book), &Reports::default())
        .await
        .unwrap();
    fleet(store, FLEET);
    answer
}

async fn look(store: &EncryptedStore, now: u64, keys: Vec<DeviceKey>) {
    recheck(&FleetRecordGuard::new(MACHINE.into()), store, now, keys).await;
}

/// A bot's grant with a group, so that a vault can know the group or not.
fn bot_grant(n: u8) -> (RecordKey, Vec<u8>) {
    let mut input = grant_input(n);
    input.rows[0]
        .groups
        .push(super::super::group_tests::group("github.group.read"));
    fixtures::device_grant(input, FLEET, SIGNED, LAST, &signer())
}

/// A grant for the secret `sample` that this vault has prepared.
fn secret_grant(store: &EncryptedStore, n: u8, ends: Option<u64>) -> (RecordKey, Vec<u8>) {
    let mut input = secret_input(n);
    input.expires_at_ms = ends.map(|end| end as i64);
    let destination = json!(input.rows[0].subject.destination).to_string();
    let (record, payload) = grant(input, SIGNED, LAST);
    prepare(store, &record, &payload, None, &destination);
    (
        record_key(&record),
        signed(&record, Some(&payload), &device(&signer()), &signer()),
    )
}

#[tokio::test]
async fn a_bot_permission_that_came_in_time_applies_when_the_vault_can_check_it() {
    use Missing::{Fleet, KeyBook, Signer, Vocabulary};
    for missing in [Vocabulary, KeyBook, Signer, Fleet] {
        for (arrived, expected) in [(LAST, applied()), (LAST + 1, answer("window_ended"))] {
            let (_dir, descriptor, store) = rig();
            fleet(&store, FLEET);
            app(&store, "demo", "20418", Some(AGENT));
            let (key, bytes) = bot_grant(1);
            assert_eq!(
                arrives_without(&store, &bytes, arrived, missing).await,
                answer(missing.code()),
                "{missing:?}"
            );
            let store = restart(store, &descriptor);
            // Connected Devices may bring it again meanwhile. The first arrival counts.
            assert_eq!(
                arrives_without(&store, &bytes, LAST + DAY, missing).await,
                answer(missing.code()),
                "{missing:?}"
            );
            assert_eq!(arrivals(&store), 1);
            look(&store, LATER, vec![public(&signer(), None)]).await;
            assert_eq!(held(&store, &key), expected, "{missing:?} at {arrived}");
            assert_eq!(arrivals(&store), 0, "a judged record needs no arrival");
        }
    }
}

#[tokio::test]
async fn a_secret_permission_that_came_in_time_applies_when_the_vault_can_check_it() {
    use Missing::{Fleet, KeyBook, Signer};
    for missing in [KeyBook, Signer, Fleet] {
        let (_dir, descriptor, store) = secret_rig();
        let (timely, bytes) = secret_grant(&store, 1, None);
        assert_eq!(
            arrives_without(&store, &bytes, LAST, missing).await,
            answer(missing.code())
        );
        let (late, bytes) = secret_grant(&store, 2, None);
        assert_eq!(
            arrives_without(&store, &bytes, LAST + 1, missing).await,
            answer("expired"),
            "{missing:?}"
        );
        let store = restart(store, &descriptor);
        // The vault looks again without being able to check it.
        look(&store, LAST + 2, vec![]).await;
        assert_eq!(held(&store, &timely), answer("signer_unknown"));
        look(&store, LATER, vec![public(&signer(), None)]).await;
        assert_eq!(held(&store, &timely), applied(), "{missing:?}");
        assert_eq!(held(&store, &late), answer("expired"), "{missing:?}");
        assert_eq!(arrivals(&store), 0);
    }
}

/// What ended a secret's permission before still ends it while the vault can't check it.
#[tokio::test]
async fn a_held_secret_permission_still_ends_with_its_time_its_secret_or_its_destination() {
    for (n, case, expected) in [
        (1, "its own end", "expired"),
        (2, "the secret is deleted", "not_prepared"),
        (
            3,
            "the destination changes and changes back",
            "not_prepared",
        ),
        (4, "the signer is removed", "signer_removed"),
        (5, "another card replaced the preparation", "not_prepared"),
    ] {
        let (_dir, _, store) = secret_rig();
        let ends = (n == 1).then_some(LAST + 10);
        let (key, bytes) = secret_grant(&store, n, ends);
        assert_eq!(
            arrives_without(&store, &bytes, LAST, Missing::Signer).await,
            answer("signer_unknown"),
            "{case}"
        );
        look(&store, LAST + 1, vec![]).await;
        let mut removed_after = None;
        match n {
            1 => {
                look(&store, LAST + 9, vec![]).await;
                assert_eq!(held(&store, &key), answer("signer_unknown"), "{case}");
                // Over at that moment, like any permission with an end.
                look(&store, LAST + 10, vec![public(&signer(), None)]).await;
                assert_eq!(held(&store, &key), answer(expected), "{case}");
            }
            2 => {
                sql(&store, "DELETE FROM agent_secrets");
                sql(&store, "UPDATE secret_prepared_records SET active = 0");
                seed_secret(&store);
            }
            3 => {
                sql(
                    &store,
                    "UPDATE agent_secrets SET location = 'header:X-Other-Key', host = 'other.test'",
                );
                look(&store, LAST + 2, vec![]).await;
                sql(
                    &store,
                    "UPDATE agent_secrets SET location = 'header:X-Api-Key', host = 'x.test'",
                );
            }
            4 => removed_after = Some(SIGNED + 1),
            _ => sql(&store, "UPDATE secret_prepared_records SET active = 0"),
        }
        look(&store, LATER, vec![public(&signer(), removed_after)]).await;
        assert_eq!(held(&store, &key), answer(expected), "{case}");
        assert!(store
            .with_fleet_record_transaction(|tx| tx.accepted_grants(FLEET))
            .unwrap()
            .is_empty());
    }
}

/// By a clock that is behind, a late grant could look timely. A time clearly before the
/// signature isn't taken for an arrival; a clock that was ahead never makes a grant timely.
#[tokio::test]
async fn a_wrong_clock_at_the_arrival_never_widens_the_window() {
    let grace = TIMED_START_GRACE_MS as u64;
    for (arrived, next_look, expected) in [
        (SIGNED - grace, LATER, applied()),
        (SIGNED - grace - 1, LATER, answer("window_ended")),
        // The clock was right again while the window still ran.
        (SIGNED - grace - 1, LAST, applied()),
        (SIGNED - grace - 1, LAST + 1, answer("window_ended")),
        // The clock was ahead, and is set back.
        (LAST + 1, LAST, answer("window_ended")),
    ] {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let (key, bytes) = bot_grant(1);
        arrives_without(&store, &bytes, arrived, Missing::Signer).await;
        look(&store, next_look, vec![]).await;
        look(&store, LATER, vec![public(&signer(), None)]).await;
        assert_eq!(held(&store, &key), expected, "{arrived} {next_look}");
    }
}

/// An older vault held a record without writing down when it came. The first look after the
/// update is never earlier than the arrival.
#[tokio::test]
async fn a_record_that_an_older_vault_held_counts_from_the_first_look() {
    for (first_look, expected) in [(LAST, applied()), (LAST + 1, answer("window_ended"))] {
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let (key, bytes) = bot_grant(1);
        arrives_without(&store, &bytes, SIGNED + 1, Missing::Vocabulary).await;
        sql(&store, "DELETE FROM fleet_record_arrivals");
        look(&store, first_look, vec![]).await;
        look(&store, LATER, vec![public(&signer(), None)]).await;
        assert_eq!(held(&store, &key), expected, "{first_look}");
    }
}

/// Without an id of its own the computer can't hold a record. It only notes that it came.
#[tokio::test]
async fn a_grant_that_came_before_the_computer_had_an_id_is_judged_by_that_arrival() {
    for (arrived, expected) in [
        (Some(LAST), applied()),
        (Some(LAST + 1), answer("window_ended")),
        (None, answer("window_ended")),
    ] {
        let (_dir, descriptor, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        let (_, bytes) = bot_grant(1);
        if let Some(arrived) = arrived {
            note_early_arrival(&store, &bytes, arrived).unwrap();
            note_early_arrival(&store, &bytes, arrived + 1).unwrap();
        }
        assert_eq!(arrivals(&store), i64::from(arrived == Some(LAST)));
        let store = restart(store, &descriptor);
        let book = Book {
            keys: vec![public(&signer(), None)],
            calls: &Cell::new(0),
        };
        let guard = FleetRecordGuard::new(MACHINE.into());
        assert_eq!(
            deliver(&guard, &store, &bytes, LATER, &book, &Reports::default()).await,
            expected
        );
        assert_eq!(arrivals(&store), 0);
    }
}

#[tokio::test]
async fn arrivals_without_a_held_record_dont_pile_up() {
    let (_dir, descriptor, mut store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let note = |store: &EncryptedStore, bytes: &[u8]| {
        note_early_arrival(store, bytes, SIGNED + 1).unwrap();
        arrivals(store)
    };
    let (_, bot) = bot_grant(1);

    // Only a grant has a delivery window.
    let removal = signed(
        &revoke(2, SIGNED, vec![cancel(1)]),
        None,
        &device(&signer()),
        &signer(),
    );
    assert_eq!(note(&store, &removal), 0);
    assert_eq!(note(&store, b"{}"), 0);

    // It was meant for another computer, or its signature is wrong.
    let mut foreign = secret_input(3);
    foreign.computers = vec![OTHER.into()];
    let (_, foreign) = fixtures::device_grant(foreign, FLEET, SIGNED, LAST, &signer());
    let (record, payload) = grant(grant_input(4), SIGNED, LAST);
    let forged = signed(&record, Some(&payload), &device(&signer()), &key(4));
    let book = Book {
        keys: vec![public(&signer(), None)],
        calls: &Cell::new(0),
    };
    for bytes in [foreign, forged] {
        assert_eq!(note(&store, &bytes), 1);
        deliver(
            &guard,
            &store,
            &bytes,
            SIGNED + 2,
            &book,
            &Reports::default(),
        )
        .await;
        assert_eq!(arrivals(&store), 0);
    }

    // Nobody brings it again: it goes 30 days after its window. A held one stays.
    let (_, waits) = bot_grant(5);
    arrives_without(&store, &waits, SIGNED + 1, Missing::Signer).await;
    assert_eq!(note(&store, &bot), 2);
    let gone = (LAST + 30 * DAY) as i64;
    for (now, left) in [(gone - 1, 2), (gone, 1)] {
        // The first pass of each start cleans up.
        store = restart(store, &descriptor);
        store.sweep_agent_card_filings(now, false).unwrap();
        assert_eq!(arrivals(&store), left);
    }
}

/// A recovery deletes the held records. A grant that wasn't accepted before must then come in
/// time again, whatever arrival times the restored store brings back.
#[tokio::test]
async fn a_recovery_forgets_the_arrivals_with_the_held_records() {
    let (dir, descriptor, store) = secret_rig();
    app(&store, "demo", "20418", Some(AGENT));
    let (_, held) = bot_grant(1);
    let (_, early) = bot_grant(2);
    arrives_without(&store, &held, SIGNED + 1, Missing::Signer).await;
    note_early_arrival(&store, &early, SIGNED + 1).unwrap();
    assert_eq!(arrivals(&store), 2);

    let store = recover(&dir, &descriptor, store);
    assert_eq!(arrivals(&store), 0);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let book = Book {
        keys: vec![public(&signer(), None)],
        calls: &Cell::new(0),
    };
    for bytes in [held, early] {
        assert_eq!(
            deliver(&guard, &store, &bytes, LATER, &book, &Reports::default()).await,
            answer("window_ended")
        );
    }
}

/// The card of a Fonso's request ends with its deadline, but not while the answer to it waits
/// for its check.
#[tokio::test]
async fn an_answered_card_waits_with_its_held_answer() {
    use crate::agent_secret::{fleet_approval_statement, SecretSender, SecretUse, UseTarget};

    for (answered, paired_again) in [(true, false), (true, true), (false, false)] {
        let (_dir, _, store) = secret_rig();
        seed_secret(&store);
        let guard = FleetRecordGuard::new(MACHINE.into());
        let scope = crate::agent_secret::AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "head-scope".into(),
            epoch: 1,
        };
        let built = guard
            .prepare_local_fleet_permission(
                &store,
                SIGNED as i64,
                SecretPreparation::Agent {
                    name: "sample",
                    stamp: VerifiedAgentStamp::Head {
                        scope: &scope,
                        agent_id: Some(AGENT),
                    },
                    duration: AgentPermissionDuration::Permanent { workers: false },
                    request_id: "request-1",
                    generation: 1,
                },
            )
            .unwrap();
        let deadline = built.deliver_until_ms;
        let (key, bytes) = signed_preparation(&built, &signer());
        let destination = crate::fleet_record_guard::signed_scope(&built.destination).unwrap();
        let fields = destination.use_fields();
        let call = SecretUse {
            name: "sample".into(),
            sender: SecretSender::Aft,
            scope,
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some(AGENT.into()),
            target: UseTarget::ApiKey {
                scheme: "https".into(),
                host: fields["host"].as_str().unwrap().into(),
                port: 443,
                path: fields["path_prefix"].as_str().unwrap().into(),
                query: None,
            },
        };
        let statement = fleet_approval_statement(
            "request-1",
            &format!("fed-computer:{MACHINE}"),
            SECRET_INC,
            &call,
            &destination,
            deadline,
        )
        .unwrap();
        let statement = serde_json::to_vec(&statement).unwrap();
        let statement_digest = crate::store::sha256_hex_of_bytes(&statement);
        let dedup_key = crate::store::sha256_hex_of_bytes(
            &serde_json::to_vec(&json!([MACHINE, AGENT, "sample", SECRET_INC, 1])).unwrap(),
        );
        // The sweep reads the saved request to distinguish an old grant card from one whose
        // hour starts at approval. Use valid JSON with the prepared grant and no reserved hour.
        let request_body = serde_json::to_vec(&json!({"kind":"grant", "dedup_key":dedup_key,
            "grant":{
                "local_statement_b64url": URL_SAFE_NO_PAD.encode(&statement),
                "local_choices":["once", "session"],
                "alternatives":[{
                    "record_b64url":URL_SAFE_NO_PAD.encode(&built.record_bytes),
                    "payload_b64url":URL_SAFE_NO_PAD.encode(&built.payload_bytes),
                }],
            },
        }))
        .unwrap();
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "INSERT INTO secret_filed_requests
                        (request_id, statement_bytes, statement_sha256, request_expires_at_ms, mode)
                     VALUES ('request-1', ?1, ?2, ?3, 'fleet')",
                    params![statement, statement_digest, deadline],
                )?;
                tx.test_execute(
                    "INSERT INTO secret_agent_cards
                        (request_id, fleet_id, computer_id, head_agent_id, secret_name, incarnation,
                         asking_owner, asking_kind, asking_ref, asking_epoch, coverage, request_body,
                         expires_at_ms, local_program)
                     VALUES ('request-1', ?1, ?2, ?3, 'sample', ?4, 'reserved:prefrontal', 'head',
                              'head-scope', 1, 'scope', ?5, ?6, 0)",
                    params![FLEET, MACHINE, AGENT, SECRET_INC, request_body, deadline],
                )?;
                if answered {
                    // The watch verifies the signature; the paired-device roster is the
                    // separate proof the key was eligible to answer at filing.
                    let public_key = public(&signer(), None).public_key;
                    let fingerprint = records::fingerprint(&public_key);
                    tx.test_execute(
                        "INSERT INTO fleet_counted_device_keys
                            (fingerprint, public_key, fleet_since_ms, is_local, state, answer_since_ms)
                         VALUES (?1, ?2, 0, 0, 'counting', 0)",
                        params![fingerprint, public_key],
                    )?;
                    tx.test_execute(
                        "INSERT INTO secret_filed_request_generations VALUES ('request-1', ?1, 0)",
                        [&fingerprint],
                    )?;
                    tx.test_execute(
                        "INSERT INTO secret_pending_answers
                            (card_id, request_id, answered_choice_id, expires_at_ms, container, container_hash)
                         VALUES ('card', 'request-1', 'grant:' || ?1, ?2, ?3, ?4)",
                        params![key.id, deadline, bytes, crate::store::sha256_hex_of_bytes(&bytes)],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        arrives_without(&store, &bytes, SIGNED + 1, Missing::Signer).await;
        let cards = |sql: &'static str| -> i64 {
            store
                .with_fleet_record_transaction(|tx| tx.test_query(sql, [], |r| r.get(0)))
                .unwrap()
        };
        const OPEN: &str = "SELECT count(*) FROM secret_agent_cards WHERE active = 1";
        if paired_again {
            // The device was removed and came back after the card was filed.
            store
                .with_fleet_record_transaction(|tx| {
                    tx.test_execute(
                        "UPDATE fleet_counted_device_keys SET registration_generation = 1",
                        [],
                    )
                })
                .unwrap();
        }
        store.sweep_agent_card_filings(deadline + 1, false).unwrap();
        assert_eq!(cards(OPEN), i64::from(answered));
        look(&store, LATER, vec![public(&signer(), None)]).await;
        let expected = if answered && !paired_again {
            applied()
        } else {
            answer("not_prepared")
        };
        assert_eq!(held(&store, &key), expected, "{answered} {paired_again}");
        // An applied answer's card closes with the next sweep. An answer that never counts
        // closes its card right away, so the next call can ask again at once.
        if paired_again {
            assert_eq!(cards(OPEN), 0);
        }
        store.sweep_agent_card_filings(LATER as i64, false).unwrap();
        assert_eq!(cards(OPEN), 0);
        assert_eq!(cards("SELECT count(*) FROM secret_pending_answers"), 0);
    }
}

/// Another signer of the same grants, so that one record has two different containers.
fn second_signer() -> SigningKey {
    key(53)
}

/// The same grant in a container that `second_signer` signed.
fn second_container(bytes: &[u8]) -> Vec<u8> {
    use base64::prelude::BASE64_URL_SAFE_NO_PAD;
    let first: Value = serde_json::from_slice(bytes).unwrap();
    let record = serde_json::to_vec(&first["record"]).unwrap();
    let payload = BASE64_URL_SAFE_NO_PAD
        .decode(first["payload"].as_str().unwrap())
        .unwrap();
    fixtures::sign_filed_grant(&record, &payload, &second_signer())
}

fn arrival(store: &EncryptedStore, bytes: &[u8]) -> Option<u64> {
    let hash = crate::store::sha256_hex_of_bytes(bytes);
    store
        .with_fleet_record_transaction(|tx| tx.record_arrival(&hash))
        .unwrap()
}

/// Hold `older` as an older vault left it, without a time, and then bring `noted`, whose first
/// arrival in the window the vault wrote down while this computer had no machine id.
async fn older_then_noted(
    store: &EncryptedStore,
    older: &[u8],
    noted: &[u8],
    keys: Vec<DeviceKey>,
) -> RecordAnswer {
    arrives_without(store, older, SIGNED + 1, Missing::Signer).await;
    sql(store, "DELETE FROM fleet_record_arrivals");
    note_early_arrival(store, noted, SIGNED + 1).unwrap();
    let book = Book {
        keys,
        calls: &Cell::new(0),
    };
    let guard = FleetRecordGuard::new(MACHINE.into());
    deliver(&guard, store, noted, LATER, &book, &Reports::default()).await
}

/// The saved time of the container that comes now says nothing about another one of the record.
#[tokio::test]
async fn a_container_never_takes_over_the_arrival_of_another_one() {
    for secret in [false, true] {
        let (_dir, _, store) = secret_rig();
        app(&store, "demo", "20418", Some(AGENT));
        let (key, first) = if secret {
            secret_grant(&store, 1, None)
        } else {
            bot_grant(1)
        };
        let second = second_container(&first);
        assert_eq!(
            older_then_noted(&store, &first, &second, vec![]).await,
            answer("signer_unknown")
        );
        assert_eq!(arrival(&store, &first), Some(LATER));
        assert_eq!(arrival(&store, &second), Some(SIGNED + 1));

        // Only the late one can be checked. The timely one still waits, so nothing is decided.
        look(&store, LATER + 1, vec![public(&signer(), None)]).await;
        assert_eq!(held(&store, &key), answer("signer_unknown"), "{secret}");
        // The timely one turns out to be from a removed device. The late one is what is left.
        let keys = vec![
            public(&signer(), None),
            public(&second_signer(), Some(SIGNED + 1)),
        ];
        look(&store, LATER + 2, keys).await;
        let end = if secret { "expired" } else { "window_ended" };
        assert_eq!(held(&store, &key), answer(end), "{secret}");
    }
}

/// Both containers verify at once. The timely one counts, also when the late one stands first.
#[tokio::test]
async fn a_timely_container_counts_before_a_late_one_in_any_order() {
    for secret in [false, true] {
        for late_first in [false, true] {
            let (_dir, _, store) = secret_rig();
            app(&store, "demo", "20418", Some(AGENT));
            let (key, first) = if secret {
                secret_grant(&store, 1, None)
            } else {
                bot_grant(1)
            };
            let second = second_container(&first);
            let both = || vec![public(&signer(), None), public(&second_signer(), None)];
            let timely = if late_first {
                older_then_noted(&store, &first, &second, both()).await;
                second
            } else {
                arrives_without(&store, &first, LAST, Missing::Signer).await;
                arrives_without(&store, &second, LAST + 1, Missing::Signer).await;
                look(&store, LATER, both()).await;
                first
            };
            assert_eq!(held(&store, &key), applied(), "{secret} {late_first}");
            let kept = store
                .with_fleet_record_transaction(|tx| tx.containers(&key))
                .unwrap();
            assert_eq!(kept.len(), 1);
            assert!(kept[0].bytes == timely, "{secret} {late_first}");
        }
    }
}

/// The card's answer names one exact container. A timely other one can't lend it its time.
#[tokio::test]
async fn an_answer_counts_only_with_its_own_containers_arrival() {
    for (answered_is_timely, expected) in [(true, applied()), (false, answer("expired"))] {
        let (_dir, _, store) = secret_rig();
        let input = secret_input(1);
        let destination = json!(input.rows[0].subject.destination).to_string();
        let (record, payload) = grant(input, SIGNED, LAST);
        prepare(&store, &record, &payload, Some("request-1"), &destination);
        let timely = signed(&record, Some(&payload), &device(&signer()), &signer());
        let late = second_container(&timely);
        pending_answer(
            &store,
            "request-1",
            if answered_is_timely { &timely } else { &late },
        );
        arrives_without(&store, &timely, LAST, Missing::Signer).await;
        arrives_without(&store, &late, LAST + 1, Missing::Signer).await;
        look(
            &store,
            LATER,
            vec![public(&signer(), None), public(&second_signer(), None)],
        )
        .await;
        assert_eq!(
            held(&store, &record_key(&record)),
            expected,
            "{answered_is_timely}"
        );
    }
}

/// An automation's permission that waits for its check is still asked for. Otherwise the
/// automation would ask again, and the new request would take the place of the signed one.
#[tokio::test]
async fn an_automations_held_permission_stays_pending() {
    use super::secret_removal_tests::{prepare_flow, versioned};
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let call = versioned("sample", 1);
    let state = |now: u64| {
        let flow = &call.flow;
        let status =
            store.flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || {
                now as i64
            });
        status.unwrap()["items"][0]["state"].clone()
    };
    let built = prepare_flow(&guard, &store, &call, SIGNED as i64).unwrap();
    let (key, bytes) = signed_preparation(&built, &signer());
    let deadline = built.deliver_until_ms as u64;
    assert_eq!(
        (state(deadline), state(deadline + 1)),
        (json!("pending"), json!("ended"))
    );
    arrives_without(&store, &bytes, deadline, Missing::Signer).await;
    assert_eq!(state(LATER), "pending");
    let open = store
        .with_fleet_record_transaction(|tx| tx.active_flow_preparations(None, LATER))
        .unwrap();
    assert_eq!(open.len(), 1, "it still holds its place");
    look(&store, LATER, vec![public(&signer(), None)]).await;
    assert_eq!(held(&store, &key), applied());
    assert_eq!(state(LATER), "granted");
}

/// Approvals never passed on the answer to this card. That isn't something the vault still has
/// to check, so the request ends with its deadline as before.
#[tokio::test]
async fn a_card_without_an_answer_still_ends_its_record_at_the_deadline() {
    let (_dir, _, store) = secret_rig();
    let (destination, record, payload) = known_secret(1);
    prepare(&store, &record, &payload, Some("request-1"), &destination);
    let bytes = signed(&record, Some(&payload), &device(&signer()), &signer());
    let guard = FleetRecordGuard::new(MACHINE.into());
    let keys = || vec![public(&signer(), None)];
    let book = Book {
        keys: keys(),
        calls: &Cell::new(0),
    };
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &Reports::default()).await,
        answer("answer_pending")
    );
    look(&store, UNTIL, keys()).await;
    assert_eq!(held(&store, &record_key(&record)), answer("answer_pending"));
    look(&store, UNTIL + 1, keys()).await;
    assert_eq!(held(&store, &record_key(&record)), answer("expired"));
}
