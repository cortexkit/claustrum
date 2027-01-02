//! The card that keeps a computer's permissions after it joins another fleet.

use super::*;

use crate::store::fleet_records::{
    JoinCounts, JoinEvent, JoinStep, VerifiedHead, MAX_JOIN_KEEP_AGE_MS, MIN_JOIN_CARD_PAUSE_MS,
};
use crate::store::{
    BotGrantList, BotGrantListInput, BotGrantRepositoryStatus, GrantCardAnswer,
    GrantCardFilingOutcome, InstallationRepository,
};
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use cingulate_grant::{GrantPayload, RecordFacts};
use fixtures::bot_row;
use std::collections::BTreeSet;

const HEAD_B: &str = "agent_example_b";
const DAY: i64 = 24 * 60 * 60 * 1_000;
/// When the computer joins. Its permissions were given an hour earlier.
const JOIN: i64 = 1_700_000_000_000;
const GIVEN: u64 = JOIN as u64 - 3_600_000;

struct Rig {
    _dir: TestTempDir,
    descriptor: StorageDescriptor,
    store: EncryptedStore,
    guard: FleetRecordGuard,
    device: SigningKey,
}

fn heads() -> Vec<VerifiedHead> {
    [AGENT, HEAD_B]
        .into_iter()
        .map(|agent_id| VerifiedHead {
            agent_id: agent_id.into(),
            display_name: agent_id.into(),
        })
        .collect()
}

impl Rig {
    /// A computer in `FLEET` with the bots 101 of `AGENT` and 102 of `HEAD_B` and the secret
    /// `sample`. It also holds `FLEET_B`, which it can join.
    fn new() -> Self {
        let (dir, descriptor, store) = secret_rig();
        store.set_authorization_mode_for_test("grants").unwrap();
        app(&store, "bot-one", "101", Some(AGENT));
        app(&store, "bot-two", "102", Some(HEAD_B));
        seed_secret(&store);
        store
            .with_raw_conn(|conn| {
                let member = format!("fed-computer:{MACHINE}");
                conn.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.self_member', ?1, 0)",
                    [&member],
                )?;
                for fleet in [FLEET, FLEET_B, FLEET_C] {
                    conn.execute(
                        "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                         VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)",
                        params![fleet, member],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        Self {
            _dir: dir,
            descriptor,
            store,
            guard: FleetRecordGuard::new(MACHINE.into()),
            device: key(77),
        }
    }

    async fn deliver(&self, container: &[u8], now: u64) -> RecordAnswer {
        let book = Book {
            keys: vec![public(&self.device, None)],
            calls: &Cell::new(0),
        };
        deliver(
            &self.guard,
            &self.store,
            container,
            now,
            &book,
            &Reports::default(),
        )
        .await
    }

    async fn give(&self, input: GrantInput, fleet: &str, at: u64) -> RecordKey {
        let until = at + DAY as u64;
        let (record, payload) = fixtures::grant(input, fleet, at, until);
        if payload_is_secret(&payload) {
            let destination = known_secret(1).0;
            prepare(&self.store, &record, &payload, None, &destination);
        }
        let container = signed(&record, Some(&payload), &device(&self.device), &self.device);
        assert_eq!(self.deliver(&container, at + 1).await, applied());
        record_key(&record)
    }

    /// `n` is the record id. The bot of `agent` may write in `repos`.
    async fn give_bot(&self, n: u8, agent: &str, app: &str, repos: &[&str]) -> RecordKey {
        self.give(bot_input(n, agent, app, repos), FLEET, GIVEN)
            .await
    }

    async fn give_key(&self, n: u8, agent: &str) -> RecordKey {
        self.give(key_input(n, agent), FLEET, GIVEN).await
    }

    fn join(&self, fleet: &str, at: i64) -> JoinCounts {
        let (adopted, kept) = self.store.fleet_adopt_on(fleet, Some(MACHINE), at).unwrap();
        assert!(adopted.adopted);
        kept
    }

    fn records_arrive(&self, fleet: &str) {
        self.store.fleet_records_caught_up(fleet, 1).unwrap();
    }

    /// Join `FLEET_B` and let its records arrive.
    fn joined(&self) -> JoinCounts {
        let kept = self.join(FLEET_B, JOIN);
        self.records_arrive(FLEET_B);
        kept
    }

    fn make(&self, at: i64) -> bool {
        self.guard
            .make_join_card(&self.store, at, &heads(), false)
            .unwrap()
    }

    /// The next card when `sign_in` is what the check about the person's apps said.
    fn card_with_check(&self, id: &str, at: i64, sign_in: bool) -> Card {
        assert!(self
            .guard
            .make_join_card(&self.store, at, &heads(), sign_in)
            .unwrap());
        self.file(id, at)
    }

    /// Make the secret `sample` a saved login. The permissions of these tests are for one.
    fn holds_a_login(&self) {
        self.store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "DELETE FROM agent_secret_rules WHERE incarnation = ?1",
                    [SECRET_INC],
                )?;
                tx.test_execute(
                    "UPDATE agent_secrets SET kind = 'site_login', origin = 'https://x.test',
                host = NULL, path_prefix = NULL, location = NULL WHERE name = 'sample'",
                    [],
                )?;
                let (_, scope) = tx.current_secret_scope("sample")?.expect("seeded login");
                crate::store::secret_coverage::seed_rules(tx.test_connection(), SECRET_INC, &scope)
            })
            .unwrap();
    }

    async fn give_login(&self, input: GrantInput) {
        let destination = json!(input.rows[0].subject.destination).to_string();
        let (record, payload) = fixtures::grant(input, FLEET, GIVEN, GIVEN + DAY as u64);
        prepare(&self.store, &record, &payload, None, &destination);
        let container = signed(&record, Some(&payload), &device(&self.device), &self.device);
        assert_eq!(self.deliver(&container, GIVEN + 1).await, applied());
    }

    /// Whether each permission for `sample` that a release would find also covers signing in.
    fn signing_in(&self, at: i64) -> Vec<bool> {
        self.store
            .with_fleet_record_transaction(|tx| {
                let found = self
                    .guard
                    .fleet_secret_use_candidates(tx, at as u64, |_, _| true)?;
                Ok(found.iter().map(FleetSecretUse::signs_in).collect())
            })
            .unwrap()
    }

    /// The card as it is sent to Approvals, filed there as `id`.
    fn file(&self, id: &str, at: i64) -> Card {
        let attempt = self
            .store
            .claim_fleet_join_card(at, true)
            .unwrap()
            .expect("a card to send");
        self.store
            .record_fleet_join_card(&attempt.card_key, GrantCardFilingOutcome::Filed(id), at)
            .unwrap();
        Card::read(attempt.card_key, attempt.body)
    }

    fn card(&self, id: &str, at: i64) -> Card {
        assert!(self.make(at), "a card is made");
        self.file(id, at)
    }

    fn answered(&self, card: &Card, id: &str, state: &str, choice: Option<&str>, at: i64) {
        let since = self.store.access_answers_cursor().unwrap();
        let mut record = json!({"elicitation_id": id, "state": state, "kind": "grant",
            "grant": card.body["grant"]});
        if let Some(choice) = choice {
            record["answered_choice_id"] = json!(choice);
        }
        self.store
            .apply_consent_answers_page_with_agent_cards(
                since,
                since + 1,
                true,
                (&[], &[] as &[GrantCardAnswer<'_>]),
                &[record],
                || at,
            )
            .unwrap();
    }

    /// The person's yes, and the signed records it brings.
    async fn yes(&self, card: &Card, id: &str, at: i64) {
        self.answered(card, id, "answered", Some("allow"), at);
        for (record, payload) in &card.records {
            let container = fixtures::sign_filed_grant(record, payload, &self.device);
            assert_eq!(self.deliver(&container, at as u64 + 1).await, applied());
        }
    }

    fn bindings(&self, at: i64) -> Vec<(String, String, Vec<String>)> {
        self.store
            .bot_grants_snapshot(|| at as u64)
            .unwrap()
            .bindings
            .into_iter()
            .map(|b| (b.agent, b.identity, b.resources))
            .collect()
    }

    /// The agents whose permission for `sample` a release would find.
    fn key_holders(&self, at: i64) -> Vec<String> {
        self.store
            .with_fleet_record_transaction(|tx| {
                let mut holders: Vec<String> = self
                    .guard
                    .fleet_secret_use_candidates(tx, at as u64, |_, _| true)?
                    .iter()
                    .map(|key| key.row.holder["agent_id"].as_str().unwrap().to_owned())
                    .collect();
                holders.sort();
                Ok(holders)
            })
            .unwrap()
    }

    fn propose(&self, agent: &str, app: i64, slug: &str, repos: &[&str], at: i64) -> BotGrantList {
        self.store
            .propose_bot_grants(
                &BotGrantListInput {
                    agent_id: agent.into(),
                    app_id: app,
                    app_slug: slug.into(),
                    repos: repos
                        .iter()
                        .map(|repo| ((*repo).to_owned(), InstallationRepository::Usable))
                        .collect(),
                    installation_permissions: std::collections::BTreeMap::new(),
                },
                Some(MACHINE),
                || true,
                || at,
            )
            .unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        self.store
            .with_fleet_record_transaction(|tx| tx.test_query(sql, [], |r| r.get(0)))
            .unwrap()
    }

    fn sql(&self, sql: &str, values: impl rusqlite::Params) -> usize {
        self.store
            .with_fleet_record_transaction(|tx| tx.test_execute(sql, values))
            .unwrap()
    }
}

const FLEET_C: &str = "cccccccccccccccccccccccccccccccc";

fn payload_is_secret(payload: &[u8]) -> bool {
    let payload: Value = serde_json::from_slice(payload).unwrap();
    payload["rows"][0]["subject"]["kind"] == "secret"
}

fn bot_input(n: u8, agent: &str, app: &str, repos: &[&str]) -> GrantInput {
    let mut input = grant_input(n);
    input.rows = repos.iter().map(|repo| bot_row(agent, app, repo)).collect();
    input
}

fn key_input(n: u8, agent: &str) -> GrantInput {
    let mut input = secret_input(n);
    input.rows[0].holder = Holder::Agent {
        agent_id: agent.into(),
        workers: Some(false),
    };
    input
}

/// A permission for the login `sample`, with or without signing in.
fn login_input(n: u8, agent: &str, sign_in: bool) -> GrantInput {
    let mut input = key_input(n, agent);
    let row = &mut input.rows[0];
    row.subject.destination = Some(cingulate_grant::SecretDestination {
        kind: cingulate_grant::SecretKind::SiteLogin,
        r#use: json!({"origin":"https://x.test"}),
        machine_id: None,
    });
    let actions = crate::agent_policy::secret_vocabulary::load().unwrap();
    row.actions = vec![if sign_in {
        actions.sign_in
    } else {
        actions.only_use
    }];
    input
}

/// A card as Approvals and the person see it.
struct Card {
    key: String,
    body: Value,
    records: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Card {
    fn read(key: String, body: Value) -> Self {
        let entries = match body["grant"]["records"].as_array() {
            Some(entries) => entries.clone(),
            None => vec![body["grant"].clone()],
        };
        let bytes = |entry: &Value, field: &str| {
            BASE64_URL_SAFE_NO_PAD
                .decode(entry[field].as_str().unwrap())
                .unwrap()
        };
        let records = entries
            .iter()
            .map(|entry| {
                (
                    bytes(entry, "record_b64url"),
                    bytes(entry, "payload_b64url"),
                )
            })
            .collect();
        Self { key, body, records }
    }

    fn payloads(&self) -> Vec<(records::Grant, GrantPayload)> {
        self.records
            .iter()
            .map(|(record, payload)| {
                let Record::Grant(grant) = Record::decode(record).unwrap() else {
                    panic!("a card asks for grants")
                };
                let Computers::Listed(computers) = &grant.computers else {
                    panic!("a card names its computers")
                };
                let payload = GrantPayload::decode(
                    payload,
                    RecordFacts {
                        id: &grant.id,
                        computers,
                        payload_digest: &grant.payload_digest,
                        issued_at_ms: grant.issued_at_ms as i64,
                    },
                )
                .unwrap();
                (grant, payload)
            })
            .collect()
    }

    /// The one action of each row for a secret, in the card's order.
    fn actions(&self) -> Vec<String> {
        self.payloads()
            .iter()
            .flat_map(|(_, payload)| payload.rows())
            .map(|row| {
                assert_eq!(row.actions().len(), 1);
                row.actions()[0].id.clone()
            })
            .collect()
    }

    /// `holder subject resource` of each row in the card's order.
    fn rows(&self) -> Vec<String> {
        self.payloads()
            .iter()
            .flat_map(|(_, payload)| payload.rows())
            .map(|row| {
                let Holder::Agent { agent_id, .. } = row.holder() else {
                    panic!("only Fonsos in these tests")
                };
                let resource = row.resource().map_or("", |resource| resource.key.as_str());
                format!("{agent_id} {} {resource}", row.subject().id)
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }
}

const BOT_ONE_A: &str = "agent_example_a github_app:101 github:example-org/a";
const BOT_ONE_B: &str = "agent_example_a github_app:101 github:example-org/b";
const BOT_TWO: &str = "agent_example_b github_app:102 github:example-org/c";
const KEY_ONE: &str = "agent_example_a sample";
const KEY_TWO: &str = "agent_example_b sample";

/// Two bots and two keys, as on the card.
async fn full_rig() -> Rig {
    let rig = Rig::new();
    rig.give_bot(1, AGENT, "101", &["example-org/a", "example-org/b"])
        .await;
    rig.give_bot(2, HEAD_B, "102", &["example-org/c"]).await;
    rig.give_key(3, AGENT).await;
    rig.give_key(4, HEAD_B).await;
    rig
}

fn counts(bots: usize, keys: usize) -> JoinCounts {
    JoinCounts { bots, keys }
}

fn card_event(state: &str, counts: JoinCounts) -> JoinEvent {
    JoinEvent::Card {
        state: state.into(),
        counts,
    }
}

#[tokio::test]
async fn fleet_guard_pause_former_secret_rows_do_not_depend_on_the_order_of_book_and_adoption() {
    let mut expected = None;
    for book_before_adoption in [None, Some(None), Some(Some(FLEET_B))] {
        let mut rig = full_rig().await;
        if let Some(fleet) = book_before_adoption {
            submit_test_book(&rig.store, json!({"fleet_id": fleet, "membership": "test"}));
        } else {
            // The fleet join can happen before the first book after restart, too.
            rig.store = restart(rig.store, &rig.descriptor);
        }
        assert!(rig
            .store
            .with_fleet_record_read(|tx| tx.fleet_is_paused(FLEET))
            .unwrap());
        assert_eq!(rig.join(FLEET_B, JOIN), counts(3, 2));
        submit_test_book(
            &rig.store,
            json!({"fleet_id": FLEET_B, "membership": "test"}),
        );
        assert_eq!(
            rig.store.fleet_join_step(JOIN).unwrap(),
            JoinStep::AwaitingRecords
        );
        assert!(!rig.make(JOIN));
        let kept = rig
            .store
            .with_fleet_record_read(|tx| tx.waiting_join_rows())
            .unwrap();
        if let Some(expected) = &expected {
            assert_eq!(&kept, expected);
        } else {
            expected = Some(kept);
        }

        rig.join(FLEET, JOIN + 1);
        submit_test_book(&rig.store, json!({"fleet_id": FLEET, "membership": "test"}));
        assert!(rig
            .store
            .with_fleet_record_read(|tx| tx.fleet_is_paused(FLEET))
            .unwrap());
        rig.records_arrive(FLEET);
        assert!(!rig
            .store
            .with_fleet_record_read(|tx| tx.fleet_is_paused(FLEET))
            .unwrap());
    }
}

#[tokio::test]
async fn fleet_guard_pause_former_secret_rows_require_valid_stored_catch_up() {
    for cause in ["hold", "released hold", "mark", "recovery", "missing"] {
        let mut rig = full_rig().await;
        match cause {
            "hold" => submit_test_book(
                &rig.store,
                json!({"fleet_id": FLEET, "membership": "test", "hold": "hold"}),
            ),
            "released hold" => {
                for book in [
                    json!({"fleet_id": FLEET, "membership": "test", "hold": "hold"}),
                    json!({"fleet_id": FLEET, "membership": "test", "hold": null}),
                    // A later change of members doesn't clear the doubt.
                    json!({"fleet_id": FLEET, "membership": "changed"}),
                ] {
                    submit_test_book(&rig.store, book);
                }
            }
            "mark" => {
                rig.store = restart(rig.store, &rig.descriptor);
                rig.store
                    .prepare_fleet_guard_startup(false, || rig.store.retry_fleet_guard_mark())
                    .unwrap();
            }
            "recovery" => {
                rig.store
                    .with_fleet_record_transaction(|tx| {
                        tx.test_execute(
                            "UPDATE fleet_paused_fleets
                         SET paused = 1, invalidation_cause = 'recovery' WHERE fleet_id = ?1",
                            [FLEET],
                        )
                    })
                    .unwrap();
            }
            "missing" => {
                rig.store
                    .with_fleet_record_transaction(|tx| {
                        tx.test_execute(
                            "DELETE FROM fleet_paused_fleets WHERE fleet_id = ?1",
                            [FLEET],
                        )
                    })
                    .unwrap();
            }
            _ => unreachable!(),
        }
        // A different fleet name preserves the old list, but must not restore rows lost to
        // a hold, a bad mark, recovery or a missing catch-up. Leave the hold standing to
        // test that it prevents the list even without a fleet-name change.
        if cause != "hold" {
            submit_test_book(
                &rig.store,
                json!({"fleet_id": FLEET_B, "membership": "test"}),
            );
        }
        assert_eq!(rig.join(FLEET_B, JOIN), counts(3, 0), "{cause}");
    }
}

#[tokio::test]
async fn one_yes_after_a_join_brings_back_exactly_what_counted_before() {
    let rig = full_rig().await;
    let (bindings, holders) = (rig.bindings(JOIN), rig.key_holders(JOIN));
    assert_eq!(bindings.len(), 2);
    assert_eq!(holders, [AGENT, HEAD_B]);

    assert_eq!(rig.join(FLEET_B, JOIN), counts(3, 2));
    assert!(!rig.make(JOIN + 1), "the new fleet's records come first");
    assert_eq!(
        rig.store.fleet_join_step(JOIN + 1).unwrap(),
        JoinStep::AwaitingRecords
    );
    assert!(
        rig.guard
            .recheck_work(&rig.store, JOIN as u64)
            .unwrap()
            .awaiting_catch_up,
        "the vault asks Connected Devices for them"
    );
    rig.records_arrive(FLEET_B);
    assert!(
        !rig.guard
            .recheck_work(&rig.store, JOIN as u64)
            .unwrap()
            .awaiting_catch_up
    );
    assert_eq!(rig.store.fleet_join_step(JOIN + 1).unwrap(), JoinStep::Due);

    let card = rig.card("card", JOIN + 2);
    assert_eq!(
        card.rows(),
        [BOT_ONE_A, BOT_ONE_B, BOT_TWO, KEY_ONE, KEY_TWO],
        "the bots come first"
    );
    assert_eq!(
        card.records.len(),
        3,
        "one record for the bots, one for each key"
    );
    assert_eq!(card.body["dedup_key"], card.key);
    for (grant, payload) in card.payloads() {
        assert_eq!(grant.fleet_id, FLEET_B);
        assert_eq!(grant.computers, Computers::Listed(vec![MACHINE.into()]));
        assert_eq!(payload.decision(), Decision::KeepExisting);
        assert_eq!(payload.expires_at_ms(), None);
    }

    // Nothing of the former fleet counts before the yes, not even after a re-evaluation.
    recheck(&rig.guard, &rig.store, JOIN as u64 + 3, vec![]).await;
    assert!(rig.bindings(JOIN + 3).is_empty());
    assert!(rig.key_holders(JOIN + 3).is_empty());

    rig.yes(&card, "card", JOIN + 4).await;
    assert_eq!(rig.bindings(JOIN + 6), bindings);
    assert_eq!(rig.key_holders(JOIN + 6), holders);
    assert_eq!(
        rig.store.sweep_fleet_join(JOIN + 6).unwrap(),
        [card_event("answered", counts(3, 2))]
    );
    assert_eq!(
        rig.store.fleet_join_step(JOIN + 6).unwrap(),
        JoinStep::Nothing
    );
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join"), 0);
    assert!(!rig.make(JOIN + 7), "the person isn't asked twice");
}

#[tokio::test]
async fn a_permission_removed_after_the_join_never_gets_on_a_card() {
    let rig = full_rig().await;
    rig.joined();
    let remove = |n: u8, row_like: &str| {
        assert_eq!(
            rig.sql(
                "INSERT INTO fleet_local_removals (grant_id, row_key)
                 SELECT grant_id, row_key FROM fleet_grant_rows WHERE grant_id = ?1 AND row_key LIKE ?2",
                params![id(n), row_like],
            ),
            1
        );
    };
    remove(1, "%example-org/a");
    remove(3, "%");
    let card = rig.card("card", JOIN + 2);
    assert_eq!(card.rows(), [BOT_ONE_B, BOT_TWO, KEY_TWO]);

    // A removal while the card is open takes the card back, and the next one asks for the rest.
    assert!(!rig
        .guard
        .end_outdated_join_card(&rig.store, JOIN + 3)
        .unwrap());
    remove(4, "%");
    assert!(rig
        .guard
        .end_outdated_join_card(&rig.store, JOIN + 4)
        .unwrap());
    let withdrawals = rig.store.fleet_join_withdrawals(JOIN + 4).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("card"));
    assert_eq!(rig.card("second", JOIN + 5).rows(), [BOT_ONE_B, BOT_TWO]);
    for (record, payload) in &card.records {
        let container = fixtures::sign_filed_grant(record, payload, &rig.device);
        assert_eq!(
            rig.deliver(&container, JOIN as u64 + 6).await,
            answer("keep_existing_not_covered"),
            "a late yes to the first card gives nothing"
        );
    }
}

#[tokio::test]
async fn a_gone_fonso_app_or_key_is_not_on_the_card() {
    let rig = full_rig().await;
    rig.joined();
    let only = |agent: &str| vec![heads().into_iter().find(|h| h.agent_id == agent).unwrap()];
    assert!(rig
        .guard
        .make_join_card(&rig.store, JOIN + 2, &only(HEAD_B), false)
        .unwrap());
    assert_eq!(
        rig.file("card", JOIN + 2).rows(),
        [BOT_TWO, KEY_TWO],
        "a merged or retired Fonso"
    );

    let rig = full_rig().await;
    rig.joined();
    rig.sql(
        "UPDATE credentials SET state = 'needs_reauth' WHERE github_app_id = '101'",
        [],
    );
    rig.sql(
        "UPDATE credentials SET github_app_agent = ?1 WHERE github_app_id = '102'",
        ["agent_example_c"],
    );
    assert_eq!(
        rig.card("card", JOIN + 2).rows(),
        [KEY_ONE, KEY_TWO],
        "an App that is gone, and one that another Fonso has now"
    );

    let rig = full_rig().await;
    rig.joined();
    rig.sql(
        "DELETE FROM agent_secret_rules WHERE incarnation = ?1",
        [SECRET_INC],
    );
    rig.sql(
        "UPDATE agent_secrets SET incarnation = '00000000000000000000000000000002'",
        [],
    );
    assert_eq!(
        rig.card("card", JOIN + 2).rows(),
        [BOT_ONE_A, BOT_ONE_B, BOT_TWO],
        "another key under the same name"
    );
}

#[tokio::test]
async fn what_the_new_fleet_refuses_or_already_allows_is_not_asked_for() {
    let rig = full_rig().await;
    rig.joined();
    rig.sql(
        "INSERT INTO bot_grant_declined_repos (app_id, repo) VALUES (101, 'example-org/a')",
        [],
    );
    assert_eq!(
        rig.sql(
            "UPDATE fleet_join_keep SET refused = 1 WHERE grant_id = ?1",
            [id(3)]
        ),
        1
    );
    assert_eq!(
        rig.card("card", JOIN + 2).rows(),
        [BOT_ONE_B, BOT_TWO, KEY_TWO]
    );

    let rig = full_rig().await;
    rig.joined();
    let at = JOIN as u64 + 1;
    rig.give(bot_input(21, AGENT, "101", &["example-org/a"]), FLEET_B, at)
        .await;
    // The other computer's owner has given this repository to another Fonso's bot.
    rig.give(bot_input(22, AGENT, "101", &["example-org/c"]), FLEET_B, at)
        .await;
    rig.give(key_input(23, HEAD_B), FLEET_B, at).await;
    assert_eq!(rig.card("card", JOIN + 2).rows(), [BOT_ONE_B, KEY_ONE]);
}

#[tokio::test]
async fn nothing_beyond_what_counted_gets_on_the_card() {
    let rig = Rig::new();
    let day = DAY as u64;
    let mut two_computers = bot_input(1, AGENT, "101", &["example-org/a"]);
    two_computers.computers = vec![MACHINE.into(), OTHER.into()];
    rig.give(two_computers, FLEET, GIVEN).await;
    let mut lasting = bot_input(2, AGENT, "101", &["example-org/b"]);
    lasting.expires_at_ms = Some(JOIN + 3 * DAY);
    rig.give(lasting, FLEET, GIVEN).await;
    let mut ended = bot_input(3, HEAD_B, "102", &["example-org/c"]);
    ended.expires_at_ms = Some(JOIN - 1);
    rig.give(ended, FLEET, GIVEN).await;

    // The person took one action back from the first repository.
    let removed = "github.actions.job_log";
    let revoke = Record::Revoke(Revoke {
        id: id(9),
        fleet_id: FLEET.into(),
        issuer: "claustrum".into(),
        computers: Computers::Fleet,
        issued_at_ms: GIVEN + 5,
        cancels: vec![Cancel::Grant {
            grant_id: id(1),
            row_key: Some(row_key_of(&rig, 1)),
            action_id: Some(removed.into()),
        }],
    });
    let container = signed(&revoke, None, &device(&rig.device), &rig.device);
    assert_eq!(rig.deliver(&container, GIVEN + 6).await, applied());
    let before = effective_actions(&rig, FLEET, JOIN as u64);
    assert_eq!(rig.joined(), counts(2, 0));

    let card = rig.card("card", JOIN + 2);
    let rows = card.rows();
    let (first, second) = rows.split_at(rows.len() - 1);
    assert!(first.iter().all(|row| row == BOT_ONE_A), "{rows:?}");
    assert_eq!(second, [BOT_ONE_B]);
    let payloads = card.payloads();
    let ends: Vec<_> = payloads.iter().map(|(_, p)| p.expires_at_ms()).collect();
    assert_eq!(ends[ends.len() - 1], Some(JOIN + 3 * DAY));
    assert!(
        ends[..ends.len() - 1].iter().all(Option::is_none),
        "{ends:?}"
    );
    for (grant, _) in &payloads {
        assert_eq!(grant.computers, Computers::Listed(vec![MACHINE.into()]));
    }
    rig.yes(&card, "card", JOIN + 3).await;
    let after = effective_actions(&rig, FLEET_B, JOIN as u64 + 5);
    assert_eq!(after, before, "the same actions in the same repositories");
    assert!(!after
        .iter()
        .any(|(repo, action)| repo.ends_with("/a") && action == removed));
    assert!(after
        .iter()
        .any(|(repo, action)| repo.ends_with("/b") && action == removed));
    assert!(effective_actions(&rig, FLEET_B, JOIN as u64 + 3 * day)
        .iter()
        .all(|(repo, _)| repo.ends_with("/a")));
}

#[tokio::test]
async fn an_action_that_began_to_count_only_after_the_join_is_not_on_the_card() {
    // An update after the join can teach the vault an action that the former record named
    // and this computer didn't count until then.
    let rig = full_rig().await;
    let before = effective_actions(&rig, FLEET, JOIN as u64);
    rig.joined();
    // Not a read: without one of its reads, a row's fallback read doesn't count either.
    let unknown = "close";
    let noted = rig.sql(
        "UPDATE fleet_join_keep SET actions = (SELECT json_group_array(json(value))
             FROM json_each(actions) WHERE json_extract(value, '$[0]') <> ?1)
          WHERE kind = 'bot'",
        [unknown],
    );
    assert!(noted > 0);
    let card = rig.card("card", JOIN + 2);
    rig.yes(&card, "card", JOIN + 3).await;
    let expected: BTreeSet<_> = before
        .iter()
        .filter(|(_, action)| action != unknown)
        .cloned()
        .collect();
    assert_ne!(expected, before);
    assert_eq!(effective_actions(&rig, FLEET_B, JOIN as u64 + 5), expected);
}

fn row_key_of(rig: &Rig, n: u8) -> String {
    rig.store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT row_key FROM fleet_grant_rows WHERE grant_id = ?1",
                [id(n)],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn effective_actions(rig: &Rig, fleet: &str, now: u64) -> BTreeSet<(String, String)> {
    rig.store
        .with_fleet_record_transaction(|tx| {
            assert_eq!(tx.current_fleet()?, fleet);
            Ok(fleet_inventory(tx, now)?
                .into_iter()
                .flat_map(|pair| {
                    let repo = pair.row.resource["key"].as_str().unwrap().to_owned();
                    pair.row
                        .actions
                        .into_iter()
                        .map(move |action| (repo.clone(), action.id))
                })
                .collect())
        })
        .unwrap()
}

#[tokio::test]
async fn a_join_kept_timed_secret_retains_start_grace_without_a_head_card() {
    let rig = Rig::new();
    let mut input = key_input(3, AGENT);
    input.expires_at_ms = Some(JOIN + 2 * DAY);
    rig.give(input, FLEET, GIVEN).await;
    assert_eq!(rig.joined(), counts(0, 1));

    let card = rig.card("timed-join", JOIN + 2);
    let [(record, _)] = card.records.as_slice() else {
        panic!("the join carries one timed record");
    };
    let Record::Grant(grant) = Record::decode(record).unwrap() else {
        panic!("expected a grant");
    };
    assert_eq!(rig.count("SELECT count(*) FROM secret_agent_cards"), 0);
    rig.yes(&card, "timed-join", JOIN + 4).await;
    let start = grant.issued_at_ms as i64;
    let grace = crate::store::fleet_records::TIMED_START_GRACE_MS;
    assert!(rig.key_holders(start - grace - 1).is_empty());
    assert_eq!(rig.key_holders(start - grace), [AGENT]);
    assert_eq!(rig.key_holders(start - 1), [AGENT]);
    assert_eq!(rig.key_holders(start), [AGENT]);
}

#[tokio::test]
async fn a_permission_that_ends_within_a_day_of_the_filing_is_left_off() {
    let bot = || (bot_input(1, AGENT, "101", &["example-org/a"]), counts(1, 0));
    let key = || (key_input(1, AGENT), counts(0, 1));
    for ((mut input, listed), left, on_card) in [
        (bot(), DAY, false),
        (bot(), DAY + 1, true),
        (key(), DAY, false),
        (key(), DAY + 1, true),
    ] {
        let rig = Rig::new();
        let at = JOIN + 10;
        input.expires_at_ms = Some(at + left);
        rig.give(input, FLEET, GIVEN).await;
        assert_eq!(rig.joined(), listed);
        assert_eq!(rig.make(at), on_card, "{left} ms left");
        assert_eq!(
            rig.count("SELECT count(*) FROM fleet_join"),
            i64::from(on_card)
        );
    }
}

#[tokio::test]
async fn naming_the_first_fleet_is_not_a_join() {
    let rig = full_rig().await;
    rig.sql("DELETE FROM settings WHERE name = 'fleet.current'", []);
    rig.sql("DELETE FROM fleet_epochs", []);
    assert!(rig.store.fleet_name_current(FLEET).unwrap().named);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    assert_eq!(rig.store.fleet_join_step(JOIN).unwrap(), JoinStep::Nothing);
    assert!(!rig.make(JOIN));
    assert_eq!(rig.bindings(JOIN).len(), 2, "the permissions still count");
}

#[tokio::test]
async fn going_back_takes_the_card_back_and_the_former_permissions_count_again() {
    let rig = full_rig().await;
    let (bindings, holders) = (rig.bindings(JOIN), rig.key_holders(JOIN));
    rig.joined();
    let card = rig.card("card", JOIN + 2);
    rig.store.sweep_fleet_join(JOIN + 2).unwrap();

    assert_eq!(rig.join(FLEET, JOIN + 3), counts(0, 0));
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join"), 0);
    let withdrawals = rig.store.fleet_join_withdrawals(JOIN + 3).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("card"));
    rig.store
        .confirm_fleet_join_withdrawal(&withdrawals[0].card_key)
        .unwrap();
    assert_eq!(
        rig.store.sweep_fleet_join(JOIN + 3).unwrap(),
        [card_event("withdrawn", counts(3, 2))]
    );
    rig.records_arrive(FLEET);
    assert_eq!(rig.bindings(JOIN + 4), bindings);
    assert_eq!(rig.key_holders(JOIN + 4), holders);
    assert!(!rig.make(JOIN + 4));

    // The same join again starts over. The first card's late yes gives nothing.
    assert_eq!(rig.join(FLEET_B, JOIN + 5), counts(3, 2));
    rig.records_arrive(FLEET_B);
    let (record, payload) = &card.records[0];
    let container = fixtures::sign_filed_grant(record, payload, &rig.device);
    assert_eq!(
        rig.deliver(&container, JOIN as u64 + 6).await,
        answer("keep_existing_not_covered")
    );
    for (record, payload) in &card.records {
        let container = fixtures::sign_filed_grant(record, payload, &rig.device);
        assert_ne!(rig.deliver(&container, JOIN as u64 + 6).await, applied());
    }
    assert!(rig.bindings(JOIN + 7).is_empty());
    assert!(rig.key_holders(JOIN + 7).is_empty());
}

#[tokio::test]
async fn a_second_join_before_the_answer_keeps_the_question() {
    let rig = full_rig().await;
    rig.joined();
    rig.card("card", JOIN + 2);
    rig.give(
        bot_input(30, HEAD_B, "102", &["example-org/new"]),
        FLEET_B,
        JOIN as u64 + 3,
    )
    .await;
    assert_eq!(rig.join(FLEET_C, JOIN + DAY), counts(4, 2));
    rig.records_arrive(FLEET_C);
    let card = rig.card("third", JOIN + DAY + 1);
    assert_eq!(
        card.rows(),
        [
            BOT_ONE_A,
            BOT_ONE_B,
            BOT_TWO,
            "agent_example_b github_app:102 github:example-org/new",
            KEY_ONE,
            KEY_TWO
        ]
    );
    assert!(card
        .payloads()
        .iter()
        .all(|(grant, _)| grant.fleet_id == FLEET_C));
}

#[tokio::test]
async fn a_restart_between_the_join_and_the_card_loses_nothing() {
    let mut rig = full_rig().await;
    rig.join(FLEET_B, JOIN);
    rig.store = restart(rig.store, &rig.descriptor);
    rig.records_arrive(FLEET_B);
    rig.store = restart(rig.store, &rig.descriptor);
    assert_eq!(
        rig.store.fleet_join_step(JOIN + 1).unwrap(),
        JoinStep::AwaitingRecords
    );
    submit_test_book(
        &rig.store,
        json!({"fleet_id": FLEET_B, "membership": "test"}),
    );
    assert_eq!(rig.store.fleet_join_step(JOIN + 1).unwrap(), JoinStep::Due);
    assert!(rig.make(JOIN + 2));
    rig.store = restart(rig.store, &rig.descriptor);
    let card = rig.file("card", JOIN + 3);
    assert_eq!(card.rows().len(), 5);
    rig.store = restart(rig.store, &rig.descriptor);
    rig.yes(&card, "card", JOIN + 4).await;
    assert_eq!(rig.bindings(JOIN + 6).len(), 2);
}

#[tokio::test]
async fn an_edited_join_card_reissues_only_its_surviving_review_and_preserves_its_deadline() {
    let rig = Rig::new();
    let scope = |fields: Value| {
        crate::agent_secret::SecretScope::from_input(
            "agent_api_key",
            &fields,
            Some("header:X-Api-Key"),
        )
        .unwrap()
    };
    let one = scope(json!({"host":"x.test", "path_prefix":"/repos/a"}));
    let two =
        scope(json!({"rules":[{"host":"x.test", "path_prefix":"/repos/a"}, {"host":"b.test"}]}));
    rig.store
        .with_fleet_record_transaction(|tx| {
            tx.test_apply_secret_rule_change(SECRET_INC, &two, GIVEN as i64)?;
            tx.test_execute(
                "UPDATE agent_secrets SET host=NULL, path_prefix=NULL, scope_json=?1 WHERE name='sample'",
                [two.scope_json().unwrap()],
            )?;
            Ok(())
        })
        .unwrap();
    rig.give_bot(1, AGENT, "101", &["example-org/a"]).await;
    let mut input = key_input(2, AGENT);
    let destination =
        crate::fleet_record_guard::secret_permission::secret_destination(&two).unwrap();
    input.rows[0].subject.destination = Some(destination.clone());
    let (record, payload) = fixtures::grant(input, FLEET, GIVEN, GIVEN + DAY as u64);
    prepare(
        &rig.store,
        &record,
        &payload,
        None,
        &serde_json::to_string(&destination).unwrap(),
    );
    let container = signed(&record, Some(&payload), &device(&rig.device), &rig.device);
    assert_eq!(rig.deliver(&container, GIVEN + 1).await, applied());
    rig.joined();
    let previous = rig.card("old-join-card", JOIN + 2);
    let deadline = previous
        .payloads()
        .iter()
        .map(|(grant, _)| grant.deliver_until_ms)
        .min()
        .unwrap();

    rig.store
        .with_fleet_record_transaction(|tx| {
            tx.test_apply_secret_rule_change(SECRET_INC, &one, JOIN + 3)?;
            tx.test_execute(
                "UPDATE agent_secrets SET host='x.test', path_prefix='/repos/a', scope_json=NULL WHERE name='sample'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let withdrawals = rig.store.fleet_join_withdrawals(JOIN + 3).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].card_key, previous.key);
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("old-join-card"));
    assert!(rig
        .store
        .claim_fleet_join_card(JOIN + 3, true)
        .unwrap()
        .is_none());
    rig.store
        .confirm_fleet_join_withdrawal(&previous.key)
        .unwrap();
    let current = rig.file("new-join-card", JOIN + 4);
    assert_ne!(previous.key, current.key);
    let reviewed = current.payloads();
    assert_eq!(reviewed.len(), 2);
    assert_eq!(
        reviewed
            .iter()
            .map(|(grant, _)| grant.deliver_until_ms)
            .min(),
        Some(deadline)
    );
    let permission = reviewed
        .iter()
        .flat_map(|(_, payload)| payload.rows())
        .find(|row| row.subject().kind == SubjectKind::Secret)
        .unwrap();
    assert_eq!(
        permission.subject().destination.as_ref().unwrap().r#use["host"],
        "x.test"
    );
    for (record, payload) in &previous.records {
        let container = fixtures::sign_filed_grant(record, payload, &rig.device);
        assert_eq!(
            rig.deliver(&container, JOIN as u64 + 5).await,
            answer("keep_existing_not_covered")
        );
    }
    assert!(rig.key_holders(JOIN + 5).is_empty());
    assert!(rig.bindings(JOIN + 5).is_empty());
    rig.yes(&current, "new-join-card", JOIN + 6).await;
    assert_eq!(rig.key_holders(JOIN + 7), [AGENT]);
    assert_eq!(rig.bindings(JOIN + 7).len(), 1);
}

#[tokio::test]
async fn keep_existing_is_accepted_only_for_the_exact_records_of_the_card() {
    let rig = full_rig().await;
    rig.joined();
    let card = rig.card("card", JOIN + 2);
    let at = JOIN as u64 + 3;
    let asked = card.payloads();
    let bots = &asked[0].0.id;
    let key = &asked[1].0.id;
    for (case, grant_id, mut input) in [
        (
            "another repository under the card's record id",
            bots.clone(),
            bot_input(1, AGENT, "101", &["example-org/a", "example-org/more"]),
        ),
        (
            "a record of its own",
            id(40),
            bot_input(1, AGENT, "101", &["example-org/a"]),
        ),
        ("a key with workers", key.clone(), {
            let mut input = key_input(1, AGENT);
            input.rows[0].holder = Holder::Agent {
                agent_id: AGENT.into(),
                workers: Some(true),
            };
            input
        }),
        ("a key of its own", id(41), key_input(1, AGENT)),
    ] {
        input.grant_id = grant_id;
        input.decision = Decision::KeepExisting;
        let (record, payload) = fixtures::grant(input, FLEET_B, JOIN as u64 + 2, at + DAY as u64);
        let container = signed(&record, Some(&payload), &device(&rig.device), &rig.device);
        assert_eq!(
            rig.deliver(&container, at).await,
            answer("keep_existing_not_covered"),
            "{case}"
        );
    }
    rig.yes(&card, "card", JOIN + 4).await;
}

#[tokio::test]
async fn a_join_ends_the_bots_cards_that_name_the_former_fleet() {
    let rig = full_rig().await;
    let file = |repo: &str, id: &str, at| {
        let card = rig
            .propose(AGENT, 101, "bot-one", &[repo], at)
            .card
            .unwrap();
        rig.store
            .claim_bot_grant_filing(&card.grant_id, || at)
            .unwrap()
            .unwrap();
        rig.store
            .record_bot_grant_filing(&card.grant_id, GrantCardFilingOutcome::Filed(id), || at)
            .unwrap();
        card.grant_id
    };
    let before = file("example-org/new", "former", JOIN - 1);
    rig.join(FLEET_B, JOIN);
    let withdrawals = rig.store.bot_card_withdrawals(JOIN).unwrap();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("former"));
    rig.records_arrive(FLEET_B);
    assert_ne!(file("example-org/new", "joined", JOIN + 1), before);
}

#[tokio::test]
async fn one_card_at_a_time_asks_for_a_bot() {
    let rig = full_rig().await;
    let repos = ["example-org/a", "example-org/b", "example-org/extra"];
    rig.join(FLEET_B, JOIN);
    // Service Connections asks at once. The vault has an answer and sends nothing.
    let waiting = rig.propose(AGENT, 101, "bot-one", &repos, JOIN + 1);
    let single = waiting.card.unwrap();
    assert_eq!(single.card_id, None);
    assert!(rig
        .store
        .claim_bot_grant_filing(&single.grant_id, || JOIN + 1)
        .unwrap()
        .is_none());
    // A bot with nothing on the list doesn't wait.
    app(&rig.store, "bot-three", "103", Some("agent_example_c"));
    let free = rig.propose(
        "agent_example_c",
        103,
        "bot-three",
        &["example-org/z"],
        JOIN + 1,
    );
    assert!(rig
        .store
        .claim_bot_grant_filing(&free.card.unwrap().grant_id, || JOIN + 1)
        .unwrap()
        .is_some());

    // The records are here, but Approvals can't show the card yet: single cards work.
    rig.records_arrive(FLEET_B);
    assert!(rig
        .store
        .claim_bot_grant_filing(&single.grant_id, || JOIN + 2)
        .unwrap()
        .is_some());
    rig.store
        .record_bot_grant_filing(
            &single.grant_id,
            GrantCardFilingOutcome::Filed("single"),
            || JOIN + 2,
        )
        .unwrap();

    let card = rig.card("card", JOIN + 3);
    let withdrawals = rig.store.bot_card_withdrawals(JOIN + 3).unwrap();
    assert_eq!(withdrawals.len(), 1, "the single card makes way");
    assert_eq!(withdrawals[0].card_id.as_deref(), Some("single"));
    let list = rig.propose(AGENT, 101, "bot-one", &repos, JOIN + 4);
    let named = list.card.unwrap();
    assert_eq!(named.proposal_id, card.key);
    assert_eq!(named.grant_id, card.payloads()[0].0.id);
    assert_eq!(named.card_id.as_deref(), Some("card"));
    assert_eq!(list.repos, [BotGrantRepositoryStatus::Pending; 3]);
    assert_eq!(
        rig.count("SELECT count(*) FROM bot_grant_proposals WHERE app_id = 101 AND state IN ('pending', 'filed')"),
        0
    );
    assert!(matches!(
        rig.propose(
            "agent_example_c",
            103,
            "bot-three",
            &["example-org/a"],
            JOIN + 4
        )
        .repos[..],
        [BotGrantRepositoryStatus::PendingOtherAgent]
    ));

    // Between the yes and its signed record the card still stands for the bot.
    rig.answered(&card, "card", "answered", Some("allow"), JOIN + 5);
    rig.store.sweep_fleet_join(JOIN + 5).unwrap();
    let list = rig.propose(AGENT, 101, "bot-one", &repos, JOIN + 6);
    assert_eq!(list.card.unwrap().proposal_id, card.key);
    let (record, payload) = &card.records[0];
    let container = fixtures::sign_filed_grant(record, payload, &rig.device);
    assert_eq!(rig.deliver(&container, JOIN as u64 + 7).await, applied());
    let list = rig.propose(AGENT, 101, "bot-one", &repos, JOIN + 8);
    assert_eq!(
        list.repos,
        [
            BotGrantRepositoryStatus::AlreadyBound,
            BotGrantRepositoryStatus::AlreadyBound,
            BotGrantRepositoryStatus::Pending
        ]
    );
    assert_ne!(list.card.unwrap().proposal_id, card.key);
}

#[tokio::test]
async fn a_no_is_remembered_for_a_bots_repositories_and_a_key_may_be_asked_for_again() {
    let rig = full_rig().await;
    rig.joined();
    let card = rig.card("card", JOIN + 2);
    rig.answered(&card, "card", "answered", Some("decline"), JOIN + 3);
    assert_eq!(
        rig.store.sweep_fleet_join(JOIN + 3).unwrap(),
        [card_event("declined", counts(3, 2))]
    );
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join"), 0);
    let list = rig.propose(AGENT, 101, "bot-one", &["example-org/a"], JOIN + 4);
    assert!(list.card.is_none());
    assert_eq!(list.repos, [BotGrantRepositoryStatus::Declined]);
    assert_eq!(
        rig.count("SELECT count(*) FROM secret_prepared_records WHERE active = 1"),
        0
    );
    assert_eq!(
        rig.count("SELECT count(*) FROM secret_decline_cooldowns"),
        0
    );
}

/// The person says no, and a repository leaves its bot's list before the vault has read the
/// answer. The list without it has cleared that no.
#[tokio::test]
async fn a_late_no_to_a_joins_card_doesnt_count_for_a_repository_that_left_the_list() {
    use BotGrantRepositoryStatus::{Declined, Pending};
    let both = ["example-org/a", "example-org/b"];
    let cases: [(&[&str], [BotGrantRepositoryStatus; 2]); 2] =
        [(&both[1..], [Pending, Declined]), (&[], [Pending, Pending])];
    for (without, after) in cases {
        let rig = full_rig().await;
        rig.joined();
        let card = rig.card("card", JOIN + 2);
        for (at, repos) in [(JOIN + 3, without), (JOIN + 4, &both[..])] {
            let list = rig.propose(AGENT, 101, "bot-one", repos, at);
            assert_eq!(list.card.unwrap().proposal_id, card.key, "{without:?}");
            assert!(list.repos.iter().all(|status| *status == Pending));
        }
        rig.answered(&card, "card", "answered", Some("decline"), JOIN + 5);
        let list = rig.propose(AGENT, 101, "bot-one", &both, JOIN + 6);
        assert_eq!(list.repos, after, "{without:?}");
        assert_ne!(list.card.unwrap().proposal_id, card.key);
        // The other bot's list left nothing out.
        let other = rig.propose(HEAD_B, 102, "bot-two", &["example-org/c"], JOIN + 7);
        assert_eq!(other.repos, [Declined], "{without:?}");
    }

    // The first card ends without an answer. A no to the next one is newer than the list.
    let rig = full_rig().await;
    rig.joined();
    let first = rig.card("card", JOIN + 2);
    rig.propose(AGENT, 101, "bot-one", &[], JOIN + 3);
    rig.answered(&first, "card", "expired", None, JOIN + 4);
    let again = JOIN + 4 + MIN_JOIN_CARD_PAUSE_MS;
    let second = rig.card("second", again);
    assert_eq!(second.rows(), first.rows());
    rig.answered(&second, "second", "answered", Some("decline"), again + 1);
    let list = rig.propose(AGENT, 101, "bot-one", &both, again + 2);
    assert_eq!(list.repos, [Declined, Declined]);
}

#[tokio::test]
async fn a_card_without_an_answer_comes_again_after_an_hour_for_fourteen_days() {
    let rig = full_rig().await;
    rig.joined();
    let first = rig.card("card", JOIN);
    let ended = JOIN + DAY;
    assert_eq!(rig.store.fleet_join_step(ended - 1).unwrap(), JoinStep::Due);
    rig.store.sweep_fleet_join(ended - 1).unwrap();
    assert_eq!(
        rig.store.fleet_join_step(ended - 1).unwrap(),
        JoinStep::Nothing,
        "the person still has a millisecond"
    );
    assert_eq!(
        rig.store.sweep_fleet_join(ended).unwrap(),
        [card_event("expired", counts(3, 2))]
    );
    let again = ended + MIN_JOIN_CARD_PAUSE_MS;
    assert_eq!(
        rig.store.fleet_join_step(ended).unwrap(),
        JoinStep::At(again)
    );
    assert!(!rig.make(again - 1));
    assert!(rig.make(again));
    let second = rig.file("second", again);
    assert_eq!(second.rows(), first.rows());
    assert_ne!(second.key, first.key);
    rig.answered(&second, "second", "expired", None, again + DAY);

    let over = JOIN + MAX_JOIN_KEEP_AGE_MS;
    assert!(rig.make(over - 1), "the last moment for a card");
    rig.file("last", over - 1);
    assert!(
        rig.store
            .sweep_fleet_join(over)
            .unwrap()
            .iter()
            .all(|event| !matches!(event, JoinEvent::ListDeleted { .. })),
        "the open card may still be answered"
    );
    let events = rig.store.sweep_fleet_join(over + DAY).unwrap();
    assert!(
        events.contains(&JoinEvent::ListDeleted {
            counts: counts(3, 2)
        }),
        "{events:?}"
    );
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    assert_eq!(
        rig.store.fleet_join_step(over + DAY).unwrap(),
        JoinStep::Nothing
    );

    let rig = full_rig().await;
    rig.joined();
    rig.sql("UPDATE fleet_join SET asked_at_ms = ?1", [JOIN]);
    assert!(!rig.make(over), "fourteen days have passed");
}

/// The fourteen days don't begin while nobody can be asked: the records are missing, removals
/// are unsettled, the computer is out of the account, or Approvals takes no card.
#[tokio::test]
async fn the_fourteen_days_begin_when_approvals_takes_the_first_card() {
    let rig = full_rig().await;
    let listed = || rig.count("SELECT count(*) FROM fleet_join_keep WHERE record_id IS NULL");
    let waits = |at: i64, step: JoinStep, why: &str| {
        assert_eq!(rig.store.fleet_join_step(at).unwrap(), step, "{why}");
        assert!(rig
            .store
            .sweep_fleet_join(at)
            .unwrap()
            .iter()
            .all(|event| !matches!(event, JoinEvent::ListDeleted { .. })));
        assert_eq!(listed(), 5, "{why}");
    };
    rig.join(FLEET_B, JOIN);
    let mut at = JOIN + MAX_JOIN_KEEP_AGE_MS;
    waits(at, JoinStep::AwaitingRecords, "no records");
    rig.records_arrive(FLEET_B);
    at += MAX_JOIN_KEEP_AGE_MS;
    rig.store.record_removal_from_account(true).unwrap();
    waits(at, JoinStep::AwaitingRecords, "out of the account");
    rig.store.record_removal_from_account(false).unwrap();
    waits(at, JoinStep::AwaitingRecords, "catching up after return");
    rig.records_arrive(FLEET_B);
    at += MAX_JOIN_KEEP_AGE_MS;
    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    waits(at, JoinStep::AwaitingRecords, "unsettled removals");
    assert!(!rig.make(at));
    barrier.open_without_bus();
    at += MAX_JOIN_KEEP_AGE_MS;
    waits(at, JoinStep::Due, "Approvals is absent");

    // Approvals refuses a card, and one never gets a reply.
    assert!(rig.make(at));
    let refused = rig.store.claim_fleet_join_card(at, true).unwrap().unwrap();
    rig.store
        .record_fleet_join_card(&refused.card_key, GrantCardFilingOutcome::Failed, at)
        .unwrap();
    rig.store.sweep_fleet_join(at).unwrap();
    waits(at, JoinStep::At(at + MIN_JOIN_CARD_PAUSE_MS), "refused");
    at += MAX_JOIN_KEEP_AGE_MS;
    assert!(rig.make(at));
    let lost = rig.store.claim_fleet_join_card(at, true).unwrap().unwrap();
    rig.store
        .record_fleet_join_card(&lost.card_key, GrantCardFilingOutcome::Unknown, at)
        .unwrap();
    at += DAY;
    rig.store.sweep_fleet_join(at).unwrap();
    waits(at, JoinStep::At(at + MIN_JOIN_CARD_PAUSE_MS), "no reply");

    // The next one is taken. From then on the person has fourteen days.
    at += MAX_JOIN_KEEP_AGE_MS;
    let card = rig.card("card", at);
    rig.answered(&card, "card", "expired", None, at + 1);
    let end = at + MAX_JOIN_KEEP_AGE_MS;
    waits(end - 1, JoinStep::Due, "the last moment");
    assert!(rig.store.fleet_join_card_due(end - 1).unwrap());
    assert!(!rig.store.fleet_join_card_due(end).unwrap());
    assert_eq!(rig.store.fleet_join_step(end).unwrap(), JoinStep::Due);
    assert_eq!(
        rig.store.sweep_fleet_join(end).unwrap(),
        [JoinEvent::ListDeleted {
            counts: counts(3, 2)
        }]
    );
    assert_eq!(rig.store.fleet_join_step(end).unwrap(), JoinStep::Nothing);
}

/// The reply to the filing was lost, but the feed shows that Approvals had the card.
#[tokio::test]
async fn a_card_known_only_from_the_feed_also_begins_the_fourteen_days() {
    let rig = full_rig().await;
    rig.joined();
    let at = JOIN + 2 * MAX_JOIN_KEEP_AGE_MS;
    assert!(rig.make(at));
    let attempt = rig.store.claim_fleet_join_card(at, true).unwrap().unwrap();
    let card = Card::read(attempt.card_key, attempt.body);
    rig.answered(&card, "card", "expired", None, at + 5);
    let end = at + 5 + MAX_JOIN_KEEP_AGE_MS;
    assert!(rig.store.fleet_join_card_due(end - 1).unwrap());
    assert!(!rig.store.fleet_join_card_due(end).unwrap());
}

/// Out of the joined fleet no card can follow, so the list doesn't wait for one.
#[tokio::test]
async fn a_list_nobody_was_asked_about_ends_when_the_computer_leaves_the_fleet() {
    let rig = full_rig().await;
    rig.joined();
    let end = JOIN + MAX_JOIN_KEEP_AGE_MS;
    assert_eq!(rig.store.sweep_fleet_join(end).unwrap(), []);
    rig.sql(
        "UPDATE settings SET value = '' WHERE name = 'fleet.current'",
        [],
    );
    assert_eq!(rig.store.sweep_fleet_join(end - 1).unwrap(), []);
    assert_eq!(rig.store.fleet_join_step(end).unwrap(), JoinStep::Due);
    assert_eq!(
        rig.store.sweep_fleet_join(end).unwrap(),
        [JoinEvent::ListDeleted {
            counts: counts(3, 2)
        }]
    );
}

/// The person has said yes in time, but the vault can't check the signature until later. The
/// card's deadline doesn't take that yes back.
#[tokio::test]
async fn a_joins_yes_that_waits_for_its_check_outlives_the_card() {
    let rig = full_rig().await;
    let (bindings, holders) = (rig.bindings(JOIN), rig.key_holders(JOIN));
    rig.joined();
    let card = rig.card("card", JOIN);
    let stranger = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    for (record, payload) in &card.records {
        let container = fixtures::sign_filed_grant(record, payload, &rig.device);
        let reports = Reports::default();
        let now = JOIN as u64 + 1;
        assert_eq!(
            deliver(&rig.guard, &rig.store, &container, now, &stranger, &reports).await,
            answer("signer_unknown")
        );
    }
    let late = JOIN + 2 * DAY;
    assert_eq!(
        rig.store.sweep_fleet_join(late).unwrap(),
        [card_event("answered", counts(3, 2))]
    );
    assert_eq!(rig.store.fleet_join_step(late).unwrap(), JoinStep::Nothing);
    assert!(!rig.make(late), "the person isn't asked twice");
    let keys = vec![public(&rig.device, None)];
    recheck(&rig.guard, &rig.store, late as u64, keys).await;
    assert_eq!(rig.bindings(late), bindings);
    assert_eq!(rig.key_holders(late), holders);
}

/// Another card has replaced a bot's card whose signed record still waits. The clean-up of old
/// cards must not make the vault forget that.
#[tokio::test]
async fn a_replaced_bot_card_still_refuses_its_record_after_the_clean_up() {
    let rig = Rig::new();
    let at = JOIN;
    rig.propose(AGENT, 101, "bot-one", &["example-org/a"], at);
    let (record, payload): (Vec<u8>, Vec<u8>) = rig
        .store
        .with_fleet_record_transaction(|tx| {
            tx.test_query(
                "SELECT record_bytes, payload_bytes FROM bot_grant_proposals",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    let container = fixtures::sign_filed_grant(&record, &payload, &rig.device);
    let stranger = Book {
        keys: vec![],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let now = at as u64 + 1;
    deliver(&rig.guard, &rig.store, &container, now, &stranger, &reports).await;
    rig.sql("UPDATE bot_grant_proposals SET state = 'superseded'", []);
    let later = at + 60 * DAY;
    rig.store.sweep_agent_card_filings(later, false).unwrap();
    assert_eq!(
        rig.deliver(&container, later as u64).await,
        answer("record_conflict")
    );
    assert!(rig.bindings(later).is_empty());
    // Judged, it is cleaned up like any other card.
    let store = restart(rig.store, &rig.descriptor);
    store.sweep_agent_card_filings(later, false).unwrap();
    let cards: i64 = store
        .with_fleet_record_transaction(|tx| {
            tx.test_query("SELECT count(*) FROM bot_grant_proposals", [], |r| r.get(0))
        })
        .unwrap();
    assert_eq!(cards, 0);
}

#[tokio::test]
async fn a_card_takes_64_permissions_and_32_records_and_the_next_one_the_rest() {
    let rig = Rig::new();
    let repos: Vec<String> = (0..65).map(|n| format!("example-org/r{n:02}")).collect();
    let names: Vec<&str> = repos.iter().map(String::as_str).collect();
    rig.give_bot(1, AGENT, "101", &names[..64]).await;
    rig.give_bot(2, AGENT, "101", &names[64..]).await;
    rig.give_key(3, AGENT).await;
    assert_eq!(rig.joined(), counts(65, 1));
    let card = rig.card("card", JOIN + 2);
    assert_eq!(card.rows().len(), MAX_SWITCH_CARD_ROWS);
    assert_eq!(card.records.len(), 1);
    assert!(card
        .rows()
        .iter()
        .all(|row| row.starts_with(AGENT) && row.contains("github:")));
    assert!(!rig.make(JOIN + 3), "one card at a time");
    rig.yes(&card, "card", JOIN + 4).await;
    let second = rig.card("second", JOIN + 6);
    assert_eq!(second.rows().len(), 2, "the last repository and the key");

    let rig = Rig::new();
    let agents: Vec<String> = (0..33).map(|n| format!("agent_{n:02}")).collect();
    for (n, agent) in agents.iter().enumerate() {
        rig.give_key(100 + n as u8, agent).await;
    }
    let heads: Vec<_> = agents
        .iter()
        .map(|agent| VerifiedHead {
            agent_id: agent.clone(),
            display_name: agent.clone(),
        })
        .collect();
    assert_eq!(rig.joined(), counts(0, 33));
    assert!(rig
        .guard
        .make_join_card(&rig.store, JOIN + 2, &heads, false)
        .unwrap());
    let card = rig.file("card", JOIN + 2);
    assert_eq!(card.records.len(), MAX_SWITCH_CARD_RECORDS);
    rig.answered(&card, "card", "answered", Some("allow"), JOIN + 3);
    assert!(rig
        .guard
        .make_join_card(&rig.store, JOIN + 4, &heads, false)
        .unwrap());
    assert_eq!(rig.file("second", JOIN + 4).records.len(), 1);
}

#[tokio::test]
async fn an_agents_widest_permission_stands_for_its_others_on_the_card() {
    let rig = Rig::new();
    rig.give_key(1, AGENT).await;
    let mut with_workers = key_input(2, AGENT);
    with_workers.rows[0].holder = Holder::Agent {
        agent_id: AGENT.into(),
        workers: Some(true),
    };
    rig.give(with_workers, FLEET, GIVEN).await;
    let mut later = key_input(3, HEAD_B);
    later.expires_at_ms = Some(JOIN + 2 * DAY);
    rig.give(later, FLEET, GIVEN).await;
    assert_eq!(rig.joined(), counts(0, 3));
    let card = rig.card("card", JOIN + 2);
    let asked = card.payloads();
    assert_eq!(card.rows(), [KEY_ONE, KEY_TWO]);
    assert_eq!(
        *asked[0].1.rows()[0].holder(),
        Holder::Agent {
            agent_id: AGENT.into(),
            workers: Some(true)
        }
    );
    assert_eq!(asked[1].1.expires_at_ms(), Some(JOIN + 2 * DAY));
    assert_eq!(
        asked[1].0.deliver_until_ms,
        JOIN as u64 + 2 + DAY as u64,
        "the end doesn't shorten the card"
    );
    rig.yes(&card, "card", JOIN + 3).await;
}

#[tokio::test]
async fn a_kind_that_is_not_held_in_fleet_records_is_not_written_down() {
    let rig = full_rig().await;
    rig.sql("UPDATE secret_permission_state SET mode = 'forwarded'", []);
    assert_eq!(rig.join(FLEET_B, JOIN), counts(3, 0));
}

#[tokio::test]
async fn a_join_that_cannot_write_the_list_does_not_happen() {
    let rig = full_rig().await;
    rig.sql(
        "CREATE TRIGGER no_list BEFORE INSERT ON fleet_join_keep BEGIN SELECT RAISE(ABORT, 'full'); END",
        [],
    );
    assert_eq!(
        rig.store
            .fleet_adopt_on(FLEET_B, Some(MACHINE), JOIN)
            .unwrap_err(),
        crate::fleet::FleetError::StoreError
    );
    assert_eq!(rig.store.fleet_current_id().unwrap(), FLEET);
    assert_eq!(rig.bindings(JOIN).len(), 2);
}

#[tokio::test]
async fn an_automation_uninstalled_after_the_join_is_not_asked_for() {
    let rig = Rig::new();
    let guard = &rig.guard;
    let call = secret_preparation_tests::flow_call();
    let built = guard
        .prepare_flow_install_grant(
            &rig.store,
            GIVEN as i64,
            SecretPreparation::FlowSecret(&call),
        )
        .unwrap()
        .record;
    let (_, container) = secret_preparation_tests::signed_preparation(&built, &rig.device);
    assert_eq!(rig.deliver(&container, GIVEN + 1).await, applied());
    rig.give_key(4, HEAD_B).await;
    assert_eq!(rig.joined(), counts(0, 2));
    let first = {
        assert!(rig.make(JOIN + 2));
        let attempt = rig
            .store
            .claim_fleet_join_card(JOIN + 2, true)
            .unwrap()
            .unwrap();
        rig.store
            .record_fleet_join_card(
                &attempt.card_key,
                GrantCardFilingOutcome::Filed("card"),
                JOIN + 2,
            )
            .unwrap();
        Card::read(attempt.card_key, attempt.body)
    };
    let flow_row = &first.payloads()[1].1.rows()[0].clone();
    assert!(
        matches!(flow_row.holder(), Holder::Flow { install_id, .. } if install_id == "install-one")
    );
    assert_eq!(flow_row.methods(), Some(["GET".to_owned()].as_slice()));

    // Automations' own request for the same permission gets the record that is already asked for.
    let again = guard
        .prepare_flow_install_grant(&rig.store, JOIN + 3, SecretPreparation::FlowSecret(&call))
        .unwrap();
    assert_eq!(again.record.record_id, first.payloads()[1].0.id);

    rig.store.revoke_flow_grants("install-one", None).unwrap();
    assert!(guard.end_outdated_join_card(&rig.store, JOIN + 4).unwrap());
    assert_eq!(rig.card("second", JOIN + 5).rows(), [KEY_TWO]);
}

#[tokio::test]
async fn a_join_card_waits_with_its_whole_list_while_the_computer_is_out_of_the_account() {
    let rig = full_rig().await;
    rig.joined();
    let list = || rig.count("SELECT count(*) FROM fleet_join_keep WHERE record_id IS NULL");
    assert_eq!(list(), 5);
    rig.store.record_removal_from_account(true).unwrap();
    assert!(!rig.store.fleet_join_card_due(JOIN + 1).unwrap());
    assert_eq!(
        rig.store.fleet_join_step(JOIN + 1).unwrap(),
        JoinStep::AwaitingRecords
    );
    assert!(!rig.make(JOIN + 1));
    assert_eq!(list(), 5, "nothing leaves the list");

    rig.store.record_removal_from_account(false).unwrap();
    assert!(!rig.make(JOIN + 2));
    assert_eq!(list(), 5, "the list waits for catch-up after return");
    rig.records_arrive(FLEET_B);
    let all = [BOT_ONE_A, BOT_ONE_B, BOT_TWO, KEY_ONE, KEY_TWO];
    assert_eq!(rig.card("card", JOIN + 2).rows(), all);

    // An open card is taken back, because a yes would not count, and comes again later.
    rig.store.record_removal_from_account(true).unwrap();
    assert!(rig
        .store
        .claim_fleet_join_card(JOIN + 3, true)
        .unwrap()
        .is_none());
    assert!(rig
        .guard
        .end_outdated_join_card(&rig.store, JOIN + 3)
        .unwrap());
    assert_eq!(rig.store.fleet_join_withdrawals(JOIN + 3).unwrap().len(), 1);
    assert_eq!(list(), 5);
    rig.store.record_removal_from_account(false).unwrap();
    assert!(!rig.make(JOIN + 4));
    rig.records_arrive(FLEET_B);
    assert_eq!(rig.card("again", JOIN + 4).rows(), all);
}

#[test]
fn a_new_owner_never_gets_the_previous_owners_open_card() {
    let rig = Rig::new();
    secret_release_tests::set_scope(&rig.store, "header:X-Api-Key");
    let Ok(crate::store::FleetAgentUse::ApprovalRequired {
        card: Some(card), ..
    }) = secret_release_tests::ask_for_sample(&rig.store, JOIN - 1)
    else {
        panic!("the first owner must have a card");
    };
    rig.store
        .record_agent_card_filing(&card.request_id, Some("old-card"), false, false)
        .unwrap();
    rig.store.record_removal_from_account(true).unwrap();
    assert!(rig.store.agent_card_withdrawals(JOIN).unwrap().is_empty());
    rig.joined();
    rig.store.record_removal_from_account(false).unwrap();
    assert_eq!(
        rig.store.agent_card_withdrawals(JOIN + 1).unwrap(),
        ["old-card"]
    );
}

#[test]
fn a_new_owner_cannot_resume_temporary_approvals() {
    for removed in [false, true] {
        let rig = Rig::new();
        rig.store
            .with_raw_conn(|conn| {
                for duration in ["once", "session"] {
                    conn.execute(
                        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                         scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                         envelope_sha256, agent_id, session_epoch)
                         SELECT ?1, name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                                ?1, ?2, ?3, 'digest', ?4, 1 FROM agent_secrets WHERE name='sample'",
                        params![duration, JOIN + 100, JOIN - 1, AGENT],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let left = || rig.count("SELECT count(*) FROM secret_grants");
        rig.store.record_removal_from_account(removed).unwrap();
        assert_eq!(left(), 2);
        rig.joined();
        rig.store.record_removal_from_account(false).unwrap();
        assert_eq!(left(), if removed { 0 } else { 2 });
    }
}

/// Somebody takes a computer into another account of theirs and says yes to "Keep its chats,
/// projects, saved keys and permissions". It was alone in its former group, so the members of
/// that group have changed, and it hasn't caught up with anybody when it joins the new one.
#[tokio::test]
async fn a_computer_moved_to_another_account_is_asked_to_keep_all_its_permissions() {
    let rig = full_rig().await;
    rig.store.record_removal_from_account(true).unwrap();
    submit_test_book(&rig.store, json!({"fleet_id": null}));
    rig.store.record_removal_from_account(false).unwrap();
    submit_test_book(
        &rig.store,
        json!({"fleet_id": FLEET, "membership": "the new account"}),
    );
    assert!(rig
        .store
        .with_fleet_record_read(|tx| tx.fleet_is_paused(FLEET))
        .unwrap());

    assert_eq!(rig.join(FLEET_B, JOIN), counts(3, 2));
    submit_test_book(
        &rig.store,
        json!({"fleet_id": FLEET_B, "membership": "the new account"}),
    );
    // Connected Devices lets go of the former group soon after the join.
    rig.store.fleet_drop(FLEET).unwrap();
    assert!(!rig.make(JOIN), "the new group's records come first");
    rig.records_arrive(FLEET_B);
    let card = rig.card("card", JOIN + 1);
    let mut asked = card.rows();
    asked.sort();
    let whole = full_rig().await;
    whole.joined();
    let mut before = whole.card("card", JOIN + 1).rows();
    before.sort();
    assert_eq!(asked, before);
}

#[tokio::test]
async fn a_new_owner_is_not_asked_to_keep_the_former_owners_permissions() {
    let rig = full_rig().await;
    rig.joined();
    rig.card("card", JOIN + 1);
    rig.give(
        bot_input(30, HEAD_B, "102", &["example-org/new"]),
        FLEET_B,
        JOIN as u64 + 2,
    )
    .await;
    // The computer joins another account's group while it still counts as removed.
    rig.store.record_removal_from_account(true).unwrap();
    assert_eq!(rig.join(FLEET_C, JOIN + DAY), counts(0, 0));
    rig.records_arrive(FLEET_C);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join"), 0);
    rig.store.record_removal_from_account(false).unwrap();
    assert!(!rig.make(JOIN + DAY + 1));
    assert_eq!(
        rig.store.fleet_join_withdrawals(JOIN + 3).unwrap().len(),
        1,
        "the card of the earlier join is taken back"
    );
}

/// The request names the Fonso and the bot. The bot's key was given to one Fonso, and
/// nobody else gets a card for it, or the key itself.
#[tokio::test]
async fn another_fonso_gets_neither_a_card_nor_the_key_of_a_bot() {
    use crate::store::BotGrantProposalError;

    let rig = Rig::new();
    let ask = |agent: &str| {
        rig.store.propose_bot_grants(
            &BotGrantListInput {
                agent_id: agent.into(),
                app_id: 101,
                app_slug: "bot-one".into(),
                repos: vec![("example-org/new".into(), InstallationRepository::Usable)],
                installation_permissions: std::collections::BTreeMap::new(),
            },
            Some(MACHINE),
            || true,
            || JOIN,
        )
    };
    assert!(matches!(
        ask("agent_example_other"),
        Err(BotGrantProposalError::HolderNotBound)
    ));
    assert_eq!(rig.count("SELECT count(*) FROM bot_grant_proposals"), 0);
    assert!(matches!(
        rig.store
            .github_app_oauth_for_bot_proposal("github_app:bot-one", "agent_example_other"),
        Err(BotGrantProposalError::HolderNotBound)
    ));

    assert!(
        ask(AGENT).unwrap().card.is_some(),
        "its own Fonso gets the card"
    );
}

#[tokio::test]
async fn a_removed_computer_asks_for_no_bot_permission_and_takes_the_group_card_back() {
    use crate::store::BotGrantProposalError;

    let rig = Rig::new();
    rig.give_bot(1, AGENT, "101", &["example-org/a"]).await;
    let installations = std::collections::BTreeMap::from([(
        101,
        [
            "actions",
            "contents",
            "issues",
            "pull_requests",
            "workflows",
        ]
        .map(|name| (name.to_owned(), "write".to_owned()))
        .into(),
    )]);
    let groups = |at| {
        rig.store
            .propose_bot_groups(&installations, Some(MACHINE), || true, || at)
    };
    let open = groups(JOIN)
        .unwrap()
        .card
        .expect("a card for the new groups");
    let repos = |repos: Vec<(String, InstallationRepository)>, at| {
        rig.store.propose_bot_grants(
            &BotGrantListInput {
                agent_id: AGENT.into(),
                app_id: 101,
                app_slug: "bot-one".into(),
                repos,
                installation_permissions: std::collections::BTreeMap::new(),
            },
            Some(MACHINE),
            || true,
            || at,
        )
    };
    let new = vec![("example-org/new".to_owned(), InstallationRepository::Usable)];

    rig.store.record_removal_from_account(true).unwrap();
    assert!(rig.store.bots_lacking_groups(JOIN + 1).unwrap().is_empty());
    let taken_back = groups(JOIN + 1).unwrap();
    assert!(taken_back.card.is_none());
    assert_eq!(taken_back.ended_grant_ids, [open.grant_id]);
    assert!(matches!(
        repos(new.clone(), JOIN + 1),
        Err(BotGrantProposalError::FleetUnnamed)
    ));
    assert!(
        repos(Vec::new(), JOIN + 1).unwrap().card.is_none(),
        "an empty list still takes cards back"
    );

    rig.store.record_removal_from_account(false).unwrap();
    assert!(matches!(
        groups(JOIN + 2),
        Err(BotGrantProposalError::GrantRevocationsPending)
    ));
    rig.records_arrive(FLEET);
    assert!(
        groups(JOIN + 2).unwrap().card.is_some(),
        "the next look asks again"
    );
    assert!(repos(new, JOIN + 2).unwrap().card.is_some());
}

/// The kept permission covers signing in only if the former one did and every app can show
/// that. In every other case the person is asked about the use of the login alone.
#[tokio::test]
async fn a_kept_login_covers_signing_in_only_if_it_did_before_and_the_apps_can_show_it() {
    for (did, shown, asked) in [
        (true, true, "sign_in"),
        (true, false, "use"),
        (false, true, "use"),
        (false, false, "use"),
    ] {
        let rig = Rig::new();
        rig.holds_a_login();
        rig.give_login(login_input(1, AGENT, did)).await;
        assert_eq!(rig.signing_in(JOIN - 1), [did]);
        rig.joined();
        let card = rig.card_with_check("card", JOIN + 2, shown);
        assert_eq!(card.actions(), [asked], "did {did}, shown {shown}");
        assert_eq!(card.payloads()[0].1.decision(), Decision::KeepExisting);
        rig.yes(&card, "card", JOIN + 3).await;
        assert_eq!(rig.signing_in(JOIN + 5), [asked == "sign_in"]);
    }
}

#[tokio::test]
async fn one_card_can_keep_logins_with_and_without_signing_in() {
    let rig = Rig::new();
    rig.holds_a_login();
    rig.give_login(login_input(1, AGENT, true)).await;
    rig.give_login(login_input(2, HEAD_B, false)).await;
    rig.joined();
    let card = rig.card_with_check("card", JOIN + 2, true);
    assert_eq!(card.rows(), [KEY_ONE, KEY_TWO]);
    assert_eq!(card.actions(), ["sign_in", "use"]);
    rig.yes(&card, "card", JOIN + 3).await;
}

/// A longer permission wins over a shorter one that covers signing in, because the card would
/// otherwise ask for more than either of them allowed.
#[tokio::test]
async fn signing_in_decides_only_between_permissions_that_last_equally_long() {
    for (first, second) in [(true, false), (false, true)] {
        let rig = Rig::new();
        rig.holds_a_login();
        rig.give_login(login_input(1, AGENT, first)).await;
        rig.give_login(login_input(2, AGENT, second)).await;
        rig.joined();
        let card = rig.card_with_check("card", JOIN + 2, true);
        assert_eq!(card.actions(), ["sign_in"]);
    }
    let rig = Rig::new();
    rig.holds_a_login();
    let mut shorter = login_input(1, AGENT, true);
    shorter.expires_at_ms = Some(JOIN + 2 * DAY);
    rig.give_login(shorter).await;
    rig.give_login(login_input(2, AGENT, false)).await;
    rig.joined();
    let card = rig.card_with_check("card", JOIN + 2, true);
    assert_eq!(card.actions(), ["use"]);
    assert_eq!(card.payloads()[0].1.expires_at_ms(), None);
}

/// A computer gets its own backup back and starts a new group: its Fonsos are the same ones.
#[tokio::test]
async fn a_new_group_after_a_restore_asks_to_keep_the_permissions_once() {
    let mut rig = full_rig().await;
    rig.store.fleet_drop(FLEET_B).unwrap();
    rig.store.fleet_drop(FLEET_C).unwrap();
    assert!(rig.store.fleet_begin(FLEET, "restore-run").unwrap().begun);
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
    submit_test_book(&rig.store, json!({"fleet_id": null}));
    rig.store = restart(rig.store, &rig.descriptor);
    let (named, kept) = rig
        .store
        .fleet_name_current_on(FLEET_B, Some(MACHINE), JOIN)
        .unwrap();
    assert!(named.named);
    assert_eq!(kept, counts(3, 2));
    submit_test_book(
        &rig.store,
        json!({"fleet_id": FLEET_B, "membership": "test"}),
    );
    assert!(!rig.make(JOIN), "the new group's records come first");
    rig.records_arrive(FLEET_B);
    let mut asked = rig.card("card", JOIN + 1).rows();
    asked.sort();
    let whole = full_rig().await;
    whole.joined();
    let mut before = whole.card("card", JOIN + 1).rows();
    before.sort();
    assert_eq!(asked, before);

    // The restore is undone: the former permissions count again and nobody is asked.
    assert_eq!(rig.join(FLEET, JOIN + 2), counts(0, 0));
    assert_eq!(rig.count("SELECT count(*) FROM fleet_join_keep"), 0);
}
