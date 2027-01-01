//! Cards for a saved login whose yes also covers pressing the website's sign-in button:
//! which cards ask for it, what a yes then gives, and that an older permission never grows
//! into it. Approvals' recorded cards and answers are replayed against the vault's own.

use super::*;
use crate::fleet_record_guard::{FleetReport, ReportSink, ResultState, VerifiedAgentStamp};
use crate::store::{FleetAgentUse, FleetPageInputs};
use crate::test_support::fleet_records::sign_filed_grant;

#[path = "store_fleet_agent_card_waits_tests.rs"]
mod day_card_tests;

const SAMPLES: &str = "../credentials-module/tests/fixtures/cingulate/secret-sign-in-v1";
/// The sha256 of the samples' `SHA256SUMS`, as Approvals recorded them.
const SUMS: &str = "fcb22081a009aaf963c64827fd0d39547a103b49dec90cbee9a6de5eb7e51eea";
const LOGIN: &str = "example-login";
const ORIGIN: &str = "https://login.example.test";
/// The fleet and the request that the recorded cards name.
const SAMPLE_FLEET: &str = "12121212121212121212121212121212";
const SAMPLE_REQUEST: &str = "01HF7YAT000000000000000001";
const SIGN_IN_DIGEST: &str = "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630";
const USE_DIGEST: &str = "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe";

fn sample(name: &str) -> Value {
    let read = |file: &str| {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::read(root.join(SAMPLES).join(file)).unwrap()
    };
    let sums = read("SHA256SUMS");
    assert_eq!(sha256_hex_of_bytes(&sums), SUMS);
    let sums = String::from_utf8(sums).unwrap();
    let digest = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find_map(|(digest, file)| (file == name).then_some(digest))
        .unwrap_or_else(|| panic!("SHA256SUMS lists {name}"));
    let bytes = read(name);
    assert_eq!(sha256_hex_of_bytes(&bytes), digest, "{name}");
    serde_json::from_slice(&bytes).unwrap()
}

struct IgnoreReports;

impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

/// Who asks for the login: a Fonso itself or one of its workers.
#[derive(Clone, Copy, PartialEq)]
enum Asks {
    Head,
    Worker,
}

struct Vault {
    root: TestTempDir,
    store: EncryptedStore,
    asks: Asks,
    /// What the browser asks for with `coverage`.
    coverage: &'static str,
}

impl Vault {
    fn unsent_login(&self, now: i64) -> bool {
        self.store
            .agent_card_filing_plan(now)
            .unwrap()
            .iter()
            .any(|card| card.unsent_login)
    }

    /// A vault with fleet permissions and the login of the recorded cards.
    fn new(tag: &str, asks: Asks) -> Self {
        let (root, store) = setup(tag, SSH_MACHINE);
        execute(
            &store,
            &format!(
                "UPDATE settings SET value='{SAMPLE_FLEET}' WHERE name='fleet.current';
                 INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
                     VALUES ('fixture-run', 'single', x'00', 1, 1);"
            ),
        );
        keys(&store, SSH_MACHINE);
        store.fleet_records_caught_up(SAMPLE_FLEET, 0).unwrap();
        seed_secret(
            &store,
            (LOGIN, AGENT_SECRET_INCARNATION),
            ("site_login", &json!({"origin": ORIGIN}), None),
            agent_secret::SecretMaterial::SiteLogin {
                username: crate::secret::Secret::new("alice".into()),
                password: crate::secret::Secret::new("pw".into()),
                otpauth: None,
            },
        );
        let coverage = "scope";
        Self {
            root,
            store,
            asks,
            coverage,
        }
    }

    /// The same vault after its program was stopped and started again.
    fn restarted(self) -> Self {
        let store = reopen_caught_up(&self.root, self.store, SAMPLE_FLEET);
        Self { store, ..self }
    }

    fn scope(&self) -> AskingScope {
        match self.asks {
            Asks::Head => asking(),
            Asks::Worker => AskingScope {
                kind: "worker".into(),
                scope_ref: "W1".into(),
                ..asking()
            },
        }
    }

    fn call(&self) -> SecretUse {
        let mut call = agent_call(
            self.scope(),
            UseTarget::SiteLogin {
                origin: ORIGIN.into(),
            },
        );
        call.name = LOGIN.into();
        call.coverage = self.coverage.into();
        call
    }

    /// Ask for the login at `now`. `fresh` asks for a card although a permission covers the
    /// use.
    fn ask(&self, now: i64, fresh: bool) -> Option<Value> {
        let scope = self.scope();
        let stamp = match self.asks {
            Asks::Head => VerifiedAgentStamp::Head {
                scope: &scope,
                agent_id: Some("agent-A"),
            },
            Asks::Worker => VerifiedAgentStamp::Worker {
                scope: &scope,
                linked_parent: None,
                on_behalf_of_agent: Some("agent-A"),
            },
        };
        let call = self.call();
        let answer = if fresh {
            self.store
                .fleet_agent_use_fresh_card(SSH_MACHINE, stamp, &scope, &call, || now)
        } else {
            self.store
                .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &call, || now)
        };
        match answer.unwrap() {
            FleetAgentUse::Released(outcome) => Some(outcome.reply),
            FleetAgentUse::ApprovalRequired { .. } => None,
            FleetAgentUse::ForwardedMode => panic!("the vault is in fleet mode"),
        }
    }

    fn released(&self, now: i64) -> Value {
        self.ask(now, false).expect("a permission covers the use")
    }

    /// Send the open card as `card_id`. `sign_in` is what the check about Approvals and the
    /// person's apps said.
    fn send(&self, card_id: &str, sign_in: bool) -> Value {
        let (id, _) = open_card(&self.store);
        let attempt = self
            .store
            .claim_agent_card_filing(&id, NOW, false, sign_in)
            .unwrap()
            .unwrap();
        self.store
            .record_agent_card_filing(&id, Some(card_id), false, false)
            .unwrap();
        attempt.body
    }

    /// Give the open card the request id of the recorded one, whose answer names it.
    fn adopt_recorded_request(&self) {
        let (filed, _) = open_card(&self.store);
        adopt_request_id(&self.store, SAMPLE_REQUEST);
        execute(
            &self.store,
            &format!(
                "UPDATE secret_prepared_records SET request_id='{SAMPLE_REQUEST}'
                  WHERE request_id='{filed}'"
            ),
        );
    }

    /// Answer the card for `duration` as the paired phone does.
    fn answer_locally(&self, card_id: &str, body: &Value, duration: &str) {
        let statement = local_statement(body);
        let id = parsed(&statement)["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let signed = envelope(&id, &statement, duration, &approver_fingerprint());
        let mut record = allow_record(card_id, &signed);
        if self.asks == Asks::Head {
            record["kind"] = json!("grant");
            record["answered_choice_id"] = json!(duration);
        }
        feed_and_settle(&self.store, SSH_MACHINE, record);
    }

    async fn deliver(&self, container: &[u8]) -> (ResultState, Option<String>) {
        let answer = FleetRecordGuard::new(SSH_MACHINE.into())
            .deliver(
                &self.store,
                container,
                || NOW as u64,
                std::future::ready(Some(keys(&self.store, SSH_MACHINE))),
                &IgnoreReports,
            )
            .await
            .unwrap();
        (answer.state, answer.reason)
    }

    /// Answer the lasting choice at `index` with a yes, and let its signed record arrive.
    async fn allow_lasting(&self, card_id: &str, body: &Value, index: usize) {
        let (record, payload) = alternative(body, index);
        let container = sign_filed_grant(&record, &payload, &approver());
        let id = parsed(&record)["id"].as_str().unwrap().to_owned();
        feed(
            &self.store,
            json!({"state":"answered", "kind":"grant", "elicitation_id":card_id,
                "answered_choice_id":format!("grant:{id}"),
                "grant_container_b64url":URL_SAFE_NO_PAD.encode(&container)}),
        );
        assert_eq!(self.deliver(&container).await, (ResultState::Applied, None));
    }

    /// The permissions that `secret.list` shows for the login.
    fn listed(&self) -> Vec<Value> {
        let page = FleetPageInputs {
            machine: Some(SSH_MACHINE),
            ..FleetPageInputs::default()
        };
        let list = self
            .store
            .secret_desktop_list_with(page, || NOW + 1)
            .unwrap();
        let secrets = list["secrets"].as_array().unwrap();
        let login = secrets.iter().find(|secret| secret["name"] == LOGIN);
        login.unwrap()["fleet_grants"].as_array().unwrap().clone()
    }
}

fn parsed(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn local_statement(body: &Value) -> Vec<u8> {
    decoded(
        body.pointer("/grant/local_statement_b64url")
            .or_else(|| body.pointer("/secret_use/items/0/statement_b64url"))
            .unwrap(),
    )
}

/// The record and payload of a lasting choice: 0 is for an hour, 1 until it is removed.
fn alternative(body: &Value, index: usize) -> (Vec<u8>, Vec<u8>) {
    let entry = &body["grant"]["alternatives"][index];
    (
        decoded(&entry["record_b64url"]),
        decoded(&entry["payload_b64url"]),
    )
}

/// The actions of every lasting choice, and whether the statement covers signing in.
fn asked_for(body: &Value) -> (Vec<String>, Option<Value>) {
    let choices = body["grant"]["alternatives"].as_array();
    let actions = (0..choices.map_or(0, Vec::len))
        .map(|index| {
            let payload = parsed(&alternative(body, index).1);
            let actions = payload["rows"][0]["actions"].as_array().unwrap().clone();
            assert_eq!(actions.len(), 1);
            actions[0]["id"].as_str().unwrap().to_owned()
        })
        .collect();
    let statement = parsed(&local_statement(body));
    (actions, statement.get("sign_in").cloned())
}

/// Another action in a filed payload, with a record that names the changed bytes.
fn with_action(body: &Value, index: usize, action: Value) -> Vec<u8> {
    let (record, payload) = alternative(body, index);
    let mut payload = parsed(&payload);
    payload["rows"][0]["actions"] = json!([action]);
    let payload = serde_json::to_vec(&payload).unwrap();
    let mut record = parsed(&record);
    record["payload_digest"] = json!(sha256_hex_of_bytes(&payload));
    sign_filed_grant(&serde_json::to_vec(&record).unwrap(), &payload, &approver())
}

fn only_use() -> Value {
    json!({"id":"use", "effect":"send", "label":"Use this secret",
        "definition_digest":USE_DIGEST})
}

fn sign_in() -> Value {
    json!({"id":"sign_in", "effect":"send", "label":"Sign in with this login",
        "definition_digest":SIGN_IN_DIGEST})
}

/// The browser asked with `agent_and_workers` once and asks with `scope` now. A person who allowed
/// a login with "Also for its workers" isn't asked again.
#[tokio::test]
async fn a_lasting_yes_that_includes_workers_covers_the_fonso_asking_for_itself() {
    let mut vault = Vault::new("sign-in-workers-then-scope", Asks::Head);
    vault.coverage = "agent_and_workers";
    assert_eq!(vault.ask(NOW, false), None);
    let body = vault.send("el_workers", true);
    let choices = body["grant"]["alternatives"].as_array().unwrap();
    let with_workers = (0..choices.len())
        .find(|index| {
            let payload = parsed(&alternative(&body, *index).1);
            payload["rows"][0]["holder"]["workers"] == json!(true)
        })
        .expect("a choice for the workers, too");
    vault.allow_lasting("el_workers", &body, with_workers).await;

    let cards = "SELECT COUNT(*) FROM secret_filed_requests";
    let asked = count(&vault.store, cards);
    vault.coverage = "scope";
    let login = vault.released(NOW + 1);
    assert_eq!(login["status"], "released", "{login}");
    let vault = vault.restarted();
    vault.released(NOW + 2);
    assert_eq!(count(&vault.store, cards), asked, "nobody is asked again");
}

/// Compared with what Approvals recorded, only what the vault draws at random may differ.
#[test]
fn the_vault_files_the_recorded_cards_for_signing_in() {
    for (asks, file) in [
        (Asks::Head, "permission-card.json"),
        (Asks::Worker, "worker-card.json"),
    ] {
        let recorded = sample(file)["paired-phone"]["file"]["params"].clone();
        let vault = Vault::new("sign-in-filing", asks);
        assert_eq!(vault.ask(NOW, false), None);
        let body = vault.send("el_1", true);
        assert_eq!(body["kind"], recorded["kind"]);

        let mut statement = parsed(&local_statement(&body));
        statement["request_id"] = json!(SAMPLE_REQUEST);
        if asks == Asks::Worker {
            // Recorded when a worker's card still waited for ten minutes.
            assert_eq!(statement["request_expires_at_ms"], NOW + 86_400_000);
            statement["request_expires_at_ms"] = json!(NOW + 600_000);
        }
        assert_eq!(
            String::from_utf8(serde_json::to_vec(&statement).unwrap()).unwrap(),
            String::from_utf8(local_statement(&recorded)).unwrap(),
            "{file}"
        );
        if asks == Asks::Worker {
            continue;
        }
        assert_eq!(
            body["grant"]["local_choices"],
            recorded["grant"]["local_choices"]
        );
        // The recorded card has the lasting choice alone. The vault also offers an hour.
        assert_eq!(body["grant"]["alternatives"].as_array().unwrap().len(), 2);
        let (_, expected) = alternative(&recorded, 0);
        for index in 0..2 {
            let (record, payload) = alternative(&body, index);
            assert_eq!(
                parsed(&record)["payload_digest"],
                sha256_hex_of_bytes(&payload)
            );
            let mut payload = parsed(&payload);
            payload["grant_id"] = parsed(&expected)["grant_id"].clone();
            if index == 0 {
                assert_eq!(payload["expires_at_ms"], NOW + 3_600_000);
                payload["expires_at_ms"] = Value::Null;
            }
            assert_eq!(serde_json::to_vec(&payload).unwrap(), expected);
        }
    }
}

/// Every filing that Approvals refuses is one on which the rows and the statement differ, or
/// one for something else than a login. The vault files none of them.
#[test]
fn rows_and_statement_of_a_card_always_agree() {
    let refused = sample("refusals.json");
    assert_eq!(refused.as_object().unwrap().len(), 6);
    for (asks, choices) in [(Asks::Head, 2), (Asks::Worker, 0)] {
        for (sign_in, action, member) in
            [(true, "sign_in", Some(json!(true))), (false, "use", None)]
        {
            let vault = Vault::new("sign-in-agreement", asks);
            assert_eq!(vault.ask(NOW, false), None);
            let body = vault.send("card", sign_in);
            assert_eq!(asked_for(&body), (vec![action.to_owned(); choices], member));
        }
    }
}

#[test]
fn a_card_for_an_api_key_never_asks_to_sign_in() {
    let vault = Vault::new("sign-in-api-key", Asks::Head);
    seed_secret(
        &vault.store,
        ("key", "00000000000000000000000000000150"),
        (
            "agent_api_key",
            &json!({"host":"api.example.test"}),
            Some("authorization_bearer"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"fixture-service-key".to_vec(),
        )),
    );
    assert!(!vault.unsent_login(NOW));
    let scope = asking();
    let stamp = VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let call = agent_call(asking(), api_target("/v1/models"));
    file_agent_card(&vault.store, stamp, &scope, &call);
    // Nobody has to be asked about the apps for this card.
    assert!(!vault.unsent_login(NOW));
    let body = vault.send("card", true);
    assert_eq!(asked_for(&body), (vec!["use".into(), "use".into()], None));
}

/// The question about the apps is only for a login's card that nobody has seen yet.
#[test]
fn a_login_card_waits_for_the_check_until_it_is_sent() {
    let vault = Vault::new("sign-in-waits", Asks::Head);
    assert!(!vault.unsent_login(NOW));
    assert_eq!(vault.ask(NOW, false), None);
    assert!(vault.unsent_login(NOW));
    vault.send("card", false);
    assert!(!vault.unsent_login(NOW));
}

/// The first attempt decides. A later one repeats its bytes, whatever the check says then
/// and also after a restart, because the person may already see the card.
#[test]
fn a_repeated_filing_sends_the_same_card() {
    for (first, later) in [(true, false), (false, true)] {
        let vault = Vault::new("sign-in-retry", Asks::Head);
        assert_eq!(vault.ask(NOW, false), None);
        let (id, _) = open_card(&vault.store);
        let claim = |vault: &Vault, feed_read, sign_in| {
            vault
                .store
                .claim_agent_card_filing(&id, NOW, feed_read, sign_in)
                .unwrap()
        };
        let sent = claim(&vault, false, first).unwrap();
        assert!(!sent.retry);
        let vault = vault.restarted();
        let again = claim(&vault, true, later).unwrap();
        assert!(again.retry);
        assert_eq!(again.body, sent.body);
        assert_eq!(asked_for(&sent.body).1.is_some(), first);
    }
}

/// The recorded answers of both paired devices: "Once" for the Fonso and for a worker. Each
/// releases once with signing in, and the next use needs a new card.
#[test]
fn a_recorded_once_covers_signing_in_for_exactly_one_use() {
    for (asks, file, choice) in [
        (Asks::Head, "permission-card.json", "once"),
        (Asks::Worker, "worker-card.json", "allow"),
    ] {
        let recorded = sample(file);
        for route in ["paired-phone", "paired-desktop"] {
            let vault = Vault::new("sign-in-once", asks);
            assert_eq!(vault.ask(NOW, false), None);
            vault.adopt_recorded_request();
            vault.send("el_1", true);
            let read = &recorded[route]["answers"][choice]["requester_get"]["reply"]["result"];
            feed_and_settle(&vault.store, SSH_MACHINE, read.clone());
            assert_eq!(once_grants(&vault.store), 1, "{file} {route}");
            assert_eq!(vault.listed()[0]["sign_in"], true);

            let vault = vault.restarted();
            let reply = vault.released(NOW + 1);
            assert_eq!(
                reply,
                json!({"status":"released", "kind":"site_login", "username":"alice",
                    "password":"pw", "sign_in":true}),
                "{file} {route}"
            );
            assert_eq!(vault.ask(NOW + 2, false), None);
        }
    }
}

#[test]
fn a_yes_for_a_day_covers_signing_in_each_time() {
    let vault = Vault::new("sign-in-day", Asks::Head);
    assert_eq!(vault.ask(NOW, false), None);
    let body = vault.send("card", true);
    vault.answer_locally("card", &body, "session");
    for at in [NOW + 1, NOW + 2] {
        assert_eq!(vault.released(at)["sign_in"], true);
    }
    assert_eq!(vault.ask(NOW + 86_400_000, false), None);
}

/// The recorded lasting permission, signed by the paired phone over the recorded record. The
/// vault accepts it where it prepared exactly those bytes.
#[tokio::test]
async fn the_recorded_lasting_permission_covers_signing_in() {
    let recorded = sample("permission-card.json");
    let filed = &recorded["paired-phone"]["file"]["params"];
    let (record, payload) = alternative(filed, 0);
    let answers = &recorded["paired-phone"]["answers"]["until-you-revoke-it"];
    let read = answers["requester_get"]["reply"]["result"].clone();

    let vault = Vault::new("sign-in-lasting", Asks::Head);
    assert_eq!(vault.ask(NOW, false), None);
    let body = vault.send("el_1", true);
    let own = parsed(&alternative(&body, 1).0)["id"].clone();
    // The record id is random and the recorded card ends sooner, so take over its bytes.
    let written = parsed(&record);
    vault
        .store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE secret_prepared_records SET record_id=?1, record_digest=?2,
                    payload_digest=?3, record=?4, payload=?5, deliver_until_ms=?6
                  WHERE record_id=?7",
                rusqlite::params![
                    written["id"].as_str(),
                    sha256_hex_of_bytes(&record),
                    sha256_hex_of_bytes(&payload),
                    record,
                    payload,
                    written["deliver_until_ms"].as_i64(),
                    own.as_str()
                ],
            )
        })
        .unwrap();
    let container = decoded(&read["grant_container_b64url"]);
    feed(&vault.store, read);
    assert_eq!(
        vault.deliver(&container).await,
        (ResultState::Applied, None)
    );
    for at in [NOW + 1, NOW + 2] {
        assert_eq!(vault.released(at)["sign_in"], true);
    }
    assert_eq!(vault.listed()[0]["sign_in"], true);
}

/// The rule above all others: a permission from a card that spoke only of using the secret
/// stays that, also when every app could now show more. No new card comes either.
#[tokio::test]
async fn an_older_permission_never_grows_into_signing_in() {
    for lasting in [true, false] {
        let vault = Vault::new("sign-in-older", Asks::Head);
        assert_eq!(vault.ask(NOW, false), None);
        let body = vault.send("card", false);
        if lasting {
            vault.allow_lasting("card", &body, 1).await;
        } else {
            vault.answer_locally("card", &body, "session");
        }
        let vault = vault.restarted();
        let reply = vault.released(NOW + 1);
        assert!(reply.get("sign_in").is_none(), "{reply}");
        let cards = count(&vault.store, "SELECT COUNT(*) FROM secret_agent_cards");
        assert_eq!(cards, 1);
        assert!(!vault.unsent_login(NOW + 1));
        let listed = vault.listed();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].get("sign_in").is_none(), "{listed:?}");
    }
}

/// A signed record counts only with the action that its card asked for, in both directions
/// and after a restart. The genuine record still counts afterwards.
#[tokio::test]
async fn a_record_with_the_other_action_is_not_prepared() {
    for (asked, other) in [(true, only_use()), (false, sign_in())] {
        let vault = Vault::new("sign-in-other-action", Asks::Head);
        assert_eq!(vault.ask(NOW, false), None);
        let body = vault.send("card", asked);
        let vault = vault.restarted();
        assert_eq!(
            vault.deliver(&with_action(&body, 0, other)).await,
            (ResultState::Refused, Some("not_prepared".into())),
            "asked for signing in: {asked}"
        );
        assert_eq!(vault.ask(NOW + 1, false), None);
        vault.allow_lasting("card", &body, 1).await;
        let reply = vault.released(NOW + 2);
        assert_eq!(reply.get("sign_in").is_some(), asked);
    }
}

/// When several permissions cover a use, one that covers signing in is enough. A yes for
/// "once" counts only for the use that it is spent on, so it isn't lent to a lasting one.
#[tokio::test]
async fn one_permission_that_covers_signing_in_is_enough() {
    for (duration, covers) in [("session", true), ("once", false)] {
        let vault = Vault::new("sign-in-several", Asks::Head);
        assert_eq!(vault.ask(NOW, false), None);
        let older = vault.send("older", false);
        vault.allow_lasting("older", &older, 1).await;
        assert_eq!(vault.ask(NOW, true), None);
        let newer = vault.send("newer", true);
        assert_eq!(asked_for(&newer).1, Some(json!(true)));
        vault.answer_locally("newer", &newer, duration);
        for at in [NOW + 1, NOW + 2] {
            let reply = vault.released(at);
            assert_eq!(reply.get("sign_in").is_some(), covers, "{duration}");
        }
        assert_eq!(once_grants(&vault.store), i64::from(!covers));
    }

    // Two lasting permissions, whichever came first.
    for order in [[false, true], [true, false]] {
        let vault = Vault::new("sign-in-two-lasting", Asks::Head);
        for (card, asked) in ["first", "second"].into_iter().zip(order) {
            assert_eq!(vault.ask(NOW, true), None);
            let body = vault.send(card, asked);
            vault.allow_lasting(card, &body, 1).await;
        }
        assert_eq!(vault.released(NOW + 1)["sign_in"], true, "{order:?}");
    }
}

/// Removing a permission works the same for both. After it the login needs a card again.
#[tokio::test]
async fn both_kinds_of_permission_are_removed_alike() {
    for asked in [true, false] {
        let vault = Vault::new("sign-in-removal", Asks::Head);
        assert_eq!(vault.ask(NOW, false), None);
        let body = vault.send("card", asked);
        vault.allow_lasting("card", &body, 1).await;
        let id = vault.listed()[0]["grant_id"].as_str().unwrap().to_owned();
        let removed = vault
            .store
            .with_fleet_record_transaction(|tx| {
                crate::fleet_record_guard::remove_secret_grant(
                    tx,
                    &id,
                    Some(SSH_MACHINE),
                    NOW as u64 + 1,
                    None,
                )
            })
            .unwrap();
        assert_eq!(
            removed,
            crate::fleet_record_guard::SecretRemoval::Removed,
            "{asked}"
        );
        assert_eq!(vault.ask(NOW + 2, false), None);
    }
}

/// The question that this computer asks before its Desktop app's yes counts says that the yes
/// covers signing in, and the yes then does.
#[test]
fn the_desktops_own_yes_covers_signing_in_and_says_so() {
    for asked in [true, false] {
        let vault = Vault::new("sign-in-desktop", Asks::Head);
        vault
            .store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        assert_eq!(vault.ask(NOW, false), None);
        let body = vault.send("card", asked);
        let statement = local_statement(&body);
        let id = parsed(&statement)["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
        let claim = envelope(&id, &statement, "once", fingerprint);
        let DesktopApprovalCheck::Confirm(plan) = vault
            .store
            .check_desktop_approval(DesktopApprovalOp::Secret, claim, None, NOW)
            .unwrap()
        else {
            panic!("the trusted Desktop answers unsigned");
        };
        assert_eq!(
            plan.summary(),
            if asked {
                "Allow agent-A to sign in to https://login.example.test with the secret \
                 example-login once."
            } else {
                "Allow agent-A to use the secret example-login once."
            }
        );
        vault.store.commit_desktop_approval(plan, || NOW).unwrap();
        assert_eq!(vault.released(NOW + 1).get("sign_in").is_some(), asked);
    }
}
