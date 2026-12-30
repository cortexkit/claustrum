use std::collections::BTreeSet;

use super::*;
use crate::store::{
    fleet_records::{LocalRevokeSubmission, PendingLocalRevoke},
    GrantOperation, PolicyTokenCandidate, PolicyTokenDecision, PolicyTokenError,
    PolicyTokenFailure, PolicyTokenHandoff, PolicyTokenPlan, PolicyTokenRequest, SelectorKind,
};
use serde_json::json;

#[path = "inventory_group_tests.rs"]
mod inventory_group_tests;
#[path = "removed_computer_tests.rs"]
mod removed_computer_tests;

#[path = "comment_permission_tests.rs"]
mod comment_permission_tests;
#[path = "issue_label_permission_tests.rs"]
mod issue_label_permission_tests;

const ROW_KEY: &str =
    "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
const ROW_ID: &str =
    "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
const SIBLING_KEY: &str =
    "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/sibling";
const SIBLING_ID: &str =
    "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/sibling";

struct Fixture {
    _dir: TestTempDir,
    store: EncryptedStore,
    guard: FleetRecordGuard,
    reports: Reports,
    secret: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        Self::with_storage().0
    }

    fn with_storage() -> (Self, StorageDescriptor) {
        let (_dir, storage, store) = rig();
        fleet(&store, FLEET);
        store.fleet_records_caught_up(FLEET, 0).unwrap();
        app(&store, "demo", "20418", Some(AGENT));
        (
            Self {
                _dir,
                store,
                guard: FleetRecordGuard::new(MACHINE.into()),
                reports: Reports::default(),
                secret: key(3),
            },
            storage,
        )
    }

    async fn deliver(&self, record: &Record, payload: Option<&[u8]>, now: u64) -> RecordAnswer {
        let bytes = signed(record, payload, &device(&self.secret), &self.secret);
        deliver(
            &self.guard,
            &self.store,
            &bytes,
            now,
            &Book {
                keys: vec![public(&self.secret, None)],
                calls: &Cell::new(0),
            },
            &self.reports,
        )
        .await
    }

    async fn accept(&self, input: GrantInput, now: u64) -> RecordKey {
        let (record, payload) = grant(input, 10, 100);
        assert_eq!(self.deliver(&record, Some(&payload), now).await, applied());
        record_key(&record)
    }

    fn list(&self, agent: Option<&str>, now: i64) -> Vec<Value> {
        self.store.secret_permissions_list(agent, now).unwrap()["grants"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn hold(&self) {
        submit_test_book(
            &self.store,
            json!({"fleet_id": FLEET, "membership": "test", "hold": "hold"}),
        );
    }

    fn release(&self) {
        submit_test_book(
            &self.store,
            json!({"fleet_id": FLEET, "membership": "test"}),
        );
    }

    async fn effective(&self, now: u64) -> EffectiveSet {
        self.guard
            .recheck(
                &self.store,
                || now,
                Recheck::LocalChange,
                unexpected_keybook(),
                &self.reports,
            )
            .await
            .unwrap()
    }

    fn revoke_here(&self, id: &str, machine: Option<&str>, now: i64) -> Value {
        self.store
            .secret_permissions_revoke_on_machine(id, "reserved:cingulate", now, machine)
            .unwrap()
    }

    fn intent_db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self._dir.join("store.db")).unwrap()
    }

    fn pending_revoke(&self, now: i64) -> PendingLocalRevoke {
        assert_eq!(
            self.revoke_here(ROW_ID, Some(MACHINE), now),
            json!({"outcome":"revoked"})
        );
        self.store
            .next_local_fleet_revoke(MACHINE, "")
            .unwrap()
            .unwrap()
    }

    fn intent_state(&self, id: &str) -> String {
        self.intent_db()
            .query_row(
                "SELECT state FROM fleet_local_revoke_intents WHERE record_id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn local_removals(&self) -> i64 {
        self.intent_db()
            .query_row("SELECT count(*) FROM fleet_local_removals", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn sign_local_revoke(&self, record: &Record, now: u64) -> Vec<u8> {
        self.store.ensure_fleet_keys(now as i64).unwrap();
        let signature = sign_record(
            &self.store,
            Some(&self.guard),
            &record_sign_input(record),
            now,
        )
        .unwrap();
        let signature_bytes = URL_SAFE_NO_PAD.decode(signature.signature_b64url).unwrap();
        records::encode_container(record, &signature.signer, &signature_bytes, None).unwrap()
    }

    async fn deliver_local_revoke(
        &self,
        bytes: &[u8],
        now: u64,
    ) -> Result<RecordAnswer, StoreOpError> {
        let keys = key_snapshot(now)
            .reconcile(&self.store, &self.guard)
            .unwrap();
        self.guard
            .deliver(&self.store, bytes, || now, ready(Some(keys)), &self.reports)
            .await
    }
}

#[tokio::test]
async fn fleet_acceptance_keeps_signed_and_local_times_separate_on_redelivery() {
    let f = Fixture::new();
    let (record, payload) = grant(grant_input(1), 10, 100);
    let accepted = || {
        f.intent_db()
            .query_row(
                "SELECT issued_at_ms, accepted_at_ms, provenance FROM fleet_accepted_grants",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap()
    };
    let bytes = signed(&record, Some(&payload), &device(&f.secret), &f.secret);
    let book = Book {
        keys: vec![public(&f.secret, None)],
        calls: &Cell::new(0),
    };
    let probe = f.intent_db();
    probe.busy_timeout(std::time::Duration::ZERO).unwrap();
    let now = Cell::new(12);
    let clock = || {
        let competing_write = probe.execute_batch("BEGIN IMMEDIATE; ROLLBACK;");
        assert_eq!(
            competing_write.err().and_then(|e| e.sqlite_error_code()),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        now.get()
    };
    assert_eq!(
        f.guard
            .deliver(
                &f.store,
                &bytes,
                clock,
                async {
                    now.set(20);
                    Some(book)
                },
                &f.reports
            )
            .await
            .unwrap(),
        applied()
    );
    // At request time 15, the signed time is older but the local acceptance is newer.
    assert_eq!(accepted(), (10, 20, "legacy_unproved".into()));
    assert_eq!(f.deliver(&record, Some(&payload), 30).await, applied());
    assert_eq!(accepted(), (10, 20, "legacy_unproved".into()));
}

// Match the provider row in permissions-v1. Cingulate enriches `computers` in
// served-list-applied.json after receiving the provider's plain machine IDs.
fn applied_row(key: &RecordKey, accepted: u64, expiry: Option<u64>) -> Value {
    let mut row = json!({
        "module": "claustrum",
        "id": ROW_ID,
        "holder": {"kind": "agent", "agent_id": AGENT},
        "agent_id": AGENT,
        "subject_label": "demo in example-org/demo",
        "scope_label": "Read an Actions job log",
        "scope": "fleet-grant",
        "service": "github",
        "granted_at_ms": accepted,
        "fleet": {
            "grant_id": key.id,
            "record_digest": key.digest,
            "row_key": ROW_KEY,
            "computers": [MACHINE],
        },
    });
    if let Some(expiry) = expiry {
        row["expires_at_ms"] = json!(expiry);
    }
    row
}

fn sibling_of(input: &mut GrantInput) {
    let mut sibling = input.rows[0].clone();
    let resource = sibling.resource.as_mut().unwrap();
    resource.key = "github:example-org/sibling".into();
    resource.label = "example-org/sibling".into();
    input.rows.push(sibling);
}

fn sibling_row(key: &RecordKey, accepted: u64) -> Value {
    let mut row = applied_row(key, accepted, None);
    row["id"] = json!(SIBLING_ID);
    row["subject_label"] = json!("demo in example-org/sibling");
    row["fleet"]["row_key"] = json!(SIBLING_KEY);
    row
}

#[tokio::test]
async fn applied_and_replacement_permissions_rows_keep_the_same_id() {
    let f = Fixture::new();
    let mut original = grant_input(1);
    original.computers.push(OTHER.into());
    original.rows[0].resource.as_mut().unwrap().label = "Custom display name".into();
    let original = f.accept(original, 20).await;
    let mut row = applied_row(&original, 20, None);
    row["fleet"]["computers"] = json!([MACHINE, OTHER]);
    assert_eq!(f.list(None, 20), [row.clone()]);
    assert_eq!(f.list(Some(AGENT), 20), [row]);
    assert!(f.list(Some("agent_other"), 20).is_empty());

    let mut replacement = grant_input(2);
    replacement.replaces.push(original.id);
    replacement.expires_at_ms = Some(90);
    let replacement = f.accept(replacement, 30).await;
    assert_eq!(f.list(None, 89), [applied_row(&replacement, 30, Some(90))]);
    assert!(f.list(None, 90).is_empty());
    fleet(&f.store, FLEET_B);
    assert!(f.list(None, 31).is_empty());
}

#[tokio::test]
async fn permissions_row_of_a_bot_without_a_valid_name_shows_the_repository_alone() {
    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    assert_eq!(f.list(None, 20), [applied_row(&key, 20, None)]);
    let db = f.intent_db();
    db.pragma_update(None, "foreign_keys", false).unwrap();
    let renamed = db.execute(
        "UPDATE credentials SET credential_id = 'github_app:Not_A_Slug',
                github_app_slug = 'Not_A_Slug' WHERE github_app_id = '20418'",
        [],
    );
    assert_eq!(renamed.unwrap(), 1);
    let mut row = applied_row(&key, 20, None);
    row["subject_label"] = json!("example-org/demo");
    assert_eq!(f.list(None, 20), [row]);
}

#[tokio::test]
async fn permissions_row_groups_grants_and_selects_latest_then_greatest_primary() {
    let f = Fixture::new();
    let mut first = grant_input(9);
    first.rows[0]
        .actions
        .push(action("github.actions.job.get", "v1"));
    f.accept(first, 20).await;

    let latest = f.accept(grant_input(2), 30).await;
    let mut row = applied_row(&latest, 30, None);
    row["scope_label"] = json!("Read an Actions job, Read an Actions job log");
    assert_eq!(f.list(None, 30), [row]);

    let winner = f.accept(grant_input(4), 30).await;
    f.accept(grant_input(3), 30).await;
    let mut row = applied_row(&winner, 30, None);
    row["scope_label"] = json!("Read an Actions job, Read an Actions job log");
    assert_eq!(f.list(None, 30), [row]);
}

const TOKEN_BOT: &str = "github_app:demo";
const JOB_LOG: &str = "github.actions.job_log";

use crate::switch_samples as samples;

fn named_groups(n: u8, ids: &[&str]) -> GrantInput {
    let mut input = grant_input(n);
    input.rows[0].actions.clear();
    input.rows[0].groups = ids.iter().map(|id| group_tests::group(id)).collect();
    input
}

fn members(group: &str) -> Vec<Action> {
    let group = group_tests::group(group);
    DEFAULT_GITHUB_VOCABULARY
        .group_actions(&group.id, &group.digest)
        .unwrap()
}

#[tokio::test]
async fn permissions_list_named_groups_only_when_all_their_exact_pairs_survive() {
    const READ: &str = "github.group.read";
    const CHANGE: &str = "github.group.change";
    const SEND: &str = "github.group.send";

    let f = Fixture::new();
    f.store.set_authorization_mode_for_test("grants").unwrap();
    let migrated = f.accept(named_groups(1, &[READ, CHANGE, SEND]), 20).await;
    let read = f.list(None, 20);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0]["id"], ROW_ID);
    assert_eq!(read[0]["scope_label"], "Read, Change, Send");
    samples::pin("permissions-migrated", &read[0]);
    let send = members(SEND);
    let (removed, still_allowed) = send.split_first().unwrap();
    let removal = revoke(
        2,
        21,
        vec![Cancel::Grant {
            grant_id: migrated.id,
            row_key: Some(ROW_KEY.into()),
            action_id: Some(removed.id.clone()),
        }],
    );
    assert_eq!(f.deliver(&removal, None, 21).await, applied());
    let partial = f.list(None, 21);
    let expected = std::iter::once("Read, Change")
        .chain(still_allowed.iter().map(|action| action.label.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(partial[0]["id"], ROW_ID);
    assert_eq!(partial[0]["scope_label"], expected);
    samples::pin("permissions-partly-removed", &partial[0]);

    let mut explicit = grant_input(3);
    explicit.rows[0].actions = vec![removed.clone()];
    let mut sibling = explicit.rows[0].clone();
    let changes = members(CHANGE);
    sibling.actions = changes.clone();
    sibling.resource.as_mut().unwrap().key = "github:example-org/sibling".into();
    sibling.resource.as_mut().unwrap().label = "example-org/sibling".into();
    explicit.rows.push(sibling);
    let covering = f.accept(explicit, 22).await;
    let complete = f.list(None, 22);
    assert_eq!(complete.len(), 2);
    assert_eq!(complete[0]["id"], ROW_ID);
    assert_eq!(complete[0]["scope_label"], "Read, Change, Send");
    assert_eq!(complete[0]["fleet"]["grant_id"], covering.id);
    assert_eq!(complete[1]["id"], SIBLING_ID);
    samples::pin("permissions-second-covering-grant", &complete[0]);
    samples::pin("permissions-v1-only", &complete[1]);
    assert_eq!(
        complete[1]["scope_label"],
        changes
            .iter()
            .map(|action| action.label.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

#[tokio::test]
async fn group_only_grants_authorize_exact_pairs_at_prepare_and_handoff() {
    let f = token_fixture();
    let key = f.accept(named_groups(1, &["github.group.read"]), 20).await;
    let request = token_request(JOB_LOG, &action(JOB_LOG, "v1.1"), "Example-Org/DEMO");
    let plan = assert_token_allowed(&f, &request, 20);
    let v1 = token_request(JOB_LOG, &action(JOB_LOG, "v1"), &request.resource);
    let absent = token_request(
        "add_issue_comment",
        &action("comment", "v1.1"),
        &request.resource,
    );
    for denied in [&v1, &absent] {
        assert_token_refused(&f, denied, 20, PolicyTokenError::GrantNotInEffect);
    }
    let handoff = |now| {
        f.store.handoff_policy_token(
            "aft",
            &request,
            PolicyTokenCandidate {
                record_key: &plan.record.key,
                expires_at_ms: 100,
                repositories: &plan.repositories,
                permissions: &plan.permissions,
            },
            || now,
        )
    };
    assert!(matches!(handoff(20), Ok(PolicyTokenHandoff::Released)));

    let removal = revoke(
        2,
        21,
        vec![Cancel::Grant {
            grant_id: key.id,
            row_key: Some(ROW_KEY.into()),
            action_id: Some(JOB_LOG.into()),
        }],
    );
    assert_eq!(f.deliver(&removal, None, 21).await, applied());
    assert_token_refused(&f, &request, 21, PolicyTokenError::GrantNotInEffect);
    assert_eq!(
        handoff(21).err(),
        Some(PolicyTokenFailure {
            error: PolicyTokenError::GrantNotInEffect,
            mode: Some("grants"),
        })
    );
}

const FALLBACK: &str = "github.repo.read_other";
const PULL_GET: &str = "github.pull_request.get";
const DEMO: &str = "example-org/demo";

fn read_group_v1_3(n: u8) -> GrantInput {
    let mut input = grant_input(n);
    input.rows[0].actions.clear();
    input.rows[0].groups = vec![group_tests::group_v1_3("github.group.read")];
    input
}

fn fallback_request() -> PolicyTokenRequest {
    token_request(FALLBACK, &action(FALLBACK, "v1.3"), DEMO)
}

fn read_request(id: &str) -> PolicyTokenRequest {
    token_request(id, &action(id, "v1.3"), DEMO)
}

#[tokio::test]
async fn cancelling_one_read_also_withdraws_the_fallback_read() {
    use PolicyTokenError::{GrantNotInEffect, GrantPaused};

    let f = token_fixture();
    let key = f.accept(read_group_v1_3(1), 20).await;
    let plan = assert_token_allowed(&f, &fallback_request(), 20);
    let seven = [
        "actions",
        "checks",
        "contents",
        "issues",
        "metadata",
        "pull_requests",
        "statuses",
    ];
    assert_eq!(
        plan.permissions,
        seven.map(|name| (name.into(), "read".into())).into()
    );
    assert_eq!(f.list(Some(AGENT), 20)[0]["scope_label"], "Read");

    let removal = revoke(
        2,
        21,
        vec![Cancel::Grant {
            grant_id: key.id,
            row_key: Some(ROW_KEY.into()),
            action_id: Some(PULL_GET.into()),
        }],
    );
    let pause = |on: bool| {
        assert_eq!(
            f.intent_db()
                .execute(
                    "UPDATE fleet_paused_fleets SET paused = ?2 WHERE fleet_id = ?1",
                    (FLEET, on),
                )
                .unwrap(),
            1
        );
    };
    pause(true);
    assert_token_refused(&f, &fallback_request(), 20, GrantPaused);
    pause(false);
    assert_eq!(f.deliver(&removal, None, 21).await, applied());
    assert_token_refused(&f, &fallback_request(), 21, GrantNotInEffect);
    assert_token_refused(&f, &read_request(PULL_GET), 21, GrantNotInEffect);

    let group = group_tests::group_v1_3("github.group.read");
    let others: Vec<_> = DEFAULT_GITHUB_VOCABULARY
        .group_actions(&group.id, &group.digest)
        .unwrap()
        .into_iter()
        .filter(|action| action.id != PULL_GET && action.id != FALLBACK)
        .collect();
    assert_eq!(others.len(), 34);
    for other in &others {
        assert_token_allowed(&f, &read_request(&other.id), 21);
    }
    let labels: Vec<_> = others.iter().map(|action| action.label.as_str()).collect();
    assert_eq!(f.list(Some(AGENT), 21)[0]["scope_label"], labels.join(", "));
    pause(true);
    assert_token_refused(&f, &fallback_request(), 21, GrantNotInEffect);
}

#[tokio::test]
async fn grants_on_one_row_can_cover_the_fallback_read_together() {
    use PolicyTokenError::{GrantNotInEffect, GrantPaused, GrantRevocationsPending};

    let f = token_fixture();
    let mut fallback_only = grant_input(1);
    fallback_only.rows[0].actions = vec![action(FALLBACK, "v1.3")];
    f.accept(fallback_only, 20).await;
    assert_token_refused(&f, &fallback_request(), 20, GrantNotInEffect);
    assert!(f.list(Some(AGENT), 20).is_empty(), "nothing is in effect");

    // The other reads on a different repository don't help this row.
    let mut sibling = named_groups(2, &["github.group.read"]);
    let resource = sibling.rows[0].resource.as_mut().unwrap();
    resource.key = "github:example-org/sibling".into();
    resource.label = "example-org/sibling".into();
    f.accept(sibling, 20).await;
    assert_token_refused(&f, &fallback_request(), 20, GrantNotInEffect);

    let mut reads = named_groups(3, &["github.group.read"]);
    reads.expires_at_ms = Some(50);
    let reads = f.accept(reads, 20).await;
    assert_token_allowed(&f, &fallback_request(), 49);
    assert_token_refused(&f, &fallback_request(), 50, GrantNotInEffect);

    // While revocations are pending, a gated grant can't complete the set of reads.
    f.store.grant_revoke_barrier().arm();
    let provenance = |value: &str| {
        let changed = f.intent_db().execute(
            "UPDATE fleet_accepted_grants SET provenance = ?1 WHERE grant_id = ?2",
            rusqlite::params![value, reads.id],
        );
        assert_eq!(changed.unwrap(), 1);
    };
    f.intent_db()
        .execute(
            "UPDATE fleet_accepted_grants SET provenance = 'operator'",
            [],
        )
        .unwrap();
    assert_token_allowed(&f, &fallback_request(), 49);
    f.hold();
    assert_token_refused(&f, &fallback_request(), 49, GrantPaused);
    f.release();
    f.store.fleet_records_caught_up(FLEET, 1).unwrap();
    provenance("card");
    // This refusal never reports a mode, so compare only the code.
    assert_eq!(
        token_plan(&f, &fallback_request(), 49)
            .err()
            .map(|refused| refused.error),
        Some(GrantRevocationsPending)
    );
}

#[tokio::test]
async fn a_later_version_with_one_more_read_neither_withdraws_nor_restores_the_fallback() {
    use crate::agent_policy::github_vocabulary::LATER_READ;

    let later = Vocabulary::with_later_read_for_test();
    let f = token_fixture();
    let in_effect = |now, vocabulary: &Vocabulary| -> BTreeSet<(String, String)> {
        f.store
            .with_fleet_record_transaction(|tx| {
                inventory::inventory_with_vocabulary(tx, FLEET, now, vocabulary)
            })
            .unwrap()
            .into_iter()
            .flat_map(|pair| pair.row.actions)
            .map(|action| (action.id, action.definition_digest))
            .collect()
    };
    let has = |actions: &BTreeSet<(String, String)>, id: &str| actions.iter().any(|a| a.0 == id);

    // The later version keeps the fallback pair and adds a read this row doesn't have.
    let key = f.accept(read_group_v1_3(1), 20).await;
    let before = in_effect(20, &DEFAULT_GITHUB_VOCABULARY);
    assert_eq!(before.len(), 36);
    assert!(has(&before, FALLBACK));
    assert_eq!(in_effect(20, &later), before);

    // Even a row that has the later read doesn't regain a fallback it lost.
    let later_action = later.read_action_for_test(LATER_READ);
    let mut input = grant_input(2);
    input.rows[0].actions = vec![later_action];
    let (record, payload) = grant(input, 10, 100);
    let guard = FleetRecordGuard {
        vocabulary: Box::leak(Box::new(Vocabulary::with_later_read_for_test())),
        ..FleetRecordGuard::new(MACHINE.into())
    };
    let bytes = signed(&record, Some(&payload), &device(&f.secret), &f.secret);
    let book = Book {
        keys: vec![public(&f.secret, None)],
        calls: &Cell::new(0),
    };
    assert_eq!(
        deliver(&guard, &f.store, &bytes, 20, &book, &f.reports).await,
        applied()
    );
    let removal = revoke(
        3,
        21,
        vec![Cancel::Grant {
            grant_id: key.id,
            row_key: Some(ROW_KEY.into()),
            action_id: Some(PULL_GET.into()),
        }],
    );
    assert_eq!(f.deliver(&removal, None, 21).await, applied());
    let after = in_effect(21, &later);
    assert!(has(&after, LATER_READ));
    assert!(!has(&after, PULL_GET));
    assert!(!has(&after, FALLBACK));
    assert_eq!(after.len(), 35);
}

fn token_fixture() -> Fixture {
    let f = Fixture::new();
    f.store.set_authorization_mode_for_test("grants").unwrap();
    admit_token_bot(&f, TOKEN_BOT);
    f
}

fn admit_token_bot(f: &Fixture, identity: &str) {
    use crate::audit::{AuditCtx, AuditOp};

    f.store
        .create_read_grant_audited(
            "reserved",
            "aft",
            SelectorKind::Exact,
            identity,
            GrantOperation::PolicyToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn token_request(kind: &str, action: &Action, resource: &str) -> PolicyTokenRequest {
    serde_json::from_value(json!({
        "identity": TOKEN_BOT, "service": "github", "kind": kind, "resource": resource,
        "action": action.id, "action_digest": action.definition_digest
    }))
    .unwrap()
}

fn token_plan(
    f: &Fixture,
    request: &PolicyTokenRequest,
    now: i64,
) -> PolicyTokenDecision<PolicyTokenPlan> {
    f.store.prepare_policy_token("aft", Some(request), || now)
}

fn assert_token_allowed(f: &Fixture, request: &PolicyTokenRequest, now: i64) -> PolicyTokenPlan {
    token_plan(f, request, now).expect("matching grant must authorize prepare")
}

fn assert_token_refused(
    f: &Fixture,
    request: &PolicyTokenRequest,
    now: i64,
    error: PolicyTokenError,
) {
    assert_eq!(
        token_plan(f, request, now).err(),
        Some(PolicyTokenFailure {
            error,
            mode: Some("grants"),
        }),
        "request for {} on {} using {}",
        request.kind,
        request.resource,
        request.identity
    );
}

#[tokio::test]
async fn policy_token_grants_match_the_bot_record_holder_action_and_repository() {
    use PolicyTokenError::GrantNotInEffect;

    let f = token_fixture();
    let key = f.accept(grant_input(1), 20).await;
    let before = f.store.fleet_held_record(&key).unwrap();
    let mut request = token_request(JOB_LOG, &action(JOB_LOG, "v1"), "Example-Org/DEMO");
    for version in [None, Some(99)] {
        request.policy_version = version;
        let plan = assert_token_allowed(&f, &request, 21);
        assert_eq!(plan.repositories, ["Example-Org/DEMO"]);
        assert_eq!(plan.permissions, [("actions".into(), "read".into())].into());
    }
    let mismatch = token_request(JOB_LOG, &action(JOB_LOG, "v1.1"), &request.resource);
    assert_token_refused(&f, &mismatch, 21, GrantNotInEffect);
    let other_action = token_request(
        "add_issue_comment",
        &action("comment", "v1"),
        &request.resource,
    );
    assert_token_refused(&f, &other_action, 21, GrantNotInEffect);
    let other_repo = token_request(JOB_LOG, &action(JOB_LOG, "v1"), "example-org/other");
    assert_token_refused(&f, &other_repo, 21, GrantNotInEffect);

    // The caller may request either bot, but only the original bot has a fleet grant.
    app(&f.store, "other", "20419", Some("agent_other"));
    admit_token_bot(&f, "github_app:other");
    request.identity = "github_app:other".into();
    assert_token_refused(&f, &request, 21, GrantNotInEffect);
    request.identity = TOKEN_BOT.into();

    fleet(&f.store, FLEET_B);
    assert_token_refused(&f, &request, 21, GrantNotInEffect);
    fleet(&f.store, FLEET);

    app(&f.store, "demo", "20418", Some("agent_changed"));
    assert_token_refused(&f, &request, 21, GrantNotInEffect);
    app(&f.store, "demo", "20418", None);
    assert_token_refused(&f, &request, 21, GrantNotInEffect);
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), before);
}

#[tokio::test]
async fn policy_token_grants_consider_non_primary_and_surviving_grants() {
    use PolicyTokenError::GrantNotInEffect;

    let f = token_fixture();
    let comment = action("comment", "v1");
    let mut older = grant_input(1);
    older.rows[0].actions.push(comment.clone());
    let older = f.accept(older, 20).await;
    let mut newer = grant_input(2);
    newer.rows[0].actions = vec![comment.clone()];
    f.accept(newer, 21).await;
    let log_request = token_request(JOB_LOG, &action(JOB_LOG, "v1"), "example-org/demo");
    let comment_request = token_request("add_issue_comment", &comment, "example-org/demo");
    assert_token_allowed(&f, &log_request, 22);
    assert_token_allowed(&f, &comment_request, 22);
    assert_eq!(
        f.deliver(&revoke(3, 23, vec![cancel(2)]), None, 23).await,
        applied()
    );
    assert_token_allowed(&f, &comment_request, 23);

    let mut replacement = grant_input(4);
    replacement.rows[0].actions = vec![comment];
    replacement.replaces.push(older.id);
    replacement.expires_at_ms = Some(60);
    f.accept(replacement, 30).await;
    assert_token_refused(&f, &log_request, 30, GrantNotInEffect);
    assert_token_allowed(&f, &comment_request, 59);
    assert_token_refused(&f, &comment_request, 60, GrantNotInEffect);
}

#[tokio::test]
async fn policy_token_grants_pause_only_refuses_an_otherwise_allowed_request() {
    use PolicyTokenError::{GrantNotInEffect, GrantPaused};

    let f = token_fixture();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let mut third = input.rows[0].clone();
    let resource = third.resource.as_mut().unwrap();
    resource.key = "github:example-org/revoked".into();
    resource.label = "example-org/revoked".into();
    input.rows.push(third);
    let grant = f.accept(input, 20).await;
    let job_log = action(JOB_LOG, "v1");
    let matching = token_request(JOB_LOG, &job_log, "example-org/demo");
    let local = token_request(JOB_LOG, &job_log, "example-org/sibling");
    let signed = token_request(JOB_LOG, &job_log, "example-org/revoked");
    for request in [&matching, &local, &signed] {
        assert_token_allowed(&f, request, 21);
    }

    f.hold();
    assert_token_refused(&f, &matching, 22, GrantPaused);
    let missing = token_request(JOB_LOG, &job_log, "example-org/missing");
    assert_token_refused(&f, &missing, 22, GrantNotInEffect);
    assert_eq!(
        f.revoke_here(SIBLING_ID, Some(MACHINE), 23),
        json!({"outcome":"revoked"})
    );
    assert_token_refused(&f, &local, 23, GrantNotInEffect);
    let signed_revoke = revoke(
        2,
        24,
        vec![Cancel::Grant {
            grant_id: grant.id,
            row_key: Some(
                "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/revoked"
                    .into(),
            ),
            action_id: None,
        }],
    );
    assert_eq!(f.deliver(&signed_revoke, None, 24).await, applied());
    assert_token_refused(&f, &signed, 24, GrantNotInEffect);
    assert_token_refused(&f, &matching, 24, GrantPaused);
    f.release();
    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    assert_token_allowed(&f, &matching, 25);
    for request in [&local, &signed] {
        assert_token_refused(&f, request, 25, GrantNotInEffect);
    }
}

#[tokio::test]
async fn policy_token_grants_handoff_checks_scope_and_fences_writers() {
    let f = token_fixture();
    f.accept(grant_input(1), 20).await;
    let request = token_request(JOB_LOG, &action(JOB_LOG, "v1"), "example-org/demo");
    let plan = assert_token_allowed(&f, &request, 21);
    let candidate = || PolicyTokenCandidate {
        record_key: &plan.record.key,
        expires_at_ms: 100,
        repositories: &plan.repositories,
        permissions: &plan.permissions,
    };
    let wider = [request.resource.clone(), "example-org/sibling".into()];
    let mut stronger = plan.permissions.clone();
    stronger.insert("administration".into(), "write".into());
    let more_repositories = PolicyTokenCandidate {
        repositories: &wider,
        ..candidate()
    };
    let more_permissions = PolicyTokenCandidate {
        permissions: &stronger,
        ..candidate()
    };
    for (label, more) in [
        ("repositories", more_repositories),
        ("permissions", more_permissions),
    ] {
        assert_eq!(
            f.store
                .handoff_policy_token("aft", &request, more, || 21)
                .err(),
            Some(PolicyTokenFailure {
                error: PolicyTokenError::ScopeUnavailable,
                mode: Some("grants"),
            }),
            "{label}"
        );
    }

    let mut writer = f.intent_db();
    writer.busy_timeout(std::time::Duration::ZERO).unwrap();
    let result = f.store.handoff_policy_token_with_probe(
        "aft",
        &request,
        candidate(),
        || 21,
        || {
            // A competing writer cannot change the bot or fleet between the caller
            // grant check and the fleet grant decision in handoff.
            let error = writer
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .err();
            assert_eq!(
                error.and_then(|error| error.sqlite_error_code()),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
        },
    );
    assert!(matches!(result, Ok(PolicyTokenHandoff::Released)));
}

#[tokio::test]
async fn permissions_row_cancelled_by_verified_revoke_leaves_sibling_listed() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let key = f.accept(input, 20).await;
    assert_eq!(
        f.list(None, 20),
        [applied_row(&key, 20, None), sibling_row(&key, 20)]
    );
    let revoke = revoke(
        2,
        21,
        vec![Cancel::Grant {
            grant_id: key.id.clone(),
            row_key: Some(ROW_KEY.into()),
            action_id: None,
        }],
    );
    assert_eq!(f.deliver(&revoke, None, 22).await, applied());
    assert_eq!(f.list(None, 22), [sibling_row(&key, 20)]);
}

#[tokio::test]
async fn reviewed_fold_rejects_wider_queue_scope_and_keeps_real_sibling() {
    use crate::store::grant_revoke::{
        GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke,
    };

    let f = Fixture::new();
    let mut input = grant_input(1);
    input.computers = vec![MACHINE.into(), OTHER.into()];
    let (record, payload) = grant(input, 10, 100);
    let key = record_key(&record);
    assert_eq!(f.deliver(&record, Some(&payload), 20).await, applied());
    // Accepted after the removal was asked for.
    let sibling = f.accept(grant_input(2), 21).await;
    assert_eq!(
        f.store
            .with_fleet_record_read(|tx| effective_revoke_pairs(tx, FLEET, ROW_KEY, None, 21))
            .unwrap()
            .len(),
        2
    );
    let request = GrantRevokeRequest {
        account: "box_deadbeef100000000000000000000000",
        revoke_id: "reviewed-wider-scope",
        module: crate::MODULE_ID,
        grant_id: ROW_ID,
        granted_at_ms: None,
        requested_at_ms: 20,
        device_checked: false,
        fleet: Some(ReviewedGrantRevoke {
            grant_id: &key.id,
            row_key: ROW_KEY,
            fleet_id: Some(FLEET),
        }),
    };
    let GrantRevokeApplication::Confirmed(confirmation) =
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap()
    else {
        panic!("expected immediate failure confirmation")
    };
    let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(body["outcome"], "revoked");
    assert_eq!(body["fleet_error"], json!({"code":"unsupported_targets"}));
    assert!(body.get("fleet_revoke").is_none());
    let (scope, grant_id): (String, String) = f
        .intent_db()
        .query_row(
            "SELECT a.computers, p.grant_id FROM grant_revoke_applications a
         JOIN grant_revoke_narrowed_pairs p USING(account,revoke_id)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&scope).unwrap(),
        json!([MACHINE, OTHER])
    );
    assert_eq!(grant_id, key.id);
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    let total_intents: i64 = f
        .intent_db()
        .query_row("SELECT count(*) FROM fleet_local_revoke_intents", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(total_intents, 0);
    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    f.store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert_eq!(f.list(None, 21), [applied_row(&sibling, 21, None)]);
}

#[tokio::test]
async fn reviewed_fold_treats_verified_cancellation_as_absent_even_if_locally_narrowed() {
    use crate::store::grant_revoke::{
        GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke,
    };

    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    let direct = f.pending_revoke(21);
    // Accepted after the removal was asked for.
    let sibling = f.accept(grant_input(2), 21).await;
    let cancellation = revoke(
        3,
        21,
        vec![Cancel::Grant {
            grant_id: key.id.clone(),
            row_key: Some(ROW_KEY.into()),
            action_id: None,
        }],
    );
    assert_eq!(f.deliver(&cancellation, None, 22).await, applied());
    for revoke_id in ["reviewed-cancelled", "reviewed-cancelled-again"] {
        let request = GrantRevokeRequest {
            account: "box_deadbeef100000000000000000000000",
            revoke_id,
            module: crate::MODULE_ID,
            grant_id: ROW_ID,
            granted_at_ms: None,
            requested_at_ms: 20,
            device_checked: false,
            fleet: Some(ReviewedGrantRevoke {
                grant_id: &key.id,
                row_key: ROW_KEY,
                fleet_id: None,
            }),
        };
        let GrantRevokeApplication::Confirmed(confirmation) =
            f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap()
        else {
            panic!("expected absence confirmation")
        };
        let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
        assert_eq!(body["outcome"], "kept_regranted");
        assert_eq!(body.as_object().unwrap().len(), 4);
    }
    assert_eq!(
        f.store
            .next_local_fleet_revoke(MACHINE, "")
            .unwrap()
            .unwrap()
            .record,
        direct.record
    );
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, &direct.record_id)
        .unwrap()
        .is_none());
    let retained: i64 = f.intent_db().query_row(
        "SELECT count(*) FROM grant_revoke_narrowed_pairs WHERE fleet_id=?1 AND grant_id=?2 AND row_key=?3",
        rusqlite::params![FLEET, key.id, ROW_KEY], |r| r.get(0),
    ).unwrap();
    assert_eq!(retained, 2);
    assert_eq!(f.list(None, 22), [applied_row(&sibling, 21, None)]);
}

#[tokio::test]
async fn removed_permissions_row_immediately_leaves_effective_set_but_not_its_sibling() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let key = f.accept(input, 20).await;
    assert_eq!(
        f.list(None, 20),
        [applied_row(&key, 20, None), sibling_row(&key, 20)]
    );
    assert_eq!(f.effective(20).await.0.len(), 2);
    let held = f.store.fleet_held_record(&key).unwrap();
    let reports = f.reports.sent().clone();
    f.store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_local_removals (grant_id, row_key) VALUES (?1, ?2)",
                [&key.id, ROW_KEY],
            )
        })
        .unwrap();
    assert_eq!(f.list(None, 20), [sibling_row(&key, 20)]);
    let effective = f.effective(20).await;
    assert!(!effective.0.contains_key(ROW_KEY));
    assert_eq!(
        effective.0[SIBLING_KEY]["github.actions.job_log"],
        std::collections::BTreeSet::from([key.id.clone()])
    );
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
    assert_eq!(*f.reports.sent(), reports);
}

/// The same row while the fleet is paused.
fn catching_up(mut row: Value) -> Value {
    row["problem"] = json!({
        "reason": "catching_up",
        "text": "Doesn't count yet: this computer is still catching up with your other \
                 computers. Until then, requests wait.",
    });
    row
}

#[tokio::test]
async fn fleet_guard_pause_leaves_the_inventory_row_with_a_catching_up_status() {
    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    assert_eq!(f.list(None, 20), [applied_row(&key, 20, None)]);
    f.hold();
    assert_eq!(f.list(None, 20), [catching_up(applied_row(&key, 20, None))]);
}

#[tokio::test]
async fn fleet_guard_pause_suppresses_effective_actions_but_not_signed_record_answers() {
    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    assert!(f.effective(20).await.0.contains_key(ROW_KEY));
    let held = f.store.fleet_held_record(&key).unwrap();
    let reports = f.reports.sent().clone();
    f.hold();
    assert!(f.effective(20).await.0.is_empty());
    f.release();
    assert!(f.effective(20).await.0.is_empty());
    f.store.fleet_records_caught_up(FLEET, 1).unwrap();
    assert!(f.effective(20).await.0.contains_key(ROW_KEY));
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
    assert_eq!(*f.reports.sent(), reports);
}

#[tokio::test]
async fn fleet_guard_pause_keeps_bot_snapshots_whole_and_real_removals_visible() {
    let f = token_fixture();
    f.accept(grant_input(1), 20).await;
    let mut input = grant_input(2);
    sibling_of(&mut input);
    input.rows.remove(0);
    let locally_authored = f.accept(input, 20).await;
    f.intent_db()
        .execute(
            "UPDATE fleet_accepted_grants SET provenance = 'operator' WHERE grant_id = ?1",
            [&locally_authored.id],
        )
        .unwrap();
    let snapshot = |now| f.store.bot_grants_snapshot(|| now).unwrap();
    let before = snapshot(20);
    assert_eq!(
        before.bindings[0].resources,
        ["example-org/demo", "example-org/sibling"]
    );

    f.hold();
    let held = snapshot(21);
    assert_eq!(held.bindings, before.bindings);
    assert_eq!(held.generation, before.generation);
    assert_eq!(
        f.revoke_here(SIBLING_ID, Some(MACHINE), 22),
        json!({"outcome":"revoked"})
    );
    let narrowed = snapshot(22);
    assert_eq!(narrowed.bindings[0].resources, ["example-org/demo"]);
    assert!(narrowed.generation > held.generation);

    f.release();
    f.store.fleet_records_caught_up(FLEET, 1).unwrap();
    assert_eq!(snapshot(23).bindings, narrowed.bindings);
}

#[tokio::test]
async fn fleet_guard_pause_blocks_bot_group_proposals_even_with_a_caught_up_row() {
    use crate::store::BotGrantProposalError;

    let f = token_fixture();
    f.accept(grant_input(1), 20).await;
    assert_eq!(f.store.bots_lacking_groups(20).unwrap().len(), 1);
    // A refused watch pauses shared permissions without changing the caught-up row.
    f.store.fleet_guard_watch_unsupported();
    assert!(matches!(
        f.store.bots_lacking_groups(20),
        Err(BotGrantProposalError::GrantRevocationsPending)
    ));
    f.release();
    assert_eq!(f.store.bots_lacking_groups(20).unwrap().len(), 1);
}

#[tokio::test]
async fn recovery_keeps_redelivered_grants_paused_until_matching_caught_up() {
    use crate::{
        recovery::{recover::RecoveryPreflight, RecoveryKey},
        store::fleet_records::LocalRevokeSubmission,
    };

    let (_dir, descriptor, store) = rig();
    fleet(&store, FLEET);
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    app(&store, "demo", "20418", Some(AGENT));
    let f = Fixture {
        _dir,
        store,
        guard: FleetRecordGuard::new(MACHINE.into()),
        reports: Reports::default(),
        secret: key(3),
    };
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let (grant, payload) = grant(input, 10, 100);
    let key = record_key(&grant);
    let revoke = revoke(
        2,
        21,
        vec![Cancel::Grant {
            grant_id: key.id.clone(),
            row_key: Some(ROW_KEY.into()),
            action_id: None,
        }],
    );
    assert_eq!(f.deliver(&grant, Some(&payload), 20).await, applied());
    assert_eq!(f.deliver(&revoke, None, 22).await, applied());
    assert_eq!(f.list(None, 22), [sibling_row(&key, 20)]);
    assert_eq!(
        f.revoke_here(SIBLING_ID, Some(MACHINE), 23),
        json!({"outcome":"revoked"})
    );
    let queued = f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .unwrap();
    f.store
        .finish_local_fleet_revoke_fixture(&queued.record_id, LocalRevokeSubmission::Accepted)
        .unwrap();
    assert!(f
        .store
        .with_fleet_record_transaction(|tx| {
            tx.matches_signable_local_revoke(&queued.record_id, &queued.record)
        })
        .unwrap());
    f.store.ensure_fleet_keys(23).unwrap();
    let recovery_key = RecoveryKey::new([67; 32]);
    f.store
        .publish_recovery_wrap(&f._dir.canonicalize().unwrap(), &recovery_key)
        .unwrap();
    let Fixture {
        _dir,
        store,
        secret,
        ..
    } = f;
    drop(store);

    let (store, _, _) = RecoveryPreflight::open(&descriptor)
        .unwrap()
        .authenticate(recovery_key)
        .unwrap()
        .commit()
        .unwrap();
    let f = Fixture {
        _dir,
        store,
        guard: FleetRecordGuard::new(MACHINE.into()),
        reports: Reports::default(),
        secret,
    };
    let paused = || {
        f.store
            .with_fleet_record_transaction(|tx| tx.fleet_is_paused(FLEET))
            .unwrap()
    };
    assert!(paused());
    assert!(f.store.fleet_held_record(&key).unwrap().is_none());
    let error = sign_record(
        &f.store,
        Some(&f.guard),
        &URL_SAFE_NO_PAD.encode(&queued.record),
        24,
    )
    .unwrap_err();
    assert_eq!(
        (error.code, error.class),
        ("revoke_not_requested", "permanent")
    );

    assert_eq!(f.deliver(&grant, Some(&payload), 30).await, applied());
    let held = f.store.fleet_held_record(&key).unwrap().unwrap();
    assert_eq!(held.phase, RecordPhase::Accepted);
    let listed = [applied_row(&key, 30, None), sibling_row(&key, 30)].map(catching_up);
    assert_eq!(f.list(None, 30), listed);
    assert!(f.effective(30).await.0.is_empty());

    f.store.fleet_records_caught_up(FLEET_B, 41).unwrap();
    assert!(
        paused(),
        "a cut for another fleet must not lift the current pause"
    );
    assert_eq!(f.list(None, 30), listed);
    assert!(f.effective(30).await.0.is_empty());

    assert_eq!(f.deliver(&revoke, None, 31).await, applied());
    assert_eq!(f.list(None, 31), [catching_up(sibling_row(&key, 30))]);
    assert!(paused());
    assert!(f.effective(31).await.0.is_empty());

    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    assert!(!paused());
    assert_eq!(f.store.fleet_last_caught_up(FLEET).unwrap(), Some(42));
    let effective = f.effective(32).await;
    assert_eq!(
        effective.0.keys().map(String::as_str).collect::<Vec<_>>(),
        [SIBLING_KEY]
    );
}

#[tokio::test]
async fn a_recovered_vault_accepts_its_bot_grants_again_after_their_deadline() {
    use crate::recovery::{recover::RecoveryPreflight, RecoveryKey};

    let (f, descriptor) = Fixture::with_storage();
    let (accepted, payload) = grant(grant_input(1), 10, 100);
    let key = record_key(&accepted);
    assert_eq!(f.deliver(&accepted, Some(&payload), 20).await, applied());
    // Same id, other bytes: this vault never accepted it.
    let (changed, changed_payload) = grant(grant_input(1), 11, 100);
    let (never, never_payload) = grant(grant_input(2), 10, 100);

    f.store.ensure_fleet_keys(23).unwrap();
    let words = RecoveryKey::new([67; 32]);
    f.store
        .publish_recovery_wrap(&f._dir.canonicalize().unwrap(), &words)
        .unwrap();
    let Fixture {
        _dir,
        store,
        secret,
        ..
    } = f;
    drop(store);
    let (store, _, _) = RecoveryPreflight::open(&descriptor)
        .unwrap()
        .authenticate(words)
        .unwrap()
        .commit()
        .unwrap();
    let f = Fixture {
        _dir,
        store,
        guard: FleetRecordGuard::new(MACHINE.into()),
        reports: Reports::default(),
        secret,
    };
    for (record, payload) in [(&never, &never_payload), (&changed, &changed_payload)] {
        assert_eq!(
            f.deliver(record, Some(payload), 101).await,
            answer("window_ended")
        );
    }
    assert_eq!(f.deliver(&accepted, Some(&payload), 101).await, applied());
    assert_eq!(
        f.store.fleet_held_record(&key).unwrap().unwrap().phase,
        RecordPhase::Accepted
    );
    assert!(f.effective(101).await.0.is_empty(), "still paused");
    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    assert!(f.effective(102).await.0.contains_key(ROW_KEY));
}

#[tokio::test]
async fn a_migrated_bot_grant_is_accepted_again_after_a_recovery() {
    let (f, _) = Fixture::with_storage();
    let mut input = grant_input(1);
    input.decision = cingulate_grant::Decision::KeepExisting;
    let (migrated, payload) = grant(input, 10, 100);
    // Without a migration waiting for it, such a record is refused...
    assert_eq!(
        f.deliver(&migrated, Some(&payload), 101).await,
        answer("keep_existing_not_covered")
    );
    // ...unless this vault had accepted it before a recovery.
    let key = record_key(&migrated);
    f.store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO settings (name, value, updated_at_ms)
                 VALUES ('fleet.recovered_grants', json_object(?1, ?2), 0)",
                rusqlite::params![key.id, key.digest],
            )
        })
        .unwrap();
    assert_eq!(f.deliver(&migrated, Some(&payload), 101).await, applied());
}

#[tokio::test]
async fn proof_recovery_suppresses_the_old_grant_after_verified_reacceptance() {
    use crate::store::grant_revoke::{
        GrantRevokeApplication, GrantRevokeRequest, ReviewedGrantRevoke,
    };

    let (f, descriptor) = Fixture::with_storage();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let (record, payload) = grant(input, 10, 100);
    assert_eq!(f.deliver(&record, Some(&payload), 20).await, applied());
    assert!(f.effective(20).await.0.contains_key(ROW_KEY));
    let key = record_key(&record);
    let request = GrantRevokeRequest {
        account: "box_fixture",
        revoke_id: "old-grant",
        module: "claustrum",
        grant_id: ROW_ID,
        granted_at_ms: None,
        requested_at_ms: 20,
        device_checked: false,
        fleet: Some(ReviewedGrantRevoke {
            grant_id: &key.id,
            row_key: ROW_KEY,
            fleet_id: Some(FLEET),
        }),
    };
    assert_eq!(
        f.store.apply_grant_revoke(&request, Some(MACHINE)).unwrap(),
        GrantRevokeApplication::AwaitingProof
    );
    let Fixture {
        _dir,
        store,
        secret,
        ..
    } = f;
    let store = super::suppression_tests::recover(&_dir, &descriptor, store);
    let f = Fixture {
        _dir,
        store,
        guard: FleetRecordGuard::new(MACHINE.into()),
        reports: Reports::default(),
        secret,
    };
    let GrantRevokeApplication::Confirmed(confirmation) =
        f.store.apply_grant_revoke(&request, None).unwrap()
    else {
        panic!("expected a terminal recovery confirmation");
    };
    let body: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(body["fleet_error"], json!({"code":"recovery_reset"}));
    assert_eq!(f.deliver(&record, Some(&payload), 30).await, applied());
    super::suppression_tests::narrowed(&f.store, FLEET, &key, ROW_KEY);
    f.store.fleet_records_caught_up(FLEET, 42).unwrap();
    let effective = f.effective(31).await;
    assert_eq!(
        effective.0.keys().map(String::as_str).collect::<Vec<_>>(),
        [SIBLING_KEY]
    );
}

#[tokio::test]
async fn reading_permissions_rows_does_not_update_answers_marks_or_reports() {
    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    f.store.with_fleet_record_transaction(|tx| {
        tx.test_execute(
            "UPDATE fleet_grant_rows SET actions = json_set(actions, '$[0].checked', json('false')) WHERE grant_id = ?1",
            [&key.id],
        )?;
        Ok(())
    }).unwrap();
    let snapshot = || {
        f.store
            .with_fleet_record_transaction(|tx| tx.accepted_grants(FLEET))
            .unwrap()
    };
    let before = snapshot();
    assert!(!before[0].rows[0].actions[0].checked);
    assert_eq!(f.list(None, 20), [applied_row(&key, 20, None)]);
    assert_eq!(snapshot(), before);

    let held = f.store.fleet_held_record(&key).unwrap();
    let reports = f.reports.sent().clone();
    app(&f.store, "demo", "20418", Some("agent_other"));
    assert!(f.list(None, 21).is_empty());
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
    assert_eq!(*f.reports.sent(), reports);
}

#[tokio::test]
async fn this_computer_revoke_removes_every_pair_and_keeps_record_answers() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let one = f.accept(input, 20).await;
    let two = f.accept(grant_input(2), 21).await;
    let held = |key| f.store.fleet_held_record(key).unwrap();
    let before = (held(&one), held(&two), f.reports.sent().clone());
    assert_eq!(
        f.revoke_here("fleet:unknown", Some(MACHINE), 22),
        json!({"outcome":"not_found"})
    );
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());

    let db = f.intent_db();
    db.execute_batch(
        "CREATE TRIGGER refuse_second_intent BEFORE INSERT ON fleet_local_revoke_intents
         WHEN EXISTS (SELECT 1 FROM fleet_local_revoke_intents)
         BEGIN SELECT RAISE(FAIL, 'second intent unavailable'); END;",
    )
    .unwrap();
    assert!(matches!(
        f.store.secret_permissions_revoke_on_machine(
            ROW_ID,
            "reserved:cingulate",
            22,
            Some(MACHINE)
        ),
        Err(crate::agent_secret::SecretError::StoreError)
    ));
    assert_eq!(
        f.list(None, 22),
        [applied_row(&two, 21, None), sibling_row(&one, 20)]
    );
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    db.execute_batch("DROP TRIGGER refuse_second_intent")
        .unwrap();

    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 22),
        json!({"outcome":"revoked"})
    );
    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 23),
        json!({"outcome":"not_found"})
    );
    assert_eq!(f.list(None, 23), [sibling_row(&one, 20)]);
    let actions = f.effective(23).await;
    assert_eq!(actions.0.keys().collect::<Vec<_>>(), [SIBLING_KEY]);
    assert_eq!((held(&one), held(&two), f.reports.sent().clone()), before);

    let mut rows = db.prepare("SELECT record_id, grant_id, record, record_digest FROM fleet_local_revoke_intents ORDER BY grant_id").unwrap();
    let mut rows = rows.query([]).unwrap();
    for grant in [&one.id, &two.id] {
        let row = rows.next().unwrap().unwrap();
        let record_id: String = row.get(0).unwrap();
        assert_eq!(row.get::<_, String>(1).unwrap(), *grant);
        let bytes: Vec<u8> = row.get(2).unwrap();
        let record = Record::decode(&bytes).unwrap();
        assert_eq!(bytes, record.canonical_bytes().unwrap());
        assert_eq!(
            row.get::<_, String>(3).unwrap(),
            records::fingerprint(&bytes)
        );
        assert_eq!(
            record,
            Record::Revoke(Revoke {
                id: record_id,
                fleet_id: FLEET.into(),
                issuer: "claustrum".into(),
                computers: Computers::Listed(vec![MACHINE.into()]),
                issued_at_ms: 22,
                cancels: vec![Cancel::Grant {
                    grant_id: grant.clone(),
                    row_key: Some(ROW_KEY.into()),
                    action_id: None
                }],
            })
        );
    }
    assert!(rows.next().unwrap().is_none());
}

#[tokio::test]
async fn this_computer_revoke_refuses_mismatched_machine_and_releases_only_its_removal() {
    let f = Fixture::new();
    let grant = f.accept(grant_input(1), 20).await;
    assert_eq!(
        f.revoke_here(ROW_ID, None, 21),
        json!({"outcome":"revoked"})
    );
    let db = f.intent_db();
    let id: String = db
        .query_row(
            "SELECT record_id FROM fleet_local_revoke_intents WHERE state = 'unbuilt'
         AND machine_id IS NULL AND record IS NULL AND record_digest IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(f.list(None, 22).is_empty());
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());

    f.store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let built = f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .unwrap();
    assert_eq!(built.record_id, id);
    let Record::Revoke(record) = Record::decode(&built.record).unwrap() else {
        panic!("expected a revoke")
    };
    assert_eq!(record.issued_at_ms, 21);
    assert_eq!(record.computers, Computers::Listed(vec![MACHINE.into()]));
    f.store
        .finish_local_fleet_revoke_fixture(&id, LocalRevokeSubmission::Accepted)
        .unwrap();

    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    assert!(f
        .store
        .next_local_fleet_revoke(OTHER, "")
        .unwrap()
        .is_none());
    let state: String = db
        .query_row(
            "SELECT state FROM fleet_local_revoke_intents WHERE record_id = ?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        state, "refused",
        "an intent bound to another machine must be refused"
    );
    assert_eq!(f.list(None, 24), [applied_row(&grant, 20, None)]);

    assert_eq!(
        f.revoke_here(ROW_ID, Some(OTHER), 25),
        json!({"outcome":"revoked"})
    );
    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    assert!(
        f.list(None, 26).is_empty(),
        "the older refusal must not undo the new removal"
    );
    let new = f.store.next_local_fleet_revoke(OTHER, "").unwrap().unwrap();
    assert_ne!(new.record_id, id);
    f.store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert!(f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_none());
    assert!(f
        .store
        .next_local_fleet_revoke(OTHER, "")
        .unwrap()
        .is_none());
    assert_eq!(f.list(None, 27), [applied_row(&grant, 20, None)]);
}

#[tokio::test]
async fn machine_change_cleanup_keeps_durable_narrowing_but_releases_direct_only_pair() {
    use crate::store::grant_revoke::{GrantRevokeApplication, GrantRevokeRequest};

    let (mut f, storage) = Fixture::with_storage();
    let durable = f.accept(grant_input(1), 20).await;
    let direct = f.accept(grant_input(2), 21).await;
    let request = GrantRevokeRequest {
        account: "box_deadbeef100000000000000000000000",
        revoke_id: "durable-before-machine-change",
        module: crate::MODULE_ID,
        grant_id: ROW_ID,
        granted_at_ms: None,
        requested_at_ms: 20,
        device_checked: false,
        fleet: None,
    };
    let GrantRevokeApplication::Confirmed(confirmation) = f
        .store
        .apply_local_grant_revoke(&request, Some(MACHINE))
        .unwrap()
    else {
        panic!("expected a confirmed durable revoke");
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&confirmation.bytes).unwrap()["outcome"],
        "revoked"
    );
    assert_eq!(f.list(None, 22), [applied_row(&direct, 21, None)]);
    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 22),
        json!({"outcome":"revoked"})
    );
    assert_eq!(f.local_removals(), 2);
    assert!(f.list(None, 22).is_empty());

    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    let assert_retained =
        |f: &Fixture| {
            let pairs = f
                .store
                .with_fleet_record_read(|tx| {
                    crate::fleet_record_guard::effective_revoke_pairs(tx, FLEET, ROW_KEY, None, 23)
                })
                .unwrap();
            assert!(
            pairs.iter().map(|grant| grant.key.id.as_str()).eq([direct.id.as_str()]),
            "machine-change cleanup revived the durable pair or left the direct-only pair narrowed"
        );
            assert_eq!(f.list(None, 23), [applied_row(&direct, 21, None)]);
            assert_eq!(f.local_removals(), 1);
            let retained: (String, String, String) = f
                .intent_db()
                .query_row(
                    "SELECT p.fleet_id,p.grant_id,p.row_key FROM grant_revoke_narrowed_pairs p
             JOIN fleet_local_removals r USING (grant_id,row_key)
             WHERE p.account = ?1 AND p.revoke_id = ?2",
                    rusqlite::params![request.account, request.revoke_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(retained, (FLEET.into(), durable.id.clone(), ROW_KEY.into()));
            let refused: i64 = f
                .intent_db()
                .query_row(
                    "SELECT count(*) FROM fleet_local_revoke_intents WHERE state = 'refused'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(refused, 2);
        };
    assert_retained(&f);
    drop(f.store);
    f.store = reopen(&storage);
    f.store.fleet_records_caught_up(FLEET, 0).unwrap();
    assert_retained(&f);
}

#[tokio::test]
async fn delivered_own_revoke_replaces_local_removal_atomically_and_signed_is_terminal() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    sibling_of(&mut input);
    let grant = f.accept(input, 20).await;
    let intent = f.pending_revoke(21);
    let record = Record::decode(&intent.record).unwrap();
    let bytes = f.sign_local_revoke(&record, 21);
    f.store
        .finish_local_fleet_revoke_fixture(&intent.record_id, LocalRevokeSubmission::Accepted)
        .unwrap();

    let db = f.intent_db();
    db.execute_batch(
        "CREATE TRIGGER fail_removal_delete BEFORE DELETE ON fleet_local_removals
                      BEGIN SELECT RAISE(FAIL, 'local removal unavailable'); END;",
    )
    .unwrap();
    let reports = f.reports.sent().clone();
    assert!(f.deliver_local_revoke(&bytes, 22).await.is_err());
    assert_eq!(f.intent_state(&intent.record_id), "accepted");
    assert_eq!(f.local_removals(), 1);
    assert!(f
        .store
        .fleet_held_record(&record_key(&record))
        .unwrap()
        .is_none());
    assert_eq!(*f.reports.sent(), reports);

    db.execute_batch("DROP TRIGGER fail_removal_delete")
        .unwrap();
    assert_eq!(f.deliver_local_revoke(&bytes, 23).await.unwrap(), applied());
    assert_eq!(f.intent_state(&intent.record_id), "signed");
    assert_eq!(f.local_removals(), 0);
    assert_eq!(f.list(None, 23), [sibling_row(&grant, 20)]);
    assert_eq!(
        f.effective(23).await.0.keys().collect::<Vec<_>>(),
        [SIBLING_KEY]
    );

    for late_reply in [
        LocalRevokeSubmission::Accepted,
        LocalRevokeSubmission::Refused,
    ] {
        f.store
            .finish_local_fleet_revoke_fixture(&intent.record_id, late_reply)
            .unwrap();
        assert_eq!(f.intent_state(&intent.record_id), "signed");
    }
    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    assert_eq!(f.intent_state(&intent.record_id), "signed");
}

const START_ID: &str = "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo#github.group.start_runs";

fn added_group(id: &str) -> cingulate_grant::Group {
    DEFAULT_GITHUB_VOCABULARY
        .added_groups()
        .find(|group| group.id == id)
        .unwrap()
        .grant_group()
}

/// A bot in one repository with Read from one grant and both test-run groups from another.
async fn with_two_grants() -> (Fixture, StorageDescriptor, [RecordKey; 2]) {
    let (f, storage) = Fixture::with_storage();
    let mut first = grant_input(1);
    first.rows[0].groups = vec![group_tests::group("github.group.read")];
    first.rows[0].actions.clear();
    let mut second = first.clone();
    second.grant_id = grant_input(2).grant_id;
    second.rows[0].groups = ["github.group.start_runs", "github.group.test_runs"]
        .into_iter()
        .map(added_group)
        .collect();
    let first = f.accept(first, 20).await;
    let second = f.accept(second, 30).await;
    (f, storage, [first, second])
}

fn labels(f: &Fixture, now: i64) -> Vec<(String, String)> {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    f.list(None, now)
        .iter()
        .map(|row| (text(&row["id"]), text(&row["scope_label"])))
        .collect()
}

/// The list must be the same after the removal here, after a restart, and after the signed
/// removal has arrived.
#[tokio::test]
async fn permissions_start_row_is_removed_alone_before_and_after_its_signed_removal() {
    let (mut f, storage, [first, second]) = with_two_grants().await;
    let main = (
        ROW_ID.to_owned(),
        "Read, Cancel and repeat test runs".to_owned(),
    );
    let start = (
        START_ID.to_owned(),
        "Start test runs and releases".to_owned(),
    );
    assert_eq!(labels(&f, 31), [main.clone(), start]);
    let rows = f.list(None, 31);
    assert_eq!(rows[0]["fleet"]["grant_id"], json!(second.id));
    assert!(rows[1].get("fleet").is_none());

    let unknown = format!("{ROW_ID}#github.group.future");
    assert_eq!(
        f.revoke_here(&unknown, Some(MACHINE), 32),
        json!({"outcome":"not_found"})
    );
    assert_eq!(f.list(None, 32), rows);

    assert_eq!(
        f.revoke_here(START_ID, Some(MACHINE), 32),
        json!({"outcome":"revoked"})
    );
    assert_eq!(f.list(None, 32), rows[..1]);
    let declined: String = f
        .intent_db()
        .query_row(
            "SELECT group_concat(group_digest) FROM bot_grant_declined_groups",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(declined, added_group("github.group.start_runs").digest);
    // Not only the list: the bot can't start a run any more, and can still repeat one.
    let in_effect = f.effective(32).await.0;
    let actions = &in_effect[ROW_KEY];
    assert!(!actions.contains_key("github.actions.workflow.dispatch"));
    assert!(actions.contains_key("github.actions.run.rerun"));
    assert_eq!(
        f.revoke_here(START_ID, Some(MACHINE), 32),
        json!({"outcome":"not_found"})
    );
    let intent = f
        .store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .unwrap();
    assert_eq!(
        intent.record_json["cancels"],
        json!([{"grant_id":second.id, "row_key":ROW_KEY, "action_id":"github.actions.workflow.dispatch"}])
    );

    drop(f.store);
    f.store = reopen(&storage);
    f.store.fleet_records_caught_up(FLEET, 0).unwrap();
    assert_eq!(f.list(None, 33), rows[..1]);
    let record = Record::decode(&intent.record).unwrap();
    let bytes = f.sign_local_revoke(&record, 33);
    assert_eq!(f.deliver_local_revoke(&bytes, 34).await.unwrap(), applied());
    assert_eq!(f.intent_state(&intent.record_id), "signed");
    let left: i64 = f
        .intent_db()
        .query_row(
            "SELECT count(*) FROM fleet_local_action_removals",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "the signed removal has taken over");
    assert_eq!(f.list(None, 34), rows[..1]);

    // The main row still ends everything, in both grants.
    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 35),
        json!({"outcome":"revoked"})
    );
    assert_eq!(f.list(None, 35), Vec::<Value>::new());
    assert!(f.effective(35).await.0.is_empty());
    let mut cancelled = Vec::new();
    let mut after = String::new();
    while let Some(next) = f.store.next_local_fleet_revoke(MACHINE, &after).unwrap() {
        after = next.record_id;
        cancelled.push(next.record_json["cancels"].clone());
    }
    cancelled.sort_by_key(|cancels| cancels[0]["grant_id"].to_string());
    assert_eq!(
        cancelled,
        [first, second].map(|key| json!([{"grant_id":key.id, "row_key":ROW_KEY}]))
    );
}

#[tokio::test]
async fn linked_actions_end_once_for_the_selected_repository_only() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    input.rows[0].groups = vec![
        added_group("github.group.start_runs"),
        added_group("github.group.test_runs"),
    ];
    input.rows[0].actions.clear();
    sibling_of(&mut input);
    f.accept(input.clone(), 20).await;
    input.grant_id = grant_input(2).grant_id;
    f.accept(input, 21).await;
    let rows = f.list(Some(AGENT), 22);
    assert_eq!(rows.len(), 4);
    for (pair, parent) in rows.as_chunks::<2>().0.iter().zip([ROW_ID, SIBLING_ID]) {
        assert_eq!(pair[0]["id"], parent);
        assert!(pair[0].get("ends_with_row").is_none());
        assert_eq!(pair[1]["ends_with_row"], parent);
    }
    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 23),
        json!({"outcome":"revoked","ended":[START_ID]})
    );
    assert_eq!(f.list(Some(AGENT), 24), rows[2..]);
    assert_eq!(
        f.revoke_here(ROW_ID, Some(MACHINE), 25),
        json!({"outcome":"not_found"})
    );
}

#[tokio::test]
async fn an_extra_without_a_main_row_is_standalone_and_revocable() {
    let f = Fixture::new();
    let mut input = grant_input(1);
    input.rows[0].groups = vec![added_group("github.group.start_runs")];
    input.rows[0].actions.clear();
    f.accept(input, 20).await;
    let rows = f.list(Some(AGENT), 21);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], START_ID);
    assert_eq!(rows[0]["service"], "github");
    assert!(rows[0].get("ends_with_row").is_none());
    assert_eq!(
        f.revoke_here(START_ID, Some(MACHINE), 22),
        json!({"outcome":"revoked"})
    );
    assert!(f.list(None, 23).is_empty());
}

/// A whole-row removal also reports the separate action it ends.
#[tokio::test]
async fn removing_the_permissions_main_row_ends_repeating_and_starting_too() {
    let (f, _, _) = with_two_grants().await;
    assert_eq!(
        f.revoke_here(ROW_ID, None, 32),
        json!({"outcome":"revoked", "ended":[START_ID]})
    );
    assert_eq!(f.list(None, 32), Vec::<Value>::new());
    assert_eq!(
        f.revoke_here(START_ID, None, 32),
        json!({"outcome":"not_found"})
    );
    // A machine id that is learned later still gets both whole-row removals.
    f.store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert!(f.effective(33).await.0.is_empty());
}

#[tokio::test]
async fn delivered_revoke_with_different_record_bytes_does_not_complete_intent() {
    let f = Fixture::new();
    f.accept(grant_input(1), 20).await;
    let intent = f.pending_revoke(21);
    let Record::Revoke(mut revoke) = Record::decode(&intent.record).unwrap() else {
        panic!("expected a revoke")
    };
    revoke.issued_at_ms += 1;
    let record = Record::Revoke(revoke);
    assert_eq!(f.deliver(&record, None, 22).await, applied());
    let removals = f
        .store
        .with_fleet_record_transaction(|tx| tx.removals(FLEET))
        .unwrap();
    assert_eq!(removals[0].key, record_key(&record));
    assert_eq!(f.intent_state(&intent.record_id), "unsent");
    assert_eq!(f.local_removals(), 1);
}

#[tokio::test]
async fn delivered_refused_revoke_applies_without_disturbing_newer_intent_or_removal() {
    let f = Fixture::new();
    f.accept(grant_input(1), 20).await;
    let old = f.pending_revoke(21);
    let record = Record::decode(&old.record).unwrap();
    let bytes = f.sign_local_revoke(&record, 21);
    f.store.prepare_local_fleet_revokes(OTHER).unwrap();
    assert_eq!(f.intent_state(&old.record_id), "refused");
    assert_eq!(f.local_removals(), 0);

    let new = f.pending_revoke(22);
    assert_eq!(f.deliver_local_revoke(&bytes, 23).await.unwrap(), applied());
    let removals = f
        .store
        .with_fleet_record_transaction(|tx| tx.removals(FLEET))
        .unwrap();
    assert_eq!(removals[0].key, record_key(&record));
    assert!(f.effective(23).await.0.is_empty());
    assert_eq!(f.intent_state(&old.record_id), "refused");
    assert_eq!(f.intent_state(&new.record_id), "unsent");
    assert_eq!(f.local_removals(), 1);
}
