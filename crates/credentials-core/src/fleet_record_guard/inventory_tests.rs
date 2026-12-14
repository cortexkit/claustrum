use super::*;
use serde_json::json;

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
        let (_dir, _, store) = rig();
        fleet(&store, FLEET);
        app(&store, "demo", "20418", Some(AGENT));
        Self {
            _dir,
            store,
            guard: FleetRecordGuard::new(MACHINE.into()),
            reports: Reports::default(),
            secret: key(3),
        }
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
}

// Match the provider row in permissions-v1. Cingulate enriches `computers` in
// served-list-applied.json after receiving the provider's plain machine IDs.
fn applied_row(key: &RecordKey, accepted: u64, expiry: Option<u64>) -> Value {
    let mut row = json!({
        "module": "claustrum",
        "id": ROW_ID,
        "holder": {"kind": "agent", "agent_id": AGENT},
        "agent_id": AGENT,
        "subject_label": "example-org/demo",
        "scope_label": "Read an Actions job log",
        "scope": "fleet-grant",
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
    row["subject_label"] = json!("example-org/sibling");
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

#[tokio::test]
async fn paused_permissions_row_is_identical_but_has_no_effective_actions() {
    let f = Fixture::new();
    let key = f.accept(grant_input(1), 20).await;
    let listed = f.list(None, 20);
    assert_eq!(listed, [applied_row(&key, 20, None)]);
    assert!(f.effective(20).await.0.contains_key(ROW_KEY));
    let held = f.store.fleet_held_record(&key).unwrap();
    let reports = f.reports.sent().clone();
    f.store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)",
                [FLEET],
            )
        })
        .unwrap();
    assert_eq!(f.list(None, 20), listed);
    assert!(
        f.effective(20).await.0.is_empty(),
        "the pause must suppress effective actions"
    );
    assert_eq!(f.store.fleet_held_record(&key).unwrap(), held);
    assert_eq!(*f.reports.sent(), reports);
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
