//! Named-fleet lifecycle through the Entorhinal routes and the Callosum stand-in.

use super::{
    fingerprint, hex, member, open_params, peers, refused, rotation, set_self, static_key, Answer,
    Vault,
};
use crate::support::{temp_root, Reply, SharedCallosumStandIn, VaultFixture, TARGET_MODULE};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_store::{open_sqlite, Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use credentials_core::key::MasterKey;
use credentials_core::store::{migrate_through_for_test, EncryptedStore};
use credentials_core::test_support::TestTempDir;
use rusqlite::{types::Value as SqlValue, Connection};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};

#[path = "fleet_scope_removals.rs"]
mod removals;

const F_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const F_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

struct Pair {
    a: Vault,
    b: Vault,
    callosum: SharedCallosumStandIn,
    root: TestTempDir,
}

impl Pair {
    async fn new(label: &str) -> Self {
        let root = temp_root(label);
        let callosum = SharedCallosumStandIn::start(root.path()).await;
        let a = Vault::new(root.path(), 1, &callosum);
        let b = Vault::new(root.path(), 2, &callosum);
        name(&a, F_A).await;
        Self {
            a,
            b,
            callosum,
            root,
        }
    }

    async fn start_b(&self, name_fleet: bool, peers_b: &[&Vault]) -> Value {
        if name_fleet {
            name(&self.b, F_B).await;
        }
        commit_epoch(&self.b, &self.callosum, peers_b).await;
        self.b.seal().await
    }

    async fn join_a(&self) -> Value {
        let wrap = self.wrap(&self.a, &self.b).await;
        self.b.ok("fleet.epoch_import", import(&wrap, F_A)).await
    }

    async fn wrap(&self, from: &Vault, to: &Vault) -> Value {
        peers(&self.callosum, &[from, to]);
        from.ok("fleet.epoch_wrap_for", json!({"member_id":member(to.n)}))
            .await
    }
}

async fn commit_epoch(v: &Vault, callosum: &SharedCallosumStandIn, others: &[&Vault]) {
    peers(callosum, others);
    let mut members = vec![v.n];
    members.extend(others.iter().map(|peer| peer.n));
    members.sort_unstable();
    let pending = v.mint(&members).await;
    v.commit(&pending).await;
}

fn import(wrap: &Value, fleet: &str) -> Value {
    json!({"fleet":fleet,"wrap":wrap["wrap"]})
}

async fn name(v: &Vault, fleet: &str) {
    assert_eq!(
        v.ok("fleet.name_current", json!({"fleet":fleet})).await,
        json!({"fleet":fleet,"named":true})
    );
}

async fn adopt(v: &Vault) {
    assert_eq!(
        v.ok("fleet.adopt", json!({"fleet":F_A})).await,
        json!({"fleet":F_A,"adopted":true})
    );
}

async fn drop_fleet(v: &Vault, fleet: &str, dropped: bool) {
    assert_eq!(
        v.ok("fleet.drop", json!({"fleet":fleet})).await,
        json!({"fleet":fleet,"dropped":dropped})
    );
}

fn opening(sealed: &Value) -> Value {
    open_params(sealed, &URL_SAFE_NO_PAD.encode(b"context"))
}

fn opened() -> Value {
    json!({"plaintext": URL_SAFE_NO_PAD.encode(b"shared record")})
}

async fn open_in(v: &Vault, record: &Value, fleet: &str) {
    let mut params = opening(record);
    params["fleet"] = json!(fleet);
    assert_eq!(v.ok("fleet.epoch_open", params).await, opened());
}

async fn invalid(v: &Vault, caller: &str, method: &str, params: Value) {
    assert!(
        matches!(
            v.answer_as(caller, method, params).await,
            Answer::InvalidParams
        ),
        "{caller} {method} did not reject invalid parameters"
    );
}

fn entry(fleet: Option<&str>, current: Option<u32>, epochs: &[u32]) -> Value {
    json!({"fleet":fleet,"current_epoch":current,"epochs":epochs})
}

async fn listed(v: &Vault, current: Option<&str>, entries: &[Value]) {
    assert_eq!(
        v.ok("fleet.list", json!({})).await,
        json!({"current":current,"fleets":entries})
    );
}

fn conn(v: &Vault) -> Connection {
    Connection::open(v.fixture.store_path()).unwrap()
}

fn epoch_rows(db: &Connection, fleet: &str) -> Vec<Vec<SqlValue>> {
    let mut query = db
        .prepare("SELECT * FROM fleet_epochs WHERE fleet = ?1 ORDER BY epoch")
        .unwrap();
    let columns = query.column_count();
    query
        .query_map([fleet], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn current_epoch(db: &Connection, fleet: &str) -> u32 {
    db.query_row(
        "SELECT epoch FROM fleet_epochs WHERE fleet = ?1 AND state = 'current'",
        [fleet],
        |r| r.get(0),
    )
    .unwrap()
}

fn epoch_envelopes(db: &Connection, fleet: &str) -> Vec<Vec<u8>> {
    db.prepare("SELECT key FROM fleet_epochs WHERE fleet = ?1 ORDER BY epoch")
        .unwrap()
        .query_map([fleet], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn audit_count(v: &Vault) -> usize {
    v.store.read_audit(None).unwrap().len()
}

fn spawn_store(path: &Path) -> SqliteStore {
    open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

fn assert_no_write(v: &Vault, audit: usize, writes: &tokio::sync::watch::Receiver<()>) {
    assert_eq!(audit_count(v), audit);
    assert!(
        !writes.has_changed().unwrap(),
        "a no-op woke a write subscriber"
    );
}

#[tokio::test]
async fn migration_and_naming_keep_legacy_records_open_and_move_rows() {
    let root = temp_root("fleet-route-migration");
    let callosum = SharedCallosumStandIn::start(root.path()).await;
    let source = Vault::new(root.path(), 2, &callosum);
    let mut records = Vec::new();
    for _ in 1..=3 {
        commit_epoch(&source, &callosum, &[]).await;
        records.push(source.seal().await);
    }

    let fixture = VaultFixture::new(root.path(), "legacy", &format!("{:032x}", 2), &callosum);
    let sqlite = spawn_store(&fixture.store_path());
    migrate_through_for_test(&sqlite, 56).unwrap();
    // Both schema 56 and the unnamed scope encrypt epoch keys against the epoch
    // number alone. Use the actual schema-56 tables to exercise the old columns
    // and indexes without reimplementing record encryption in the test.
    {
        let legacy = Connection::open(fixture.store_path()).unwrap();
        legacy
            .execute(
                "ATTACH DATABASE ?1 AS source",
                [source.fixture.store_path().to_str().unwrap()],
            )
            .unwrap();
        legacy
            .execute_batch(
                "INSERT INTO fleet_epochs SELECT epoch, key, minter, members_json, mint_id, state,
             created_at_ms FROM source.fleet_epochs;
             DETACH DATABASE source;",
            )
            .unwrap();
        for (n, tombstone, observed) in [(3, "old-c", 9), (3, "older-c", 8), (4, "old-d", 7)] {
            legacy
                .execute(
                    "INSERT INTO fleet_removals VALUES (?1, ?2, ?3)",
                    rusqlite::params![member(n), tombstone, observed],
                )
                .unwrap();
        }
    }
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([42; 32])).unwrap());
    set_self(&store, 2);
    store.ensure_fleet_keys(1).unwrap();
    let v = Vault {
        fixture,
        store,
        n: 2,
    };
    let db = conn(&v);
    listed(&v, None, &[entry(None, Some(3), &[1, 2, 3])]).await;
    assert!(
        epoch_rows(&db, "") == epoch_rows(&conn(&source), ""),
        "migration changed legacy epoch rows"
    );
    let receipts = removals::receipts(&db);
    assert_eq!(
        receipts,
        [
            (member(3), "old-c".into()),
            (member(3), "older-c".into()),
            (member(4), "old-d".into())
        ]
    );
    let old_removals = removals::rows(&db);
    assert_eq!(
        old_removals,
        [
            ("".into(), member(3), "old-c".into(), 9),
            ("".into(), member(3), "older-c".into(), 8),
            ("".into(), member(4), "old-d".into(), 7)
        ]
    );
    for record in &records {
        v.open(record).await;
    }
    let seal = v.seal().await;
    assert_eq!(seal["epoch"], 3);
    source.open(&seal).await;
    let before = audit_count(&v);
    let unnamed_envelopes = epoch_envelopes(&db, "");
    name(&v, F_B).await;
    assert_eq!(audit_count(&v), before + 1);
    assert!(epoch_rows(&db, "").is_empty());
    let named_envelopes = epoch_envelopes(&db, F_B);
    assert_eq!(named_envelopes.len(), unnamed_envelopes.len());
    assert!(named_envelopes
        .iter()
        .zip(&unnamed_envelopes)
        .all(|(named, old)| named != old));
    assert_eq!(
        removals::rows(&db),
        old_removals
            .into_iter()
            .map(|(_, m, t, at)| (F_B.into(), m, t, at))
            .collect::<Vec<_>>()
    );
    assert_eq!(removals::receipts(&db), receipts);
    for record in &records {
        open_in(&v, record, F_B).await;
    }
    let audit = audit_count(&v);
    let writes = v.store.subscribe_writes();
    let before = epoch_rows(&db, F_B);
    assert_eq!(
        v.ok("fleet.name_current", json!({"fleet":F_B})).await,
        json!({"fleet":F_B,"named":false})
    );
    refused(
        v.call("fleet.name_current", json!({"fleet":F_A})).await,
        "fleet_name_conflict",
        "permanent",
    );
    assert_no_write(&v, audit, &writes);
    assert!(
        epoch_rows(&db, F_B) == before,
        "naming replay changed the epoch rows"
    );

    commit_epoch(&v, &callosum, &[]).await;
    let pending = v.mint(&[2]).await;
    discard(&v, &pending).await;
    assert_eq!(current_epoch(&db, F_B), 4);
    assert!(epoch_rows(&db, "").is_empty());
    listed(&v, Some(F_B), &[entry(Some(F_B), Some(4), &[1, 2, 3, 4])]).await;
}

async fn discard(v: &Vault, pending: &Value) {
    v.ok(
        "fleet.epoch_discard",
        json!({"epoch":pending["epoch"],"mint_id":pending["mint_id"]}),
    )
    .await;
    assert!(v.ok("fleet.epoch_status", json!({})).await["pending"].is_null());
}

#[tokio::test]
async fn self_unset_does_not_mask_scope_guards_or_no_ops() {
    let p = Pair::new("fleet-scope-no-self").await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let record = p.a.seal().await;
    let wrap = p.wrap(&p.a, &p.b).await;
    // Otherwise the next import would learn the id again.
    p.callosum.answer(
        TARGET_MODULE,
        "callosum.paired_devices_read",
        Reply::RouteRefusal("fed_not_ready".into()),
    );
    let no_self = || {
        assert_eq!(
            conn(&p.b)
                .execute(
                    "DELETE FROM settings WHERE name = 'federation.self_member'",
                    []
                )
                .unwrap(),
            1
        );
    };
    no_self();
    listed(&p.b, None, &[entry(None, None, &[])]).await;
    let mut unknown = opening(&record);
    unknown["fleet"] = json!(OTHER);
    for (method, params) in [
        ("fleet.epoch_open", unknown),
        (
            "fleet.epoch_open_batch",
            json!({"fleet":OTHER,"items":[opening(&record)]}),
        ),
        ("fleet.epoch_status", json!({"fleet":OTHER})),
    ] {
        refused(
            p.b.call(method, params).await,
            "fleet_not_held",
            "permanent",
        );
    }
    refused(
        p.b.call("fleet.epoch_import", import(&wrap, F_A)).await,
        "fleet_unnamed",
        "permanent",
    );
    refused(
        p.b.call("fleet.adopt", json!({"fleet":F_A})).await,
        "fleet_unnamed",
        "permanent",
    );
    name(&p.b, F_B).await;
    listed(&p.b, Some(F_B), &[entry(Some(F_B), None, &[])]).await;
    drop_fleet(&p.b, OTHER, false).await;
    set_self(&p.b.store, 2);
    p.b.ok("fleet.epoch_import", import(&wrap, F_A)).await;
    no_self();
    refused(
        p.b.call("fleet.epoch_import", import(&wrap, OTHER)).await,
        "fleet_epoch_capacity",
        "permanent",
    );
    refused(
        p.b.call("fleet.adopt", json!({"fleet":F_A})).await,
        "fleet_members_mismatch",
        "permanent",
    );
    assert_eq!(
        p.b.ok("fleet.adopt", json!({"fleet":F_B})).await,
        json!({"fleet":F_B,"adopted":false})
    );
    let mut held = opening(&record);
    held["fleet"] = json!(F_A);
    refused(
        p.b.call("fleet.epoch_open", held).await,
        "fleet_epoch_unavailable",
        "transient",
    );
    drop_fleet(&p.b, F_A, true).await;
    listed(&p.b, Some(F_B), &[entry(Some(F_B), None, &[])]).await;
}

#[tokio::test]
async fn two_vault_join_opens_each_scope_and_updates_held_membership_once() {
    let p = Pair::new("fleet-route-join").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    let b_record = p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let a_first = p.a.seal().await;
    let wrap = p.wrap(&p.a, &p.b).await;
    let mut null = import(&wrap, F_A);
    null["fleet"] = Value::Null;
    invalid(&p.b, "entorhinal", "fleet.epoch_import", null).await;
    peers(&p.callosum, &[&p.b]);
    refused(
        p.b.call("fleet.epoch_import", import(&wrap, F_A)).await,
        "fleet_wrap_refused",
        "permanent",
    );
    peers(&p.callosum, &[&p.a]);
    assert_eq!(
        p.b.ok("fleet.epoch_import", import(&wrap, F_A)).await,
        json!({"epochs":[1],"already_held":false})
    );
    open_in(&p.b, &a_first, F_A).await;
    p.b.open(&b_record).await;
    open_in(&p.b, &b_record, F_B).await;
    refused(
        p.b.call("fleet.epoch_open", opening(&a_first)).await,
        "fleet_epoch_open_failed",
        "permanent",
    );
    let mut null = opening(&a_first);
    null["fleet"] = Value::Null;
    invalid(&p.b, "entorhinal", "fleet.epoch_open", null).await;
    open_in(&p.b, &p.b.seal().await, F_B).await;

    commit_epoch(&p.a, &p.callosum, &[&p.b]).await;
    let a_second = p.a.seal().await;
    assert_eq!(p.join_a().await, json!({"epochs":[2],"already_held":false}));
    let db = conn(&p.b);
    assert_eq!(current_epoch(&db, F_A), 2);
    assert_eq!(current_epoch(&db, F_B), 1);
    listed(
        &p.b,
        Some(F_B),
        &[
            entry(Some(F_B), Some(1), &[1]),
            entry(Some(F_A), Some(2), &[1, 2]),
        ],
    )
    .await;
    assert_eq!(
        p.b.ok(
            "fleet.epoch_open_batch",
            json!({"fleet":F_A,"items":[opening(&a_first),opening(&a_second)]})
        )
        .await,
        json!({"items":[opened(),opened()]})
    );

    let members = || -> String {
        db.query_row(
            "SELECT members_json FROM fleet_epochs WHERE fleet = ?1 AND epoch = 2",
            [F_A],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        serde_json::from_str::<Value>(&members()).unwrap(),
        json!([member(1), member(2)])
    );
    p.wrap(&p.a, &c).await;
    let enlarged = import(&p.wrap(&p.a, &p.b).await, F_A);
    let before = audit_count(&p.b);
    assert_eq!(
        p.b.ok("fleet.epoch_import", enlarged.clone()).await,
        json!({"epochs":[],"already_held":true})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&members()).unwrap(),
        json!([member(1), member(2), member(3)])
    );
    let audit = p.b.store.read_audit(None).unwrap();
    assert_eq!(audit.len(), before + 1);
    assert_eq!(audit[before].op, "fleet_epoch_import");
    let rows = epoch_rows(&db, F_A);
    let writes = p.b.store.subscribe_writes();
    assert_eq!(
        p.b.ok("fleet.epoch_import", enlarged).await,
        json!({"epochs":[],"already_held":true})
    );
    assert_no_write(&p.b, before + 1, &writes);
    assert!(
        epoch_rows(&db, F_A) == rows,
        "import replay changed the epoch rows"
    );
}

#[tokio::test]
async fn wrapping_commit_discard_and_status_stay_in_current_scope_then_both_scopes_rotate() {
    let p = Pair::new("fleet-route-isolation").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    let b_first = p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let a_first = p.a.seal().await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let a_second = p.a.seal().await;
    p.join_a().await;
    let db = conn(&p.b);
    let before_a = epoch_rows(&db, F_A);
    let held_a = p.b.ok("fleet.epoch_status", json!({"fleet":F_A})).await;
    let unchanged_a = || assert!(epoch_rows(&db, F_A) == before_a, "held epoch rows changed");

    let wrap = p.wrap(&p.b, &c).await;
    unchanged_a();
    assert_eq!(
        c.ok("fleet.epoch_import", wrap).await,
        json!({"epochs":[1],"already_held":false})
    );
    c.open(&b_first).await;
    refused(
        c.call("fleet.epoch_open", opening(&a_first)).await,
        "fleet_epoch_open_failed",
        "permanent",
    );

    peers(&p.callosum, &[&c]);
    let pending = p.b.mint(&[2, 3]).await;
    let audit = audit_count(&p.b);
    let writes = p.b.store.subscribe_writes();
    let status = p.b.ok("fleet.epoch_status", json!({})).await;
    assert_eq!(
        status,
        p.b.ok("fleet.epoch_status", json!({"fleet":F_B})).await
    );
    assert_eq!(status["pending"]["epoch"], 2);
    assert_eq!(status["pending"]["mint_id"], pending["mint_id"]);
    assert_eq!(
        p.b.ok("fleet.epoch_status", json!({"fleet":F_A})).await,
        held_a
    );
    assert_no_write(&p.b, audit, &writes);
    p.b.commit(&pending).await;
    unchanged_a();
    assert_eq!(current_epoch(&db, F_B), 2);
    let b_second = p.b.seal().await;
    let pending = p.b.mint(&[2, 3]).await;
    assert_eq!(pending["epoch"], 3);
    discard(&p.b, &pending).await;
    unchanged_a();
    assert_eq!(
        p.b.ok("fleet.epoch_status", json!({"fleet":F_A})).await,
        held_a
    );
    listed(
        &p.b,
        Some(F_B),
        &[
            entry(Some(F_B), Some(2), &[1, 2]),
            entry(Some(F_A), Some(2), &[1, 2]),
        ],
    )
    .await;

    let old_a = epoch_envelopes(&db, F_A);
    let old_b = epoch_envelopes(&db, F_B);
    let b = rotate(p.b);
    assert_resealed(&old_a, &epoch_envelopes(&db, F_A));
    assert_resealed(&old_b, &epoch_envelopes(&db, F_B));
    open_in(&b, &a_first, F_A).await;
    open_in(&b, &a_second, F_A).await;
    b.open(&b_first).await;
    b.open(&b_second).await;
    assert_eq!(b.store.verify_audit_chain().unwrap(), None);
}

const ROTATED_KEY: [u8; 32] = [77; 32];

fn rotate(v: Vault) -> Vault {
    let Vault { fixture, n, store } = v;
    let Ok(mut store) = Arc::try_unwrap(store) else {
        panic!("the rotating vault must own its store");
    };
    assert!(store
        .rotate_master_key(MasterKey::from_bytes(ROTATED_KEY))
        .unwrap()
        .is_empty());
    // Release the writer lease before reopening with only the new master key.
    drop(store);
    let sqlite = spawn_store(&fixture.store_path());
    let store = Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes(ROTATED_KEY)).unwrap());
    Vault { fixture, n, store }
}

fn assert_resealed(old: &[Vec<u8>], new: &[Vec<u8>]) {
    assert_eq!(new.len(), old.len());
    assert!(new.iter().zip(old).all(|(new, old)| new != old));
}

#[tokio::test]
async fn rotating_the_unnamed_scope_reseals_epochs_without_losing_records() {
    let p = Pair::new("fleet-route-unnamed-rotate").await;
    let record = p.start_b(false, &[]).await;
    let db = conn(&p.b);
    let old = epoch_envelopes(&db, "");
    let b = rotate(p.b);
    assert_resealed(&old, &epoch_envelopes(&db, ""));
    listed(&b, None, &[entry(None, Some(1), &[1])]).await;
    b.open(&record).await;
}

#[tokio::test]
async fn adopt_changes_batch_sealing_scope_then_retry_is_a_no_op_even_with_pending_mint() {
    let p = Pair::new("fleet-route-adopt").await;
    p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    let request =
        json!({"aad":URL_SAFE_NO_PAD.encode(b"context"),"plaintext":opened()["plaintext"]});
    let batch = json!({"items":[request, request]});
    let before = p.b.ok("fleet.epoch_seal_batch", batch.clone()).await;
    peers(&p.callosum, &[]);
    let pending = p.b.mint(&[2]).await;
    refused(
        p.b.call("fleet.adopt", json!({"fleet":F_A})).await,
        "fleet_epoch_pending",
        "transient",
    );
    discard(&p.b, &pending).await;
    adopt(&p.b).await;
    let after = p.b.ok("fleet.epoch_seal_batch", batch).await;
    for (records, fleet, other) in [(before, F_B, F_A), (after, F_A, F_B)] {
        let items = records["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(item["epoch"], 1);
            open_in(&p.b, item, fleet).await;
            let mut wrong = opening(item);
            wrong["fleet"] = json!(other);
            refused(
                p.b.call("fleet.epoch_open", wrong).await,
                "fleet_epoch_open_failed",
                "permanent",
            );
        }
    }
    p.a.open(&p.b.seal().await).await;
    peers(&p.callosum, &[&p.a]);
    p.b.mint(&[1, 2]).await;
    let audit = audit_count(&p.b);
    let writes = p.b.store.subscribe_writes();
    assert_eq!(
        p.b.ok("fleet.adopt", json!({"fleet":F_A})).await,
        json!({"fleet":F_A,"adopted":false})
    );
    refused(
        p.b.call("fleet.drop", json!({"fleet":F_A})).await,
        "fleet_is_current",
        "permanent",
    );
    drop_fleet(&p.b, OTHER, false).await;
    assert_no_write(&p.b, audit, &writes);
    let db = conn(&p.b);
    let a = epoch_rows(&db, F_A);
    drop_fleet(&p.b, F_B, true).await;
    assert!(epoch_rows(&db, F_B).is_empty());
    assert!(epoch_rows(&db, F_A) == a, "drop changed the current fleet");
    listed(&p.b, Some(F_A), &[entry(Some(F_A), Some(1), &[1])]).await;
}

#[tokio::test]
async fn adopted_fleet_imports_new_epoch_with_or_without_explicit_fleet() {
    let p = Pair::new("fleet-route-import-after-adopt").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    p.start_b(true, &[]).await;
    name(&c, OTHER).await;
    commit_epoch(&c, &p.callosum, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    for joiner in [&p.b, &c] {
        let wrap = p.wrap(&p.a, joiner).await;
        assert_eq!(
            joiner.ok("fleet.epoch_import", import(&wrap, F_A)).await,
            json!({"epochs":[1],"already_held":false})
        );
        adopt(joiner).await;
    }

    peers(&p.callosum, &[&p.a, &p.b, &c]);
    let pending = p.a.mint(&[1, 2, 3]).await;
    p.a.commit(&pending).await;
    let sealed = p.a.seal().await;
    assert_eq!(sealed["epoch"], 2);

    for (joiner, fleet) in [(&p.b, None), (&c, Some(F_A))] {
        refused(
            joiner.call("fleet.epoch_open", opening(&sealed)).await,
            "fleet_epoch_unavailable",
            "transient",
        );
        let wrap = json!({"wrap":rotation(&pending, joiner.n)});
        let params = match fleet {
            Some(fleet) => import(&wrap, fleet),
            None => wrap,
        };
        assert_eq!(
            joiner.ok("fleet.epoch_import", params).await,
            json!({"epochs":[2],"already_held":false})
        );
        joiner.open(&sealed).await;
        let status = joiner.ok("fleet.epoch_status", json!({})).await;
        assert_eq!(status["held"], json!([1, 2]));
        assert_eq!(status["current"], 2);
    }
}

#[tokio::test]
async fn empty_old_scope_does_not_take_a_slot_after_adopt() {
    let p = Pair::new("fleet-route-empty-old").await;
    name(&p.b, F_B).await;
    listed(&p.b, Some(F_B), &[entry(Some(F_B), None, &[])]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    adopt(&p.b).await;
    listed(&p.b, Some(F_A), &[entry(Some(F_A), Some(1), &[1])]).await;
    drop_fleet(&p.b, F_B, false).await;
}

#[tokio::test]
async fn caller_admission_keeps_other_sealers_on_the_closed_open_grammar() {
    let p = Pair::new("fleet-route-admission").await;
    let record = p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    adopt(&p.b).await;
    for caller in ["prefrontal", "magic-context"] {
        let hidden = p.b.call_as("unknown", "fleet.list", json!({})).await;
        refused(hidden.clone(), "not_found", "permanent");
        assert_eq!(p.b.call_as(caller, "fleet.list", json!({})).await, hidden);
        let mut open = opening(&record);
        open["fleet"] = json!(F_B);
        invalid(&p.b, caller, "fleet.epoch_open", open).await;
        invalid(
            &p.b,
            caller,
            "fleet.epoch_open_batch",
            json!({"fleet":F_B,"items":[opening(&record)]}),
        )
        .await;
    }
}

#[tokio::test]
async fn third_fleet_capacity_runs_after_wire_and_peer_checks_but_before_authentication() {
    let p = Pair::new("fleet-route-capacity").await;
    p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let wrap = p.wrap(&p.a, &p.b).await;
    p.b.ok("fleet.epoch_import", import(&wrap, F_A)).await;
    let mut unauthentic = import(&wrap, OTHER);
    let mut ct = URL_SAFE_NO_PAD
        .decode(unauthentic["wrap"]["ct"].as_str().unwrap())
        .unwrap();
    ct[0] ^= 1;
    unauthentic["wrap"]["ct"] = json!(URL_SAFE_NO_PAD.encode(ct));
    let mut malformed = unauthentic.clone();
    malformed["wrap"]["ct"] = json!("!");
    let before = audit_count(&p.b);
    let writes = p.b.store.subscribe_writes();
    refused(
        p.b.call("fleet.epoch_import", unauthentic.clone()).await,
        "fleet_epoch_capacity",
        "permanent",
    );
    p.callosum.answer(
        TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::RouteRefusal("fed_not_ready".into()),
    );
    refused(
        p.b.call("fleet.epoch_import", unauthentic).await,
        "fleet_peer_keys_unavailable",
        "transient",
    );
    invalid(&p.b, "entorhinal", "fleet.epoch_import", malformed).await;
    assert_no_write(&p.b, before, &writes);
}
