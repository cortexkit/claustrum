//! Restore real SQLite snapshots while the other vaults and the hub keep their history.
#![forbid(unsafe_code)]

#[path = "federation/support.rs"]
mod support;

use std::{
    future::Future,
    panic::Location,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use claustrum_daemon::test_access::hub_test_support::{HubFixture, RunningVault};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    fleet::RECORD_KEY_ID,
    key::MasterKey,
    record::{CredentialKind, VaultRecord},
    signing::{public_key_ed25519, sign_ed25519},
    store::{sync_key::SYNC_KEY_RECORD_ID, EncryptedStore, StoreOpError},
    sync_seal,
    test_support::{open_ready_sqlite, TestTempDir},
};
use rusqlite::{Connection, OptionalExtension, Params};
use serde_json::{json, Value};
use support::{
    computer_identity, temp_root, Reply, SharedCallosumStandIn, VaultFixture, TARGET_MODULE,
};

const X: &str = "opaque:restore-x";
const Y: &str = "opaque:restore-y";
const Z: &str = "opaque:restore-z";
const WATCH: &str = "callosum.paired_devices_watch";
const KEYS: &str = "callosum.peer_keys_watch";

fn descriptor(path: &Path) -> cortexkit_store::StorageDescriptor {
    cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

/// Reopens the store at `path`, or makes an empty one without any schema step.
fn sqlite(path: &Path) -> cortexkit_store::SqliteStore {
    cortexkit_store::open_sqlite(&descriptor(path)).unwrap()
}

fn open(db: cortexkit_store::SqliteStore) -> Arc<EncryptedStore> {
    Arc::new(EncryptedStore::open(db, MasterKey::from_bytes([42; 32])).unwrap())
}

fn prepare(store: &EncryptedStore, member: &str) {
    store
        .set_federation_self_member_audited(member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store.ensure_fleet_keys(0).unwrap();
}

/// The public half of the vault's fleet-record key, which names its stream.
fn signer(store: &EncryptedStore) -> String {
    let meta = store.meta(RECORD_KEY_ID).unwrap();
    let signer = store
        .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
        .unwrap();
    public_key_ed25519(std::str::from_utf8(signer.record.payload.expose()).unwrap())
        .unwrap()
        .public_key_hex
}

#[derive(Debug, PartialEq, Eq)]
struct Item {
    id: String,
    version: i64,
    created: i64,
    from: Option<(String, String, i64)>,
}

struct Vault {
    worker: Option<RunningVault>,
    fixture: VaultFixture,
    callosum: SharedCallosumStandIn,
    store: Arc<EncryptedStore>,
    sql: Connection,
    root: PathBuf,
    own_key: String,
    fp: String,
    box_id: String,
    signer: String,
}

impl Vault {
    async fn new(root: &Path, index: usize, presync: bool) -> Self {
        let (own_key, fp) = computer_identity(index);
        let root = root.join(format!("vault-{index}"));
        std::fs::create_dir(&root).unwrap();
        let callosum = SharedCallosumStandIn::start(&root).await;
        let fixture = VaultFixture::new(&root, "data", &fp, &callosum);
        let path = fixture.store_path();
        let db = if presync {
            let db = sqlite(&path);
            credentials_core::store::migrate_through_for_test(&db, 69).unwrap();
            db
        } else {
            open_ready_sqlite(&descriptor(&path)).unwrap()
        };
        let store = open(db);
        prepare(&store, &fixture.member.member_id);
        let signer = signer(&store);
        Self {
            worker: None,
            fixture,
            callosum,
            store,
            sql: Connection::open(path).unwrap(),
            root,
            own_key,
            fp,
            box_id: format!("{:032x}", index + 1),
            signer,
        }
    }

    fn answer(&self, peers: &[&Vault]) -> Value {
        let devices: Vec<_> = peers
            .iter()
            .map(|p| {
                json!({"class":"computer", "fingerprint":p.fp, "pairing_id":"pair:1",
                "shares":[{"share":"vault", "enabled":true}]})
            })
            .collect();
        let keys: Vec<_> = peers.iter().map(|p| {
            json!({"class":"computer", "fingerprint":p.fp, "pairing_id":"pair:1", "machine_id":p.box_id,
                "key_record":{"keys":{"fleet_record_ed25519":{"pub":p.signer}}}})
        }).collect();
        let body =
            json!({"self":{"static_public_key_hex":self.own_key}, "devices":devices, "peers":keys});
        self.callosum.answer(
            TARGET_MODULE,
            "callosum.paired_devices_read",
            Reply::Ok(body.clone()),
        );
        for method in [WATCH, KEYS] {
            self.callosum
                .answer(TARGET_MODULE, method, Reply::Watch(body.clone()));
        }
        body
    }

    /// Change what Connected Devices tells a running vault.
    async fn view(&self, peers: &[&Vault]) {
        let body = self.answer(peers);
        until(|| self.callosum.saw_method(WATCH) && self.callosum.saw_method(KEYS)).await;
        assert_eq!(self.callosum.watch_snapshot(Some(body)).await, 2);
    }

    /// Lose the data folder: the same paired computer gets a new, empty vault.
    fn replace_with_empty(&mut self, label: &str) {
        assert!(self.worker.is_none());
        let dir = self.root.join(label);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("store.db");
        let db = sqlite(&path);
        EncryptedStore::migrate(&db).unwrap();
        self.store = open(db);
        self.sql = Connection::open(path).unwrap();
        prepare(&self.store, &self.fixture.member.member_id);
        self.signer = signer(&self.store);
    }

    fn start(&mut self, hub: &HubFixture) {
        assert!(self.worker.is_none());
        self.worker = Some(hub.start_vault(
            Arc::clone(&self.store),
            self.fixture.outbound.clone(),
            &self.box_id,
        ));
    }

    fn stop(&mut self) {
        assert!(self.worker.take().is_some());
    }

    fn snapshot(&self, label: &str) -> PathBuf {
        let dir = self.root.join(label);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("store.db");
        self.sql
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
        path
    }

    fn restore(&mut self, snapshot: &Path) {
        assert!(self.worker.is_none());
        // A separate directory gives the restored database its own writer lease.
        let db = sqlite(snapshot);
        EncryptedStore::migrate(&db).unwrap();
        self.store = open(db);
        self.sql = Connection::open(snapshot).unwrap();
        assert!(self.store.sync_recovery_token(false).unwrap().is_some());
    }

    fn restart_from_disk(&mut self, hub: &HubFixture, label: &str) {
        self.stop();
        self.restore(&self.snapshot(label));
        self.start(hub);
    }

    fn create(&self, name: &str, value: &str) {
        self.store.create(name, &record(value)).unwrap();
    }

    fn edit(&self, name: &str, value: &str) {
        self.store
            .overwrite_unconditional_audited(name, &record(value), AuditCtx::admin(AuditOp::Put))
            .unwrap();
    }

    fn delete(&self, name: &str) {
        self.store
            .remove_audited(name, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }

    fn serves(&self, name: &str, expected: Option<&str>) -> bool {
        match self.store.get(name) {
            Ok(row) => expected.is_some_and(|expected| row.payload.expose() == expected.as_bytes()),
            Err(StoreOpError::NotFound) => expected.is_none(),
            Err(other) => panic!("unexpected store error for {name}: {other}"),
        }
    }

    fn scalar<T: rusqlite::types::FromSql>(&self, sql: &str, params: impl Params) -> T {
        self.sql.query_row(sql, params, |r| r.get(0)).unwrap()
    }

    fn floor(&self, writer: &Vault) -> u64 {
        self.generation(
            "SELECT floor FROM sync_retained_lists WHERE fingerprint=?1 AND stream_key=?2",
            writer,
        )
    }

    fn delivered(&self, reader: &Vault) -> u64 {
        self.generation(
            "SELECT delivered_generation FROM sync_peers WHERE fingerprint=?1 AND stream_key=?2",
            reader,
        )
    }

    fn generation(&self, sql: &str, peer: &Vault) -> u64 {
        self.sql
            .query_row(sql, [&peer.fp, &peer.signer], |r| r.get::<_, String>(0))
            .optional()
            .unwrap()
            .map_or(0, |value| value.parse().unwrap())
    }

    fn owned(&self, name: &str) -> Vec<Item> {
        self.sql
            .prepare(
                "SELECT item_id, version, created_at_ms, from_owner, from_item_id, from_version
                          FROM sync_owned_items WHERE name=?1 ORDER BY item_id",
            )
            .unwrap()
            .query_map([name], |r| {
                Ok(Item {
                    id: r.get(0)?,
                    version: r.get(1)?,
                    created: r.get(2)?,
                    from: match r.get::<_, Option<String>>(3)? {
                        Some(owner) => Some((owner, r.get(4)?, r.get(5)?)),
                        None => None,
                    },
                })
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn own(&self, name: &str) -> Item {
        let [item] = self.owned(name).try_into().expect("exactly one owned item");
        item
    }

    fn backing(&self, name: &str) -> Option<String> {
        self.sql
            .query_row(
                "SELECT item_id FROM sync_name_backing WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn retired(&self, id: &str) -> bool {
        self.scalar(
            "SELECT EXISTS(SELECT 1 FROM sync_retired_items WHERE item_id=?1)",
            [id],
        )
    }

    fn abandon(&self) -> Option<String> {
        self.scalar("SELECT abandon_id FROM sync_state", [])
    }

    fn recovered(&self) -> bool {
        self.scalar("SELECT recovery_id IS NULL FROM sync_state", [])
    }
}

struct Mesh<const N: usize> {
    hub: HubFixture,
    vaults: [Vault; N],
    _root: TestTempDir,
}

impl<const N: usize> Mesh<N> {
    async fn new(name: &str, presync: bool) -> Self {
        let root = temp_root(name);
        let mut vaults = Vec::new();
        for index in 0..N {
            vaults.push(Vault::new(&root, index, presync && index == 0).await);
        }
        let mesh = Self {
            hub: HubFixture::default(),
            vaults: vaults.try_into().ok().unwrap(),
            _root: root,
        };
        for vault in &mesh.vaults {
            vault.answer(
                &mesh
                    .vaults
                    .iter()
                    .filter(|peer| peer.fp != vault.fp)
                    .collect::<Vec<_>>(),
            );
        }
        mesh
    }

    async fn start_all(&mut self) {
        for v in &mut self.vaults {
            v.start(&self.hub);
        }
        until(|| {
            self.vaults.iter().all(|v| {
                v.recovered()
                    && self
                        .vaults
                        .iter()
                        .all(|peer| peer.fp == v.fp || v.floor(peer) > 0 && v.delivered(peer) > 0)
            })
        })
        .await;
    }
}

fn record(value: &str) -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::Opaque,
        "restore fixture",
        value.as_bytes().to_vec(),
        None,
    )
}

#[track_caller]
fn bounded<F: Future>(event: F) -> impl Future<Output = F::Output> {
    let caller = Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(30), event)
            .await
            .unwrap_or_else(|_| panic!("restore observation at {caller} did not arrive"))
    }
}

#[track_caller]
fn until(mut ready: impl FnMut() -> bool) -> impl Future<Output = ()> {
    bounded(async move {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
}

#[track_caller]
fn values<'a>(
    vaults: &'a [&Vault],
    name: &'a str,
    value: Option<&'a str>,
) -> impl Future<Output = ()> + 'a {
    until(move || vaults.iter().all(|v| v.serves(name, value)))
}

fn entry(hub: &HubFixture, writer: &Vault, reader: &Vault) -> Option<Value> {
    hub.open_sync_entry(&writer.box_id, &reader.box_id, &reader.store)
}

fn reported(list: &Value, fact: &str, id: &str, version: u64) -> bool {
    list["for_you"][fact].as_array().is_some_and(|facts| {
        facts
            .iter()
            .any(|f| f["item_id"] == id && f["version"] == version)
    })
}

#[track_caller]
fn feedback<'a>(
    hub: &'a HubFixture,
    peer: &'a Vault,
    writer: &'a Vault,
    fact: &'a str,
    id: &'a str,
    version: u64,
) -> impl Future<Output = Value> + 'a {
    bounded(hub.wait_for_sync_entry(
        &peer.box_id,
        &writer.box_id,
        &writer.store,
        0,
        move |list| reported(list, fact, id, version),
    ))
}

#[track_caller]
fn single<'a>(
    vaults: &'a [&Vault],
    owner: &'a Vault,
    name: &'a str,
    value: &'a str,
) -> impl Future<Output = ()> + 'a {
    until(move || {
        let ids = owner.owned(name);
        ids.len() == 1
            && vaults.iter().all(|v| {
                v.serves(name, Some(value))
                    && v.backing(name).as_deref() == Some(&ids[0].id)
                    && (v.fp == owner.fp || v.owned(name).is_empty())
                    && v.scalar::<i64>(
                        "SELECT count(*) FROM sync_live_peer_refs WHERE name=?1",
                        [name],
                    ) == i64::from(v.fp != owner.fp)
            })
    })
}

fn feedback_names(list: &Value, id: &str) -> bool {
    ["held", "deleted", "regressed"].iter().any(|fact| {
        list["for_you"][fact]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["item_id"] == id)
    })
}

/// A paired computer whose vault was lost comes back with a new, empty one. Its former
/// keys stay with the others and return to it, whoever is on, and in whatever order the
/// others come back.
#[tokio::test]
async fn an_empty_vault_on_a_paired_computer_gets_every_key_back() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Others {
        On,
        Off,
        /// Off, and the hub has lost the old vault's lists. The new vault can't tell that
        /// there was one, so only the readers' own rule keeps the keys.
        OffAndHubForgot,
        OneAfterAnother,
    }
    for others in [
        Others::On,
        Others::Off,
        Others::OffAndHubForgot,
        Others::OneAfterAnother,
    ] {
        let mut mesh = Mesh::<3>::new("restore-replaced-vault", false).await;
        mesh.start_all().await;
        let [a, b, c] = &mut mesh.vaults;
        a.create(X, "made on a");
        b.create(Y, "made on b");
        values(&[a, b, c], X, Some("made on a")).await;
        values(&[a, b, c], Y, Some("made on b")).await;
        let old_item = a.own(X).id;
        a.stop();
        if others != Others::On {
            b.stop();
            c.stop();
        }
        a.replace_with_empty("replaced");
        a.answer(&[b, c]);
        if others == Others::On {
            b.view(&[a, c]).await;
            c.view(&[a, b]).await;
        } else {
            b.answer(&[a, c]);
            c.answer(&[a, b]);
        }
        if others == Others::OffAndHubForgot {
            mesh.hub.lose_sync_entry(&a.box_id, &b.box_id);
            mesh.hub.lose_sync_entry(&a.box_id, &c.box_id);
        }
        a.start(&mesh.hub);
        if others != Others::On {
            // The new vault's first lists are on the hub before anyone else wakes up.
            until(|| a.delivered(b) > 0 && a.delivered(c) > 0).await;
            if others == Others::OffAndHubForgot {
                let first = entry(&mesh.hub, a, b).unwrap();
                assert!(first.get("abandon_id").is_none(), "{first}");
            }
            b.start(&mesh.hub);
        }
        values(&[a, b], X, Some("made on a")).await;
        values(&[a, b], Y, Some("made on b")).await;
        match others {
            Others::On => {}
            Others::Off | Others::OffAndHubForgot => c.start(&mesh.hub),
            Others::OneAfterAnother => {
                b.stop();
                c.start(&mesh.hub);
                until(|| c.floor(a) > 0).await;
                assert!(c.serves(X, Some("made on a")));
                b.start(&mesh.hub);
            }
        }
        until(|| c.floor(a) > 0 && c.floor(b) > 0 && a.floor(c) > 0).await;
        let vaults = [&*a, &*b, &*c];
        values(&vaults, X, Some("made on a")).await;
        values(&vaults, Y, Some("made on b")).await;
        a.create(Z, "made on the new vault");
        values(&vaults, Z, Some("made on the new vault")).await;
        // The new vault never hears of an item it did not create.
        for peer in [&*b, &*c] {
            let list = entry(&mesh.hub, peer, a).unwrap();
            assert!(!feedback_names(&list, &old_item), "{others:?}");
        }
        // B and C can both have taken the key over. A deletion covers only the copies its
        // computer has seen, so wait until one is left.
        until(|| b.owned(X).len() + c.owned(X).len() == 1).await;
        let owner = if b.owned(X).is_empty() { &*c } else { &*b };
        single(&vaults, owner, X, "made on a").await;
        // One of the others deletes the key: it is gone everywhere, not revived.
        b.delete(X);
        values(&vaults, X, None).await;
    }
}

/// The backup of a lost laptop is recovered on a new one, which the others know as a new
/// computer. Keys travel in both directions, whether or not the lost laptop was removed.
#[tokio::test]
async fn a_vault_recovered_on_another_computer_exchanges_in_both_directions() {
    for removed_first in [false, true] {
        let mut mesh = Mesh::<3>::new("restore-other-computer", false).await;
        let [a, b, n] = &mut mesh.vaults;
        a.answer(&[b]);
        b.answer(&[a]);
        a.start(&mesh.hub);
        b.start(&mesh.hub);
        a.create(X, "from a");
        b.create(Y, "y1");
        for round in 2..6 {
            values(&[a, b], Y, Some(&format!("y{}", round - 1))).await;
            b.edit(Y, &format!("y{round}"));
        }
        values(&[a, b], Y, Some("y5")).await;
        values(&[a, b], X, Some("from a")).await;
        let old_item = a.own(X).id;
        until(|| a.floor(b) > 3).await;
        a.stop();
        let backup = a.snapshot("backup");
        if removed_first {
            b.view(&[]).await;
            until(|| !b.owned(X).is_empty()).await;
        }

        n.restore(&backup);
        n.signer = signer(&n.store);
        n.answer(&[b]);
        let mut roster = vec![&*n];
        if !removed_first {
            roster.push(&*a);
        }
        b.view(&roster).await;
        n.start(&mesh.hub);
        n.create(Z, "made on the new computer");
        b.edit(Y, "edited on b");
        values(&[b, n], Z, Some("made on the new computer")).await;
        values(&[b, n], Y, Some("edited on b")).await;
        values(&[b, n], X, Some("from a")).await;
        assert!(n.owned(X).iter().all(|item| item.id != old_item));
        assert_eq!(
            n.scalar::<String>("SELECT fingerprint FROM sync_state", []),
            n.fp
        );
        n.create("opaque:later", "both ways");
        values(&[b, n], "opaque:later", Some("both ways")).await;
        assert!(!b.scalar::<bool>(
            "SELECT EXISTS(SELECT 1 FROM sync_conditions WHERE active=1 AND reason='list_rejected')",
            [],
        ));
    }
}

/// B has a restored computer's key and is itself put back to an earlier state before it
/// could hand the key over. The restored computer still has the value and keeps it.
#[tokio::test]
async fn a_row_waiting_for_a_hand_over_that_never_comes_keeps_its_value() {
    let mut mesh = Mesh::<2>::new("restore-lost-hand-over", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    let early_b = b.snapshot("early");
    a.create(X, "one");
    let item = a.own(X);
    feedback(&mesh.hub, b, a, "held", &item.id, 1).await;
    let backup = a.snapshot("backup");
    a.edit(X, "two");
    feedback(&mesh.hub, b, a, "held", &item.id, 2).await;
    a.stop();
    b.stop();
    a.restore(&backup);
    a.start(&mesh.hub);
    until(|| a.abandon().is_some() && a.recovered()).await;
    assert!(a.serves(X, Some("one")));
    // Until then the hub still holds A's list from before the restore, with "two".
    bounded(
        mesh.hub
            .wait_for_sync_entry(&a.box_id, &b.box_id, &b.store, 0, |list| {
                list["abandon_id"].is_string()
            }),
    )
    .await;
    b.restore(&early_b);
    b.start(&mesh.hub);
    single(&[a, b], a, X, "one").await;
}

async fn capture(hub: &HubFixture, key: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    hub.rewrite_sync_entry(key, |previous| {
        bytes = previous.expect("entry to capture").to_vec();
        bytes.clone()
    })
    .await;
    bytes
}

#[tokio::test]
async fn newer_peer_copies_win_and_a_never_sent_backup_item_keeps_its_value_and_time() {
    let mut mesh = Mesh::<3>::new("restore-newer-and-kept", false).await;
    mesh.start_all().await;
    let [a, b, c] = &mut mesh.vaults;
    a.create(X, "backup x");
    a.create(Y, "backup y");
    values(&[b, c], X, Some("backup x")).await;
    values(&[b, c], Y, Some("backup y")).await;
    let [old_x, old_y] = [a.own(X), a.own(Y)];

    a.stop();
    a.create(Z, "never sent");
    let unsent = a.own(Z);
    let backup = a.snapshot("backup");
    a.delete(Z);
    a.edit(X, "later x");
    a.edit(Y, "later y");
    a.start(&mesh.hub);
    for peer in [&*b, &*c] {
        feedback(&mesh.hub, peer, a, "held", &old_x.id, 2).await;
        feedback(&mesh.hub, peer, a, "held", &old_y.id, 2).await;
    }
    a.stop();
    a.restore(&backup);
    a.start(&mesh.hub);

    for (name, value, original) in [(X, "later x", old_x), (Y, "later y", old_y)] {
        until(|| b.owned(name).len() + c.owned(name).len() == 1 && a.serves(name, Some(value)))
            .await;
        let owner = if b.owned(name).is_empty() { &*c } else { &*b };
        single(&[a, b, c], owner, name, value).await;
        let survived = owner.own(name);
        assert_eq!(
            survived.from,
            Some((a.box_id.clone(), original.id.clone(), 2))
        );
        assert_ne!(survived.id, original.id);
        assert!(a.retired(&original.id));
    }
    single(&[a, b, c], a, Z, "never sent").await;
    let kept = a.own(Z);
    assert_ne!(kept.id, unsent.id);
    assert_eq!((kept.version, kept.created), (1, unsent.created));
    assert_eq!(kept.from, Some((a.box_id.clone(), unsent.id.clone(), 1)));
    assert!(a.retired(&unsent.id));
    assert!(a.abandon().is_some());
}

#[tokio::test]
async fn the_readers_post_backup_delete_survives_even_when_the_reader_is_off_at_restore() {
    for offline in [false, true] {
        let mut mesh = Mesh::<2>::new("restore-peer-deletion", false).await;
        mesh.start_all().await;
        let [a, b] = &mut mesh.vaults;
        a.create(X, "deleted after backup");
        values(&[b], X, Some("deleted after backup")).await;
        let original = a.own(X);
        let backup = a.snapshot("backup");
        a.create(Y, "post-backup marker");
        let marker = a.own(Y);
        feedback(&mesh.hub, b, a, "held", &marker.id, 1).await;
        a.stop();
        b.delete(X);
        feedback(&mesh.hub, b, a, "deleted", &original.id, 1).await;
        if offline {
            b.stop();
        }
        a.restore(&backup);
        assert!(a.serves(X, Some("deleted after backup")));
        a.start(&mesh.hub);
        until(|| a.abandon().is_some() && a.serves(X, None)).await;
        assert!(a.retired(&original.id));
        assert!(a.owned(X).is_empty());
        if offline {
            b.start(&mesh.hub);
        }
        single(&[a, b], b, Y, "post-backup marker").await;
        for vault in [a, b] {
            assert!(vault.serves(X, None));
            assert!(vault.owned(X).is_empty());
            assert!(vault.backing(X).is_none());
        }
    }
}

#[tokio::test]
async fn a_late_older_handover_loses_even_if_the_newer_handover_was_only_a_note() {
    for equal_shortcut in [false, true] {
        let mut mesh = Mesh::<3>::new("restore-late-older", false).await;
        mesh.start_all().await;
        let [a, b, c] = &mut mesh.vaults;
        a.create(X, "version one");
        let original = a.own(X);
        for peer in [&*b, &*c] {
            feedback(&mesh.hub, peer, a, "held", &original.id, 1).await;
        }
        let backup = a.snapshot("backup");
        c.stop();
        b.stop();
        let equal_id = equal_shortcut.then(|| {
            // B's edit gives it an equal item and a note for v1, not for the
            // newer v2 it will retain before A abandons.
            b.edit(X, "version two");
            b.own(X).id
        });
        a.edit(X, "version two");
        bounded(
            mesh.hub
                .wait_for_sync_entry(&a.box_id, &b.box_id, &b.store, 0, |list| {
                    list["items"].as_array().is_some_and(|items| {
                        items
                            .iter()
                            .any(|i| i["item_id"] == original.id && i["version"] == 2)
                    })
                }),
        )
        .await;
        a.stop();
        b.start(&mesh.hub);
        feedback(&mesh.hub, b, a, "held", &original.id, 2).await;
        a.restore(&backup);
        a.start(&mesh.hub);
        until(|| {
            a.abandon().is_some_and(|id| {
                b.scalar::<bool>(
                    "SELECT EXISTS(SELECT 1 FROM sync_peer_abandons WHERE abandon_id=?1)",
                    [id],
                )
            })
        })
        .await;
        let winner = b.own(X);
        if let Some(equal_id) = equal_id {
            assert_eq!(winner.id, equal_id);
            assert_eq!(winner.from, None);
            bounded(
                mesh.hub
                    .wait_for_sync_entry(&b.box_id, &c.box_id, &c.store, 0, |list| {
                        list["notes"].as_array().is_some_and(|notes| {
                            notes.iter().any(|note| {
                                note["item_id"] == original.id
                                    && note["version"] == 2
                                    && note["handover"] == true
                            })
                        })
                    }),
            )
            .await;
        } else {
            assert_eq!(
                winner.from,
                Some((a.box_id.clone(), original.id.clone(), 2))
            );
        }
        // The restarted A writes C's entry on its own schedule; waiting for the
        // abandon on B says nothing about it, so wait for A's newer delivery.
        until(|| c.floor(a) < a.delivered(c)).await;
        b.stop();
        let b_address = format!("{}.key", b.box_id);
        let b_key = capture(&mesh.hub, &b_address).await;
        mesh.hub.remove_sync_key(&b.box_id);
        c.start(&mesh.hub);
        // C must send the old copy before seeing B's newer list. Holding back
        // B's key keeps C from validating that list even if it reads the entry.
        let late =
            bounded(
                mesh.hub
                    .wait_for_sync_entry(&c.box_id, &a.box_id, &a.store, 0, |list| {
                        list["items"].as_array().is_some_and(|items| {
                            items.iter().any(|i| {
                                i["from"]["item_id"] == original.id && i["from"]["version"] == 1
                            })
                        })
                    }),
            )
            .await;
        let stale_id = late["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["from"]["item_id"] == original.id)
            .unwrap()["item_id"]
            .as_str()
            .unwrap();
        mesh.hub.rewrite_sync_entry(&b_address, |_| b_key).await;
        b.start(&mesh.hub);
        single(&[a, b, c], b, X, "version two").await;
        assert!(c.retired(stale_id));
        assert_eq!(b.own(X), winner);
    }
}

#[tokio::test]
async fn recovery_keeps_new_ids_and_does_not_revive_a_locally_deleted_or_edited_item() {
    const CREATE: &str = "opaque:recovery-create";
    let mut mesh = Mesh::<2>::new("restore-recovery-writes", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    a.stop();
    a.create(X, "delete me");
    a.create(Y, "edit me");
    let old_x = a.own(X);
    let old_y = a.own(Y);
    let backup = a.snapshot("backup");
    a.delete(X);
    a.delete(Y);
    a.create(Z, "later evidence");
    let evidence = a.own(Z);
    a.start(&mesh.hub);
    feedback(&mesh.hub, b, a, "held", &evidence.id, 1).await;
    a.stop();
    a.restore(&backup);

    let (pending, release) =
        mesh.hub
            .start_vault_pending(Arc::clone(&a.store), a.fixture.outbound.clone(), &a.box_id);
    a.worker = Some(pending);
    assert!(!a.recovered());
    a.create(CREATE, "created in recovery");
    a.delete(X);
    a.edit(Y, "first recovery edit");
    let edited_id = a.own(Y).id;
    a.edit(Y, "last recovery edit");
    let edited = a.own(Y);
    let created = a.own(CREATE);
    assert_ne!(edited.id, old_y.id);
    assert_eq!(
        (edited.id.as_str(), edited.version),
        (edited_id.as_str(), 2)
    );
    assert_eq!(
        a.scalar::<i64>("SELECT count(*) FROM sync_retired_items", []),
        2
    );
    release.send(()).unwrap();

    single(&[a, b], b, Z, "later evidence").await;
    single(&[a, b], a, CREATE, "created in recovery").await;
    single(&[a, b], a, Y, "last recovery edit").await;
    assert_eq!(a.own(Y), edited);
    assert_eq!(a.own(CREATE), created);
    assert!(a.retired(&old_x.id) && a.retired(&old_y.id));
    for vault in [a, b] {
        assert!(vault.serves(X, None));
        assert!(vault.owned(X).is_empty());
    }
}

#[tokio::test]
async fn skipping_the_empty_list_still_hands_over_once_across_writer_and_reader_restarts() {
    let mut mesh = Mesh::<2>::new("restore-skipped-empty", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    a.create(X, "backup");
    let original = a.own(X);
    feedback(&mesh.hub, b, a, "held", &original.id, 1).await;
    a.stop();
    a.create(Z, "kept only");
    let backup = a.snapshot("backup");
    a.delete(Z);
    a.create(Y, "post-backup id");
    let post_backup_id = a.own(Y).id;
    a.edit(X, "later");
    a.start(&mesh.hub);
    feedback(&mesh.hub, b, a, "held", &post_backup_id, 1).await;
    let latest = feedback(&mesh.hub, b, a, "held", &original.id, 2).await;
    assert!(reported(&latest, "held", &post_backup_id, 1));
    b.stop();
    a.stop();
    let b_floor = b.floor(a);
    a.restore(&backup);

    let mut first = mesh.hub.hold_sync_write(&a.box_id, &b.box_id);
    a.start(&mesh.hub);
    bounded(first.wait_parked()).await;
    let mut next = mesh.hub.hold_sync_write(&a.box_id, &b.box_id);
    bounded(first.deliver()).await;
    bounded(next.wait_parked()).await;
    let empty = entry(&mesh.hub, a, b).unwrap();
    let abandoned = a.abandon().unwrap();
    assert_eq!(empty["abandon_id"], abandoned);
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["notes"], json!([]));
    let empty_generation = empty["generation"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    bounded(next.deliver()).await;
    until(|| a.delivered(b) > empty_generation).await;
    assert_eq!(b.floor(a), b_floor);
    let kept = a.own(Z);
    assert!(a.retired(&post_backup_id));

    for label in ["writer-restart-one", "writer-restart-two"] {
        let before = a.delivered(b);
        a.restart_from_disk(&mesh.hub, label);
        until(|| a.recovered() && a.delivered(b) > before).await;
        assert_eq!(a.abandon().as_deref(), Some(abandoned.as_str()));
        assert_eq!(a.own(Z), kept);
        assert!(a.owned(X).is_empty() && a.owned(Y).is_empty());
    }
    let latest = entry(&mesh.hub, a, b).unwrap();
    assert_eq!(latest["abandon_id"], abandoned);
    assert_eq!(latest["items"][0]["item_id"], kept.id);
    b.start(&mesh.hub);
    single(&[a, b], b, X, "later").await;
    single(&[a, b], b, Y, "post-backup id").await;
    single(&[a, b], a, Z, "kept only").await;
    let handed_over = [b.own(X), b.own(Y)];
    assert_eq!(
        handed_over[0].from,
        Some((a.box_id.clone(), original.id, 2))
    );

    // If B applies the same abandonment again, it hands over Z from A's
    // retained normal list. Keep A offline while B sees the newer revision so
    // later feedback cannot merge that unwanted copy away.
    b.stop();
    let before = b.floor(a);
    let b_restart = b.snapshot("reader-restart");
    a.create("opaque:after-abandon", "next revision");
    let next = bounded(
        mesh.hub
            .wait_for_sync_entry(&a.box_id, &b.box_id, &b.store, 0, |list| {
                list["items"].as_array().is_some_and(|items| {
                    items
                        .iter()
                        .any(|i| i["name"]["id"] == "opaque:after-abandon")
                })
            }),
    )
    .await;
    assert_eq!(next["abandon_id"], abandoned);
    let next_generation: u64 = next["generation"].as_str().unwrap().parse().unwrap();
    assert!(next_generation > before);
    a.stop();
    b.restore(&b_restart);
    b.start(&mesh.hub);
    until(|| b.floor(a) >= next_generation).await;
    assert_eq!(b.backing(Z).as_deref(), Some(kept.id.as_str()));
    assert!(b.owned(Z).is_empty());
    assert!(b.owned("opaque:after-abandon").is_empty());
    assert_eq!([b.own(X), b.own(Y)], handed_over);
    assert_eq!(
        b.scalar::<i64>(
            "SELECT count(*) FROM sync_peer_abandons WHERE abandon_id=?1",
            [abandoned]
        ),
        1
    );
}

#[tokio::test]
async fn delayed_held_feedback_causes_late_abandonment_without_a_kept_only_copy() {
    let mut mesh = Mesh::<2>::new("restore-late-signal", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    a.create(X, "backup");
    let old = a.own(X);
    let held = feedback(&mesh.hub, b, a, "held", &old.id, 1).await;
    let floor_at_backup: u64 = held["generation"].as_str().unwrap().parse().unwrap();
    until(|| a.floor(b) >= floor_at_backup).await;
    let snapshot = a.snapshot("backup");
    a.edit(X, "peer retained");
    let held = feedback(&mesh.hub, b, a, "held", &old.id, 2).await;
    a.stop();
    b.stop();
    let b_address = format!("{}.key", b.box_id);
    let incoming = format!("{}.{}", b.box_id, a.box_id);
    let b_key = capture(&mesh.hub, &b_address).await;
    let report = capture(&mesh.hub, &incoming).await;
    mesh.hub.reset_sync();
    mesh.hub.rewrite_sync_entry(&b_address, |_| b_key).await;
    a.restore(&snapshot);
    a.start(&mesh.hub);
    let ordinary = bounded(mesh.hub.wait_for_sync_entry(
        &a.box_id,
        &b.box_id,
        &b.store,
        0,
        |list| list["items"][0]["item_id"] == old.id && list["items"][0]["version"] == 1,
    ))
    .await;
    assert!(a.recovered());
    assert_eq!(a.abandon(), None);
    assert_eq!(a.own(X), old);
    // The delayed report's floor by itself is not a restore signal anymore.
    let generation = |list: &Value, pointer: &str| {
        list.pointer(pointer)
            .unwrap()
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    assert!(generation(&ordinary, "/generation") >= generation(&held, "/for_you/floor"));

    mesh.hub.rewrite_sync_entry(&incoming, |_| report).await;
    until(|| a.abandon().is_some()).await;
    assert!(a.retired(&old.id));
    assert!(a.owned(X).is_empty());
    b.start(&mesh.hub);
    single(&[a, b], b, X, "peer retained").await;
    assert_eq!(b.own(X).from, Some((a.box_id.clone(), old.id, 2)));
}

#[tokio::test]
async fn a_kept_only_copy_yields_to_the_newer_handover_from_an_absent_peer() {
    let mut mesh = Mesh::<2>::new("restore-kept-stale", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    a.create(X, "backup");
    let old = a.own(X);
    feedback(&mesh.hub, b, a, "held", &old.id, 1).await;
    let snapshot = a.snapshot("backup");
    a.edit(X, "peer retained");
    feedback(&mesh.hub, b, a, "held", &old.id, 2).await;
    a.stop();
    b.stop();
    let b_address = format!("{}.key", b.box_id);
    let outgoing = format!("{}.{}", a.box_id, b.box_id);
    let b_key = capture(&mesh.hub, &b_address).await;
    let own_evidence = capture(&mesh.hub, &outgoing).await;
    mesh.hub.reset_sync();
    mesh.hub.rewrite_sync_entry(&b_address, |_| b_key).await;
    mesh.hub
        .rewrite_sync_entry(&outgoing, |_| own_evidence)
        .await;

    a.restore(&snapshot);
    a.start(&mesh.hub);
    let kept_list = bounded(mesh.hub.wait_for_sync_entry(
        &a.box_id,
        &b.box_id,
        &b.store,
        0,
        |list| list["abandon_id"].is_string() && list["items"][0]["from"]["item_id"] == old.id,
    ))
    .await;
    let kept = a.own(X);
    assert_ne!(kept.id, old.id);
    assert_eq!(kept.from, Some((a.box_id.clone(), old.id.clone(), 1)));
    assert_eq!(kept_list["items"][0]["item_id"], kept.id);
    assert!(a.serves(X, Some("backup")));
    b.start(&mesh.hub);
    single(&[a, b], b, X, "peer retained").await;
    assert_eq!(b.own(X).from, Some((a.box_id.clone(), old.id, 2)));
    assert!(a.retired(&kept.id));
}

/// A backup from before the first exchange is cleaned up like any other: both values of
/// a key changed since stay, and the exchange goes on in both directions.
#[tokio::test]
async fn a_backup_from_before_the_first_exchange_rejoins_with_new_ids() {
    let mut mesh = Mesh::<2>::new("restore-pre-migration", true).await;
    let a = &mut mesh.vaults[0];
    a.create(X, "before sync");
    let backup = a.snapshot("pre-migration-73");
    a.restore(&a.snapshot("first-upgrade"));
    mesh.start_all().await;

    let [a, b] = &mut mesh.vaults;
    let original = a.own(X);
    a.edit(X, "after sync");
    feedback(&mesh.hub, b, a, "held", &original.id, 2).await;
    let old_hybrid_id = a.store.ensure_sync_key().unwrap().key_id();
    b.stop();
    a.stop();

    a.restore(&backup);
    assert!(a.serves(X, Some("before sync")));
    assert!(!a.scalar::<bool>(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id=?1)",
        [SYNC_KEY_RECORD_ID],
    ));
    assert!(!a.scalar::<bool>("SELECT ever_published FROM sync_state", []));

    // B's old feedback cannot be opened with A's new hybrid key, and B cannot reseal it
    // while it is stopped. A's own previous list on the hub is the evidence.
    a.start(&mesh.hub);
    until(|| a.abandon().is_some() && a.recovered()).await;
    assert_ne!(a.store.ensure_sync_key().unwrap().key_id(), old_hybrid_id);
    b.start(&mesh.hub);
    a.create(Y, "from a");
    b.create(Z, "from b");
    values(&[a, b], Y, Some("from a")).await;
    values(&[a, b], Z, Some("from b")).await;
    until(|| {
        [&*a, &*b].iter().all(|vault| {
            vault
                .store
                .sync_conflict_for("credential", X)
                .unwrap()
                .is_some_and(|conflict| conflict.candidates.len() == 2)
        })
    })
    .await;
    // Each computer goes on with the value it had.
    assert!(a.serves(X, Some("before sync")));
    assert!(b.serves(X, Some("after sync")));
}

#[tokio::test]
async fn outgoing_history_signed_by_a_different_fleet_key_does_not_block_startup() {
    let mut mesh = Mesh::<2>::new("restore-other-fleet-signer", false).await;
    let a = &mesh.vaults[0];
    a.create(X, "before sync");
    let original = a.own(X);
    let backup = a.snapshot("never-published");
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    b.stop();
    a.stop();

    let meta = b.store.meta(RECORD_KEY_ID).unwrap();
    let signer = b
        .store
        .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
        .unwrap();
    let address = format!("{}.{}", a.box_id, b.box_id);
    mesh.hub
        .rewrite_sync_entry(&address, |previous| {
            let mut envelope: Value = serde_json::from_slice(previous.unwrap()).unwrap();
            let body = envelope["body"].as_str().unwrap();
            let signed = sign_ed25519(
                std::str::from_utf8(signer.record.payload.expose()).unwrap(),
                &sync_seal::list_signing_input(body),
            )
            .unwrap();
            // Keep A's claimed key id so the signature itself must be checked.
            assert_ne!(envelope["key_id"], signed.key_id);
            envelope["signature_b64"] = json!(signed.signature_b64);
            serde_json::to_vec(&envelope).unwrap()
        })
        .await;
    let replaced = mesh.hub.sync_revision(&a.box_id, &b.box_id).unwrap();

    a.restore(&backup);
    a.start(&mesh.hub);
    // An entry of an earlier vault at this address is not this vault's own history: its
    // items keep their ids. It does show that the address had another vault, so the
    // first list says that this one starts anew.
    let list = bounded(mesh.hub.wait_for_sync_entry(
        &a.box_id,
        &b.box_id,
        &b.store,
        replaced,
        |list| list["items"][0]["item_id"] == original.id,
    ))
    .await;
    assert!(a.recovered());
    assert_eq!(list["abandon_id"].as_str(), a.abandon().as_deref());
    assert!(a.abandon().is_some());
}

#[tokio::test]
async fn confirmed_removal_after_hybrid_key_rotation_advances_past_the_outgoing_list() {
    let mut mesh = Mesh::<2>::new("restore-ended-after-rotation", false).await;
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    a.stop();
    let backup = a.snapshot("before-later-generation");
    let old_hybrid_id = a.store.ensure_sync_key().unwrap().key_id();
    a.create(X, "published after backup");
    let id = a.own(X).id;
    a.start(&mesh.hub);
    feedback(&mesh.hub, b, a, "held", &id, 1).await;
    b.stop();
    a.stop();
    let previous = entry(&mesh.hub, a, b).unwrap();
    assert_eq!(previous["items"][0]["item_id"], id);
    let previous_generation = previous["generation"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let previous_revision = mesh.hub.sync_revision(&a.box_id, &b.box_id).unwrap();

    // The restored writer has the verified removal target, but only the hub
    // still has its most recent outgoing generation.
    a.restore(&backup);
    assert!(
        a.generation(
            "SELECT written_generation FROM sync_peers WHERE fingerprint=?1 AND stream_key=?2",
            b,
        ) < previous_generation
    );
    assert_eq!(
        a.sql
            .execute(
                "UPDATE credentials SET envelope=X'00' WHERE credential_id=?1",
                [SYNC_KEY_RECORD_ID],
            )
            .unwrap(),
        1
    );
    let new_hybrid_id = a.store.ensure_sync_key().unwrap().key_id();
    assert_ne!(new_hybrid_id, old_hybrid_id);
    a.answer(&[]);
    a.start(&mesh.hub);
    bounded(mesh.hub.wait_for_sync_entry(
        &a.box_id,
        &b.box_id,
        &b.store,
        previous_revision,
        |list| list == &json!({"kind":"ended"}),
    ))
    .await;
    a.stop();

    let bytes = capture(&mesh.hub, &format!("{}.{}", a.box_id, b.box_id)).await;
    let envelope: Value = serde_json::from_slice(&bytes).unwrap();
    let body: Value = serde_json::from_str(envelope["body"].as_str().unwrap()).unwrap();
    let aad: Value = serde_json::from_str(body["aad"].as_str().unwrap()).unwrap();
    let ended_generation = aad["generation"].as_str().unwrap().parse::<u64>().unwrap();
    assert_eq!(aad["writer_key_id"], new_hybrid_id);
    assert!(ended_generation > previous_generation,
        "ended generation {ended_generation} must be above the previous list at {previous_generation}");
}
