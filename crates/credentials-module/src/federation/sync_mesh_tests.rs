//! Three real vaults and their sync workers, stepped by hand over the in-process hub.
//! Every run is repeatable: nothing waits on a clock or a task, and seeds are fixed.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::test_support::open_ready_sqlite;
use credentials_core::{
    admin_approval::ApprovalContext,
    admin_ops::{self, AdminOpBody, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2},
    audit::{AuditCtx, AuditOp},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    fleet::RECORD_KEY_ID,
    record::{CredentialKind, VaultRecord},
    signing::public_key_ed25519,
    store::StoreOpError,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::json;

use super::*;
use crate::federation::{
    hub::stand_in::StandIn,
    ingress::{decode_self_member, Lookup},
    sharing::decode_snapshot,
};

const NAMES: [&str; 3] = ["opaque:one", "opaque:two", "opaque:three"];

fn open(path: &Path) -> Arc<EncryptedStore> {
    let sqlite = open_ready_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    })
    .unwrap();
    let master = MasterKey::from_bytes([31; 32]);
    EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
    Arc::new(EncryptedStore::open(sqlite, master).unwrap())
}

struct Computer {
    /// Names the static key, and with it the fingerprint and machine id.
    identity: usize,
    path: PathBuf,
    worker: Worker,
    bindings: watch::Sender<Option<HubBindings>>,
    pairings: watch::Sender<Option<Arc<VaultSharingSnapshot>>>,
    signer: String,
    awake: bool,
    paired: bool,
    /// Each backup with the names marked "this computer only" in it.
    backups: Vec<(PathBuf, BTreeSet<String>)>,
}

fn static_key(identity: usize) -> String {
    format!("{:064x}", identity + 1)
}

fn fingerprint(identity: usize) -> String {
    let body =
        json!({"self": {"static_public_key_hex": static_key(identity)}, "devices": []});
    let Lookup::Found(member) = decode_self_member(&body) else {
        panic!("static key has a member id");
    };
    member.strip_prefix("fed-computer:").unwrap().to_owned()
}

fn box_id(identity: usize) -> String {
    format!("{:032x}", identity + 1)
}

/// The public half of the vault's fleet-record key.
fn fleet_public(store: &EncryptedStore) -> String {
    let meta = store.meta(RECORD_KEY_ID).unwrap();
    let record = store
        .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
        .unwrap()
        .record;
    public_key_ed25519(std::str::from_utf8(record.payload.expose()).unwrap())
        .unwrap()
        .public_key_hex
}

type Values = BTreeSet<(String, String)>;

impl Computer {
    fn new(hub: &StandIn, identity: usize, path: PathBuf) -> Self {
        let store = open(&path);
        store.ensure_fleet_keys(0).unwrap();
        if store.federation_self_member().unwrap().is_none() {
            store
                .set_federation_self_member_audited(
                    &format!("fed-computer:{}", fingerprint(identity)),
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
        }
        store
            .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
            .unwrap();
        let (bindings, bound) = watch::channel(None);
        let (pairings, paired) = watch::channel(None);
        Self {
            identity,
            path,
            signer: fleet_public(&store),
            worker: Worker {
                store,
                hub: Arc::new(hub.client(&box_id(identity))),
                views: Views {
                    bindings: bound,
                    pairings: paired,
                },
                keys: Arc::default(),
                progress: Progress::default(),
                outgoing: Arc::default(),
            },
            bindings,
            pairings,
            awake: true,
            paired: true,
            backups: Vec::new(),
        }
    }

    fn store(&self) -> &EncryptedStore {
        &self.worker.store
    }

    /// The value the computer serves for a name.
    fn row(&self, name: &str) -> Option<String> {
        match self.store().get(name) {
            Ok(record) => Some(String::from_utf8(record.payload.expose().to_vec()).unwrap()),
            Err(StoreOpError::NotFound) => None,
            Err(error) => panic!("{name}: {error}"),
        }
    }

    /// Its live sync items for a name: id, value, and whether it is in use.
    fn items(&self, name: &str) -> Vec<(String, String, bool)> {
        self.store()
            .live_sync_payloads_for_test(name)
            .unwrap()
            .into_iter()
            .map(|(id, payload, used)| (id, String::from_utf8(payload).unwrap(), used))
            .collect()
    }

    /// The values its live sync items hold for a name.
    fn live(&self, name: &str) -> BTreeSet<String> {
        self.items(name)
            .into_iter()
            .map(|(_, value, _)| value)
            .collect()
    }

    fn marked(&self, name: &str) -> bool {
        self.store().is_this_computer_only(name).unwrap()
    }

    fn known(&self) -> Values {
        NAMES
            .iter()
            .flat_map(|name| {
                self.live(name)
                    .into_iter()
                    .chain(self.row(name))
                    .map(|value| ((*name).to_owned(), value))
            })
            .collect()
    }
}

struct Mesh {
    hub: StandIn,
    computers: Vec<Computer>,
    /// Values a person saved that nobody has replaced, deleted or lost with a disk.
    alive: Values,
    random: u64,
    next: usize,
    log: Vec<String>,
    root: TestTempDir,
}

impl Mesh {
    fn new(seed: u64) -> Self {
        let root = TestTempDir::new(format!("sync-mesh-{seed}"));
        let hub = StandIn::new();
        let mut mesh = Self {
            computers: Vec::new(),
            alive: Values::new(),
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            next: 0,
            log: Vec::new(),
            root,
            hub,
        };
        for identity in 0..3 {
            let path = mesh.fresh("vault");
            mesh.computers
                .push(Computer::new(&mesh.hub, identity, path));
        }
        mesh.rosters();
        mesh
    }

    fn number(&mut self) -> usize {
        self.next += 1;
        self.next
    }

    /// An unused store path in a folder of its own, so no two stores share a lease.
    fn fresh(&mut self, label: &str) -> PathBuf {
        let number = self.number();
        let dir = self.root.join(format!("{label}-{number}"));
        std::fs::create_dir(&dir).unwrap();
        dir.join("store.db")
    }

    fn pick(&mut self, choices: usize) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        usize::try_from(self.random % choices as u64).unwrap()
    }

    /// Tell every computer who is paired now.
    fn rosters(&self) {
        for (index, computer) in self.computers.iter().enumerate() {
            let peers: Vec<_> = self
                .computers
                .iter()
                .enumerate()
                .filter(|(other, peer)| *other != index && peer.paired && computer.paired)
                .map(|(_, peer)| peer)
                .collect();
            let snapshot = Arc::new(
                decode_snapshot(&json!({
                    "self": {"static_public_key_hex": static_key(computer.identity)},
                    "devices": peers.iter().map(|peer| json!({
                        "fingerprint": fingerprint(peer.identity), "class": "computer",
                        "pairing_id": "pair", "shares": [{"share": "vault", "enabled": true}]
                    })).collect::<Vec<_>>()
                }))
                .unwrap(),
            );
            let keys = json!({"peers": peers.iter().map(|peer| json!({
                "fingerprint": fingerprint(peer.identity), "class": "computer",
                "pairing_id": "pair", "machine_id": box_id(peer.identity),
                "key_record": {"keys": {"fleet_record_ed25519": {"pub": peer.signer}}}
            })).collect::<Vec<_>>()});
            let joined = HubBindings::join(&box_id(computer.identity), &snapshot, &keys).unwrap();
            computer.bindings.send_replace(Some(joined));
            computer.pairings.send_replace(Some(snapshot));
        }
    }

    fn known(&self) -> Values {
        self.computers.iter().flat_map(Computer::known).collect()
    }

    /// The disk is gone. Values nobody else has are lost with it, and only those.
    fn lose_disk(&mut self, index: usize, path: PathBuf, identity: usize) {
        let old = &self.computers[index];
        let (paired, awake, backups) = (old.paired, old.awake, old.backups.clone());
        let mut new = Computer::new(&self.hub, identity, path);
        (new.paired, new.awake, new.backups) = (paired, awake, backups);
        self.computers[index] = new;
        self.rosters();
        let known = self.known();
        self.alive.retain(|value| known.contains(value));
    }

    fn check_nothing_lost(&self) {
        let known = self.known();
        let lost: Vec<_> = self.alive.difference(&known).collect();
        assert!(
            lost.is_empty(),
            "nobody deleted {lost:?}, but no computer has it\n{}",
            self.report()
        );
    }

    /// The steps so far and what each vault reports about its exchange.
    fn report(&self) -> String {
        let mut lines = self.log.clone();
        for (index, computer) in self.computers.iter().enumerate() {
            let status = computer.store().sync_status().unwrap();
            lines.push(format!("{index}: {}", serde_json::to_string(&status).unwrap()));
        }
        lines.join("\n")
    }

    async fn sync(&mut self, index: usize) -> bool {
        let before = NAMES.map(|name| {
            let computer = &self.computers[index];
            let in_use = computer.items(name).into_iter().find(|item| item.2);
            (computer.row(name), computer.marked(name), in_use)
        });
        let again = self.computers[index].worker.reconcile().await.unwrap();
        self.log.push(format!("sync {index} -> {again:?}"));
        if std::env::var_os("CK_SYNC_MESH_TRACE").is_some() {
            let known = self.computers[index].known();
            self.log.push(format!("    {index} knows {known:?}"));
        }
        for (name, (row, marked, in_use)) in NAMES.iter().zip(before) {
            let computer = &self.computers[index];
            // The item in use goes on being used while it lives. A value kept on this
            // computer only never changes.
            let expected = if marked {
                row
            } else {
                in_use.map(|(id, value, _)| (id, value)).and_then(|used| {
                    let mut items = computer.items(name).into_iter();
                    items
                        .find(|(id, value, _)| (id, value) == (&used.0, &used.1))
                        .map(|item| item.1)
                })
            };
            if expected.is_some() {
                assert_eq!(
                    computer.row(name),
                    expected,
                    "{name} changed by itself on {index}\n{}",
                    self.report()
                );
            }
        }
        self.check_nothing_lost();
        again.is_some()
    }

    fn revisions(&self) -> Vec<Option<u64>> {
        let boxes: Vec<_> = self.computers.iter().map(|c| box_id(c.identity)).collect();
        boxes
            .iter()
            .flat_map(|from| boxes.iter().map(move |to| format!("{from}.{to}")))
            .map(|key| {
                self.hub
                    .entry(SYNC_BUCKET, &key)
                    .unwrap()
                    .map(|entry| entry.revision)
            })
            .collect()
    }

    /// Everybody is on and paired until nothing moves any more. Then all must agree.
    async fn settle(&mut self) {
        for computer in &mut self.computers {
            computer.awake = true;
            computer.paired = true;
        }
        self.rosters();
        self.log.push("settle".into());
        for round in 0.. {
            assert!(round < 60, "the exchange never settles\n{}", self.report());
            let before = self.revisions();
            let mut again = false;
            for index in 0..self.computers.len() {
                again |= self.sync(index).await;
            }
            if !again && before == self.revisions() {
                break;
            }
        }
        for name in NAMES {
            let sharing: Vec<_> = self.computers.iter().filter(|c| !c.marked(name)).collect();
            for computer in &sharing {
                let live = computer.live(name);
                assert_eq!(
                    live,
                    sharing[0].live(name),
                    "{name} differs\n{}",
                    self.report()
                );
                assert_eq!(
                    computer.row(name).map(|value| live.contains(&value)),
                    (!live.is_empty()).then_some(true),
                    "{name}\n{}",
                    self.report()
                );
            }
        }
    }

    /// What a person's change of this name on this computer replaces.
    fn seen(&self, index: usize, name: &str) -> Values {
        let computer = &self.computers[index];
        let live = if computer.marked(name) {
            BTreeSet::new()
        } else {
            computer.live(name)
        };
        live.into_iter()
            .chain(computer.row(name))
            .map(|value| (name.to_owned(), value))
            .collect()
    }

    fn save(&mut self, index: usize, name: &str) {
        let replaced = self.seen(index, name);
        let value = format!("v{}", self.number());
        self.log.push(format!("save {index} {name} {value}"));
        let record = VaultRecord::new_static(
            CredentialKind::Opaque,
            "mesh",
            value.clone().into_bytes(),
            None,
        );
        let computer = &self.computers[index];
        if computer.row(name).is_some() {
            let ctx = AuditCtx::admin(AuditOp::Put);
            computer
                .store()
                .overwrite_unconditional_audited(name, &record, ctx)
                .unwrap();
        } else {
            computer.store().create(name, &record).unwrap();
        }
        self.alive.retain(|value| !replaced.contains(value));
        self.alive.insert((name.to_owned(), value));
    }

    fn delete(&mut self, index: usize, name: &str) {
        if self.computers[index].row(name).is_none() {
            return;
        }
        let deleted = self.seen(index, name);
        self.log.push(format!("delete {index} {name}"));
        self.computers[index]
            .store()
            .remove_audited(name, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        self.alive.retain(|value| !deleted.contains(value));
    }

    fn mark(&mut self, index: usize, name: &str) {
        let computer = &self.computers[index];
        if computer.row(name).is_none() {
            return;
        }
        let on = !computer.marked(name);
        let items = on
            .then(|| computer.store().sync_items_for("credential", name).unwrap())
            .flatten();
        let result = admin_ops::apply(
            computer.store(),
            AdminOpBody::SetThisComputerOnly {
                v: if on {
                    ADMIN_OP_SCHEMA_V2
                } else {
                    ADMIN_OP_SCHEMA_V1
                },
                credential_id: name.into(),
                this_computer_only: on,
                incarnation: None,
                items,
            },
            "mesh",
            ApprovalContext::Exempt,
        );
        match result {
            Ok(_) => {
                self.log.push(format!("mark {index} {name} {on}"));
                // The name leaves the exchange here, so this computer drops the copies it
                // received from the others. If the computer a copy came from is gone by
                // now, that copy may have been the last one.
                let known = self.known();
                self.alive
                    .retain(|value| value.0 != name || known.contains(value));
            }
            Err(error) => assert_eq!(error.wire_code(), Some("sync_conflict_unresolved")),
        }
    }

    fn back_up(&mut self, index: usize) {
        let path = self.fresh("backup");
        rusqlite::Connection::open(&self.computers[index].path)
            .unwrap()
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
        let computer = &mut self.computers[index];
        let marked = NAMES
            .iter()
            .filter(|name| computer.store().is_this_computer_only(name).unwrap())
            .map(|name| (*name).to_owned())
            .collect();
        computer.backups.push((path, marked));
        self.log.push(format!("back up {index}"));
    }

    fn restore(&mut self, index: usize, identity: usize) {
        let choices = self.computers[index].backups.len();
        if choices == 0 {
            return;
        }
        let choice = self.pick(choices);
        let (backup, marked) = self.computers[index].backups[choice].clone();
        // The mark told the others to delete the value. A backup from before the mark
        // has forgotten that, and is told the value was deleted.
        let forgotten: Values = NAMES
            .iter()
            .filter(|name| self.computers[index].marked(name) && !marked.contains(**name))
            .filter_map(|name| {
                let value = self.computers[index].row(name)?;
                Some(((*name).to_owned(), value))
            })
            .collect();
        let path = self.fresh("restored");
        std::fs::copy(backup, &path).unwrap();
        self.log
            .push(format!("restore {index} from {choice} as {identity}"));
        self.lose_disk(index, path, identity);
        self.alive.retain(|value| !forgotten.contains(value));
    }

    async fn step(&mut self) {
        let index = self.pick(3);
        let name = NAMES[self.pick(NAMES.len())];
        match self.pick(100) {
            0..=44 => {
                if self.computers[index].awake {
                    self.sync(index).await;
                }
            }
            45..=64 => self.save(index, name),
            65..=71 => self.delete(index, name),
            72..=77 => self.mark(index, name),
            78..=84 => {
                let awake = !self.computers[index].awake;
                self.computers[index].awake = awake;
                self.log.push(format!("awake {index} {awake}"));
            }
            85..=89 => self.back_up(index),
            90..=92 => {
                let identity = self.computers[index].identity;
                self.restore(index, identity);
            }
            93 | 94 => {
                self.log.push(format!("replace {index}"));
                let path = self.fresh("replaced");
                let identity = self.computers[index].identity;
                self.lose_disk(index, path, identity);
            }
            95 => {
                let identity = 3 + self.number();
                self.restore(index, identity);
            }
            _ => {
                let paired = !self.computers[index].paired;
                self.computers[index].paired = paired;
                self.log.push(format!("paired {index} {paired}"));
                self.rosters();
            }
        }
        self.check_nothing_lost();
    }
}

/// Whatever the computers go through, a value that nobody deleted or replaced is never
/// gone from all of them, a key in use never changes by itself, and once everybody is
/// back they share the same keys.
///
/// `CK_SYNC_MESH_FIRST` and `CK_SYNC_MESH_SEEDS` choose other seeds, and
/// `CK_SYNC_MESH_TRACE` adds what each computer knows to a failure's log.
#[test]
fn no_value_is_lost_and_all_computers_agree_after_any_sequence() {
    let number = |name, default| {
        std::env::var(name)
            .ok()
            .and_then(|number| number.parse::<u64>().ok())
            .unwrap_or(default)
    };
    let first = number("CK_SYNC_MESH_FIRST", 1);
    let seeds = number("CK_SYNC_MESH_SEEDS", 3);
    let runs: Vec<_> = (first..first + seeds)
        .map(|seed| std::thread::spawn(move || run(seed)))
        .collect();
    let kept: Vec<_> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    // Without surviving values the runs would prove nothing.
    assert!(seeds == 1 || kept.iter().any(|values| *values > 0), "{kept:?}");
}

/// One repeatable run. Returns how many saved values are left at its end.
fn run(seed: u64) -> usize {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut mesh = Mesh::new(seed);
        mesh.log.push(format!("seed {seed}"));
        mesh.settle().await;
        for step in 1..=80 {
            mesh.step().await;
            if step % 20 == 0 {
                mesh.settle().await;
            }
        }
        mesh.alive.len()
    })
}
