//! Duplicate resolution and damaged local sync state through the hub workers.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "federation/support.rs"]
mod support;

use std::{
    future::{poll_fn, Future},
    ops::Deref,
    path::Path,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use claustrum_daemon::test_access::hub_test_support::{HubFixture, RunningVault};
use credentials_core::{
    agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
    audit::{AuditCtx, AuditOp},
    fleet::RECORD_KEY_ID,
    key::MasterKey,
    record::{CredentialKind, VaultRecord},
    secret::Secret,
    signing::{public_key_ed25519, sign_ed25519},
    store::{
        sync_key::SYNC_KEY_RECORD_ID, EncryptedStore, StoreOpError, SyncApplyOutcome, SyncConflict,
        SyncReadContext, SyncResolve, SyncStatus, SyncWriteTarget,
    },
    sync_seal,
    test_support::{open_ready_sqlite, TestTempDir},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use support::{
    computer_identity, temp_root, Reply, SharedCallosumStandIn, VaultFixture, TARGET_MODULE,
};

const NAME: &str = "opaque:sync-conflict";
const OTHER: &str = "opaque:sync-other";
const WATCH: &str = "callosum.paired_devices_watch";
const KEYS: &str = "callosum.peer_keys_watch";
const FIXTURE_KEY: [u8; 32] = [42; 32];

fn descriptor(path: &Path) -> cortexkit_store::StorageDescriptor {
    cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

/// Reopens the store at `path`, or makes an empty one without any schema step.
fn sqlite(path: &Path) -> cortexkit_store::SqliteStore {
    cortexkit_store::open_sqlite(&descriptor(path)).unwrap()
}

struct Vault {
    worker: Option<RunningVault>,
    fixture: VaultFixture,
    callosum: SharedCallosumStandIn,
    store: StoreSlot,
    sql: Connection,
    own_key: String,
    fingerprint: String,
    box_id: String,
    stream: String,
}

struct StoreSlot(Option<Arc<EncryptedStore>>);

impl Deref for StoreSlot {
    type Target = Arc<EncryptedStore>;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("fixture store is open")
    }
}

impl Vault {
    async fn new(root: &Path, index: usize, legacy: bool) -> Self {
        let (own_key, fingerprint) = computer_identity(index);
        let box_id = format!("{:032x}", index + 1);
        let root = root.join(format!("vault-{index}"));
        std::fs::create_dir(&root).unwrap();
        let callosum = SharedCallosumStandIn::start(&root).await;
        let fixture = VaultFixture::new(&root, "data", &fingerprint, &callosum);
        let db = if legacy {
            let db = sqlite(&fixture.store_path());
            credentials_core::store::migrate_through_for_test(&db, 73).unwrap();
            db
        } else {
            open_ready_sqlite(&descriptor(&fixture.store_path())).unwrap()
        };
        let store = Arc::new(EncryptedStore::open(db, MasterKey::from_bytes(FIXTURE_KEY)).unwrap());
        store
            .set_federation_self_member_audited(
                &fixture.member.member_id,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        store.ensure_fleet_keys(0).unwrap();
        let meta = store.meta(RECORD_KEY_ID).unwrap();
        let signer = store
            .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
            .unwrap();
        let stream =
            public_key_ed25519(std::str::from_utf8(signer.record.payload.expose()).unwrap())
                .unwrap()
                .public_key_hex;
        let sql = Connection::open(fixture.store_path()).unwrap();
        Self {
            worker: None,
            fixture,
            callosum,
            store: StoreSlot(Some(store)),
            sql,
            own_key,
            fingerprint,
            box_id,
            stream,
        }
    }

    fn roster(&self, peers: &[&Self]) -> Value {
        let devices: Vec<_> = peers
            .iter()
            .map(|p| {
                json!({
                    "class":"computer", "fingerprint":p.fingerprint, "pairing_id":"pair:1",
                    "shares":[{"share":"vault", "enabled":true}]
                })
            })
            .collect();
        let keys: Vec<_> = peers.iter().map(|p| json!({
            "class":"computer", "fingerprint":p.fingerprint, "pairing_id":"pair:1",
            "machine_id":p.box_id, "key_record":{"keys":{"fleet_record_ed25519":{"pub":p.stream}}}
        })).collect();
        let roster =
            json!({"self":{"static_public_key_hex":self.own_key}, "devices":devices, "peers":keys});
        self.callosum.answer(
            TARGET_MODULE,
            "callosum.paired_devices_read",
            Reply::Ok(roster.clone()),
        );
        for op in [WATCH, KEYS] {
            self.callosum
                .answer(TARGET_MODULE, op, Reply::Watch(roster.clone()));
        }
        roster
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

    fn create(&self, name: &str, value: &str) {
        self.store.create(name, &record(value)).unwrap();
    }

    fn edit(&self, name: &str, value: &str) {
        self.store
            .overwrite_unconditional_audited(name, &record(value), AuditCtx::admin(AuditOp::Put))
            .unwrap();
    }

    fn serves(&self, name: &str, value: &str) -> bool {
        match self.store.get(name) {
            Ok(row) => row.payload.expose() == value.as_bytes(),
            Err(StoreOpError::NotFound) => false,
            Err(error) => panic!("reading fixture row {name}: {error}"),
        }
    }

    fn conflict(&self, name: &str) -> Option<SyncConflict> {
        self.store.sync_conflict_for("credential", name).unwrap()
    }

    fn owned(&self, name: &str) -> Vec<(String, i64)> {
        self.sql.prepare("SELECT item_id, version FROM sync_owned_items WHERE domain='credential' AND name=?1 ORDER BY item_id").unwrap()
            .query_map([name], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
    }

    fn item(&self, name: &str) -> String {
        let owned = self.owned(name);
        assert_eq!(owned.len(), 1, "expected one owned item for {name}");
        owned[0].0.clone()
    }

    fn backing(&self, name: &str) -> Option<String> {
        self.sql
            .query_row(
                "SELECT item_id FROM sync_name_backing WHERE domain='credential' AND name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn set_time(&self, name: &str, time: i64) {
        // Creation time decides the winner independently of wall time and random IDs.
        assert_eq!(
            self.sql
                .execute(
                    "UPDATE sync_owned_items SET created_at_ms=?2 WHERE name=?1",
                    params![name, time]
                )
                .unwrap(),
            1
        );
    }

    async fn close(&mut self) {
        assert!(self.worker.is_none());
        // A cancelled worker can still own the store until its blocking job returns.
        bounded(async {
            while Arc::strong_count(&self.store) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        drop(self.store.0.take().unwrap());
    }

    fn reopen(&mut self, key: [u8; 32]) {
        assert!(self.store.0.is_none());
        self.store.0 = Some(Arc::new(
            EncryptedStore::open(
                sqlite(&self.fixture.store_path()),
                MasterKey::from_bytes(key),
            )
            .unwrap(),
        ));
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        assert!(self.store.0.is_none());
        let root = self.fixture.data_dir.parent().unwrap();
        let key = root.join("fixture.key");
        if !key.exists() {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&key)
                .unwrap()
                .write_all("2a".repeat(32).as_bytes())
                .unwrap();
        }
        let mut cmd = cortexkit_test_support::dev_command(cortexkit_test_support::ckdev_binary(
            env!("CARGO_BIN_EXE_ck-auth"),
        ));
        isolated_cli::isolate_in(&mut cmd, &root.join("cli-home"))
            .arg("--data-dir")
            .arg(&self.fixture.data_dir)
            .arg("--key-path")
            .arg(key)
            .args(args)
            .output()
            .unwrap()
    }

    fn floor(&self, writer: &Self) -> u64 {
        let feedback = self
            .store
            .sync_feedback_for(&writer.fingerprint, &writer.stream)
            .unwrap();
        serde_json::to_value(feedback).unwrap()["floor"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn delivered(&self, reader: &Self) -> bool {
        self.sql.query_row("SELECT EXISTS (SELECT 1 FROM sync_peers WHERE fingerprint=?1 AND delivered_generation != '0')",
            [&reader.fingerprint], |r| r.get(0)).unwrap()
    }

    fn condition(&self, fingerprint: &str, reason: &str) -> bool {
        self.sql.query_row("SELECT EXISTS (SELECT 1 FROM sync_conditions WHERE fingerprint=?1 AND reason=?2 AND active=1)",
            [fingerprint, reason], |r| r.get(0)).unwrap()
    }

    fn status(&self, key: [u8; 32]) -> SyncStatus {
        SyncStatus::read(&self.fixture.store_path(), &MasterKey::from_bytes(key)).unwrap()
    }

    fn rotate_and_reopen(&mut self, next: [u8; 32]) {
        assert!(self.store.0.is_none());
        let db = sqlite(&self.fixture.store_path());
        let mut offline = EncryptedStore::open(db, MasterKey::from_bytes(FIXTURE_KEY)).unwrap();
        offline
            .rotate_master_key(MasterKey::from_bytes(next))
            .unwrap();
        drop(offline);
        self.reopen(next);
    }

    fn sudo(&self, value: &str) -> Vec<u8> {
        self.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let material = SecretMaterial::LocalProgram(Secret::new(value.into()));
        self.store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: "sudo-fixture".into(),
                    kind: "local_program".into(),
                    host: None,
                    path_prefix: None,
                    location: None,
                    origin: None,
                    rules: None,
                    origins: None,
                    program: Some("sudo".into()),
                    r#use: Some("sudo_password".into()),
                    targets: Some(json!([{"user":"root"}])),
                    material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                },
                "operator",
            )
            .unwrap();
        self.sudo_envelope()
    }

    fn sudo_envelope(&self) -> Vec<u8> {
        self.sql
            .query_row(
                "SELECT envelope FROM agent_secrets WHERE name='sudo-fixture'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
}

struct Mesh<const N: usize> {
    vaults: [Vault; N],
    hub: HubFixture,
    _root: TestTempDir,
}

impl<const N: usize> Mesh<N> {
    async fn new(test: &str) -> Self {
        Self::open(test, false).await
    }

    async fn open(test: &str, legacy: bool) -> Self {
        let root = temp_root(test);
        let mut vaults = Vec::new();
        for index in 0..N {
            vaults.push(Vault::new(&root, index, legacy).await);
        }
        let vaults: [Vault; N] = vaults.try_into().ok().unwrap();
        for vault in &vaults {
            vault.roster(
                &vaults
                    .iter()
                    .filter(|v| v.box_id != vault.box_id)
                    .collect::<Vec<_>>(),
            );
        }
        Self {
            vaults,
            hub: HubFixture::default(),
            _root: root,
        }
    }

    async fn start_all(&mut self) {
        for vault in &mut self.vaults {
            vault.start(&self.hub);
        }
        observe(&self.vaults.each_ref(), || {
            self.vaults.iter().all(|reader| {
                self.vaults
                    .iter()
                    .filter(|writer| reader.box_id != writer.box_id)
                    .all(|writer| reader.floor(writer) > 0 && writer.delivered(reader))
            })
        })
        .await;
    }
}

fn record(value: &str) -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::Opaque,
        "fixture",
        value.as_bytes().to_vec(),
        None,
    )
}

/// Subscribe first so a commit between the check and await cannot be lost.
#[track_caller]
fn observe<'a>(
    vaults: &[&Vault],
    mut ready: impl FnMut() -> bool + 'a,
) -> impl std::future::Future<Output = ()> + 'a {
    let mut writes: Vec<_> = vaults.iter().map(|v| v.store.subscribe_writes()).collect();
    bounded(async move {
        while !ready() {
            let mut events: Vec<_> = writes
                .iter_mut()
                .map(|watch| Box::pin(watch.changed()))
                .collect();
            poll_fn(|cx| {
                for event in &mut events {
                    if let Poll::Ready(result) = event.as_mut().poll(cx) {
                        result.unwrap();
                        return Poll::Ready(());
                    }
                }
                Poll::Pending
            })
            .await;
        }
    })
}

#[track_caller]
fn bounded<F: Future>(event: F) -> impl Future<Output = F::Output> {
    let caller = std::panic::Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(45), event)
            .await
            .unwrap_or_else(|_| panic!("sync observation at {caller} did not arrive"))
    }
}

#[track_caller]
fn wait_duplicate<'a>(
    vaults: &[&'a Vault],
    ids: [&'a str; 2],
) -> impl std::future::Future<Output = ()> + 'a {
    let vaults = vaults.to_vec();
    observe(&vaults.clone(), move || {
        vaults.iter().all(|v| {
            v.conflict(NAME).is_some_and(|c| {
                c.candidates.len() == 2
                    && ids.iter().all(|id| {
                        c.candidates
                            .iter()
                            .any(|candidate| candidate.item_id == *id)
                    })
            })
        })
    })
}

#[track_caller]
fn wait_single<'a>(
    vaults: &[&'a Vault],
    name: &'a str,
    value: &'a str,
    winner: &'a str,
) -> impl std::future::Future<Output = ()> + 'a {
    let vaults = vaults.to_vec();
    observe(&vaults.clone(), move || {
        vaults.iter().map(|v| v.owned(name).len()).sum::<usize>() == 1
            && vaults.iter().all(|v| {
                v.serves(name, value)
                    && v.conflict(name).is_none()
                    && v.backing(name).as_deref() == Some(winner)
            })
    })
}

#[tokio::test]
async fn concurrent_edits_list_both_ids_and_cli_resolves_the_selected_value() {
    let mut mesh = Mesh::<3>::new("sync-concurrent-edits").await;
    mesh.vaults[0].create(NAME, "shared original");
    mesh.vaults[0].create(OTHER, "other name");
    mesh.start_all().await;
    let [a, b, c] = &mut mesh.vaults;
    let original = a.item(NAME);
    let wrong = a.item(OTHER);
    b.stop();
    a.edit(NAME, "writer A");
    b.edit(NAME, "writer B");
    assert_eq!(a.owned(NAME), vec![(original.clone(), 2)]);
    let second = b.item(NAME);
    b.start(&mesh.hub);
    wait_duplicate(&[a, b, c], [&original, &second]).await;
    for v in [&*a, &*b, &*c] {
        let conflict = v.conflict(NAME).unwrap();
        assert_eq!(
            conflict
                .candidates
                .iter()
                .find(|p| p.item_id == original)
                .unwrap()
                .owner,
            a.box_id
        );
        assert_eq!(
            conflict
                .candidates
                .iter()
                .find(|p| p.item_id == second)
                .unwrap()
                .owner,
            b.box_id
        );
        assert_eq!(conflict.candidates.iter().filter(|p| p.in_use).count(), 1);
    }

    c.stop();
    let id = format!("credential:{NAME}");
    c.close().await;
    let unchanged = [
        "audit_log",
        "credentials",
        "sync_replace_notes",
        "sync_owned_items",
    ];
    let before = unchanged.map(|table| table_rows(c, table));
    for rejected in [&wrong, &"0".repeat(32)] {
        let out = c.cli(&["sync", "resolve", "--id", &id, "--keep", rejected]);
        assert!(!out.status.success());
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains("not_found"), "{error}");
    }
    assert!(unchanged.map(|table| table_rows(c, table)) == before);
    let out = c.cli(&["sync", "resolve", "--id", &id, "--keep", &second]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout == b"resolved\n");
    let after_resolve = unchanged.map(|table| table_rows(c, table));
    let stale = c.cli(&["sync", "resolve", "--id", &id, "--keep", &original]);
    assert!(!stale.status.success());
    let error = String::from_utf8_lossy(&stale.stderr);
    assert!(error.contains("not_found"), "{error}");
    assert!(unchanged.map(|table| table_rows(c, table)) == after_resolve);
    c.reopen(FIXTURE_KEY);
    let resolved = c.item(NAME);
    assert_ne!(
        resolved, second,
        "a vault cannot own the selected peer item"
    );
    c.start(&mesh.hub);
    wait_single(&[a, b, c], NAME, "writer B", &resolved).await;
}

#[tokio::test]
async fn an_owner_delete_does_not_remove_a_concurrent_peer_edit() {
    let mut mesh = Mesh::<3>::new("sync-delete-vs-edit").await;
    mesh.vaults[0].create(NAME, "old");
    mesh.start_all().await;
    let [a, b, c] = &mut mesh.vaults;
    b.stop();
    let floor = c.floor(a);
    a.store
        .remove_audited(NAME, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    b.edit(NAME, "concurrent edit");
    observe(&[c], || {
        c.floor(a) > floor && matches!(c.store.get(NAME), Err(StoreOpError::NotFound))
    })
    .await;
    let winner = b.item(NAME);
    b.start(&mesh.hub);
    wait_single(&[a, b, c], NAME, "concurrent edit", &winner).await;
}

#[tokio::test]
async fn concurrent_picks_survive_in_both_arrival_orders_and_an_edit_resolves_them() {
    for [first, second] in [[0, 1], [1, 0]] {
        let mut mesh = Mesh::<3>::new("sync-concurrent-picks").await;
        mesh.vaults[0].create(NAME, "first candidate");
        mesh.vaults[1].create(NAME, "second candidate");
        mesh.vaults[0].set_time(NAME, 100);
        mesh.vaults[1].set_time(NAME, 200);
        let ids = [mesh.vaults[0].item(NAME), mesh.vaults[1].item(NAME)];
        mesh.start_all().await;
        wait_duplicate(&mesh.vaults.each_ref(), [&ids[0], &ids[1]]).await;
        // The two computers with a value of their own go on with it. The third had none.
        assert!(mesh.vaults[0].serves(NAME, "first candidate"));
        assert!(mesh.vaults[1].serves(NAME, "second candidate"));
        assert!(ids.contains(&mesh.vaults[2].backing(NAME).unwrap()));

        for (i, keep) in ids.iter().enumerate() {
            let vault = &mut mesh.vaults[i];
            vault.stop();
            vault
                .store
                .resolve_sync_candidate(
                    &SyncResolve {
                        id: format!("credential:{NAME}"),
                        keep: keep.clone(),
                        candidates: None,
                    },
                    "fixture",
                )
                .unwrap();
            assert_eq!(vault.owned(NAME), vec![(keep.clone(), 2)]);
            assert!(vault.conflict(NAME).is_none());
        }
        let first_floor = mesh.vaults[2].floor(&mesh.vaults[first]);
        mesh.vaults[first].start(&mesh.hub);
        let reader = &mesh.vaults[2];
        observe(&[reader], || {
            reader.floor(&mesh.vaults[first]) > first_floor
                && reader.conflict(NAME).is_none()
                && reader.backing(NAME).as_deref() == Some(&ids[first])
        })
        .await;
        mesh.vaults[second].start(&mesh.hub);
        wait_duplicate(&mesh.vaults.each_ref(), [&ids[0], &ids[1]]).await;

        let reader = &mesh.vaults[2];
        reader.edit(NAME, "edited duplicate");
        let winner = reader.item(NAME);
        wait_single(&mesh.vaults.each_ref(), NAME, "edited duplicate", &winner).await;
    }
}

#[tokio::test]
async fn equal_payloads_merge_without_rewriting_equal_rows_and_keep_earliest_metadata() {
    let mut mesh = Mesh::<3>::new("sync-equal-payloads").await;
    mesh.start_all().await;
    let [a, b, c] = &mut mesh.vaults;
    a.stop();
    b.stop();
    let same = "opaque:fully-equal";
    let with_metadata = "opaque:metadata";
    for (vault, time, expiry) in [(&*a, 100, 1_900_000_000_000), (&*b, 200, 1_999_000_000_000)] {
        vault.create(same, "equal material");
        vault.set_time(same, time);
        let mut row = record("equal material");
        row.expires_at_ms = Some(expiry);
        vault.store.create(with_metadata, &row).unwrap();
        vault.set_time(with_metadata, time);
    }
    let versions = [
        a.store.get(same).unwrap().record_version,
        b.store.get(same).unwrap().record_version,
    ];
    let incumbent = b.store.credential_incarnation(with_metadata).unwrap();
    let equal_winner = a.item(same);
    let metadata_winner = a.item(with_metadata);
    a.start(&mesh.hub);
    b.start(&mesh.hub);
    wait_single(&[a, b, c], same, "equal material", &equal_winner).await;
    wait_single(
        &[a, b, c],
        with_metadata,
        "equal material",
        &metadata_winner,
    )
    .await;
    for (vault, version) in [&*a, &*b].into_iter().zip(versions) {
        assert_eq!(vault.store.get(same).unwrap().record_version, version);
    }
    assert_eq!(
        b.store.credential_incarnation(with_metadata).unwrap(),
        incumbent
    );
    for vault in [&*a, &*b, &*c] {
        assert_eq!(
            vault.store.get(with_metadata).unwrap().expires_at_ms,
            Some(1_900_000_000_000)
        );
    }
}

#[tokio::test]
async fn an_intermediate_equal_list_does_not_erase_a_later_distinct_value() {
    for intermediate in [true, false] {
        let mut mesh = Mesh::<3>::new("sync-intermediate-equality").await;
        let [a, b, c] = &mut mesh.vaults;
        // C can receive from both writers while the writers cannot acknowledge each other.
        a.roster(&[c]);
        b.roster(&[c]);
        b.create(NAME, "Y");
        b.set_time(NAME, 100);
        let y = b.item(NAME);
        b.start(&mesh.hub);
        c.start(&mesh.hub);
        observe(&[c], || c.backing(NAME).as_deref() == Some(&y)).await;

        a.create(NAME, "Y");
        a.set_time(NAME, 200);
        let z = a.item(NAME);
        if intermediate {
            a.start(&mesh.hub);
            observe(&[c], || c.floor(a) > 0).await;
            let held = serde_json::to_value(
                c.store
                    .sync_feedback_for(&a.fingerprint, &a.stream)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(held["held"], json!([{"item_id":z, "version":1}]));
            assert!(c.conflict(NAME).is_none());
        }
        a.edit(NAME, "Z");
        if !intermediate {
            a.start(&mesh.hub);
        }
        wait_duplicate(&[c], [&y, &z]).await;
        a.stop();
        b.stop();
        a.roster(&[b, c]);
        b.roster(&[a, c]);
        a.start(&mesh.hub);
        b.start(&mesh.hub);
        wait_duplicate(&[a, b, c], [&y, &z]).await;
        assert!(a.serves(NAME, "Z") && b.serves(NAME, "Y") && c.serves(NAME, "Y"));
        assert!(b.owned(NAME).iter().any(|(id, _)| id == &y));
        assert_eq!(a.owned(NAME), vec![(z, 2)]);
    }
}

#[tokio::test]
async fn first_start_merges_equal_rows_retains_distinct_values_and_repairs_corruption() {
    let mut mesh = Mesh::<2>::open("sync-first-start", true).await;
    let equal = "opaque:legacy-equal";
    let sudo = [
        mesh.vaults[0].sudo("local fixture A"),
        mesh.vaults[1].sudo("local fixture B"),
    ];
    for (vault, time, value) in [
        (&mesh.vaults[0], 101, "earliest"),
        (&mesh.vaults[1], 102, "later"),
    ] {
        for (name, value) in [
            (NAME, value),
            (equal, "equal legacy"),
            (OTHER, "repair value"),
        ] {
            vault.create(name, value);
        }
        vault
            .sql
            .execute(
                "UPDATE credentials SET created_at_ms=?1 WHERE credential_id IN (?2,?3)",
                params![time, NAME, equal],
            )
            .unwrap();
    }
    mesh.vaults[0]
        .sql
        .execute(
            "UPDATE credentials SET envelope=X'00' WHERE credential_id=?1",
            [OTHER],
        )
        .unwrap();
    for vault in &mut mesh.vaults {
        vault.close().await;
        EncryptedStore::migrate(&sqlite(&vault.fixture.store_path())).unwrap();
        vault.reopen(FIXTURE_KEY);
    }
    let [a, b] = &mesh.vaults;
    let (a_id, b_id) = (a.item(NAME), b.item(NAME));
    let win_equal = a.item(equal);
    let repair = b.item(OTHER);
    assert!(a.owned(OTHER).is_empty());
    assert!(a.store.get(OTHER).is_err());
    mesh.start_all().await;
    let [a, b] = &mesh.vaults;
    wait_duplicate(&[a, b], [&a_id, &b_id]).await;
    wait_single(&[a, b], equal, "equal legacy", &win_equal).await;
    wait_single(&[a, b], OTHER, "repair value", &repair).await;
    for ((vault, own), envelope) in [(a, "earliest"), (b, "later")].into_iter().zip(sudo) {
        assert!(vault.serves(NAME, own));
        let listed = vault.conflict(NAME).unwrap();
        assert_eq!(
            listed
                .candidates
                .iter()
                .map(|p| p.created_at_ms)
                .collect::<Vec<_>>(),
            [101, 102]
        );
        assert!(
            vault.sudo_envelope() == envelope,
            "sync rewrote a local program secret"
        );
    }
    let repaired: i64 = a
        .sql
        .query_row(
            "SELECT count(*) FROM audit_log WHERE op='sync_repair' AND credential_id=?1",
            [OTHER],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(repaired, 1);
}

#[tokio::test]
async fn unreadable_owned_value_keeps_the_peers_copy_but_does_not_block_ended() {
    let mut mesh = Mesh::<2>::new("sync-unreadable-owned").await;
    mesh.vaults[0].create(NAME, "peers keep this");
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    assert!(b.serves(NAME, "peers keep this"));
    a.stop();
    let last = mesh.hub.sync_revision(&a.box_id, &b.box_id).unwrap();
    assert_eq!(
        a.sql
            .execute(
                "UPDATE sync_owned_items SET envelope=X'00' WHERE name=?1",
                [NAME]
            )
            .unwrap(),
        1
    );
    a.start(&mesh.hub);
    observe(&[a], || a.condition(&b.fingerprint, "own_item_unreadable")).await;
    assert_eq!(mesh.hub.sync_revision(&a.box_id, &b.box_id), Some(last));
    assert!(b.serves(NAME, "peers keep this"));
    a.store.set_login_sharing_audited(false, "fixture").unwrap();
    bounded(
        mesh.hub
            .wait_for_sync_entry(&a.box_id, &b.box_id, &b.store, last, |entry| {
                entry["kind"] == "ended"
            }),
    )
    .await;
    assert!(a
        .status(FIXTURE_KEY)
        .peers
        .iter()
        .any(|peer| peer.fingerprint == b.fingerprint
            && peer
                .conditions
                .iter()
                .any(|reason| reason == "own_item_unreadable")));
    assert!(b.serves(NAME, "peers keep this"));
}

#[tokio::test]
async fn rotated_vault_reopens_its_frozen_list_and_duplicate_without_the_old_key() {
    let mut mesh = Mesh::<2>::new("sync-rotated-reopen").await;
    let [a, b] = &mesh.vaults;
    a.create(NAME, "first candidate");
    b.create(NAME, "second candidate");
    a.set_time(NAME, 100);
    b.set_time(NAME, 200);
    let ids = [a.item(NAME), b.item(NAME)];
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    wait_duplicate(&[a, b], [&ids[0], &ids[1]]).await;
    a.stop();
    b.stop();
    let frozen = mesh
        .hub
        .open_sync_entry(&b.box_id, &a.box_id, &a.store)
        .unwrap();
    let floors = [a.floor(b), b.floor(a)];
    let version = a.store.get(NAME).unwrap().record_version;
    let key_id = a.store.ensure_sync_key().unwrap().key_id();
    a.close().await;
    a.rotate_and_reopen([43; 32]);

    assert_eq!(a.store.ensure_sync_key().unwrap().key_id(), key_id);
    assert_eq!(a.owned(NAME), vec![(ids[0].clone(), 1)]);
    assert_eq!(a.store.get(NAME).unwrap().record_version, version);
    assert_eq!([a.floor(b), b.floor(a)], floors);
    let reopened = mesh
        .hub
        .open_sync_entry(&b.box_id, &a.box_id, &a.store)
        .unwrap();
    assert!(
        reopened == frozen,
        "the rotated key could not open the frozen list"
    );
    let pick = a
        .conflict(NAME)
        .unwrap()
        .candidates
        .into_iter()
        .find(|p| p.item_id == ids[1])
        .unwrap();
    a.store
        .resolve_sync_candidate(
            &SyncResolve {
                id: format!("credential:{NAME}"),
                keep: pick.item_id,
                candidates: None,
            },
            "fixture",
        )
        .unwrap();
    let winner = a.item(NAME);
    a.start(&mesh.hub);
    b.start(&mesh.hub);
    wait_single(&[a, b], NAME, "second candidate", &winner).await;
    assert!(a.status([43; 32]).peers.iter().all(|peer| !peer
        .conditions
        .iter()
        .any(|reason| reason == "own_item_unreadable")));
}

#[tokio::test]
async fn removing_an_unreadable_writer_preserves_its_rows_and_reports_failed_handover() {
    let mut mesh = Mesh::<3>::new("sync-removed-unreadable").await;
    let [_, b, c] = &mesh.vaults;
    b.create(NAME, "other writer");
    c.create(NAME, "removed writer");
    c.create(OTHER, "only the removed writer");
    c.set_time(NAME, 100);
    b.set_time(NAME, 200);
    let ids = [b.item(NAME), c.item(NAME)];
    mesh.start_all().await;
    let [a, b, c] = &mut mesh.vaults;
    wait_duplicate(&[a, b, c], [&ids[0], &ids[1]]).await;
    assert!(a.serves(OTHER, "only the removed writer"));
    let alone_version = a.store.get(OTHER).unwrap().record_version;
    a.stop();
    c.stop();
    a.close().await;
    assert_eq!(
        a.sql
            .execute(
                "UPDATE sync_retained_lists SET envelope=X'00' WHERE fingerprint=?1",
                [&c.fingerprint]
            )
            .unwrap(),
        1
    );
    a.rotate_and_reopen([44; 32]);
    assert!(a.condition(&c.fingerprint, "retained_unreadable"));
    a.roster(&[b]);
    a.start(&mesh.hub);
    observe(&[a], || a.condition(&c.fingerprint, "handover_unavailable")).await;
    b.edit(NAME, "other writer updated");
    observe(&[a], || a.serves(NAME, "other writer updated")).await;
    assert!(a.serves(OTHER, "only the removed writer"));
    assert_eq!(a.store.get(OTHER).unwrap().record_version, alone_version);
    assert!(a.owned(NAME).is_empty() && a.owned(OTHER).is_empty());
    let status = a.status([44; 32]);
    let former = status
        .peers
        .iter()
        .find(|peer| peer.fingerprint == c.fingerprint)
        .unwrap();
    assert_eq!(former.bound, Some(false));
    for reason in ["retained_unreadable", "handover_unavailable"] {
        assert!(former.conditions.iter().any(|r| r == reason));
    }
}

#[tokio::test]
async fn replacing_the_sync_key_restarts_lists_with_old_entries_still_in_the_hub() {
    let mut mesh = Mesh::<2>::new("sync-replaced-key").await;
    mesh.vaults[0].create(OTHER, "existing owned item");
    mesh.vaults[1].create(NAME, "old key list");
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    let key_id = a.store.ensure_sync_key().unwrap().key_id();
    let old = mesh.hub.sync_revision(&b.box_id, &a.box_id).unwrap();
    assert!(mesh
        .hub
        .open_sync_entry(&b.box_id, &a.box_id, &a.store)
        .is_some());
    let owned = a.owned(OTHER);
    let old_floor = a.floor(b);
    a.stop();
    b.stop();
    a.close().await;
    assert_eq!(
        a.sql
            .execute(
                "UPDATE credentials SET envelope=X'00' WHERE credential_id=?1",
                [SYNC_KEY_RECORD_ID]
            )
            .unwrap(),
        1
    );
    assert_eq!(mesh.hub.sync_revision(&b.box_id, &a.box_id), Some(old));
    a.reopen(FIXTURE_KEY);
    a.start(&mesh.hub);
    observe(&[a], || a.condition(&b.fingerprint, "list_rejected")).await;
    assert_eq!(a.floor(b), old_floor);
    assert!(a.serves(NAME, "old key list"));
    b.edit(NAME, "new key list");
    b.start(&mesh.hub);
    observe(&[a], || a.serves(NAME, "new key list")).await;
    let replacement = a.store.ensure_sync_key().unwrap().key_id();
    assert_ne!(replacement, key_id);
    assert!(mesh.hub.sync_revision(&b.box_id, &a.box_id).unwrap() > old);
    assert_eq!(a.owned(OTHER), owned);
    let status = a.status(FIXTURE_KEY);
    assert!(!status.recovery_pending);
    assert!(status.abandon_id.is_none());
    a.create("opaque:after-replacement", "new key publishes too");
    observe(&[b], || {
        b.serves("opaque:after-replacement", "new key publishes too")
    })
    .await;
}

#[tokio::test]
async fn sync_peer_with_an_absent_key_cannot_receive_the_list() {
    let mut mesh = Mesh::<2>::new("sync-binding-without-key").await;
    let [a, b] = &mut mesh.vaults;
    a.create(NAME, "only the verified recipient");
    a.start(&mesh.hub);
    // Both watcher snapshots already list B, but B has not published a key yet.
    observe(&[a], || a.condition(&b.fingerprint, "key_missing")).await;
    assert!(!a.store.sync_degraded().unwrap());
    assert_eq!(mesh.hub.sync_revision(&a.box_id, &b.box_id), None);
    b.start(&mesh.hub);
    observe(&[b], || b.serves(NAME, "only the verified recipient")).await;
}

#[tokio::test]
async fn binding_with_a_substituted_signer_cannot_receive_the_list() {
    let mut mesh = Mesh::<3>::new("sync-substituted-signer").await;
    let [a, b, c] = &mut mesh.vaults;
    b.start(&mesh.hub);
    c.start(&mesh.hub);
    observe(&[c], || c.floor(b) > 0).await;
    // B has a signed key at the hub, but A's binding names a different signer.
    a.create(NAME, "only the verified recipient");
    let mut substituted = a.roster(&[b]);
    substituted["peers"][0]["key_record"]["keys"]["fleet_record_ed25519"]["pub"] = json!(a.stream);
    for op in [WATCH, KEYS] {
        a.callosum
            .answer(TARGET_MODULE, op, Reply::Watch(substituted.clone()));
    }
    a.start(&mesh.hub);
    observe(&[a], || a.condition(&b.fingerprint, "key_unverified")).await;
    assert_eq!(mesh.hub.sync_revision(&a.box_id, &b.box_id), None);
    assert!(matches!(b.store.get(NAME), Err(StoreOpError::NotFound)));

    let roster = a.roster(&[b]);
    assert_eq!(a.callosum.watch_snapshot(Some(roster)).await, 2);
    observe(&[b], || b.serves(NAME, "only the verified recipient")).await;
}

fn sign_list(vault: &Vault, body: &str) -> String {
    let meta = vault.store.meta(RECORD_KEY_ID).unwrap();
    let snapshot = vault
        .store
        .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
        .unwrap();
    let signer = std::str::from_utf8(snapshot.record.payload.expose()).unwrap();
    sign_ed25519(signer, &sync_seal::list_signing_input(body))
        .unwrap()
        .signature_b64
}

#[tokio::test]
async fn invalid_hub_envelopes_are_counted_without_applying_rows_or_advancing_the_floor() {
    let mut mesh = Mesh::<2>::new("sync-invalid-envelopes").await;
    mesh.vaults[0].create(NAME, "already applied");
    mesh.start_all().await;
    let [a, b] = &mut mesh.vaults;
    let baseline_floor = b.floor(a);
    let before = mesh.hub.sync_revision(&a.box_id, &b.box_id).unwrap();
    b.stop();
    a.edit(NAME, "valid next value");
    let plaintext = bounded(mesh.hub.wait_for_sync_entry(
        &a.box_id,
        &b.box_id,
        &b.store,
        before,
        |entry| entry["items"][0]["version"] == 2,
    ))
    .await;
    a.stop();
    let recipient_key = b.store.ensure_sync_key().unwrap();
    let row_snapshot = ["credentials", "sync_retained_lists", "audit_log"];
    let unchanged = row_snapshot.map(|table| table_rows(b, table));
    let key = format!("{}.{}", a.box_id, b.box_id);
    let count = |reader: &Vault| -> i64 {
        reader
            .sql
            .query_row(
                "SELECT count FROM sync_conditions WHERE fingerprint=?1 AND reason='list_rejected'",
                [&a.fingerprint],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
            .unwrap_or(0)
    };
    let mut original = None;
    for fault in [
        "wrong signer",
        "other recipient",
        "changed ciphertext",
        "other generation",
        "changed AAD bytes",
    ] {
        let prior_count = count(b);
        mesh.hub
            .rewrite_sync_entry(&key, |prior| {
                let original = original.get_or_insert_with(|| prior.unwrap().to_vec());
                let mut outer: Value = serde_json::from_slice(original).unwrap();
                let body = outer["body"].as_str().unwrap();
                if fault == "wrong signer" {
                    outer["signature_b64"] = json!(sign_list(b, body));
                } else {
                    let mut body: Value = serde_json::from_str(body).unwrap();
                    let mut aad: Value =
                        serde_json::from_str(body["aad"].as_str().unwrap()).unwrap();
                    match fault {
                        "other recipient" => {
                            aad["recipient_box"] = json!("f".repeat(32));
                            let aad = serde_json::to_string(&aad).unwrap();
                            // Keep the content decryptable by B so only the address check can refuse it.
                            let sealed = sync_seal::seal(
                                &recipient_key,
                                &serde_json::to_vec(&plaintext).unwrap(),
                                aad.as_bytes(),
                            )
                            .unwrap();
                            body["aad"] = json!(aad);
                            body["enc_b64"] = json!(STANDARD.encode(sealed.encapsulation));
                            body["ciphertext_b64"] = json!(STANDARD.encode(sealed.ciphertext));
                        }
                        "changed ciphertext" => {
                            let mut bytes = STANDARD
                                .decode(body["ciphertext_b64"].as_str().unwrap())
                                .unwrap();
                            // Change the last ciphertext byte, before the 16-byte tag.
                            let last = bytes.len() - 17;
                            bytes[last] ^= 1;
                            body["ciphertext_b64"] = json!(STANDARD.encode(bytes));
                        }
                        "other generation" => {
                            // Additional authenticated data binds the list generation, not an item id.
                            aad["generation"] = json!("99");
                            body["aad"] = json!(serde_json::to_string(&aad).unwrap());
                        }
                        "changed AAD bytes" => {
                            // Equivalent parsed fields still cannot authenticate different bytes.
                            body["aad"] = json!(format!("{} ", body["aad"].as_str().unwrap()));
                        }
                        _ => unreachable!(),
                    }
                    let body = serde_json::to_string(&body).unwrap();
                    outer["signature_b64"] = json!(sign_list(a, &body));
                    outer["body"] = json!(body);
                }
                serde_json::to_vec(&outer).unwrap()
            })
            .await;
        if b.worker.is_none() {
            b.start(&mesh.hub);
        }
        observe(&[b], || count(b) > prior_count).await;
        assert_eq!(count(b), prior_count + 1, "{fault}");
        assert_eq!(b.floor(a), baseline_floor, "{fault}");
        assert!(
            row_snapshot.map(|table| table_rows(b, table)) == unchanged,
            "{fault}"
        );
    }
    mesh.hub
        .rewrite_sync_entry(&key, |_| original.unwrap())
        .await;
    observe(&[b], || b.serves(NAME, "valid next value")).await;
    assert!(b.floor(a) > baseline_floor);
}

fn table_rows(vault: &Vault, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let mut query = vault
        .sql
        .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
        .unwrap();
    let columns = query.column_count();
    query
        .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test]
async fn failed_and_noop_transactions_do_not_move_sync_or_row_state_and_retry_once() {
    let mesh = Mesh::<2>::new("sync-apply-transaction").await;
    let [a, b] = &mesh.vaults;
    let first = "1".repeat(32);
    let second = "2".repeat(32);
    let name = "rollback-fixture";
    let receive = |generation: u64, expiry, path: &str, value: &str, notes: Value| {
        let material = SecretMaterial::ApiKey(Secret::new(value.as_bytes().to_vec()));
        let list = json!({"kind":"list", "generation":generation.to_string(), "notes":notes,
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]},
        "items":[
            {"item_id":first,"owner":a.box_id,"name":{"domain":"credential","id":NAME},
                "version":generation,"created_at_ms":100,"value":{"kind":"opaque","payload":STANDARD.encode(value),"provider_ids":[],"expires_at_ms":expiry}},
            {"item_id":second,"owner":a.box_id,"name":{"domain":"secret","id":name},
                "version":generation,"created_at_ms":100,"value":{"kind":"agent_api_key","scope":{
                    "host":"x.test","path_prefix":path,"location":"authorization_bearer"},
                    "material":STANDARD.encode(deposit_plaintext(&material).expose())}}
        ]});
        b.store.apply_verified_sync_list(
            &SyncReadContext {
                fingerprint: &a.fingerprint,
                stream_key: &a.stream,
                writer_box: &a.box_id,
                own_box: &b.box_id,
                generation,
            },
            &serde_json::to_vec(&list).unwrap(),
        )
    };
    let expiry = 1_900_000_000_000_i64;
    assert_eq!(
        receive(1, expiry, "/before", "initial", json!([])).unwrap(),
        SyncApplyOutcome::Applied
    );
    // An ineligible prior token can leave a credential_token_ends row for apply to clear.
    assert_eq!(b.sql.execute("INSERT INTO credential_token_ends (credential_id, incarnation, record_version, ends_at_ms)
        SELECT credential_id, incarnation, record_version, ?2 FROM credentials WHERE credential_id=?1", params![NAME, expiry]).unwrap(), 1);
    assert_eq!(b.sql.execute("INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
        scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
        SELECT 'grant', name, incarnation, 'owner', 'head', 'ref', 'scope', 'once', 0, 0, 'hash'
        FROM agent_secrets WHERE name=?1", [name]).unwrap(), 1);
    assert_eq!(b.sql.execute("INSERT INTO secret_pending_requests (request_id, request_kind, secret_name, incarnation,
        member_id, statement_bytes, statement_sha256, request_expires_at_ms)
        SELECT 'delete', 'delete', name, incarnation, 'member', x'00', 'hash', ?2
        FROM agent_secrets WHERE name=?1
        UNION ALL
        SELECT 'approve', 'approve', name, incarnation, 'member', x'00', 'hash', ?2
        FROM agent_secrets WHERE name=?1", params![name, expiry]).unwrap(), 2);
    let pending_delete = || {
        b.sql.query_row(
        "SELECT request_kind, incarnation FROM secret_pending_requests WHERE request_id='delete'", [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    ).unwrap()
    };
    let old_delete = pending_delete();
    let tables = [
        "credentials",
        "agent_secrets",
        "credential_token_ends",
        "secret_grants",
        "secret_pending_requests",
        "sync_retained_lists",
        "sync_state",
        "sync_peers",
        "sync_owned_items",
        "sync_name_backing",
        "sync_replace_notes",
        "sync_deletion_memory",
        "audit_log",
    ];
    let before = tables.map(|table| table_rows(b, table));
    let unchanged = || {
        for (table, rows) in tables.iter().zip(&before) {
            assert!(table_rows(b, table) == *rows, "partial write in {table}");
        }
        assert_eq!(b.floor(a), 1);
    };

    // No hub workers are running. Abort a local edit after its row and sync effects.
    b.sql
        .execute_batch(
            "CREATE TRIGGER stop_local BEFORE INSERT ON audit_log
        WHEN NEW.op='put' BEGIN SELECT RAISE(ABORT, 'fixture local rollback'); END;",
        )
        .unwrap();
    assert!(b
        .store
        .overwrite_unconditional_audited(NAME, &record("local edit"), AuditCtx::admin(AuditOp::Put))
        .is_err());
    b.sql.execute_batch("DROP TRIGGER stop_local").unwrap();
    unchanged();
    b.store
        .invalidate_audited("opaque:absent", AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    unchanged();

    // The secret's audit comes after its cleanup and after the credential's first row effect.
    b.sql
        .execute_batch(
            "CREATE TRIGGER stop_apply BEFORE INSERT ON audit_log
        WHEN NEW.op='sync_apply' AND NEW.credential_id='secret|rollback-fixture'
        BEGIN SELECT RAISE(ABORT, 'fixture apply rollback'); END;",
        )
        .unwrap();
    let next = || {
        receive(
            2,
            expiry + 1,
            "/after",
            "changed",
            json!([{"owner":"3".repeat(32),"item_id":"4".repeat(32),"version":1}]),
        )
    };
    assert!(next().is_err());
    unchanged();
    b.sql.execute_batch("DROP TRIGGER stop_apply").unwrap();
    assert_eq!(next().unwrap(), SyncApplyOutcome::Applied);
    assert_eq!(next().unwrap(), SyncApplyOutcome::Replay);
    assert_eq!(b.floor(a), 2);
    assert_eq!(b.store.get(NAME).unwrap().expires_at_ms, Some(expiry + 1));
    assert!(table_rows(b, "credential_token_ends").is_empty());
    assert!(table_rows(b, "secret_grants").is_empty());
    assert_eq!(table_rows(b, "secret_pending_requests").len(), 1);
    assert_eq!(pending_delete(), old_delete);
    assert_eq!(
        table_rows(b, "audit_log").len(),
        before.last().unwrap().len() + 2
    );
}

#[tokio::test]
async fn the_hub_caps_the_sealed_value_not_the_plaintext_and_recovers_on_a_smaller_edit() {
    let mut mesh = Mesh::<2>::new("sync-sealed-size").await;
    mesh.start_all().await;
    let [a, b] = &mesh.vaults;
    let accepted = "x".repeat(145_000);
    a.create(NAME, &accepted);
    observe(&[b], || b.serves(NAME, &accepted)).await;
    let before = mesh.hub.sync_revision(&a.box_id, &b.box_id).unwrap();
    let floor = b.floor(a);
    a.edit(NAME, &"x".repeat(155_000));
    observe(&[a], || a.condition(&b.fingerprint, "list_too_large")).await;
    let target_key = b.store.ensure_sync_key().unwrap();
    let planned = a
        .store
        .prepare_sync_write(
            &SyncWriteTarget {
                fingerprint: &b.fingerprint,
                stream_key: &b.stream,
                box_id: &b.box_id,
                key: &target_key,
            },
            &a.box_id,
            &a.store.ensure_sync_key().unwrap().key_id(),
            true,
            true,
        )
        .unwrap()
        .unwrap();
    assert!(planned.plaintext().len() < 262_144);
    assert_eq!(mesh.hub.sync_revision(&a.box_id, &b.box_id), Some(before));
    assert_eq!(b.floor(a), floor);
    assert!(b.serves(NAME, &accepted));
    a.edit(NAME, "fits again");
    observe(&[a, b], || {
        b.serves(NAME, "fits again") && !a.condition(&b.fingerprint, "list_too_large")
    })
    .await;
}
