//! Whole-list sync through the daemon's hub workers and the in-process hub.
#![forbid(unsafe_code)]

#[path = "federation/support.rs"]
mod support;

use std::{
    future::{poll_fn, Future},
    panic::Location,
    path::Path,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use claustrum_daemon::test_access::hub_test_support::{HubFixture, RunningVault};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor, StoreError};
use credentials_core::{
    admin_approval::ApprovalContext,
    admin_ops::{
        self, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
        ADMIN_OP_SCHEMA_V3,
    },
    agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
    audit::{AuditCtx, AuditOp},
    deposit_cookie::DepositCookieOutcome,
    fleet::RECORD_KEY_ID,
    plan_detection::DetectedPlan,
    record::{CredentialKind, VaultRecord},
    secret::Secret,
    signing::public_key_ed25519,
    store::{
        EncryptedStore, SetCategoryMode, StoreOpError, SyncApplyOutcome, SyncReadContext,
        SyncRejection, SyncResolve, SyncResolveCandidate,
    },
    test_support::TestTempDir,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use support::{
    computer_identity, temp_root, HomeStore, Reply, SharedCallosumStandIn, VaultFixture,
    TARGET_MODULE,
};

const KEY: &str = "apikey:openrouter";
const AGENT: &str = "sync-fixture-secret";
const READ: &str = "callosum.paired_devices_read";
const WATCH: &str = "callosum.paired_devices_watch";
const KEYS: &str = "callosum.peer_keys_watch";
const PAIR: &str = "pair:1";
const HANG_GUARD: Duration = Duration::from_secs(45);

struct Vault {
    tasks: Option<RunningVault>,
    fixture: VaultFixture,
    callosum: SharedCallosumStandIn,
    store: Arc<EncryptedStore>,
    sql: Connection,
    own_key: String,
    fp: String,
    box_id: String,
    fleet_public: String,
}

#[derive(Clone)]
struct Peer {
    fp: String,
    box_id: String,
    fleet_public: String,
    pairing: &'static str,
    listed: bool,
    mapped: bool,
}

impl Vault {
    async fn new(root: &Path, index: usize) -> Self {
        let (own_key, fp) = computer_identity(index);
        let box_id = format!("{:032x}", index + 1);
        let root = root.join(format!("vault-{index}"));
        std::fs::create_dir(&root).unwrap();
        let callosum = SharedCallosumStandIn::start(&root).await;
        let fixture = VaultFixture::new(&root, "data", &fp, &callosum);
        let store = HomeStore::open(&fixture.data_dir).store;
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
        let fleet_public =
            public_key_ed25519(std::str::from_utf8(signer.record.payload.expose()).unwrap())
                .unwrap()
                .public_key_hex;
        let sql = Connection::open(fixture.store_path()).unwrap();
        Self {
            tasks: None,
            fixture,
            callosum,
            store,
            sql,
            own_key,
            fp,
            box_id,
            fleet_public,
        }
    }

    fn peer(&self) -> Peer {
        Peer {
            fp: self.fp.clone(),
            box_id: self.box_id.clone(),
            fleet_public: self.fleet_public.clone(),
            pairing: PAIR,
            listed: true,
            mapped: true,
        }
    }

    fn answer(&self, peers: &[Peer]) -> Value {
        let devices: Vec<_> = peers
            .iter()
            .map(|p| {
                json!({
                    "class": "computer", "fingerprint": p.fp, "pairing_id": p.pairing,
                    "shares": [{"share":"vault", "enabled":p.listed}]
                })
            })
            .collect();
        let keys: Vec<_> = peers
            .iter()
            .filter(|p| p.mapped)
            .map(|p| {
                json!({
                    "class": "computer", "fingerprint": p.fp, "pairing_id": p.pairing,
                    "machine_id": p.box_id,
                    "key_record": {"keys": {"fleet_record_ed25519": {"pub": p.fleet_public}}}
                })
            })
            .collect();
        let body =
            json!({"self":{"static_public_key_hex":self.own_key}, "devices":devices, "peers":keys});
        self.callosum
            .answer(TARGET_MODULE, READ, Reply::Ok(body.clone()));
        self.callosum
            .answer(TARGET_MODULE, WATCH, Reply::Watch(body.clone()));
        self.callosum
            .answer(TARGET_MODULE, KEYS, Reply::Watch(body.clone()));
        body
    }

    async fn view(&self, peers: &[Peer]) {
        let body = self.answer(peers);
        wait_until(|| self.callosum.saw_method(WATCH) && self.callosum.saw_method(KEYS)).await;
        assert_eq!(self.callosum.watch_snapshot(Some(body)).await, 2);
    }

    fn view_offline(&self, peers: &[Peer]) {
        self.answer(peers);
    }

    fn connect(&mut self, hub: &HubFixture) {
        assert!(self.tasks.is_none());
        self.tasks = Some(hub.start_vault(
            Arc::clone(&self.store),
            self.fixture.outbound.clone(),
            &self.box_id,
        ));
    }

    fn disconnect(&mut self) {
        assert!(self.tasks.take().is_some());
    }

    fn sharing(&self, enabled: bool) {
        self.store
            .set_login_sharing_audited(enabled, "sync-federation-test")
            .unwrap();
    }

    fn create(&self, name: &str, value: &str) {
        self.store.create(name, &key(value)).unwrap();
    }

    fn edit(&self, name: &str, value: &str) {
        self.store
            .overwrite_unconditional_audited(name, &key(value), AuditCtx::admin(AuditOp::Put))
            .unwrap();
    }

    fn delete(&self, name: &str) {
        self.store
            .remove_audited(name, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }

    fn has(&self, name: &str, value: Option<&str>) -> bool {
        match (self.store.get(name), value) {
            (Ok(row), Some(value)) => row.payload.expose() == value.as_bytes(),
            (Err(StoreOpError::NotFound), None) => true,
            (Ok(_), None) => false,
            (Err(StoreOpError::NotFound), Some(_)) => false,
            (Err(other), _) => panic!("unexpected store error for {name}: {other}"),
        }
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

    fn owned(&self, name: &str) -> Vec<(String, i64)> {
        self.sql
            .prepare("SELECT item_id, version FROM sync_owned_items WHERE name=?1 ORDER BY item_id")
            .unwrap()
            .query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn floor(&self, writer: &Vault) -> u64 {
        self.sql
            .query_row(
                "SELECT floor FROM sync_retained_lists WHERE fingerprint=?1 AND stream_key=?2",
                [&writer.fp, &writer.fleet_public],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .unwrap()
            .map_or(0, |value| value.parse().unwrap())
    }

    fn delivered(&self, reader: &Vault) -> u64 {
        self.sql
            .query_row(
                "SELECT delivered_generation FROM sync_peers WHERE fingerprint=?1 AND stream_key=?2",
                [&reader.fp, &reader.fleet_public],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .unwrap()
            .map_or(0, |value| value.parse().unwrap())
    }

    fn row_version(&self, name: &str) -> u64 {
        self.store.get(name).unwrap().record_version
    }

    fn notes(&self) -> i64 {
        self.sql
            .query_row("SELECT count(*) FROM sync_replace_notes", [], |r| r.get(0))
            .unwrap()
    }

    fn set_item_time(&self, name: &str, time: i64) {
        assert_eq!(
            self.sql
                .execute(
                    "UPDATE sync_owned_items SET created_at_ms=?2 WHERE name=?1",
                    rusqlite::params![name, time]
                )
                .unwrap(),
            1
        );
    }

    fn remembered(&self, item_id: &str, version: i64, cause: &str) -> bool {
        self.sql.query_row("SELECT EXISTS(SELECT 1 FROM sync_deletion_memory WHERE item_id=?1 AND version=?2 AND cause=?3)",
            rusqlite::params![item_id, version, cause], |r| r.get(0)).unwrap()
    }

    fn retained(&self, peer: &Vault) -> Option<String> {
        self.sql
            .query_row(
                "SELECT floor FROM sync_retained_lists WHERE fingerprint=?1",
                [&peer.fp],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn mapped(&self, peer: &Vault) -> bool {
        self.sql.query_row("SELECT EXISTS(SELECT 1 FROM settings, json_each(settings.value)
            WHERE settings.name='sync.status_bindings' AND json_extract(json_each.value, '$[0]')=?1)", [&peer.fp], |r| r.get(0)).unwrap()
    }

    fn ended(&self, peer: &Vault) -> bool {
        self.sql
            .query_row(
                "SELECT removal_ended FROM sync_peers WHERE fingerprint=?1",
                [&peer.fp],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
            .unwrap_or(false)
    }

    fn applied(&self, name: &str, writer: &Vault) -> i64 {
        self.sql.query_row("SELECT count(*) FROM audit_log WHERE op='sync_apply' AND credential_id=?1 AND actor=?2",
            [name, &format!("sync:{}", writer.box_id)], |r| r.get(0)).unwrap()
    }

    fn secret_incarnation(&self) -> Option<String> {
        self.sql
            .query_row(
                "SELECT incarnation FROM agent_secrets WHERE name=?1",
                [AGENT],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn scoped_secret(&self, prefix: &str, material: &str) {
        let material = SecretMaterial::ApiKey(Secret::new(material.as_bytes().to_vec()));
        self.store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: AGENT.into(),
                    kind: "agent_api_key".into(),
                    host: Some("x.test".into()),
                    path_prefix: Some(prefix.into()),
                    location: Some("header:X-Api-Key".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                },
                "operator",
            )
            .unwrap();
    }

    fn scoped_secret_replace(&self, prefix: &str, material: &str) {
        self.delete_secret();
        self.scoped_secret(prefix, material);
    }

    fn local_program_secret(&self) {
        self.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let material = SecretMaterial::LocalProgram(Secret::new("fixture password".into()));
        self.store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: AGENT.into(),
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
    }

    fn delete_secret(&self) {
        self.store
            .secret_operator_delete_audited(AGENT, "operator")
            .unwrap();
    }

    fn add_secret_dependents(&self, incarnation: &str) {
        self.sql.execute("INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
            scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
            VALUES ('grant', ?1, ?2, 'owner', 'head', 'ref', 'scope', 'once', 0, 0, 'hash')", [AGENT, incarnation]).unwrap();
        self.sql.execute("INSERT INTO secret_pending_requests (request_id, request_kind, secret_name, incarnation,
            member_id, statement_bytes, statement_sha256, request_expires_at_ms)
            VALUES (?3, 'delete', ?1, ?2, 'member', x'00', 'hash', ?4),
                   ('approve', 'approve', ?1, ?2, 'member', x'00', 'hash', ?4)",
            params![AGENT, incarnation, format!("delete-{incarnation}"), i64::MAX]).unwrap();
    }

    fn secret_dependents(&self, incarnation: &str) -> (i64, i64, i64) {
        self.sql.query_row("SELECT (SELECT count(*) FROM secret_grants WHERE secret_name=?1 AND incarnation=?2),
            (SELECT count(*) FROM secret_pending_requests WHERE secret_name=?1 AND incarnation=?2 AND request_kind='approve'),
            (SELECT count(*) FROM secret_pending_requests WHERE secret_name=?1 AND incarnation=?2 AND request_kind='delete')", [AGENT, incarnation],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
    }
}

fn outgoing(hub: &HubFixture, writer: &Vault, reader: &Vault) -> Value {
    hub.open_sync_entry(&writer.box_id, &reader.box_id, &reader.store)
        .unwrap()
}

struct Rig<const N: usize> {
    vaults: [Vault; N],
    hub: HubFixture,
    _root: TestTempDir,
}

impl<const N: usize> Rig<N> {
    async fn new(name: &str) -> Self {
        let root = temp_root(name);
        let mut vaults = Vec::new();
        for i in 0..N {
            vaults.push(Vault::new(&root, i).await);
        }
        Self {
            vaults: vaults.try_into().ok().unwrap(),
            hub: HubFixture::default(),
            _root: root,
        }
    }

    async fn mesh(&mut self, count: usize) {
        self.form(&(0..count).collect::<Vec<_>>()).await;
    }

    async fn form(&mut self, indices: &[usize]) {
        let peers: Vec<_> = indices.iter().map(|&i| self.vaults[i].peer()).collect();
        for &i in indices {
            let vault = &mut self.vaults[i];
            let roster: Vec<_> = peers.iter().filter(|p| p.fp != vault.fp).cloned().collect();
            if vault.tasks.is_some() {
                vault.view(&roster).await;
            } else {
                vault.answer(&roster);
                vault.connect(&self.hub);
            }
        }
        let members: Vec<_> = indices.iter().map(|&i| &self.vaults[i]).collect();
        wait_for_stores(&members, || {
            indices.iter().all(|&i| {
                let v = &self.vaults[i];
                indices
                    .iter()
                    .filter(|&&j| j != i)
                    .all(|&j| v.floor(&self.vaults[j]) > 0 && v.delivered(&self.vaults[j]) > 0)
            })
        })
        .await;
    }
}

fn key(value: &str) -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::ApiKey,
        "sync fixture",
        value.as_bytes().to_vec(),
        None,
    )
}

#[track_caller]
fn wait_until(mut observed: impl FnMut() -> bool) -> impl Future<Output = ()> {
    wait_for_signal(async move {
        while !observed() {
            tokio::task::yield_now().await;
        }
    })
}

async fn reopen_after_sync_disconnect(data_dir: &Path) -> Arc<EncryptedStore> {
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = wait_for_signal(async {
        loop {
            // An aborted worker may still be dropping its last store reference.
            match open_sqlite(&descriptor) {
                Ok(sqlite) => break sqlite,
                Err(StoreError::Lease(_)) => tokio::task::yield_now().await,
                Err(error) => panic!("reopen sync vault: {error}"),
            }
        }
    })
    .await;
    Arc::new(
        EncryptedStore::open(
            sqlite,
            credentials_core::key::MasterKey::from_bytes([42; 32]),
        )
        .expect("reopen encrypted sync vault"),
    )
}

#[track_caller]
fn wait_for_signal<F: Future>(event: F) -> impl Future<Output = F::Output> {
    let caller = Location::caller();
    async move {
        tokio::time::timeout(HANG_GUARD, event)
            .await
            .unwrap_or_else(|_| panic!("sync observation at {caller} did not arrive"))
    }
}

#[track_caller]
fn wait_for_stores<'a>(
    vaults: &[&Vault],
    mut observed: impl FnMut() -> bool + 'a,
) -> impl Future<Output = ()> + 'a {
    let mut writes: Vec<_> = vaults
        .iter()
        .map(|vault| vault.store.subscribe_writes())
        .collect();
    wait_for_signal(async move {
        // Subscribe before reading so a commit between the check and await wakes us.
        while !observed() {
            let mut changed: Vec<_> = writes.iter_mut().map(|rx| Box::pin(rx.changed())).collect();
            poll_fn(|cx| {
                for event in &mut changed {
                    if let Poll::Ready(result) = event.as_mut().poll(cx) {
                        result.expect("vault store writes closed");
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
fn values<'a>(
    vaults: &'a [&Vault],
    name: &'a str,
    expected: Option<&'a str>,
) -> impl Future<Output = ()> + 'a {
    wait_for_stores(vaults, move || vaults.iter().all(|v| v.has(name, expected)))
}

fn set_local_mark(vault: &Vault, name: &str) -> Result<Value, StoreOpError> {
    admin_ops::apply(
        &vault.store,
        AdminOpBody::SetThisComputerOnly {
            v: ADMIN_OP_SCHEMA_V1,
            credential_id: name.into(),
            this_computer_only: true,
            incarnation: None,
            items: None,
        },
        "fixture",
        ApprovalContext::Exempt,
    )
}

/// The v2 setter: keep the key here and delete it from the other computers.
fn keep_here(
    vault: &Vault,
    name: &str,
    items: Option<Vec<SyncResolveCandidate>>,
) -> Result<Value, StoreOpError> {
    admin_ops::apply(
        &vault.store,
        AdminOpBody::SetThisComputerOnly {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: name.into(),
            this_computer_only: true,
            incarnation: None,
            items,
        },
        "fixture",
        ApprovalContext::Exempt,
    )
}

fn reviewed(vault: &Vault, name: &str) -> Option<Vec<SyncResolveCandidate>> {
    vault.store.sync_items_for("credential", name).unwrap()
}

fn local_mark(vault: &Vault, name: &str) -> bool {
    vault
        .sql
        .query_row(
            "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

fn mark_audits(vault: &Vault) -> i64 {
    vault
        .sql
        .query_row(
            "SELECT count(*) FROM audit_log WHERE op = 'set_this_computer_only'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn names_sent(sent: &Value) -> Vec<String> {
    sent["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"]["id"].as_str().unwrap().to_owned())
        .collect()
}

fn put_local(vault: &Vault, name: &str, value: &str, mode: StoreMode) {
    admin_ops::apply(
        &vault.store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V2,
            id: name.into(),
            record: Box::new(key(value)),
            audit_op: AdminAuditOp::Put,
            mode,
            this_computer_only: Some(true),
            items: None,
        },
        "fixture",
        ApprovalContext::Exempt,
    )
    .unwrap();
}

#[tokio::test]
async fn this_computer_only_never_publishes_live_seeded_or_restarted_rows() {
    const SEEDED: &str = "apikey:openrouter:local-seeded";
    const LIVE: &str = "apikey:openrouter:local-live";
    const CONTROL: &str = "apikey:openrouter:local-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-publish").await;
    let [mut a, b] = rig.vaults;
    // Put the row on disk before the first sync seed walks the credentials table.
    a.sql.execute("DELETE FROM sync_state", []).unwrap();
    put_local(&a, SEEDED, "seeded value", StoreMode::Create);
    drop(a.store);
    a.store = HomeStore::open(&a.fixture.data_dir).store;
    assert!(
        a.owned(SEEDED).is_empty(),
        "seeding must not own a marked row"
    );
    rig.vaults = [a, b];
    rig.mesh(2).await;
    let [mut a, b] = rig.vaults;
    put_local(&a, LIVE, "live value", StoreMode::Create);
    assert!(
        a.owned(LIVE).is_empty(),
        "a live write must not own a marked row"
    );
    a.create(CONTROL, "before restart");
    values(&[&b], CONTROL, Some("before restart")).await;
    for id in [SEEDED, LIVE] {
        assert!(b.has(id, None));
    }
    a.disconnect();
    drop(a.store);
    a.store = reopen_after_sync_disconnect(&a.fixture.data_dir).await;
    a.connect(&rig.hub);
    a.edit(CONTROL, "after restart");
    values(&[&b], CONTROL, Some("after restart")).await;
    let sent = outgoing(&rig.hub, &a, &b);
    for id in [SEEDED, LIVE] {
        assert!(a.owned(id).is_empty());
        assert!(b.has(id, None));
        assert!(sent["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["name"]["id"] != id));
    }
}

#[tokio::test]
async fn this_computer_only_ignores_peer_value_versions_and_conflicts() {
    const CONTROL: &str = "apikey:openrouter:incoming-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-incoming").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    put_local(b, KEY, "independent local value", StoreMode::Create);
    a.create(KEY, "peer value");
    a.create(CONTROL, "matching round");
    values(&[b], CONTROL, Some("matching round")).await;
    assert!(b.has(KEY, Some("independent local value")));
    assert_eq!(b.applied(KEY, a), 0);
    assert!(b.store.sync_items_for("credential", KEY).unwrap().is_none());
    assert!(b
        .store
        .sync_conflict_for("credential", KEY)
        .unwrap()
        .is_none());
    // B ignores the value but knows that A still has the item. Taking it for omitted
    // would make A's next list look like a broken history.
    let peer_id = a.backing(KEY).unwrap();
    assert!(!b
        .sql
        .query_row(
            "SELECT omitted FROM sync_item_writers WHERE item_id = ?1",
            [&peer_id],
            |row| row.get::<_, bool>(0)
        )
        .unwrap());
    assert!(!b.remembered(&peer_id, 1, "omission"));
    admin_ops::apply(
        &b.store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V1,
            id: KEY.into(),
            record: Box::new(key("rotated local value")),
            audit_op: AdminAuditOp::Overwrite,
            mode: StoreMode::ReplaceUnconditional,
            this_computer_only: None,
            items: None,
        },
        "fixture",
        ApprovalContext::Exempt,
    )
    .unwrap();
    assert!(b.has(KEY, Some("rotated local value")));
    assert!(b.owned(KEY).is_empty());
    assert_eq!(b.notes(), 0);
}

#[tokio::test]
async fn this_computer_only_detaches_peer_materialized_rows_without_sending_notes() {
    const REPLACED: &str = "apikey:openrouter:peer-replacement";
    const CONTROL: &str = "apikey:openrouter:peer-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-detach").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    for id in [KEY, REPLACED] {
        a.create(id, "first peer value");
        values(&[b], id, Some("first peer value")).await;
        assert_eq!(b.backing(id), a.backing(id));
        assert!(b.backing(id).is_some());
    }
    set_local_mark(b, KEY).unwrap();
    put_local(
        b,
        REPLACED,
        "local replacement",
        StoreMode::ReplaceUnconditional,
    );
    assert!(b.has(KEY, Some("first peer value")));
    assert!(b.has(REPLACED, Some("local replacement")));
    for id in [KEY, REPLACED] {
        assert!(b.backing(id).is_none());
        assert!(b.store.sync_items_for("credential", id).unwrap().is_none());
        assert!(b
            .store
            .sync_conflict_for("credential", id)
            .unwrap()
            .is_none());
        assert!(b.owned(id).is_empty());
        let peer_item = a.backing(id).unwrap();
        assert!(!b
            .sql
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_item_writers WHERE item_id = ?1)",
                [peer_item],
                |row| row.get::<_, bool>(0)
            )
            .unwrap());
        a.edit(id, "second peer value");
    }
    a.create(CONTROL, "peer update reached receiver");
    values(&[b], CONTROL, Some("peer update reached receiver")).await;
    assert_eq!(b.notes(), 0);
    assert!(b.has(KEY, Some("first peer value")));
    assert!(b.has(REPLACED, Some("local replacement")));
    assert_eq!(b.applied(KEY, a), 1);
    assert_eq!(b.applied(REPLACED, a), 1);
    assert!(a.has(KEY, Some("second peer value")));
    assert!(a.has(REPLACED, Some("second peer value")));
}

#[tokio::test]
async fn this_computer_only_refuses_an_acknowledged_sync_item_without_changes() {
    let mut rig = Rig::<2>::new("sync-this-computer-only-owned").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "published value");
    values(&[b], KEY, Some("published value")).await;
    wait_for_stores(&[a], || {
        a.sql
            .query_row("SELECT ever_published FROM sync_state", [], |row| {
                row.get::<_, bool>(0)
            })
            .unwrap()
    })
    .await;
    let owned = a.owned(KEY);
    let count = || {
        a.sql
            .query_row(
                "SELECT count(*) FROM audit_log WHERE op = 'set_this_computer_only'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(
        set_local_mark(a, KEY).unwrap_err().wire_code(),
        Some("this_computer_only_synced")
    );
    let replace = admin_ops::apply(
        &a.store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V2,
            id: KEY.into(),
            record: Box::new(key("must not replace")),
            audit_op: AdminAuditOp::Overwrite,
            mode: StoreMode::ReplaceUnconditional,
            this_computer_only: Some(true),
            items: None,
        },
        "fixture",
        ApprovalContext::Exempt,
    );
    assert_eq!(
        replace.unwrap_err().wire_code(),
        Some("this_computer_only_synced")
    );
    assert!(a.has(KEY, Some("published value")));
    assert_eq!(a.owned(KEY), owned);
    assert_eq!(count(), 0);
}

#[tokio::test]
async fn this_computer_only_discards_a_seeded_unsent_item_without_notes() {
    const REPLACED: &str = "apikey:openrouter:local-seeded-replace";
    let mut rig = Rig::<2>::new("sync-this-computer-only-seeded").await;
    let [mut a, b] = rig.vaults;
    a.sql.execute("DELETE FROM sync_state", []).unwrap();
    a.create(KEY, "seeded value");
    a.create(REPLACED, "original seeded value");
    assert!(a.owned(KEY).is_empty());
    drop(a.store);
    a.store = HomeStore::open(&a.fixture.data_dir).store;
    assert_eq!(a.owned(KEY).len(), 1);
    assert_eq!(a.owned(REPLACED).len(), 1);
    set_local_mark(&a, KEY).unwrap();
    put_local(
        &a,
        REPLACED,
        "local replacement",
        StoreMode::ReplaceUnconditional,
    );
    assert!(a.has(KEY, Some("seeded value")));
    assert!(a.has(REPLACED, Some("local replacement")));
    assert!(a.owned(KEY).is_empty());
    assert!(a.owned(REPLACED).is_empty());
    assert_eq!(a.notes(), 0);
    assert!(b.has(KEY, None));
    rig.vaults = [a, b];
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    let sent = outgoing(&rig.hub, a, b);
    assert_eq!(sent["items"].as_array().unwrap().len(), 0);
    assert_eq!(sent["notes"].as_array().unwrap().len(), 0);
    assert!(b.has(KEY, None));
    assert!(b.has(REPLACED, None));
}

#[tokio::test]
async fn this_computer_only_v2_keeps_published_keys_here_and_deletes_peer_copies() {
    const REPLACED: &str = "apikey:openrouter:keep-replaced";
    const CONTROL: &str = "apikey:openrouter:keep-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-keep-owner").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    for id in [KEY, REPLACED] {
        a.create(id, "published value");
        values(&[b], id, Some("published value")).await;
    }
    wait_for_stores(&[a], || {
        a.sql
            .query_row("SELECT ever_published FROM sync_state", [], |row| {
                row.get::<_, bool>(0)
            })
            .unwrap()
    })
    .await;
    let before = a.store.meta(KEY).unwrap();
    let items = reviewed(a, KEY);
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        keep_here(a, KEY, items).unwrap()["this_computer_only"],
        true
    );
    // The row, its value, incarnation and record version stay; only the mark changes.
    assert!(a.has(KEY, Some("published value")));
    assert_eq!(a.store.meta(KEY).unwrap(), before);
    assert!(local_mark(a, KEY));
    assert!(a.owned(KEY).is_empty());
    assert!(a.backing(KEY).is_none());
    assert_eq!(mark_audits(a), 1);

    // A marked replacement through `admin.store` v3 follows the same rule.
    let replace = admin_ops::apply(
        &a.store,
        AdminOpBody::Store {
            v: ADMIN_OP_SCHEMA_V3,
            id: REPLACED.into(),
            record: Box::new(key("replaced here only")),
            audit_op: AdminAuditOp::Overwrite,
            mode: StoreMode::ReplaceUnconditional,
            this_computer_only: Some(true),
            items: reviewed(a, REPLACED),
        },
        "fixture",
        ApprovalContext::Exempt,
    );
    assert_eq!(replace.unwrap()["stored"], true);
    assert!(a.has(REPLACED, Some("replaced here only")));
    assert!(local_mark(a, REPLACED));
    assert!(a.owned(REPLACED).is_empty());

    for id in [KEY, REPLACED] {
        values(&[b], id, None).await;
    }
    a.create(CONTROL, "after the mark");
    values(&[b], CONTROL, Some("after the mark")).await;
    let sent = names_sent(&outgoing(&rig.hub, a, b));
    assert!(sent.contains(&CONTROL.to_owned()));
    for id in [KEY, REPLACED] {
        assert!(!sent.contains(&id.to_owned()), "{id} was published again");
        assert!(b.has(id, None));
    }
    assert!(a.has(KEY, Some("published value")));
    assert!(a.has(REPLACED, Some("replaced here only")));
    assert_eq!(a.store.meta(KEY).unwrap(), before);
}

#[tokio::test]
async fn this_computer_only_v2_on_a_received_copy_keeps_it_and_the_owner_deletes_its_original() {
    const CONTROL: &str = "apikey:openrouter:keep-receiver-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-keep-receiver").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "owner value");
    values(&[b], KEY, Some("owner value")).await;
    assert!(b.owned(KEY).is_empty());
    let before = b.store.meta(KEY).unwrap();
    let items = reviewed(b, KEY);
    assert!(items.is_some());
    keep_here(b, KEY, items).unwrap();
    assert!(b.has(KEY, Some("owner value")));
    assert_eq!(b.store.meta(KEY).unwrap(), before);
    assert!(local_mark(b, KEY));
    assert_eq!(b.notes(), 1, "the owner's item needs a delete note");
    values(&[a], KEY, None).await;
    wait_until(|| a.owned(KEY).is_empty()).await;
    // A later round from the owner leaves the kept copy alone.
    a.create(CONTROL, "after the owner deleted");
    values(&[b], CONTROL, Some("after the owner deleted")).await;
    assert!(b.has(KEY, Some("owner value")));
    assert!(b.owned(KEY).is_empty());
    assert!(!names_sent(&outgoing(&rig.hub, b, a)).contains(&KEY.to_owned()));
    // The owner acknowledged the note and no longer lists the item, so it is pruned.
    wait_for_stores(&[b], || b.notes() == 0).await;
}

#[tokio::test]
async fn this_computer_only_v2_keeps_the_own_value_while_the_others_keep_theirs() {
    let mut rig = Rig::<3>::new("sync-this-computer-only-keep-conflict").await;
    let [a, b, _] = &rig.vaults;
    a.create(KEY, "value from a");
    b.create(KEY, "value from b");
    rig.mesh(3).await;
    let [a, b, c] = &rig.vaults;
    wait_for_stores(&[a, b, c], || {
        [a, b, c]
            .iter()
            .all(|v| reviewed(v, KEY).is_some_and(|items| items.len() == 2))
    })
    .await;
    let a_item = a.owned(KEY);
    keep_here(b, KEY, reviewed(b, KEY)).unwrap();
    assert!(local_mark(b, KEY));
    assert!(b.owned(KEY).is_empty());
    assert_eq!(b.notes(), 0);
    wait_for_stores(&[a, c], || {
        [a, c].iter().all(|v| {
            v.has(KEY, Some("value from a"))
                && reviewed(v, KEY).is_some_and(|items| items.len() == 1)
                && v.store
                    .sync_conflict_for("credential", KEY)
                    .unwrap()
                    .is_none()
        })
    })
    .await;
    assert_eq!(a.owned(KEY), a_item);
    assert!(b.has(KEY, Some("value from b")));
}

/// This vault looks after a removed computer's value of the same name. Leaving sync
/// with it would delete that value everywhere, so the person chooses first.
#[tokio::test]
async fn this_computer_only_waits_for_a_choice_while_this_vault_holds_a_removed_computers_value() {
    let mut rig = Rig::<2>::new("sync-this-computer-only-keep-inherited").await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "value from a");
    b.create(KEY, "value from b");
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    wait_for_stores(&[b], || {
        reviewed(b, KEY).is_some_and(|items| items.len() == 2)
    })
    .await;
    b.view(&[]).await;
    wait_until(|| b.ended(a) && b.owned(KEY).len() == 2).await;
    let owned = b.owned(KEY);
    let refusal = keep_here(b, KEY, reviewed(b, KEY)).unwrap_err();
    assert_eq!(refusal.wire_code(), Some("sync_conflict_unresolved"));
    assert!(!local_mark(b, KEY));
    assert_eq!(b.owned(KEY), owned);
    assert!(b.has(KEY, Some("value from b")));
}

#[tokio::test]
async fn this_computer_only_v2_refuses_a_stale_or_missing_set_without_changes() {
    let mut rig = Rig::<2>::new("sync-this-computer-only-keep-stale").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "first value");
    values(&[b], KEY, Some("first value")).await;
    let stale = reviewed(b, KEY);
    a.edit(KEY, "second value");
    values(&[b], KEY, Some("second value")).await;
    assert_ne!(reviewed(b, KEY), stale);
    let owned = a.owned(KEY);
    for (items, code) in [(stale, "not_found"), (None, "statement_outdated")] {
        let refusal = keep_here(b, KEY, items).unwrap_err();
        assert_eq!(refusal.wire_code(), Some(code));
    }
    assert!(!local_mark(b, KEY));
    assert_eq!(b.notes(), 0);
    assert_eq!(mark_audits(b), 0);
    assert!(b.backing(KEY).is_some());
    assert!(b.has(KEY, Some("second value")));
    assert!(a.has(KEY, Some("second value")));
    assert_eq!(a.owned(KEY), owned);
}

/// The agent secret's stored incarnation and sealed value, to show a kept secret is
/// left exactly as it was.
fn secret_row(vault: &Vault) -> Option<(String, Vec<u8>)> {
    vault
        .sql
        .query_row(
            "SELECT incarnation, envelope FROM agent_secrets WHERE name = ?1",
            [AGENT],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .unwrap()
}

fn secret_mark(vault: &Vault) -> bool {
    vault
        .sql
        .query_row(
            "SELECT this_computer_only FROM agent_secrets WHERE name = ?1",
            [AGENT],
            |row| row.get(0),
        )
        .unwrap()
}

fn reviewed_secret(vault: &Vault) -> Option<Vec<SyncResolveCandidate>> {
    vault.store.sync_items_for("secret", AGENT).unwrap()
}

fn set_secret_mark(
    vault: &Vault,
    this_computer_only: bool,
    items: Option<Vec<SyncResolveCandidate>>,
) -> Result<Value, StoreOpError> {
    admin_ops::apply(
        &vault.store,
        AdminOpBody::SecretSetThisComputerOnly {
            v: ADMIN_OP_SCHEMA_V1,
            name: AGENT.into(),
            this_computer_only,
            incarnation: None,
            items,
        },
        "fixture",
        ApprovalContext::Exempt,
    )
}

/// `admin.secret_put` v3: create the agent secret already marked this computer only.
fn put_marked_secret(vault: &Vault, material: &str) {
    let material = SecretMaterial::ApiKey(Secret::new(material.as_bytes().to_vec()));
    let reply = admin_ops::apply(
        &vault.store,
        AdminOpBody::SecretPut(admin_ops::SecretPutBody::legacy(
            ADMIN_OP_SCHEMA_V3,
            SecretPut {
                port: None,
                kind: "agent_api_key".into(),
                name: AGENT.into(),
                host: Some("x.test".into()),
                path_prefix: None,
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
            },
            Some(true),
        )),
        "fixture",
        ApprovalContext::Exempt,
    );
    assert_eq!(reply.unwrap()["status"], "stored");
}

async fn wait_published(vault: &Vault) {
    wait_for_stores(&[vault], || {
        vault
            .sql
            .query_row("SELECT ever_published FROM sync_state", [], |row| {
                row.get::<_, bool>(0)
            })
            .unwrap()
    })
    .await;
}

#[tokio::test]
async fn secret_this_computer_only_keeps_a_published_secret_here_and_deletes_peer_copies() {
    const CONTROL: &str = "apikey:openrouter:secret-keep-control";
    let mut rig = Rig::<2>::new("sync-secret-keep-owner").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.scoped_secret("/v1", "published secret");
    wait_until(|| b.secret_incarnation().is_some()).await;
    wait_published(a).await;
    let copy = b.secret_incarnation().unwrap();
    b.add_secret_dependents(&copy);
    assert_eq!(b.secret_dependents(&copy), (1, 1, 1));
    let before = secret_row(a);
    let items = reviewed_secret(a);
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        set_secret_mark(a, true, items).unwrap()["this_computer_only"],
        true
    );
    // The row, its incarnation and sealed value stay; only the mark changes.
    assert_eq!(secret_row(a), before);
    assert!(secret_mark(a));
    assert!(a.owned(AGENT).is_empty());
    assert!(a.backing(AGENT).is_none());
    assert_eq!(mark_audits(a), 1);

    // The other computer deletes its copy as for a synced delete: grants and
    // approval requests go, the delete request stays.
    wait_until(|| b.secret_incarnation().is_none()).await;
    assert_eq!(b.secret_dependents(&copy), (0, 0, 1));
    a.create(CONTROL, "after the mark");
    values(&[b], CONTROL, Some("after the mark")).await;
    let sent = names_sent(&outgoing(&rig.hub, a, b));
    assert!(sent.contains(&CONTROL.to_owned()));
    assert!(
        !sent.contains(&AGENT.to_owned()),
        "the secret was published again"
    );
    assert!(b.secret_incarnation().is_none());
    assert_eq!(secret_row(a), before);
}

#[tokio::test]
async fn secret_this_computer_only_on_a_received_copy_keeps_it_and_the_owner_deletes_its_original()
{
    const CONTROL: &str = "apikey:openrouter:secret-receiver-control";
    let mut rig = Rig::<2>::new("sync-secret-keep-receiver").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.scoped_secret("/v1", "owner fixture secret");
    wait_until(|| b.secret_incarnation().is_some()).await;
    assert!(b.owned(AGENT).is_empty());
    let before = secret_row(b);
    let items = reviewed_secret(b);
    assert!(items.is_some());
    set_secret_mark(b, true, items).unwrap();
    assert_eq!(secret_row(b), before);
    assert!(secret_mark(b));
    assert_eq!(b.notes(), 1, "the owner's item needs a delete note");
    wait_until(|| a.secret_incarnation().is_none()).await;
    wait_until(|| a.owned(AGENT).is_empty()).await;
    // A later round from the owner leaves the kept copy alone.
    a.create(CONTROL, "after the owner deleted");
    values(&[b], CONTROL, Some("after the owner deleted")).await;
    assert_eq!(secret_row(b), before);
    assert!(b.owned(AGENT).is_empty());
    assert!(!names_sent(&outgoing(&rig.hub, b, a)).contains(&AGENT.to_owned()));
}

#[tokio::test]
async fn secret_this_computer_only_keeps_the_own_value_while_the_others_keep_theirs() {
    let mut rig = Rig::<2>::new("sync-secret-keep-conflict").await;
    let [a, b] = &rig.vaults;
    a.scoped_secret("/v1", "service key from a");
    b.scoped_secret("/v1", "service key from b");
    let (a_row, b_row) = (secret_row(a), secret_row(b));
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    wait_for_stores(&[a, b], || {
        [a, b]
            .iter()
            .all(|v| reviewed_secret(v).is_some_and(|items| items.len() == 2))
    })
    .await;
    // Neither row was replaced when the two met.
    assert_eq!(
        (secret_row(a), secret_row(b)),
        (a_row.clone(), b_row.clone())
    );
    let a_owned = a.owned(AGENT);
    set_secret_mark(b, true, reviewed_secret(b)).unwrap();
    assert!(secret_mark(b));
    assert!(b.owned(AGENT).is_empty());
    assert_eq!(b.notes(), 0);
    wait_for_stores(&[a], || {
        reviewed_secret(a).is_some_and(|items| items.len() == 1)
    })
    .await;
    assert_eq!(a.owned(AGENT), a_owned);
    assert_eq!((secret_row(a), secret_row(b)), (a_row, b_row));
}

#[tokio::test]
async fn secret_created_this_computer_only_is_never_published_until_the_mark_is_cleared() {
    const CONTROL: &str = "apikey:openrouter:secret-created-control";
    let mut rig = Rig::<2>::new("sync-secret-created-marked").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    put_marked_secret(a, "local-only-service-key");
    assert!(secret_mark(a));
    assert!(a.owned(AGENT).is_empty());
    assert!(a.backing(AGENT).is_none());
    let target: String = a
        .sql
        .query_row(
            "SELECT credential_id FROM audit_log WHERE op = 'set_this_computer_only'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(target, format!("this_computer_only:secret:{AGENT}|0|1"));
    a.create(CONTROL, "published beside it");
    values(&[b], CONTROL, Some("published beside it")).await;
    assert!(!names_sent(&outgoing(&rig.hub, a, b)).contains(&AGENT.to_owned()));
    assert!(b.secret_incarnation().is_none());

    // Clearing the mark lets the secret sync again.
    assert_eq!(
        set_secret_mark(a, false, None).unwrap()["this_computer_only"],
        false
    );
    assert!(!secret_mark(a));
    assert_eq!(a.owned(AGENT).len(), 1);
    wait_until(|| b.secret_incarnation().is_some()).await;
    assert!(names_sent(&outgoing(&rig.hub, a, b)).contains(&AGENT.to_owned()));
    assert_eq!(mark_audits(a), 2);
}

/// Turn `secrets_sync` off on `vault` and wait until its stream to `reader` on the
/// hub says `ended`: the writer has paused.
async fn pause_secrets_sync(hub: &HubFixture, vault: &Vault, reader: &Vault) {
    let before = hub.sync_revision(&vault.box_id, &reader.box_id).unwrap();
    vault.store.record_secrets_sync(false).unwrap();
    wait_for_signal(hub.wait_for_sync_entry(
        &vault.box_id,
        &reader.box_id,
        &reader.store,
        before,
        |entry| entry == &json!({"kind":"ended"}),
    ))
    .await;
}

/// `writer`, still syncing, publishes `name` to the paused `paused`. Once its list
/// carrying `name` is on the hub, `writer` has had a full round with its peer.
async fn round_from(hub: &HubFixture, writer: &Vault, paused: &Vault, name: &str) {
    let before = hub.sync_revision(&writer.box_id, &paused.box_id).unwrap();
    writer.create(name, "written while the other computer is paused");
    wait_for_signal(hub.wait_for_sync_entry(
        &writer.box_id,
        &paused.box_id,
        &paused.store,
        before,
        |entry| {
            entry["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["name"]["id"] == name))
        },
    ))
    .await;
}

#[tokio::test]
async fn this_computer_only_v2_while_secrets_sync_is_off_deletes_peer_copies_after_resume() {
    const PEER_ROUND: &str = "apikey:openrouter:paused-owner-peer-round";
    const CONTROL: &str = "apikey:openrouter:paused-owner-control";
    let mut rig = Rig::<2>::new("sync-this-computer-only-paused-owner").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "published value");
    values(&[b], KEY, Some("published value")).await;
    wait_published(a).await;
    pause_secrets_sync(&rig.hub, a, b).await;

    let before = a.store.meta(KEY).unwrap();
    let items = reviewed(a, KEY);
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        keep_here(a, KEY, items).unwrap()["this_computer_only"],
        true
    );
    assert!(a.has(KEY, Some("published value")));
    assert_eq!(a.store.meta(KEY).unwrap(), before);
    assert!(local_mark(a, KEY));
    assert!(a.owned(KEY).is_empty());
    assert!(a.backing(KEY).is_none());

    // While A is paused its stream stays ended, so B keeps its copy.
    round_from(&rig.hub, b, a, PEER_ROUND).await;
    assert_eq!(outgoing(&rig.hub, a, b), json!({"kind":"ended"}));
    assert!(b.has(KEY, Some("published value")));
    assert!(
        a.has(PEER_ROUND, None),
        "a paused vault applied a peer list"
    );

    // Resuming publishes a list without the name, and B deletes its copy.
    a.store.record_secrets_sync(true).unwrap();
    values(&[b], KEY, None).await;
    values(
        &[a],
        PEER_ROUND,
        Some("written while the other computer is paused"),
    )
    .await;
    a.create(CONTROL, "after the resume");
    values(&[b], CONTROL, Some("after the resume")).await;
    let sent = names_sent(&outgoing(&rig.hub, a, b));
    assert!(sent.contains(&CONTROL.to_owned()));
    assert!(
        !sent.contains(&KEY.to_owned()),
        "the kept key was published"
    );
    assert!(b.has(KEY, None));
    assert!(a.has(KEY, Some("published value")));
    assert_eq!(a.store.meta(KEY).unwrap(), before);
}

#[tokio::test]
async fn this_computer_only_v2_on_a_received_copy_while_secrets_sync_is_off_deletes_the_original_after_resume(
) {
    const PEER_ROUND: &str = "apikey:openrouter:paused-receiver-peer-round";
    let mut rig = Rig::<2>::new("sync-this-computer-only-paused-receiver").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "owner value");
    values(&[b], KEY, Some("owner value")).await;
    pause_secrets_sync(&rig.hub, b, a).await;

    let before = b.store.meta(KEY).unwrap();
    let items = reviewed(b, KEY);
    assert!(items.is_some());
    keep_here(b, KEY, items).unwrap();
    assert!(b.has(KEY, Some("owner value")));
    assert_eq!(b.store.meta(KEY).unwrap(), before);
    assert!(local_mark(b, KEY));
    assert_eq!(b.notes(), 1, "the owner's item needs a delete note");

    // While B is paused the note waits on B, and A keeps its original.
    let owned = a.owned(KEY);
    assert_eq!(owned.len(), 1);
    round_from(&rig.hub, a, b, PEER_ROUND).await;
    assert_eq!(outgoing(&rig.hub, b, a), json!({"kind":"ended"}));
    assert!(a.has(KEY, Some("owner value")));
    assert_eq!(a.owned(KEY), owned);
    assert_eq!(b.notes(), 1);

    // Resuming sends the note, and A deletes its original.
    b.store.record_secrets_sync(true).unwrap();
    values(&[a], KEY, None).await;
    wait_until(|| a.owned(KEY).is_empty()).await;
    values(
        &[b],
        PEER_ROUND,
        Some("written while the other computer is paused"),
    )
    .await;
    assert!(b.has(KEY, Some("owner value")));
    assert!(b.owned(KEY).is_empty());
    assert!(!names_sent(&outgoing(&rig.hub, b, a)).contains(&KEY.to_owned()));
    // The owner acknowledged the note and no longer lists the item, so B prunes the note.
    wait_for_stores(&[b], || b.notes() == 0).await;
}

#[tokio::test]
async fn secret_this_computer_only_while_secrets_sync_is_off_deletes_peer_copies_after_resume() {
    const PEER_ROUND: &str = "apikey:openrouter:paused-secret-peer-round";
    let mut rig = Rig::<2>::new("sync-secret-keep-paused-owner").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.scoped_secret("/v1", "published secret");
    wait_until(|| b.secret_incarnation().is_some()).await;
    wait_published(a).await;
    pause_secrets_sync(&rig.hub, a, b).await;

    let before = secret_row(a);
    let items = reviewed_secret(a);
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    assert_eq!(
        set_secret_mark(a, true, items).unwrap()["this_computer_only"],
        true
    );
    assert_eq!(secret_row(a), before);
    assert!(secret_mark(a));
    assert!(a.owned(AGENT).is_empty());

    // While A is paused, B keeps its copy.
    round_from(&rig.hub, b, a, PEER_ROUND).await;
    assert_eq!(outgoing(&rig.hub, a, b), json!({"kind":"ended"}));
    assert!(b.secret_incarnation().is_some());

    a.store.record_secrets_sync(true).unwrap();
    wait_until(|| b.secret_incarnation().is_none()).await;
    values(
        &[a],
        PEER_ROUND,
        Some("written while the other computer is paused"),
    )
    .await;
    assert!(!names_sent(&outgoing(&rig.hub, a, b)).contains(&AGENT.to_owned()));
    assert_eq!(secret_row(a), before);
}

#[tokio::test]
async fn sync_basic_ownership_edit_delete_and_offline_return() {
    let mut rig = Rig::<3>::new("sync-basic").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    let before = a.delivered(b);
    let before_c = a.delivered(c);
    let floor = a.floor(b);
    a.create(KEY, "first");
    values(&[b, c], KEY, Some("first")).await;
    let first = a.backing(KEY).unwrap();
    assert_eq!(a.owned(KEY), [(first.clone(), 1)]);
    for reader in [&*b, &*c] {
        assert_eq!(reader.backing(KEY).as_deref(), Some(first.as_str()));
        assert_eq!(
            outgoing(&rig.hub, a, reader)["items"][0]["value"]["categories"],
            json!(["llm-provider"])
        );
        assert_eq!(reader.store.categories(KEY).unwrap(), ["llm-provider"]);
        assert_eq!(reader.applied(KEY, a), 1);
        assert!(reader.owned(KEY).is_empty());
    }
    // The returned held feedback drives a complete round, without changing A's list.
    wait_until(|| a.floor(b) > floor).await;
    assert_eq!(a.delivered(b), before + 1);
    assert_eq!(a.delivered(c), before_c + 1);
    a.tasks.as_ref().unwrap().replace_connection();
    wait_until(|| {
        b.floor(a) >= before + 2
            && c.floor(a) >= before_c + 2
            && a.delivered(b) >= before + 2
            && a.delivered(c) >= before_c + 2
    })
    .await;
    assert_eq!(a.delivered(b), before + 2);
    assert_eq!(a.delivered(c), before_c + 2);

    c.disconnect();
    b.edit(KEY, "second");
    values(&[a], KEY, Some("second")).await;
    assert_eq!(a.applied(KEY, b), 1);
    let second = b.backing(KEY).unwrap();
    assert_ne!(first, second);
    assert_eq!(b.owned(KEY), [(second.clone(), 1)]);
    wait_until(|| a.owned(KEY).is_empty()).await;
    assert!(c.has(KEY, Some("first")));
    c.connect(&rig.hub);
    values(&[c], KEY, Some("second")).await;
    assert_eq!(c.backing(KEY), Some(second));

    a.disconnect();
    c.delete(KEY);
    values(&[b, c], KEY, None).await;
    b.disconnect();
    a.connect(&rig.hub);
    values(&[a], KEY, None).await;
    assert!(a.owned(KEY).is_empty());
    assert!(a.backing(KEY).is_none());

    b.connect(&rig.hub);
    let offline = "fixture-offline-for-edit-and-delete";
    a.create(offline, "before-disconnect");
    values(&[b, c], offline, Some("before-disconnect")).await;
    a.disconnect();
    b.edit(offline, "edit-while-disconnected");
    values(&[c], offline, Some("edit-while-disconnected")).await;
    c.delete(offline);
    values(&[b, c], offline, None).await;
    b.disconnect();
    a.connect(&rig.hub);
    values(&[a], offline, None).await;
    wait_until(|| a.owned(offline).is_empty()).await;
}

/// The vaults learn from each other's features entry on the hub that both read the member.
#[tokio::test]
async fn sync_carries_the_account_id_of_a_cloudflare_key_to_the_second_computer() {
    const ID: &str = "apikey:cloudflare-workers-ai";
    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
    let mut rig = Rig::<2>::new("sync-account-id").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.store
        .create(
            ID,
            &key("first").with_identity(credentials_core::record::RecordIdentity {
                account_id: Some(ACCOUNT.into()),
                ..Default::default()
            }),
        )
        .unwrap();
    wait_until(|| {
        b.store
            .get(ID)
            .is_ok_and(|row| row.identity.account_id.as_deref() == Some(ACCOUNT))
    })
    .await;
    assert_eq!(
        outgoing(&rig.hub, a, b)["items"][0]["value"]["account_id"],
        ACCOUNT
    );
}

#[tokio::test]
async fn sync_basic_omitted_categories_use_receiver_defaults_but_empty_means_none() {
    let mut rig = Rig::<2>::new("sync-category-defaults").await;
    rig.mesh(2).await;
    let [a, b] = &mut rig.vaults;
    b.disconnect();
    assert!(b.has(KEY, None));

    let before = a.delivered(b);
    a.create(KEY, "fixture-key");
    wait_until(|| a.delivered(b) > before).await;
    let mut list = outgoing(&rig.hub, a, b);
    let item_value = list["items"][0]["value"].as_object_mut().unwrap();
    assert_eq!(
        item_value.remove("categories"),
        Some(json!(["llm-provider"]))
    );

    // The local writer always sends a category array. To test omission, pass the
    // edited list to the store, where the reader normally passes a verified list.
    let apply = |list: &Value| {
        let generation: u64 = list["generation"].as_str().unwrap().parse().unwrap();
        assert!(generation > b.floor(a));
        let context = SyncReadContext {
            fingerprint: &a.fp,
            stream_key: &a.fleet_public,
            writer_box: &a.box_id,
            own_box: &b.box_id,
            generation,
        };
        assert_eq!(
            b.store
                .apply_current_sync_list(&context, &serde_json::to_vec(list).unwrap(), || true)
                .unwrap(),
            Some(SyncApplyOutcome::Applied)
        );
        assert_eq!(b.floor(a), generation);
    };
    apply(&list);
    assert!(b.has(KEY, Some("fixture-key")));
    assert_eq!(b.store.categories(KEY).unwrap(), ["llm-provider"]);

    let before = a.delivered(b);
    a.store
        .set_categories_audited(
            KEY,
            SetCategoryMode::Set,
            &[],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    wait_until(|| a.delivered(b) > before).await;
    let explicit_empty = outgoing(&rig.hub, a, b);
    assert_eq!(explicit_empty["items"][0]["value"]["categories"], json!([]));
    apply(&explicit_empty);
    assert!(b.store.categories(KEY).unwrap().is_empty());
}

#[tokio::test]
async fn sync_sharing_pause_preserves_incoming_floor_and_resume_republishes() {
    let mut rig = Rig::<2>::new("sync-sharing-toggle").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "initial-a");
    b.create("fixture-b", "initial-b");
    values(&[b], KEY, Some("initial-a")).await;
    values(&[a], "fixture-b", Some("initial-b")).await;
    let before = rig.hub.sync_revision(&a.box_id, &b.box_id).unwrap();
    a.sharing(false);
    wait_for_signal(
        rig.hub
            .wait_for_sync_entry(&a.box_id, &b.box_id, &b.store, before, |entry| {
                entry == &json!({"kind":"ended"})
            }),
    )
    .await;
    let floor = a.floor(b);
    let version = a.row_version("fixture-b");
    let b_before = rig.hub.sync_revision(&b.box_id, &a.box_id).unwrap();
    a.edit(KEY, "while-paused-a");
    b.edit("fixture-b", "while-paused-b");
    wait_for_signal(rig.hub.wait_for_sync_entry(
        &b.box_id,
        &a.box_id,
        &a.store,
        b_before,
        |entry| {
            entry["items"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item["name"]["id"] == "fixture-b" && item["version"] == 2)
            })
        },
    ))
    .await;
    assert_eq!(a.floor(b), floor);
    assert_eq!(a.row_version("fixture-b"), version);
    assert!(a.has("fixture-b", Some("initial-b")));
    assert!(b.has(KEY, Some("initial-a")));

    a.sharing(true);
    values(&[a], "fixture-b", Some("while-paused-b")).await;
    values(&[b], KEY, Some("while-paused-a")).await;
    assert!(a.floor(b) > floor);
}

#[tokio::test]
async fn sync_kind_change_and_ineligibility_retire_without_reusing_ids() {
    let mut rig = Rig::<3>::new("sync-kind-change").await;
    rig.mesh(3).await;
    let [a, b, c] = &rig.vaults;
    a.create(KEY, "api-material");
    values(&[b, c], KEY, Some("api-material")).await;
    let original = a.backing(KEY).unwrap();
    let opaque = VaultRecord::new_static(
        CredentialKind::Opaque,
        "sync fixture",
        b"opaque".to_vec(),
        None,
    );
    let before = a.delivered(b);
    assert!(matches!(
        a.store
            .overwrite_unconditional_audited(KEY, &opaque, AuditCtx::admin(AuditOp::Put)),
        Err(StoreOpError::KindMismatch { .. })
    ));
    assert_eq!(a.owned(KEY), [(original.clone(), 1)]);
    a.delete(KEY);
    values(&[b, c], KEY, None).await;
    assert_eq!(
        a.delivered(b),
        before + 1,
        "refused replacement must not publish"
    );
    a.store.create(KEY, &opaque).unwrap();
    values(&[b, c], KEY, Some("opaque")).await;
    let fresh = a.backing(KEY).unwrap();
    assert_ne!(fresh, original);
    assert_eq!(a.owned(KEY), [(fresh.clone(), 1)]);
    for reader in [b, c] {
        assert_eq!(reader.backing(KEY).as_deref(), Some(fresh.as_str()));
        assert!(reader.remembered(&original, 1, "omission"));
        assert_eq!(reader.store.get(KEY).unwrap().kind, CredentialKind::Opaque);
    }
    // At the authenticated-list boundary, a correctly addressed list that gives an item
    // another value at the same version cannot advance the reader's floor or change its row,
    // even if the reader can't read the value.
    let mut invalid = outgoing(&rig.hub, a, b);
    let floor = b.floor(a);
    invalid["generation"] = json!((floor + 42).to_string());
    invalid["items"][0]["value"]["kind"] = json!("oauth");
    let context = SyncReadContext {
        fingerprint: &a.fp,
        stream_key: &a.fleet_public,
        writer_box: &a.box_id,
        own_box: &b.box_id,
        generation: floor + 42,
    };
    assert_eq!(
        b.store
            .apply_current_sync_list(&context, &serde_json::to_vec(&invalid).unwrap(), || true)
            .unwrap(),
        Some(SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed))
    );
    assert_eq!(b.floor(a), floor);
    assert_eq!(b.backing(KEY).as_deref(), Some(fresh.as_str()));
    let mut ineligible = opaque;
    ineligible.refresh_adapter = Some("fixture-adapter".into());
    a.store
        .overwrite_unconditional_audited(KEY, &ineligible, AuditCtx::admin(AuditOp::Import))
        .unwrap();
    values(&[b, c], KEY, None).await;
    assert!(a.has(KEY, Some("opaque")));
    assert!(a.store.get(KEY).unwrap().refresh_adapter.is_some());
    assert!(a.owned(KEY).is_empty());

    a.scoped_secret("/first", "agent-fixture-material");
    wait_until(|| b.secret_incarnation().is_some() && c.secret_incarnation().is_some()).await;
    let old = a.backing(AGENT).unwrap();
    a.delete_secret();
    a.local_program_secret();
    wait_until(|| b.secret_incarnation().is_none() && c.secret_incarnation().is_none()).await;
    assert!(a.secret_incarnation().is_some());
    assert!(a.owned(AGENT).is_empty());
    assert!(b.remembered(&old, 1, "omission"));
    assert!(c.remembered(&old, 1, "omission"));
}

#[tokio::test]
async fn sync_importer_rolls_back_the_row_item_and_exact_note_together() {
    let mut rig = Rig::<3>::new("sync-importer").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    let ctx = || AuditCtx::admin(AuditOp::Import);
    a.store
        .create_audited(KEY, &key("initial-import"), ctx())
        .unwrap();
    values(&[b, c], KEY, Some("initial-import")).await;
    a.store
        .overwrite_unconditional_audited(KEY, &key("second-import"), ctx())
        .unwrap();
    values(&[b, c], KEY, Some("second-import")).await;
    let [(original, version)]: [(String, i64); 1] = a.owned(KEY).try_into().unwrap();
    assert_eq!(version, 2);

    let before = b.delivered(c);
    b.store
        .overwrite_unconditional_audited(KEY, &key("second-import"), ctx())
        .unwrap();
    assert!(b.owned(KEY).is_empty());
    assert_eq!(b.notes(), 0);
    b.sql.execute_batch("CREATE TRIGGER stop_import BEFORE INSERT ON audit_log WHEN NEW.op='import' BEGIN SELECT RAISE(ABORT, 'fixture import rollback'); END;").unwrap();
    assert!(b
        .store
        .overwrite_unconditional_audited(KEY, &key("peer-edit"), ctx())
        .is_err());
    assert!(b.has(KEY, Some("second-import")));
    assert_eq!(b.backing(KEY).as_deref(), Some(original.as_str()));
    assert!(b.owned(KEY).is_empty());
    assert_eq!(b.notes(), 0);
    assert!(!b.remembered(&original, 2, "note"));
    b.sql.execute_batch("DROP TRIGGER stop_import").unwrap();

    // Keep the owner offline so the exact note remains in the list seen by C.
    a.disconnect();
    b.store
        .overwrite_unconditional_audited(KEY, &key("peer-edit"), ctx())
        .unwrap();
    values(&[c], KEY, Some("peer-edit")).await;
    assert_eq!(b.delivered(c), before + 1);
    let note: (String, i64, String, bool) = b
        .sql
        .query_row(
            "SELECT item_id, version, owner, handover FROM sync_replace_notes",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(note, (original.clone(), 2, a.box_id.clone(), false));
    assert!(c.remembered(&original, 2, "note"));
    let new_id = b.backing(KEY).unwrap();
    assert_ne!(new_id, original);
    assert_eq!(b.owned(KEY), [(new_id, 1)]);
}

#[tokio::test]
async fn sync_note_free_list_overtakes_the_owners_omission() {
    let mut rig = Rig::<3>::new("sync-note-partial-omission").await;
    rig.mesh(3).await;
    let [a, b, c] = &rig.vaults;
    a.create(KEY, "before-note");
    values(&[b, c], KEY, Some("before-note")).await;
    let original = a.backing(KEY).unwrap();
    // Hide only the A→C publication path. B and C can exchange the note and its
    // acknowledgment while C still sees A's previous list on the hub.
    let mut unmapped = c.peer();
    unmapped.mapped = false;
    a.view(&[b.peer(), unmapped]).await;
    wait_for_stores(&[a], || !a.mapped(c)).await;
    let old_a_to_c = rig.hub.sync_revision(&a.box_id, &c.box_id).unwrap();
    let before = rig.hub.sync_revision(&b.box_id, &c.box_id).unwrap();
    let old_row = c.row_version(KEY);
    // Keep B from seeing A's omission until the test has observed C's acknowledgement.
    let mut omission = rig.hub.hold_sync_write(&a.box_id, &b.box_id);
    b.edit(KEY, "after-note");
    let replacement = b.backing(KEY).unwrap();
    values(&[c], KEY, Some("after-note")).await;
    let ack = json!({"item_id":original,"version":1,"owner":a.box_id});
    wait_for_signal(
        rig.hub
            .wait_for_sync_entry(&c.box_id, &b.box_id, &b.store, 0, |list| {
                list["for_you"]["notes_done"]
                    .as_array()
                    .unwrap()
                    .contains(&ack)
            }),
    )
    .await;
    wait_for_signal(omission.wait_parked()).await;
    wait_for_signal(omission.deliver()).await;
    let note_free = wait_for_signal(rig.hub.wait_for_sync_entry(
        &b.box_id,
        &c.box_id,
        &c.store,
        before,
        |list| {
            list["notes"].as_array().is_some_and(Vec::is_empty)
                && list["items"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item["item_id"] == replacement))
        },
    ))
    .await;
    assert!(b.remembered(&original, 1, "omission"));
    let applied = note_free["generation"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    wait_for_stores(&[c], || c.floor(b) >= applied).await;
    assert_eq!(
        rig.hub.sync_revision(&a.box_id, &c.box_id),
        Some(old_a_to_c)
    );
    assert!(c.remembered(&original, 1, "note"));
    assert!(c.has(KEY, Some("after-note")));
    assert_eq!(c.row_version(KEY), old_row + 1);
    let floor = c.floor(a);
    a.view(&[b.peer(), c.peer()]).await;
    wait_for_stores(&[c], || c.floor(a) > floor).await;
    assert_eq!(c.row_version(KEY), old_row + 1);
}

#[tokio::test]
async fn sync_future_version_and_unseen_item_are_acknowledged_before_delivery() {
    for seen_older in [true, false] {
        let mut rig = Rig::<3>::new("sync-note-delayed-item").await;
        rig.mesh(3).await;
        let [a, b, c] = &mut rig.vaults;
        if seen_older {
            a.create(KEY, "older-version");
            values(&[b, c], KEY, Some("older-version")).await;
        }
        // Make the edit before A starts a publish pass, so a held write to C
        // cannot block A midway through reading different versions for B and C.
        a.disconnect();
        if seen_older {
            a.edit(KEY, "delayed-version");
        } else {
            a.create(KEY, "delayed-version");
        }
        let mut delayed = rig.hub.hold_sync_write(&a.box_id, &c.box_id);
        a.connect(&rig.hub);
        wait_for_signal(delayed.wait_parked()).await;
        values(&[b], KEY, Some("delayed-version")).await;
        let id = a.backing(KEY).unwrap();
        let version = if seen_older { 2 } else { 1 };
        assert_eq!(a.owned(KEY), [(id.clone(), version)]);
        if seen_older {
            assert!(c.has(KEY, Some("older-version")));
        } else {
            assert!(c.has(KEY, None));
        }
        b.edit(KEY, "replacement");
        values(&[c], KEY, Some("replacement")).await;
        assert!(c.remembered(&id, version, "note"));
        let ack = json!({"item_id":id,"version":version,"owner":a.box_id});
        wait_for_signal(
            rig.hub
                .wait_for_sync_entry(&c.box_id, &b.box_id, &b.store, 0, |list| {
                    list["for_you"]["notes_done"]
                        .as_array()
                        .unwrap()
                        .contains(&ack)
                }),
        )
        .await;
        let old_floor = c.floor(a);
        let row = c.row_version(KEY);
        wait_for_signal(delayed.deliver()).await;
        wait_for_stores(&[c], || c.floor(a) > old_floor).await;
        assert!(c.has(KEY, Some("replacement")));
        assert_eq!(
            c.row_version(KEY),
            row,
            "applying the delayed list must not materialize its hidden item"
        );
    }
}

#[tokio::test]
async fn sync_row_replacement_keeps_local_observations_only_for_unchanged_payload() {
    let mut rig = Rig::<3>::new("sync-local-observations").await;
    rig.mesh(3).await;
    let [a, b, c] = &rig.vaults;
    a.create(KEY, "account-one");
    values(&[b, c], KEY, Some("account-one")).await;
    let item = a.backing(KEY).unwrap();
    let outgoing_before = b.delivered(c);
    let mut local = b.store.get(KEY).unwrap();
    local.identity.account_id = Some("account-one".into());
    local.detected_plan = Some(DetectedPlan::observed(Some("pro".into()), Some("pro")));
    b.store
        .overwrite_unconditional_audited(KEY, &local, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    assert!(b.owned(KEY).is_empty());
    assert_eq!(b.notes(), 0);
    assert_eq!(b.backing(KEY).as_deref(), Some(item.as_str()));
    assert!(c.store.get(KEY).unwrap().identity.is_empty());
    let observed = b.store.get(KEY).unwrap();
    assert!(observed.detected_plan.is_some());
    let incarnation = b.store.credential_incarnation(KEY).unwrap();

    a.store
        .set_categories_audited(
            KEY,
            SetCategoryMode::Set,
            &["monitoring".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    wait_until(|| b.store.categories(KEY).unwrap() == ["monitoring"]).await;
    assert_eq!(
        b.delivered(c),
        outgoing_before,
        "the local observation did not change B's outgoing list"
    );
    let metadata = b.store.get(KEY).unwrap();
    assert_eq!(metadata.identity, observed.identity);
    assert_eq!(metadata.detected_plan, observed.detected_plan);
    assert_eq!(
        metadata.detected_plan_tier_observed_at_ms,
        observed.detected_plan_tier_observed_at_ms
    );

    // Eligible static keys have an envelope expiry but no long-lived OAuth token end.
    // A replacement must clear a stale token-end row rather than carry it to the new version.
    let seed_stale_end = || {
        b.sql.execute("INSERT INTO credential_token_ends (credential_id, incarnation, record_version, ends_at_ms)
        SELECT credential_id, incarnation, record_version, 42 FROM credentials WHERE credential_id=?1", [KEY]).unwrap()
    };
    let has_token_end = || {
        b.sql
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM credential_token_ends WHERE credential_id=?1)",
                [KEY],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    };
    assert_eq!(seed_stale_end(), 1);
    let mut changed = key("account-two");
    changed.expires_at_ms = Some(1_800_000_000_000);
    a.store
        .overwrite_unconditional_audited(KEY, &changed, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    values(&[b, c], KEY, Some("account-two")).await;
    let next = b.store.get(KEY).unwrap();
    assert!(next.identity.is_empty());
    assert!(next.detected_plan.is_none());
    assert!(next.detected_plan_tier_observed_at_ms.is_none());
    assert_eq!(next.expires_at_ms, changed.expires_at_ms);
    assert_eq!(b.store.credential_incarnation(KEY).unwrap(), incarnation);
    assert!(!has_token_end());
    assert_eq!(seed_stale_end(), 1);
    a.delete(KEY);
    values(&[b, c], KEY, None).await;
    assert!(!has_token_end());
}

#[tokio::test]
async fn sync_cookie_does_not_transfer_or_clear_deposit_creators() {
    const COOKIE: &str = "cookie:x.test:fixture";
    const CREATOR: &str = "reserved:fixture-depositor";
    let mut rig = Rig::<2>::new("sync-cookie-creator").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    let deposit = |vault: &Vault, material: &str| {
        vault.store.deposit_cookie(
            COOKIE,
            &Secret::new(material.to_owned()),
            "fixture-consent",
            None,
            CREATOR,
        )
    };
    assert_eq!(
        deposit(a, "session=one").unwrap(),
        DepositCookieOutcome::Created { record_version: 1 }
    );
    values(&[b], COOKIE, Some("session=one")).await;
    assert!(matches!(
        deposit(b, "session=refused"),
        Err(StoreOpError::DepositCookieNotPermitted)
    ));
    assert!(b.has(COOKIE, Some("session=one")));
    b.store
        .overwrite_unconditional_audited(
            COOKIE,
            &VaultRecord::new_cookie("fixture", b"session=two".to_vec()),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    values(&[a], COOKIE, Some("session=two")).await;
    assert_eq!(
        deposit(a, "session=three").unwrap(),
        DepositCookieOutcome::Replaced { record_version: 3 }
    );
    values(&[b], COOKIE, Some("session=three")).await;
}

#[tokio::test]
async fn sync_secret_equal_backing_keeps_dependents_and_changed_incarnations_keep_only_deletes() {
    let mut rig = Rig::<3>::new("sync-secret-row-effects").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    c.scoped_secret("/first", "same-fixture-material");
    wait_until(|| a.secret_incarnation().is_some() && b.secret_incarnation().is_some()).await;
    let source = c.backing(AGENT).unwrap();
    let originals = [
        a.secret_incarnation().unwrap(),
        b.secret_incarnation().unwrap(),
    ];
    for (vault, incarnation) in [(&*a, &originals[0]), (&*b, &originals[1])] {
        vault.add_secret_dependents(incarnation);
        assert_eq!(vault.secret_dependents(incarnation), (1, 1, 1));
    }
    c.disconnect();
    a.view(&[b.peer()]).await;
    b.view(&[a.peer()]).await;
    wait_until(|| {
        [a.backing(AGENT), b.backing(AGENT)]
            .iter()
            .all(|id| id.as_ref().is_some_and(|id| id != &source))
    })
    .await;
    for (vault, incarnation) in [(&*a, &originals[0]), (&*b, &originals[1])] {
        assert_eq!(vault.secret_incarnation().as_ref(), Some(incarnation));
        assert_eq!(vault.secret_dependents(incarnation), (1, 1, 1));
    }
    wait_until(|| a.owned(AGENT).len() + b.owned(AGENT).len() == 1).await;
    for (prefix, material) in [
        ("/changed", "same-fixture-material"),
        ("/changed", "new-fixture-material"),
    ] {
        let prior = b.secret_incarnation().unwrap();
        a.sharing(false);
        wait_until(|| outgoing(&rig.hub, a, b)["kind"] == "ended").await;
        a.delete_secret();
        a.scoped_secret(prefix, material);
        a.sharing(true);
        wait_until(|| b.secret_incarnation().is_some_and(|id| id != prior)).await;
        let next = b.secret_incarnation().unwrap();
        assert_eq!(b.secret_dependents(&prior), (0, 0, 1));
        assert_eq!(
            b.secret_dependents(&next),
            (0, 0, 0),
            "grants are local, not copied"
        );
        b.add_secret_dependents(&next);
    }
    let prior = b.secret_incarnation().unwrap();
    a.delete_secret();
    wait_until(|| b.secret_incarnation().is_none()).await;
    assert_eq!(b.secret_dependents(&prior), (0, 0, 1));
}

#[tokio::test]
async fn sync_removal_hands_over_and_sends_ended_without_the_former_key_entry() {
    let mut rig = Rig::<4>::new("sync-removal-ended").await;
    rig.mesh(3).await;
    let [a, b, c, _] = &mut rig.vaults;
    c.create(KEY, "departing-value");
    values(&[a, b], KEY, Some("departing-value")).await;
    let source = c.backing(KEY).unwrap();
    let a_version = a.row_version(KEY);
    let b_version = b.row_version(KEY);
    let mut unmapped = c.peer();
    unmapped.mapped = false;
    c.disconnect();
    a.view(&[b.peer(), unmapped.clone()]).await;
    b.view(&[a.peer(), unmapped]).await;
    wait_for_stores(&[a, b], || !a.mapped(c) && !b.mapped(c)).await;
    let unmapped_revision = rig.hub.sync_revision(&a.box_id, &c.box_id).unwrap();
    a.create("fixture-unmapped", "still-connected");
    values(&[b], "fixture-unmapped", Some("still-connected")).await;
    assert_eq!(
        rig.hub.sync_revision(&a.box_id, &c.box_id),
        Some(unmapped_revision)
    );
    assert_eq!(outgoing(&rig.hub, a, c)["kind"], "list");
    assert_eq!(outgoing(&rig.hub, b, c)["kind"], "list");
    assert_eq!(a.row_version(KEY), a_version);
    assert_eq!(b.row_version(KEY), b_version);
    assert!(a.owned(KEY).is_empty());

    // C's published key is gone, but A and B have already saved its verified public key.
    rig.hub.remove_sync_key(&c.box_id);
    a.view(&[b.peer()]).await;
    b.view(&[a.peer()]).await;
    wait_for_stores(&[a, b], || a.ended(c) && b.ended(c)).await;
    for writer in [&*a, &*b] {
        assert_eq!(outgoing(&rig.hub, writer, c), json!({"kind":"ended"}));
        assert!(writer.remembered(&source, 1, "handover"));
    }
    wait_for_stores(&[a, b], || {
        a.owned(KEY).len() + b.owned(KEY).len() == 1 && a.backing(KEY) == b.backing(KEY)
    })
    .await;
    let keeper = a.backing(KEY).unwrap();
    assert_ne!(keeper, source);
    assert_eq!(a.row_version(KEY), a_version);
    assert_eq!(b.row_version(KEY), b_version);

    rig.form(&[0, 1, 3]).await;
    let [a, b, c, d] = &rig.vaults;
    values(&[a, b, d], KEY, Some("departing-value")).await;
    for reader in [a, b, d] {
        assert_eq!(reader.backing(KEY).as_deref(), Some(keeper.as_str()));
        assert!(reader
            .store
            .sync_conflict_for("credential", KEY)
            .unwrap()
            .is_none());
    }
    for writer in [a, b] {
        assert!(outgoing(&rig.hub, writer, d)["notes"]
            .as_array()
            .unwrap()
            .contains(&json!({
                "owner": c.box_id, "item_id": source, "version": 1, "handover": true
            })));
    }
}

#[tokio::test]
async fn sync_removal_preserves_an_equal_owned_item_or_keeps_a_different_candidate() {
    for same in [true, false] {
        let mut rig = Rig::<3>::new("sync-removal-own-name").await;
        rig.mesh(2).await;
        let [a, c, _] = &mut rig.vaults;
        // A's first list with its item must not reach C. Otherwise the equal-item
        // merge might retire C's item before removal can exercise the shortcut.
        let mut blocked = rig.hub.hold_sync_write(&a.box_id, &c.box_id);
        a.create(KEY, "from-a");
        wait_for_signal(blocked.wait_parked()).await;
        let c_value = if same { "from-a" } else { "from-c" };
        c.create(KEY, c_value);
        let source = c.backing(KEY).unwrap();
        let prior = a.floor(c);
        wait_until(|| {
            outgoing(&rig.hub, c, a)["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["item_id"] == source)
        })
        .await;
        c.disconnect();
        wait_for_signal(blocked.deliver()).await;
        wait_until(|| a.floor(c) > prior).await;
        let [(a_item, version)]: [(String, i64); 1] = a.owned(KEY).try_into().unwrap();
        assert_eq!(version, 1);
        a.view(&[]).await;
        wait_until(|| a.ended(c)).await;
        if same {
            assert_eq!(a.owned(KEY), [(a_item.clone(), 1)]);
        } else {
            assert_eq!(a.owned(KEY).len(), 2);
        }
        assert!(a.remembered(&source, 1, "handover"));

        rig.form(&[0, 2]).await;
        let [a, _, d] = &rig.vaults;
        if same {
            values(&[d], KEY, Some("from-a")).await;
            assert_eq!(d.backing(KEY), Some(a_item));
        } else {
            let candidates = |v: &Vault| v.store.sync_conflict_for("credential", KEY).unwrap();
            wait_until(|| candidates(d).is_some()).await;
            assert_eq!(candidates(a), candidates(d));
            assert_eq!(candidates(d).unwrap().candidates.len(), 2);
            a.store
                .resolve_sync_candidate(
                    &SyncResolve {
                        id: format!("credential:{KEY}"),
                        keep: a_item.clone(),
                        candidates: None,
                    },
                    "operator",
                )
                .unwrap();
            values(&[a, d], KEY, Some("from-a")).await;
            wait_until(|| candidates(d).is_none()).await;
            assert_eq!(a.owned(KEY), [(a_item.clone(), 2)]);
            assert_eq!(d.backing(KEY), Some(a_item));
        }
    }
}

#[tokio::test]
async fn sync_stale_handover_cannot_resurrect_a_deleted_item_or_an_old_version() {
    for deleted in [true, false] {
        let mut rig = Rig::<4>::new("sync-stale-handover").await;
        rig.mesh(3).await;
        let [a, b, c, _] = &mut rig.vaults;
        c.create(KEY, "first-source");
        values(&[a, b], KEY, Some("first-source")).await;
        let source = c.backing(KEY).unwrap();
        // B keeps its old list while offline and returns with C no longer paired.
        // C can publish to A without waiting on any write to B.
        b.disconnect();
        if deleted {
            c.delete(KEY);
            values(&[a], KEY, None).await;
        } else {
            c.edit(KEY, "last-source");
            values(&[a], KEY, Some("last-source")).await;
        }
        assert!(b.has(KEY, Some("first-source")));
        c.disconnect();
        a.view(&[b.peer()]).await;
        wait_until(|| a.ended(c)).await;
        if deleted {
            assert!(a.remembered(&source, 1, "omission"));
        }
        b.answer(&[a.peer()]);
        b.connect(&rig.hub);
        wait_until(|| b.ended(c)).await;
        let expected = (!deleted).then_some("last-source");
        values(&[a, b], KEY, expected).await;
        wait_until(|| b.owned(KEY).is_empty()).await;
        assert_eq!(a.owned(KEY).len(), usize::from(!deleted));
        rig.form(&[0, 1, 3]).await;
        let [a, b, _, d] = &rig.vaults;
        values(&[a, b, d], KEY, expected).await;
        assert_eq!(d.backing(KEY), a.backing(KEY));
        assert!(d
            .store
            .sync_conflict_for("credential", KEY)
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn sync_unlisted_peer_gets_ended_and_cannot_change_rows_or_floors() {
    let mut rig = Rig::<3>::new("sync-unlisted-recipient").await;
    rig.mesh(3).await;
    let [a, b, c] = &rig.vaults;
    let old_a = rig.hub.sync_revision(&a.box_id, &c.box_id).unwrap();
    let mut unlisted = c.peer();
    unlisted.listed = false;
    a.view(&[b.peer(), unlisted]).await;
    wait_for_signal(
        rig.hub
            .wait_for_sync_entry(&a.box_id, &c.box_id, &c.store, old_a, |entry| {
                entry == &json!({"kind":"ended"})
            }),
    )
    .await;
    let floor = a.floor(c);
    a.create(KEY, "listed-recipient-only");
    c.create("fixture-unlisted", "unlisted-writer");
    values(&[b], KEY, Some("listed-recipient-only")).await;
    values(&[b], "fixture-unlisted", Some("unlisted-writer")).await;
    wait_until(|| c.delivered(a) > floor).await;
    assert!(a.has("fixture-unlisted", None));
    assert!(c.has(KEY, None));
    assert_eq!(outgoing(&rig.hub, a, c), json!({"kind":"ended"}));
    assert_eq!(a.floor(c), floor);

    a.view(&[b.peer(), c.peer()]).await;
    values(&[a], "fixture-unlisted", Some("unlisted-writer")).await;
    values(&[c], KEY, Some("listed-recipient-only")).await;
    assert!(a.floor(c) > floor);
}

#[tokio::test]
async fn sync_bucket_reset_republishes_and_offline_peer_catches_up() {
    let mut rig = Rig::<3>::new("sync-bucket-reset").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    a.create(KEY, "before-reset");
    values(&[b, c], KEY, Some("before-reset")).await;
    let floor = b.floor(a);
    let row = b.row_version(KEY);
    c.disconnect();
    rig.hub.reset_sync();
    wait_until(|| b.floor(a) > floor).await;
    assert_eq!(b.row_version(KEY), row);
    a.edit(KEY, "after-reset");
    values(&[b], KEY, Some("after-reset")).await;
    assert!(c.has(KEY, Some("before-reset")));
    c.connect(&rig.hub);
    values(&[c], KEY, Some("after-reset")).await;
    assert_eq!(c.backing(KEY), a.backing(KEY));
}

#[tokio::test]
async fn sync_box_move_preserves_items_and_in_flight_notes_match_the_old_box() {
    let mut rig = Rig::<4>::new("sync-box-move").await;
    const TIE: &str = "fixture-box-move-tie";
    let [a, b, _, _] = &rig.vaults;
    a.create(TIE, "tie-from-a");
    b.create(TIE, "tie-from-b");
    a.set_item_time(TIE, 100);
    b.set_item_time(TIE, 100);
    rig.mesh(3).await;
    let [a, b, c, d] = &mut rig.vaults;
    let duplicate = || c.store.sync_conflict_for("credential", TIE).unwrap();
    let [(b_tied, _)]: [(String, i64); 1] = b.owned(TIE).try_into().unwrap();
    let tied = duplicate().unwrap().candidates;
    assert_eq!(tied.len(), 2);
    assert!(tied.iter().all(|candidate| candidate.created_at_ms == 100));
    let tie_winner = c.backing(TIE).unwrap();
    let tie_row = c.row_version(TIE);
    b.create(KEY, "live-at-old-box");
    b.create("fixture-stays-b", "before-move");
    a.create("fixture-on-a", "before-note");
    values(&[a, c], KEY, Some("live-at-old-box")).await;
    values(&[a, c], "fixture-stays-b", Some("before-move")).await;
    values(&[b, c], "fixture-on-a", Some("before-note")).await;
    let previous_box = b.box_id.clone();
    let id = b.backing(KEY).unwrap();
    let survives = b.backing("fixture-stays-b").unwrap();
    let before = c.row_version(KEY);
    let before_stays = c.row_version("fixture-stays-b");
    let floor = c.floor(b);
    a.disconnect();
    a.edit(KEY, "late-note-for-old-box");
    b.edit("fixture-on-a", "b-outstanding-note");
    values(&[c], "fixture-on-a", Some("b-outstanding-note")).await;
    assert_eq!(b.notes(), 1);

    b.disconnect();
    b.box_id = format!("{:032x}", 10);
    c.view(&[a.peer(), b.peer()]).await;
    a.answer(&[b.peer(), c.peer()]);
    b.connect(&rig.hub);
    wait_until(|| {
        c.floor(b) > floor
            && rig.hub.sync_revision(&b.box_id, &c.box_id).is_some()
            && duplicate().is_some_and(|conflict| {
                conflict
                    .candidates
                    .iter()
                    .any(|entry| entry.item_id == b_tied && entry.owner == b.box_id)
            })
    })
    .await;
    let sent = outgoing(&rig.hub, b, c);
    assert!(sent["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["item_id"] == id
            && entry["owner"] == b.box_id
            && entry["version"] == 1));
    assert_eq!(sent["notes"].as_array().unwrap().len(), 1);
    assert_eq!(c.backing(KEY).as_deref(), Some(id.as_str()));
    assert_eq!(
        c.backing("fixture-stays-b").as_deref(),
        Some(survives.as_str())
    );
    assert_eq!(c.row_version(KEY), before);
    assert_eq!(c.row_version("fixture-stays-b"), before_stays);
    assert_eq!(c.backing(TIE), Some(tie_winner));
    assert_eq!(c.row_version(TIE), tie_row);

    a.connect(&rig.hub);
    values(&[b, c], KEY, Some("late-note-for-old-box")).await;
    assert!(b.remembered(&id, 1, "note"));
    wait_until(|| b.owned(KEY).is_empty()).await;
    b.edit("fixture-stays-b", "after-move");
    values(&[a, c], "fixture-stays-b", Some("after-move")).await;
    assert_eq!(b.owned("fixture-stays-b"), [(survives, 2)]);

    d.box_id = previous_box;
    rig.form(&[0, 1, 2, 3]).await;
    let [_, b, c, d] = &rig.vaults;
    let first = outgoing(&rig.hub, d, c);
    assert!(first["items"].as_array().unwrap().is_empty());
    assert!(first["notes"].as_array().unwrap().is_empty());
    assert!(d.owned("fixture-stays-b").is_empty());
    assert_ne!(d.fp, b.fp);
    d.create("fixture-new-occupant", "new-box-owner");
    values(&[b, c], "fixture-new-occupant", Some("new-box-owner")).await;
}

#[tokio::test]
async fn sync_re_pair_continues_same_key_stream_and_changed_key_starts_a_fresh_floor() {
    let mut rig = Rig::<3>::new("sync-repair-stream").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    b.create(KEY, "initial");
    for (before, after) in [("initial", "second"), ("second", "third")] {
        values(&[a, c], KEY, Some(before)).await;
        b.edit(KEY, after);
    }
    values(&[a, c], KEY, Some("third")).await;
    let before = a.floor(b);
    let old_row = a.row_version(KEY);
    let original = b.backing(KEY).unwrap();
    let mut paired_a = a.peer();
    let mut paired_b = b.peer();
    paired_a.pairing = "pair:2";
    paired_b.pairing = "pair:2";
    a.view(&[paired_b.clone(), c.peer()]).await;
    b.view(&[paired_a.clone(), c.peer()]).await;
    c.view(&[a.peer(), paired_b.clone()]).await;
    b.tasks.as_ref().unwrap().replace_connection();
    wait_until(|| a.floor(b) > before).await;
    assert_eq!(a.row_version(KEY), old_row);
    assert_eq!(a.backing(KEY).as_deref(), Some(original.as_str()));
    b.edit(KEY, "same-key-repair");
    b.create("fixture-new-after-repair", "new");
    values(&[a, c], KEY, Some("same-key-repair")).await;
    values(&[a, c], "fixture-new-after-repair", Some("new")).await;
    assert_eq!(b.owned(KEY), [(original.clone(), 4)]);
    for vault in [&*a, &*b, &*c] {
        let unchanged: bool = vault.sql.query_row(
            "SELECT abandon_id IS NULL AND NOT EXISTS(SELECT 1 FROM sync_conditions WHERE reason='list_rejected') FROM sync_state",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(
            unchanged,
            "same-key re-pair is not restore evidence or a rejection"
        );
    }

    // Replace the real fleet signer while keeping the fingerprint, store and box.
    let old_stream = b.fleet_public.clone();
    b.disconnect();
    b.delete(RECORD_KEY_ID);
    b.store.ensure_fleet_keys(0).unwrap();
    let meta = b.store.meta(RECORD_KEY_ID).unwrap();
    let signer = b
        .store
        .get_snapshot(RECORD_KEY_ID, meta.incarnation.as_deref().unwrap())
        .unwrap();
    b.fleet_public =
        public_key_ed25519(std::str::from_utf8(signer.record.payload.expose()).unwrap())
            .unwrap()
            .public_key_hex;
    assert_ne!(b.fleet_public, old_stream);
    paired_b.fleet_public.clone_from(&b.fleet_public);
    a.view(&[paired_b.clone(), c.peer()]).await;
    c.view(&[a.peer(), paired_b]).await;
    b.answer(&[paired_a, c.peer()]);
    let mut held = rig.hub.hold_sync_write(&b.box_id, &a.box_id);
    let retained = a.retained(b).unwrap();
    b.connect(&rig.hub);
    wait_for_signal(held.wait_parked()).await;
    wait_until(|| {
        a.sql
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_peers WHERE fingerprint=?1 AND stream_key=?2)",
                [&b.fp, &b.fleet_public],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    })
    .await;
    assert_eq!(a.floor(b), 0);
    assert_eq!(a.retained(b).as_deref(), Some(retained.as_str()));
    assert!(a.has(KEY, Some("same-key-repair")));
    wait_for_signal(held.deliver()).await;
    wait_until(|| a.floor(b) > 0).await;
    assert_eq!(a.backing(KEY).as_deref(), Some(original.as_str()));
    b.edit(KEY, "changed-key");
    values(&[a, c], KEY, Some("changed-key")).await;
    assert_eq!(b.owned(KEY), [(original, 5)]);
}

#[tokio::test]
async fn sync_note_survives_unmapping_and_a_removed_owner_cannot_revive_after_400_days() {
    for maps_back in [true, false] {
        let mut rig = Rig::<4>::new("sync-note-owner-unmapped").await;
        rig.mesh(3).await;
        let [a, b, c, _] = &mut rig.vaults;
        a.create(KEY, "will-be-deleted");
        values(&[b, c], KEY, Some("will-be-deleted")).await;
        let original = a.backing(KEY).unwrap();
        a.disconnect();
        let mut unmapped = a.peer();
        unmapped.mapped = false;
        b.view(&[unmapped.clone(), c.peer()]).await;
        c.view(&[unmapped, b.peer()]).await;
        wait_until(|| !b.mapped(a) && !c.mapped(a)).await;
        b.delete(KEY);
        values(&[c], KEY, None).await;
        let ack = json!({"item_id":original,"version":1,"owner":a.box_id});
        wait_until(|| {
            outgoing(&rig.hub, c, b)["for_you"]["notes_done"]
                .as_array()
                .unwrap()
                .contains(&ack)
        })
        .await;
        assert_eq!(b.notes(), 1);
        if maps_back {
            rig.mesh(3).await;
            values(&[&rig.vaults[0]], KEY, None).await;
            rig.mesh(4).await;
        } else {
            // Age the stored timestamps without a real-time wait. Both readers
            // still retain the removed writer's pre-delete list.
            const DAY_MS: i64 = 86_400_000;
            for reader in [&*b, &*c] {
                assert!(reader.remembered(&original, 1, "note"));
                reader
                    .sql
                    .execute(
                        "UPDATE sync_deletion_memory SET seen_at_ms=seen_at_ms-?1 WHERE item_id=?2",
                        rusqlite::params![401 * DAY_MS, &original],
                    )
                    .unwrap();
            }
            b.view(&[c.peer()]).await;
            c.view(&[b.peer()]).await;
            wait_until(|| b.ended(a) && c.ended(a)).await;
            assert!(b.owned(KEY).is_empty());
            assert!(c.owned(KEY).is_empty());
            rig.form(&[1, 2, 3]).await;
        }
        let [_, b, c, d] = &rig.vaults;
        assert!(d.has(KEY, None));
        assert!(b.has(KEY, None));
        assert!(c.has(KEY, None));
        assert!(d.backing(KEY).is_none());
    }
}

#[tokio::test]
async fn sync_edit_of_a_handover_item_survives_a_delayed_newer_copy() {
    let mut rig = Rig::<4>::new("sync-edit-stale-handover").await;
    rig.mesh(3).await;
    let [a, b, c, _] = &mut rig.vaults;
    c.create(KEY, "source-one");
    values(&[a, b], KEY, Some("source-one")).await;
    let source = c.backing(KEY).unwrap();
    b.disconnect();
    c.edit(KEY, "source-two");
    values(&[a], KEY, Some("source-two")).await;
    c.disconnect();
    a.disconnect();
    let mut newer_copy = rig.hub.hold_sync_write(&a.box_id, &b.box_id);
    a.answer(&[b.peer()]);
    b.answer(&[a.peer()]);
    a.connect(&rig.hub);
    b.connect(&rig.hub);
    wait_for_signal(newer_copy.wait_parked()).await;
    wait_until(|| b.ended(c) && b.owned(KEY).len() == 1).await;
    let [(copy, _version)]: [(String, i64); 1] = b.owned(KEY).try_into().unwrap();
    assert_ne!(copy, source);
    b.edit(KEY, "edited-copy");
    assert_eq!(b.owned(KEY), [(copy.clone(), 2)]);
    let floor = b.floor(a);
    wait_for_signal(newer_copy.deliver()).await;
    wait_until(|| b.floor(a) > floor).await;
    assert_eq!(b.owned(KEY), [(copy.clone(), 2)]);

    rig.form(&[0, 1, 3]).await;
    let [a, b, _, d] = &rig.vaults;
    let live_edit = |vault: &Vault| {
        vault.backing(KEY).as_deref() == Some(copy.as_str())
            || vault
                .store
                .sync_conflict_for("credential", KEY)
                .unwrap()
                .is_some_and(|conflict| {
                    conflict
                        .candidates
                        .iter()
                        .any(|candidate| candidate.item_id == copy && candidate.owner == b.box_id)
                })
    };
    wait_until(|| [a, b, d].iter().all(|vault| live_edit(vault))).await;
    assert!(!d.remembered(&copy, 2, "note"));
}

#[tokio::test]
async fn sync_edit_retires_both_owned_candidates_when_a_peer_value_is_served() {
    let mut rig = Rig::<3>::new("sync-edit-multiple-owned").await;
    for (vault, value, time) in [
        (&rig.vaults[0], "a-original", 20),
        (&rig.vaults[1], "b-earliest", 10),
        (&rig.vaults[2], "c-source", 30),
    ] {
        vault.create(KEY, value);
        vault.set_item_time(KEY, time);
    }
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    wait_until(|| {
        [&*a, &*b, &*c]
            .iter()
            .all(|v| reviewed(v, KEY).is_some_and(|i| i.len() == 3))
    })
    .await;
    assert!(a.has(KEY, Some("a-original")) && c.has(KEY, Some("c-source")));
    let b_item = b.backing(KEY).unwrap();
    let a_original = a.owned(KEY)[0].0.clone();
    c.disconnect();
    // An earlier version moved A to the earliest value. It stays in use there now.
    a.sql
        .execute(
            "UPDATE sync_name_backing SET item_id=?1 WHERE name=?2",
            [&b_item, KEY],
        )
        .unwrap();
    // Let A hand over independently while B retains C's list, then edit the
    // three-candidate name before B can create a competing copy of C's item.
    a.view(&[b.peer()]).await;
    wait_until(|| a.ended(c) && a.owned(KEY).len() == 2).await;
    assert_eq!(a.backing(KEY).as_deref(), Some(b_item.as_str()));
    let inherited = a
        .owned(KEY)
        .into_iter()
        .find(|(id, _)| id != &a_original)
        .unwrap()
        .0;
    a.edit(KEY, "one-local-edit");
    values(&[b], KEY, Some("one-local-edit")).await;
    wait_until(|| b.owned(KEY).is_empty()).await;
    let [(fresh, version)]: [(String, i64); 1] = a.owned(KEY).try_into().unwrap();
    assert_eq!(version, 1);
    assert_ne!(fresh, a_original);
    assert_ne!(fresh, inherited);
    assert_ne!(fresh, b_item);
    assert_eq!(b.backing(KEY), Some(fresh));
    assert!(b
        .store
        .sync_conflict_for("credential", KEY)
        .unwrap()
        .is_none());
}

/// The desktop marks a key "this computer only" before it has seen the laptop's renewed
/// value. The renewed value survives on the laptop.
#[tokio::test]
async fn a_mark_that_crosses_an_edit_does_not_destroy_the_newer_value() {
    for secret in [false, true] {
        let mut rig = Rig::<2>::new("sync-mark-crosses-edit").await;
        rig.mesh(2).await;
        let [a, b] = &mut rig.vaults;
        let name = if secret { AGENT } else { KEY };
        if secret {
            a.scoped_secret("/v1", "v1-fixture-material");
            wait_until(|| b.secret_incarnation().is_some()).await;
        } else {
            a.create(KEY, "v1");
            values(&[b], KEY, Some("v1")).await;
        }
        let original = a.owned(name)[0].0.clone();
        b.disconnect();
        let renewed = if secret {
            a.scoped_secret_replace("/v1", "v2-fixture-material");
            secret_row(a)
        } else {
            a.edit(KEY, "v2");
            None
        };
        let kept = secret.then(|| secret_row(b));
        if secret {
            set_secret_mark(b, true, reviewed_secret(b)).unwrap();
        } else {
            keep_here(b, KEY, reviewed(b, KEY)).unwrap();
        }
        b.connect(&rig.hub);
        for round in ["round-one", "round-two", "round-three"] {
            a.create(round, "keeps the lists moving");
            values(&[b], round, Some("keeps the lists moving")).await;
            b.create(&format!("{round}-back"), "and back");
            values(&[a], &format!("{round}-back"), Some("and back")).await;
        }
        if secret {
            assert_eq!(secret_row(a), renewed);
            assert_eq!(Some(secret_row(b)), kept);
        } else {
            assert!(a.has(KEY, Some("v2")));
            assert!(b.has(KEY, Some("v1")));
        }
        assert_eq!(a.owned(name).len(), 1);
        if !secret {
            assert_eq!(a.owned(name)[0].0, original);
        }
        assert!(a
            .sql
            .query_row("SELECT abandon_id IS NULL FROM sync_state", [], |r| r
                .get::<_, bool>(0))
            .unwrap());
    }
}

fn state(vault: &Vault) -> String {
    vault
        .sql
        .query_row(
            "SELECT state FROM credentials WHERE credential_id=?1",
            [KEY],
            |r| r.get(0),
        )
        .unwrap()
}

fn set_category(vault: &Vault, category: &str) {
    vault
        .store
        .set_categories_audited(
            KEY,
            SetCategoryMode::Add,
            &[category.into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
}

fn in_category(vault: &Vault, category: &str) -> bool {
    vault
        .store
        .categories(KEY)
        .unwrap()
        .iter()
        .any(|c| c == category)
}

/// A key switched off on one computer stays off there through a category change, a new
/// value, and an edit on a third computer that arrives as a removal and a new item.
#[tokio::test]
async fn a_key_switched_off_here_stays_off_through_every_incoming_change() {
    let mut rig = Rig::<3>::new("sync-switched-off").await;
    rig.mesh(3).await;
    let [a, b, c] = &mut rig.vaults;
    a.create(KEY, "first");
    values(&[b, c], KEY, Some("first")).await;
    b.store
        .retire_and_revoke_all_audited(KEY, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    assert_eq!(state(b), "retired");
    set_category(a, "dev-tools");
    wait_until(|| in_category(b, "dev-tools")).await;
    assert_eq!(state(b), "retired");
    let version = |vault: &Vault| -> i64 {
        vault
            .sql
            .query_row(
                "SELECT record_version FROM credentials WHERE credential_id=?1",
                [KEY],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = version(b);
    a.edit(KEY, "second");
    values(&[c], KEY, Some("second")).await;
    wait_until(|| version(b) > before).await;
    assert_eq!(state(b), "retired");
    assert_eq!((state(a), state(c)), ("active".into(), "active".into()));

    // B sees the owner drop its item before it sees the item that replaced it.
    b.disconnect();
    c.edit(KEY, "third");
    values(&[a], KEY, Some("third")).await;
    wait_until(|| a.owned(KEY).is_empty()).await;
    c.disconnect();
    b.view_offline(&[a.peer()]);
    b.connect(&rig.hub);
    wait_until(|| b.backing(KEY).is_none()).await;
    b.view(&[a.peer(), c.peer()]).await;
    c.connect(&rig.hub);
    wait_until(|| b.backing(KEY).is_some()).await;
    assert_eq!(state(b), "retired");
    // A person on this computer switches it on again.
    b.edit(KEY, "own again");
    assert_eq!(state(b), "active");
}

/// A key that waits for a new value is not declared usable by a category change.
#[tokio::test]
async fn a_key_that_needs_a_new_value_becomes_active_only_with_one() {
    let mut rig = Rig::<2>::new("sync-needs-reauth").await;
    rig.mesh(2).await;
    let [a, b] = &rig.vaults;
    a.create(KEY, "first");
    values(&[b], KEY, Some("first")).await;
    b.sql
        .execute(
            "UPDATE credentials SET state='needs_reauth' WHERE credential_id=?1",
            [KEY],
        )
        .unwrap();
    set_category(a, "dev-tools");
    wait_until(|| in_category(b, "dev-tools")).await;
    assert_eq!(state(b), "needs_reauth");
    a.edit(KEY, "second");
    wait_until(|| state(b) == "active").await;
    assert!(b.has(KEY, Some("second")));
}

/// The others' item of a marked name arrives once the marked row is deleted, or the mark
/// is cleared, without anyone changing it again.
#[tokio::test]
async fn the_shared_key_arrives_once_the_marked_one_is_gone_or_unmarked() {
    for delete in [true, false] {
        let mut rig = Rig::<2>::new("sync-after-the-mark").await;
        rig.mesh(2).await;
        let [a, b] = &rig.vaults;
        put_local(b, KEY, "only here", StoreMode::Create);
        a.create(KEY, "shared");
        a.create("opaque:control", "same list");
        values(&[b], "opaque:control", Some("same list")).await;
        assert!(b.has(KEY, Some("only here")));
        if delete {
            b.delete(KEY);
            values(&[a, b], KEY, Some("shared")).await;
        } else {
            admin_ops::apply(
                &b.store,
                AdminOpBody::SetThisComputerOnly {
                    v: ADMIN_OP_SCHEMA_V1,
                    credential_id: KEY.into(),
                    this_computer_only: false,
                    incarnation: None,
                    items: None,
                },
                "fixture",
                ApprovalContext::Exempt,
            )
            .unwrap();
            wait_until(|| {
                [a, b]
                    .iter()
                    .all(|v| reviewed(v, KEY).is_some_and(|items| items.len() == 2))
            })
            .await;
            // Both keep what they had until the person chooses.
            assert!(a.has(KEY, Some("shared")) && b.has(KEY, Some("only here")));
        }
        let reads: String = b
            .sql
            .query_row(
                "SELECT value FROM settings WHERE name='sync.reread'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reads, "[]");
    }
}

/// Two computers that each had their own value go on with it until the person chooses. A
/// computer that had none, a third computer with an older value, and a pause change
/// nothing about a key in use.
#[tokio::test]
async fn each_computer_keeps_its_own_value_until_the_person_chooses() {
    let mut rig = Rig::<4>::new("sync-own-value").await;
    for (index, value, time) in [(0, "a", 200), (1, "b", 100), (3, "d", 1)] {
        rig.vaults[index].create(KEY, value);
        rig.vaults[index].set_item_time(KEY, time);
    }
    let conflict = |vault: &Vault, count: usize| {
        reviewed(vault, KEY).is_some_and(|items| items.len() == count)
    };
    rig.mesh(3).await;
    wait_until(|| rig.vaults[..3].iter().all(|v| conflict(v, 2))).await;
    let versions: Vec<_> = rig.vaults[..2].iter().map(|v| v.row_version(KEY)).collect();
    let third = rig.vaults[2].store.get(KEY).unwrap();
    let third = String::from_utf8(third.payload.expose().to_vec()).unwrap();

    rig.mesh(4).await;
    wait_until(|| rig.vaults.iter().all(|v| conflict(v, 3))).await;
    for vault in &rig.vaults[..3] {
        vault.sharing(false);
    }
    wait_until(|| {
        let [a, b, c, _] = &rig.vaults;
        [(a, b), (b, a), (c, a)]
            .iter()
            .all(|(writer, reader)| outgoing(&rig.hub, writer, reader)["kind"] == "ended")
    })
    .await;
    for vault in &rig.vaults[..3] {
        vault.sharing(true);
    }
    rig.vaults[3].create("opaque:after-pause", "seen");
    let all: Vec<_> = rig.vaults.iter().collect();
    values(&all, "opaque:after-pause", Some("seen")).await;
    for (index, value) in [(0, "a"), (1, "b"), (2, third.as_str()), (3, "d")] {
        let vault = &rig.vaults[index];
        assert!(vault.has(KEY, Some(value)), "{index}");
        let conflict = vault
            .store
            .sync_conflict_for("credential", KEY)
            .unwrap()
            .unwrap();
        let in_use: Vec<_> = conflict.candidates.iter().filter(|c| c.in_use).collect();
        assert_eq!(in_use.len(), 1);
        assert_eq!(Some(&in_use[0].item_id), vault.backing(KEY).as_ref());
    }
    for (vault, version) in rig.vaults.iter().zip(versions) {
        assert_eq!(
            vault.row_version(KEY),
            version,
            "the row was never rewritten"
        );
    }

    // The owner of the value in use changes it: its computer follows, the others stay.
    rig.vaults[1]
        .store
        .overwrite_unconditional_audited(KEY, &key("chosen"), AuditCtx::admin(AuditOp::Put))
        .unwrap();
    let all: Vec<_> = rig.vaults.iter().collect();
    values(&all, KEY, Some("chosen")).await;
    wait_until(|| {
        all.iter().all(|v| {
            v.store
                .sync_conflict_for("credential", KEY)
                .unwrap()
                .is_none()
        })
    })
    .await;
}
