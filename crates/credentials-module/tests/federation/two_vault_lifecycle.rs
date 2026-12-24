use std::{path::Path, sync::Arc, time::Duration};

use claustrum_module_probe::{
    federation::{
        ingress::OP_REMOTE_TOKEN, transfer::ensure_transfer_key, HomeAnswer, HomeVault,
        OutboundClient, RemoteAnswer, RemoteReader,
    },
    hub_test_support::{record_manifest_report, HubFixture, RunningVault},
};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    engine::RefreshEngine,
    federation::{NewRemoteRecord, RemoteRecord, RemoteRecordSource, VAULT_TRANSFER_ID},
    fleet::RECORD_KEY_ID,
    oauth::OAuthCredential,
    record::{CredentialKind, RecordIdentity, VaultRecord},
    refresh_adapters::{
        fixture::FixtureTransport,
        mcp::{GenericMcpAdapter, GENERIC_ADAPTER_NAME},
    },
    store::{
        DeclaredGrantSet, EncryptedStore, GhManifestSource, GhManifestVersion, GrantOperation,
        HubLoginKind, ScopedInventoryCaller, SelectorKind, SetCategoryMode, SetProvidersMode,
    },
    test_support::TestTempDir,
};
use serde_json::{json, Value};

use super::support::{
    temp_root, wait_until, Held, HomeStore, Reply, Responder, SharedCallosumStandIn, VaultFixture,
    TARGET_MODULE,
};

const HOME_FP: &str = "00000000000000000000000000000007";
const MEMBER_FP: &str = "00000000000000000000000000000008";
const HOME_BOX: &str = "00000000000000000000000000000001";
const MEMBER_BOX: &str = "00000000000000000000000000000002";
const PAIR: &str = "pair:1";
const REPAIR: &str = "pair:2";
const LOGIN: &str = "oauth:hub-lifecycle";
const MANUAL: &str = "oauth:hub-lifecycle-manual";
const READ: &str = "callosum.paired_devices_read";
const WATCH: &str = "callosum.paired_devices_watch";
const KEYS: &str = "callosum.peer_keys_watch";
const MANIFEST_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Rig {
    home_tasks: RunningVault,
    member_tasks: RunningVault,
    home_outbound: OutboundClient,
    member_outbound: OutboundClient,
    hub: HubFixture,
    home: Arc<EncryptedStore>,
    member: Arc<EncryptedStore>,
    home_callosum: SharedCallosumStandIn,
    member_callosum: SharedCallosumStandIn,
    _dir: TestTempDir,
}

impl Rig {
    async fn new(name: &str) -> Self {
        let root = temp_root(name);
        let (home_callosum, home_fixture, home) = prepare(&root.join("home"), HOME_FP).await;
        let (member_callosum, member_fixture, member) =
            prepare(&root.join("member"), MEMBER_FP).await;
        home.set_secret_home_audited(Some("self"), AuditCtx::admin(AuditOp::SecretHomeSet))
            .unwrap();
        member
            .set_secret_home_audited(
                Some(&member_id(HOME_FP)),
                AuditCtx::admin(AuditOp::SecretHomeSet),
            )
            .unwrap();

        home.create(LOGIN, &login("original")).unwrap();
        home.set_categories_audited(
            LOGIN,
            SetCategoryMode::Add,
            &["llm-provider".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
        answer(
            &home_callosum,
            &roster(&member, MEMBER_FP, MEMBER_BOX, PAIR),
        );
        answer(&member_callosum, &roster(&home, HOME_FP, HOME_BOX, PAIR));
        let hub = HubFixture::default();
        let home_outbound = home_fixture.outbound.clone();
        let home_tasks = hub.start_vault(Arc::clone(&home), home_fixture.outbound, HOME_BOX);
        let member_outbound = member_fixture.outbound.clone();
        let member_tasks =
            hub.start_vault(Arc::clone(&member), member_fixture.outbound, MEMBER_BOX);
        Self {
            home_tasks,
            member_tasks,
            home_outbound,
            member_outbound,
            hub,
            home,
            member,
            home_callosum,
            member_callosum,
            _dir: root,
        }
    }

    fn overwrite(&self, org: &str) {
        self.home
            .overwrite_unconditional_audited(LOGIN, &login(org), AuditCtx::admin(AuditOp::Put))
            .unwrap();
    }

    fn remote(&self) -> Option<RemoteRecord> {
        self.member.remote_record(LOGIN).unwrap()
    }

    async fn wait_for_login(&self, org: &str, pairing: &str) -> RemoteRecord {
        let row = wait_for_store(&self.member, || {
            self.remote().filter(|row| {
                row.identity.org_name.as_deref() == Some(org)
                    && row.home_pairing_id.as_deref() == Some(pairing)
            })
        }).await.unwrap_or_else(|| {
            panic!("no automatic login for {org:?}, {pairing}; remote={:?} home grants={:?} home targets={:?} member state={:?} home watches={:?} member watches={:?}",
                self.remote(), self.home.list_member_grants().unwrap(),
                self.home.list_hub_login_targets().unwrap().iter().map(|row| (row.kind, row.delivered, row.pairing_id.clone())).collect::<Vec<_>>(),
                self.member.hub_login_home_state(&member_id(HOME_FP)).unwrap(),
                [READ, WATCH, KEYS].map(|method| self.home_callosum.saw_method(method)),
                [READ, WATCH, KEYS].map(|method| self.member_callosum.saw_method(method)));
        });
        assert_eq!(row.source, RemoteRecordSource::HomeWatch);
        assert_eq!(row.home_member, member_id(HOME_FP));
        row
    }

    async fn re_pair(&self) {
        for (callosum, body) in [
            (
                &self.home_callosum,
                roster(&self.member, MEMBER_FP, MEMBER_BOX, REPAIR),
            ),
            (
                &self.member_callosum,
                roster(&self.home, HOME_FP, HOME_BOX, REPAIR),
            ),
        ] {
            answer(callosum, &body);
            wait_until(|| callosum.saw_method(WATCH)).await;
            // The harness broadcasts to both Callosum watches, so this full frame
            // carries the paired-device view and the peer-keys view together.
            assert_eq!(callosum.watch_snapshot(Some(body)).await, 2);
        }
    }

    fn mcp_reader(&self, http: Arc<FixtureTransport>) -> Arc<RemoteReader> {
        let home = Arc::new(HomeVault::new(Arc::new(RefreshEngine::new(
            Arc::clone(&self.home),
            vec![Arc::new(GenericMcpAdapter)],
            http,
        ))));
        assert!(home.attach_outbound(self.home_outbound.clone()));
        for (callosum, peer, fp, box_id) in [
            (&self.home_callosum, &self.member, MEMBER_FP, MEMBER_BOX),
            (&self.member_callosum, &self.home, HOME_FP, HOME_BOX),
        ] {
            callosum.answer(
                TARGET_MODULE,
                "callosum.peer_keys_read",
                Reply::Ok(roster(peer, fp, box_id, PAIR)),
            );
        }
        self.member_callosum.answer(
            TARGET_MODULE,
            OP_REMOTE_TOKEN,
            Reply::Handler(Responder(Arc::new(move |params| {
                let home = Arc::clone(&home);
                Box::pin(async move {
                    match home
                        .serve(&member_id(MEMBER_FP), OP_REMOTE_TOKEN, &params)
                        .await
                    {
                        HomeAnswer::Reply(body) => Reply::Ok(body),
                        HomeAnswer::InvalidParams(_) => {
                            Reply::RouteRefusal("invalid_params".into())
                        }
                    }
                })
            }))),
        );
        let reader = RemoteReader::new(Arc::clone(&self.member), [GENERIC_ADAPTER_NAME.into()]);
        assert!(reader.attach_outbound(self.member_outbound.clone()));
        Arc::new(reader)
    }
}

async fn wait_for_store<T>(
    store: &EncryptedStore,
    mut read: impl FnMut() -> Option<T>,
) -> Option<T> {
    // Subscribe before the first read so a concurrent commit cannot be missed.
    // Parking between writes lets the publisher and its database jobs make progress.
    let mut writes = store.subscribe_writes();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(result) = read() {
                break result;
            }
            writes.changed().await.expect("store write stream closed");
        }
    })
    .await
    .ok()
}

/// How long one test may run, teardown included, before it is reported as hung.
/// Every wait inside a test has its own smaller budget; this one only fires when
/// those cannot, because a synchronous call has blocked the test's runtime thread.
const TEST_HANG_GUARD: Duration = Duration::from_secs(120);

/// Run one test on its own thread and current-thread runtime, the same shape as
/// `#[tokio::test]`, and fail it with a message if it has not finished in time.
///
/// Dropping the runtime waits for every store job it started, so a store job
/// that never returns would hang the test after its own wait had already
/// panicked, and the test harness would never print that panic.
fn within_hang_guard<F: std::future::Future<Output = ()>>(
    name: &'static str,
    steps: impl FnOnce() -> F + Send + 'static,
) {
    let (finished, done) = std::sync::mpsc::channel();
    let test = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            runtime.block_on(steps());
            drop(runtime);
            let _ = finished.send(());
        })
        .expect("test thread");
    match done.recv_timeout(TEST_HANG_GUARD) {
        Ok(()) => test.join().expect("test thread"),
        // The test panicked, and its runtime has shut down.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match test.join() {
            Ok(()) => unreachable!("the test thread ended without finishing"),
            Err(panic) => std::panic::resume_unwind(panic),
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "{name} did not finish within {TEST_HANG_GUARD:?}, teardown included: \
             its runtime thread or one of its store jobs is blocked"
        ),
    }
}

async fn prepare(
    root: &Path,
    fingerprint: &str,
) -> (SharedCallosumStandIn, VaultFixture, Arc<EncryptedStore>) {
    std::fs::create_dir(root).unwrap();
    let callosum = SharedCallosumStandIn::start(root).await;
    let fixture = VaultFixture::new(root, "vault", fingerprint, &callosum);
    let store = HomeStore::open(&fixture.data_dir).store;
    store
        .set_federation_self_member_audited(
            &member_id(fingerprint),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store.set_login_sharing_audited(true, "test").unwrap();
    store.ensure_fleet_keys(0).unwrap();
    ensure_transfer_key(&store, "test").unwrap();
    (callosum, fixture, store)
}

fn member_id(fp: &str) -> String {
    format!("fed-computer:{fp}")
}

fn public_half(store: &EncryptedStore, id: &str, encode: impl FnOnce(&str) -> String) -> String {
    let meta = store.meta(id).unwrap();
    let snapshot = store
        .get_snapshot(id, meta.incarnation.as_deref().unwrap())
        .unwrap();
    encode(std::str::from_utf8(snapshot.record.payload.expose()).unwrap())
}

fn roster(peer: &EncryptedStore, fp: &str, box_id: &str, pairing: &str) -> Value {
    let transfer = public_half(peer, VAULT_TRANSFER_ID, |pem| {
        credentials_core::kem::public_half(pem)
            .unwrap()
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    });
    let record = public_half(peer, RECORD_KEY_ID, |pem| {
        credentials_core::signing::public_key_ed25519(pem)
            .unwrap()
            .public_key_hex
    });
    json!({
        "self": {"static_public_key_hex": "00".repeat(32)},
        "devices": [{"class": "computer", "fingerprint": fp, "pairing_id": pairing,
            "shares": [{"share": "vault", "enabled": true}]}],
        "peers": [{"class": "computer", "fingerprint": fp, "machine_id": box_id,
            "pairing_id": pairing, "key_record": {"keys": {
                "vault_transfer_x25519": {"pub": transfer},
                "fleet_record_ed25519": {"pub": record}
            }}}]
    })
}

fn answer(callosum: &SharedCallosumStandIn, body: &Value) {
    callosum.answer(TARGET_MODULE, READ, Reply::Ok(body.clone()));
    callosum.answer(TARGET_MODULE, WATCH, Reply::Watch(body.clone()));
    callosum.answer(TARGET_MODULE, KEYS, Reply::Watch(body.clone()));
}

fn login(org: &str) -> VaultRecord {
    let mut row = VaultRecord::new_oauth(
        "test",
        "anthropic",
        OAuthCredential {
            access_token: format!("test-access-{org}").into(),
            refresh_token: "test-refresh".to_owned().into(),
            expires_at_ms: Some(0),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        },
        Vec::new(),
    )
    .with_identity(RecordIdentity {
        org_name: Some(org.into()),
        ..Default::default()
    });
    row.refresh_adapter = Some("anthropic".into());
    row
}

#[test]
fn secrets_sync_off_does_not_stop_login_sharing() {
    within_hang_guard("secrets_sync_off_does_not_stop_login_sharing", || async {
        let rig = Rig::new("login-sharing-without-secrets-sync").await;
        rig.wait_for_login("original", PAIR).await;
        rig.home.record_secrets_sync(false).unwrap();
        rig.member.record_secrets_sync(false).unwrap();
        rig.overwrite("updated-with-secrets-sync-off");
        rig.wait_for_login("updated-with-secrets-sync-off", PAIR)
            .await;
    });
}

#[test]
fn sharing_a_paired_mcp_login_refreshes_on_its_home_until_opt_out() {
    within_hang_guard(
        stringify!(sharing_a_paired_mcp_login_refreshes_on_its_home_until_opt_out),
        sharing_a_paired_mcp_login_refreshes_on_its_home_until_opt_out_steps,
    );
}

async fn sharing_a_paired_mcp_login_refreshes_on_its_home_until_opt_out_steps() {
    const ID: &str = "oauth:mcp:mcp.example.test";
    const STATIC_ID: &str = "apikey:connector-lifecycle";
    const RESOURCE: &str = "https://mcp.example.test:443/team/mcp";
    const TOKEN_URL: &str = "https://mcp.example.test/token";
    let rig = Rig::new("hub-connector-login").await;
    // Let the already paired computers finish their first login sync.
    rig.wait_for_login("original", PAIR).await;
    let mut mcp = login("mcp");
    mcp.refresh_adapter = Some(GENERIC_ADAPTER_NAME.into());
    mcp.resource = Some(RESOURCE.into());
    let oauth = mcp.oauth.as_mut().unwrap();
    oauth.token_url = TOKEN_URL.into();
    oauth.client_id = Some("inert-mcp-client".into());
    rig.home.create(ID, &mcp).unwrap();
    rig.home
        .set_providers_audited(
            ID,
            SetProvidersMode::Set,
            &["mcp-example".into()],
            AuditCtx::admin(AuditOp::SetProviders),
        )
        .unwrap();
    rig.home
        .create(
            STATIC_ID,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"inert-key".to_vec(), None),
        )
        .unwrap();
    for (id, categories) in [
        (STATIC_ID, vec!["connector".into()]),
        (ID, vec!["connector".into(), "mcp-native".into()]),
    ] {
        rig.home
            .set_categories_audited(
                id,
                SetCategoryMode::Set,
                &categories,
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
    }

    let remote = wait_for_store(&rig.member, || rig.member.remote_record(ID).unwrap())
        .await
        .expect("paired member did not receive the connector login");
    assert_eq!(remote.source, RemoteRecordSource::HomeWatch);
    assert_eq!(remote.home_member, member_id(HOME_FP));
    assert_eq!(remote.home_pairing_id.as_deref(), Some(PAIR));
    assert!(rig.member.remote_record(STATIC_ID).unwrap().is_none());

    for operation in [GrantOperation::List, GrantOperation::Read] {
        rig.member
            .create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Category,
                "connector",
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    let declared = DeclaredGrantSet::empty();
    let listed = rig
        .member
        .scoped_inventory_snapshot(
            ScopedInventoryCaller::Principal {
                kind: "reserved",
                id: "plexus",
            },
            &declared,
            false,
        )
        .unwrap()
        .unwrap()
        .list;
    let row = listed
        .rows
        .iter()
        .find(|row| row.id == ID)
        .expect("Plexus lists the copy");
    assert_eq!(row.categories, ["connector", "mcp-native"]);
    assert_eq!(row.provider_ids, ["mcp-example"]);
    assert_eq!(row.refresh_adapter.as_deref(), Some(GENERIC_ADAPTER_NAME));
    assert!(row.operations.contains(&GrantOperation::List));
    assert!(rig
        .member
        .read_grant_covers("reserved", "plexus", ID, GrantOperation::Read, &declared)
        .unwrap());
    let inventory = rig.member.connector_inventory().unwrap();
    let connector = inventory
        .remote
        .iter()
        .find(|entry| entry.record.record.credential_id == ID)
        .expect("connector inventory includes the copy");
    assert_eq!(connector.record.categories, row.categories);
    assert_eq!(connector.record.provider_ids, row.provider_ids);

    let http = Arc::new(FixtureTransport::ok(
        200,
        r#"{"access_token":"inert-mcp-rotation","expires_in":3600}"#,
    ));
    let reader = rig.mcp_reader(Arc::clone(&http));
    let token = match reader.get(&remote, Some(60_000)).await {
        RemoteAnswer::Served(token) => token,
        RemoteAnswer::Refused(error) => panic!("the connector's home refused the token: {error:?}"),
    };
    assert_eq!(token.payload, b"inert-mcp-rotation");
    assert!(token.expires_at_ms.is_some());
    assert!(token.record_version > remote.last_home_version);
    assert!(rig.member_callosum.saw_method(OP_REMOTE_TOKEN));
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, TOKEN_URL);
    let mut form = reqwest::Url::parse(TOKEN_URL).unwrap();
    form.set_query(Some(std::str::from_utf8(&requests[0].body).unwrap()));
    let fields = form
        .query_pairs()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        fields.get("grant_type").map(|v| v.as_ref()),
        Some("refresh_token")
    );
    assert_eq!(fields.get("resource").map(|v| v.as_ref()), Some(RESOURCE));

    rig.home.set_login_sharing_audited(false, "test").unwrap();
    assert!(rig.home.list_member_grants().unwrap().is_empty());
    wait_for_store(&rig.member, || {
        rig.member
            .remote_record(ID)
            .unwrap()
            .is_none()
            .then_some(())
    })
    .await
    .expect("member did not remove the connector login after opt-out");
    assert!(!rig
        .member
        .read_grant_covers("reserved", "plexus", ID, GrantOperation::Read, &declared)
        .unwrap());
}

#[test]
fn publishes_login_updates_and_ended_preserves_manual_copies() {
    within_hang_guard(
        stringify!(publishes_login_updates_and_ended_preserves_manual_copies),
        publishes_login_updates_and_ended_preserves_manual_copies_steps,
    );
}

async fn publishes_login_updates_and_ended_preserves_manual_copies_steps() {
    let rig = Rig::new("hub-entries-ended").await;
    let original = rig.wait_for_login("original", PAIR).await;
    let generation = || {
        rig.member
            .hub_login_home_state(&member_id(HOME_FP))
            .unwrap()
            .unwrap()
            .generation
    };
    let initial_generation = generation();
    rig.overwrite("updated");
    let updated = rig.wait_for_login("updated", PAIR).await;
    assert_eq!(updated.incarnation, original.incarnation);
    assert!(generation() > initial_generation);

    // Seed the same manual row that a successful `ck auth remote add` commits.
    let manual = rig
        .member
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: MANUAL.into(),
            home_member: member_id(HOME_FP),
            refresh_adapter: None,
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();
    rig.home.set_login_sharing_audited(false, "test").unwrap();
    wait_for_store(&rig.member, || rig.remote().is_none().then_some(()))
        .await
        .expect("member did not remove the automatic login");
    wait_for_store(&rig.home, || {
        rig.home
            .list_hub_login_targets()
            .unwrap()
            .iter()
            .any(|row| {
                row.member_id == member_id(MEMBER_FP)
                    && row.kind == HubLoginKind::Ended
                    && row.delivered
                    && row.sealed_bytes.is_some()
            })
            .then_some(())
    })
    .await
    .expect("home did not deliver the ended login list");
    assert_eq!(rig.member.remote_record(MANUAL).unwrap(), Some(manual));
}

#[test]
fn outage_and_replacement_catch_up_and_an_empty_bucket_reset_keeps_the_copy() {
    within_hang_guard(
        stringify!(outage_and_replacement_catch_up_and_an_empty_bucket_reset_keeps_the_copy),
        outage_and_replacement_catch_up_and_an_empty_bucket_reset_keeps_the_copy_steps,
    );
}

async fn outage_and_replacement_catch_up_and_an_empty_bucket_reset_keeps_the_copy_steps() {
    let rig = Rig::new("hub-entries-outage").await;
    let original = rig.wait_for_login("original", PAIR).await;
    let version = rig.home.list_hub_login_targets().unwrap()[0].generation;
    rig.hub.set_online(false);
    rig.overwrite("written offline");
    wait_for_store(&rig.home, || {
        rig.home
            .list_hub_login_targets()
            .unwrap()
            .iter()
            .any(|row| row.generation > version && !row.delivered)
            .then_some(())
    })
    .await
    .expect("home did not prepare a newer login list while offline");
    assert_eq!(rig.remote(), Some(original.clone()));

    rig.hub.set_online(true);
    rig.home_tasks.replace_connection();
    rig.member_tasks.replace_connection();
    let caught_up = rig.wait_for_login("written offline", PAIR).await;
    assert_eq!(caught_up.incarnation, original.incarnation);

    rig.hub.reset_shared_logins();
    assert!(!rig.hub.has_login_list(HOME_BOX, MEMBER_BOX));
    wait_until(|| rig.hub.has_login_list(HOME_BOX, MEMBER_BOX)).await;
    rig.overwrite("after reset");
    let after_reset = rig.wait_for_login("after reset", PAIR).await;
    assert_eq!(
        after_reset.incarnation, original.incarnation,
        "a reset must not remove and recreate the copy"
    );
}

#[test]
fn re_pair_replaces_the_previous_automatic_copy() {
    within_hang_guard(
        stringify!(re_pair_replaces_the_previous_automatic_copy),
        re_pair_replaces_the_previous_automatic_copy_steps,
    );
}

async fn re_pair_replaces_the_previous_automatic_copy_steps() {
    let rig = Rig::new("hub-entries-re-pair").await;
    let original = rig.wait_for_login("original", PAIR).await;
    rig.re_pair().await;
    let replacement = rig.wait_for_login("original", REPAIR).await;
    assert_ne!(replacement.incarnation, original.incarnation);
    assert_eq!(rig.member.list_remote_records().unwrap(), [replacement]);
}

#[test]
fn signed_member_manifest_report_becomes_readiness_on_the_home() {
    within_hang_guard(
        stringify!(signed_member_manifest_report_becomes_readiness_on_the_home),
        signed_member_manifest_report_becomes_readiness_on_the_home_steps,
    );
}

async fn signed_member_manifest_report_becomes_readiness_on_the_home_steps() {
    let rig = Rig::new("hub-entries-manifest").await;
    rig.wait_for_login("original", PAIR).await;
    rig.home
        .store_gh_manifest(
            &GhManifestVersion {
                version: 28,
                manifest_bytes: b"{}",
                manifest_sha256: MANIFEST_HASH,
                key_id: "test",
                signature: &[7; 64],
                signed_at_ms: 1,
                source: GhManifestSource::Import,
                approval_audit_seq: None,
            },
            AuditCtx::admin(AuditOp::GhManifestStore),
        )
        .unwrap();
    let report =
        json!({"version": 28, "payload_sha256": MANIFEST_HASH, "verdict": "valid", "reason": null});
    assert_eq!(
        record_manifest_report(&rig.home, &member_id(HOME_FP), &report)["status"],
        "recorded"
    );
    let status = || rig.home.gh_manifest_active_status(28).unwrap().unwrap();
    assert!(!status().ready);
    assert_eq!(
        record_manifest_report(&rig.member, &member_id(MEMBER_FP), &report)["status"],
        "recorded"
    );
    wait_for_store(&rig.home, || status().ready.then_some(()))
        .await
        .expect("home did not record the member's manifest report");
    let member = status()
        .computers
        .into_iter()
        .find(|row| row.member_id == member_id(MEMBER_FP))
        .unwrap();
    assert_eq!(member.version, Some(28));
}

#[test]
fn a_confirmed_unpair_removes_automatic_copies_while_the_hub_is_unreachable() {
    within_hang_guard(
        stringify!(a_confirmed_unpair_removes_automatic_copies_while_the_hub_is_unreachable),
        a_confirmed_unpair_removes_automatic_copies_while_the_hub_is_unreachable_steps,
    );
}

async fn a_confirmed_unpair_removes_automatic_copies_while_the_hub_is_unreachable_steps() {
    let mut rig = Rig::new("hub-entries-cold-unpair").await;
    rig.wait_for_login("original", PAIR).await;
    let manual = rig
        .member
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: MANUAL.into(),
            home_member: member_id(HOME_FP),
            refresh_adapter: None,
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();
    // Restart the member's tasks with its hub connection still pending.
    let first = Held::new();
    rig.member_callosum
        .answer(TARGET_MODULE, READ, Reply::Hold(first.clone()));
    let (tasks, connect) = rig.hub.start_vault_pending(
        Arc::clone(&rig.member),
        rig.member_outbound.clone(),
        MEMBER_BOX,
    );
    rig.member_tasks = tasks;
    first.arrived().await;
    let second = Held::new();
    rig.member_callosum
        .answer(TARGET_MODULE, READ, Reply::Hold(second.clone()));
    first.release(Reply::RetrySafe("fed_target_unavailable".into()));
    second.arrived().await;
    // An unavailable feed proves nothing: both copies remain.
    assert!(rig.remote().is_some());
    assert_eq!(
        rig.member.remote_record(MANUAL).unwrap(),
        Some(manual.clone())
    );
    // Callosum then confirms that the home is no longer paired.
    let unpaired = json!({"self": {"static_public_key_hex": "00".repeat(32)},
        "devices": [], "peers": []});
    answer(&rig.member_callosum, &unpaired);
    second.release(Reply::Ok(unpaired));
    wait_for_store(&rig.member, || rig.remote().is_none().then_some(()))
        .await
        .expect("member did not remove the unpaired home's automatic login");
    assert_eq!(rig.member.remote_record(MANUAL).unwrap(), Some(manual));
    // The hub never connected.
    drop(connect);
}
