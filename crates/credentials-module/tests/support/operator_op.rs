use std::future::ready;
use std::sync::atomic::{AtomicU64, Ordering};

use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
use credentials_core::audit::{AuditCtx, AuditEntry, AuditOp};
use credentials_core::enrollment::{decode_lower_hex_32, enrollment_secret_hash, EnrollmentPoll};
use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::refresh_adapters::{
    HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens,
};
use credentials_core::store::{AuthEventPrincipal, ConditionReport, GrantOperation, StoreOpError};
use credentials_core::test_support::TestTempDir;
use rusqlite::OptionalExtension;
use serde_json::Value;
use subc_protocol::peer::{OperatorApp, RouteBindPeer};
use subc_protocol::scope::{ScopeKind, ScopeStamp};
use subc_protocol::Principal;

use super::*;
use crate::operator_confirmation::{confirmed, refused, StandIn};

#[path = "operator_op_bodies.rs"]
mod bodies;

#[path = "charge_basis_admin_samples.rs"]
mod charge_basis_samples;

#[path = "charge_basis_connectors_samples.rs"]
mod charge_basis_connectors_samples;

#[path = "this_computer_only_admin.rs"]
mod this_computer_only_admin;

#[path = "this_computer_only_desktop_samples.rs"]
mod this_computer_only_desktop_samples;

#[path = "operator_key_groups.rs"]
mod key_groups;

#[cfg(debug_assertions)]
#[path = "desktop_operator_samples.rs"]
pub(crate) mod desktop_samples;

#[allow(clippy::duplicate_mod)] // The phone-change tests load this fixture too.
#[path = "sync_conflict_fixture.rs"]
mod sync_conflict_fixture;
#[path = "sync_conflict_listing_samples.rs"]
mod sync_conflict_listing_samples;

fn historical_status_projection(result: &mut Value) {
    // Consumers pin the published v1 bytes, before the fleet and backup coverage fields.
    let result = result.as_object_mut().unwrap();
    assert_eq!(result.remove("fleet_recovery_key_id"), Some(Value::Null));
    assert_eq!(
        result.remove("fleet_recovery_key_conflict"),
        Some(json!(false))
    );
    assert_eq!(
        result.remove("fleet_recovery_key_known"),
        Some(json!(false))
    );
    assert_eq!(result.remove("recovery_opens_with"), Some(json!([])));
    assert!(!result.contains_key("recovery_lock"));
    assert!(!result.contains_key("recovery_lock_waiting"));
}

const CHANNEL: u16 = 7;
const EPOCH: u32 = 1;
const ID: &str = "apikey:operator-fixture";
pub(super) const SEED: u8 = 89;
const DESKTOP: &str = "alfonso-desktop";

pub(super) struct Rig {
    pub(super) admin: Arc<admin_surface::AdminSurface>,
    pub(super) surface: Arc<ReadSurface>,
    pub(super) routes: Arc<RouteEpochs>,
    pub(super) store: Arc<EncryptedStore>,
    engine: Arc<RefreshEngine>,
    db_path: PathBuf,
    _root: TestTempDir,
}

impl Rig {
    pub(super) fn new(adapters: Vec<Arc<dyn RefreshAdapter>>) -> Self {
        let (_, store, db_path, root) = tests::tmp_surface_with_store(SEED);
        Self::from_store(store, db_path, root, adapters)
    }

    pub(super) fn copy_fixture(&self, label: &str) -> Self {
        self.snapshot_fixture(label)()
    }

    pub(super) fn snapshot_fixture(&self, label: &str) -> impl FnOnce() -> Self + use<> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "operator-op-copy-{}-{label}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let db_path = root.join("store.db");
        self.db()
            .execute("VACUUM INTO ?1", [db_path.to_str().unwrap()])
            .unwrap();
        move || {
            let descriptor = StorageDescriptor {
                module_id: credentials_core::contract::MODULE_ID.into(),
                storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: db_path.to_str().unwrap().into(),
                },
            };
            let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
            let store = EncryptedStore::open(open_sqlite(&descriptor).unwrap(), key).unwrap();
            Self::from_store(Arc::new(store), db_path, root, vec![])
        }
    }

    pub(super) fn from_store(
        store: Arc<EncryptedStore>,
        db_path: PathBuf,
        root: TestTempDir,
        adapters: Vec<Arc<dyn RefreshAdapter>>,
    ) -> Self {
        Self::from_store_on(store, db_path, root, adapters, None)
    }

    /// A rig that knows this computer's fleet machine id, as the daemon does once its fleet
    /// record guard is set up.
    pub(super) fn on_machine(machine: &str) -> Self {
        let (_, store, db_path, root) = tests::tmp_surface_with_store(SEED);
        Self::from_store_on(store, db_path, root, vec![], Some(machine))
    }

    fn from_store_on(
        store: Arc<EncryptedStore>,
        db_path: PathBuf,
        root: TestTempDir,
        adapters: Vec<Arc<dyn RefreshAdapter>>,
        machine: Option<&str>,
    ) -> Self {
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            adapters,
            Arc::new(test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let vault_id = credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap();
        let admin = Arc::new(
            admin_surface::AdminSurface::new(
                Arc::clone(&engine),
                AdminMacKey::derive(&key),
                vault_id,
                key.key_id(),
            )
            .with_fleet_machine(machine),
        );
        let surface = Arc::new(
            ReadSurface::new(Arc::clone(&engine), FetchLimiter::new(Caps::default()))
                .with_fleet_record_machine(machine),
        );
        Self {
            admin,
            surface,
            routes: Arc::default(),
            store,
            engine,
            db_path,
            _root: root,
        }
    }

    pub(super) fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db_path).unwrap()
    }

    /// Make the listings leave out `signed_in_at_ms`, as they do for sign-ins saved
    /// before vaults recorded that time. Published sample sets from then keep their
    /// bytes this way, including the digests over whole rows.
    pub(super) fn forget_sign_in_times(&self) {
        self.db()
            .execute("UPDATE credentials SET signed_in_at_ms = NULL", [])
            .unwrap();
    }

    pub(super) fn enroll(&self, name: &str) -> String {
        let secret = "ac".repeat(32);
        let request = self
            .store
            .propose_enrollment(name, &enrollment_secret_hash(&secret).unwrap())
            .unwrap();
        self.store
            .approve_enrollment(&request.request_id, name, "fixture")
            .unwrap();
        let EnrollmentPoll::Approved { token, .. } = self
            .store
            .poll_enrollment(&request.request_id, &secret)
            .unwrap()
        else {
            panic!("the fixture enrollment must be active");
        };
        token
    }

    fn put_key(&self) {
        self.store
            .create(
                ID,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"inert".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }

    pub(super) async fn bind(
        &self,
        epoch: u32,
        principal: Principal,
        app: Option<&str>,
        scope: Option<ScopeStamp>,
    ) {
        let peer = RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1)));
        self.bind_on((CHANNEL, epoch), principal, peer, scope).await;
    }

    pub(super) async fn bind_on(
        &self,
        (channel, epoch): (u16, u32),
        principal: Principal,
        peer: RouteBindPeer,
        scope: Option<ScopeStamp>,
    ) -> (Value, Frame) {
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch,
            target: subc_protocol::RouteTarget::ToolProvider {
                module_id: credentials_core::contract::MODULE_ID.into(),
            },
            identity: subc_protocol::BindIdentity::new("fixture", "session"),
            principal: Some(principal),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope,
            call_mode: None,
        })
        .unwrap();
        bind.as_object_mut().unwrap().extend(
            serde_json::to_value(peer)
                .unwrap()
                .as_object()
                .unwrap()
                .clone(),
        );
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            1,
            serde_json::to_vec(&bind).unwrap(),
        )
        .unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        handle_control_request(request, &writer, &self.surface, &self.admin, &self.routes)
            .await
            .unwrap();
        let reply = replies.try_recv().unwrap();
        assert_eq!(reply.header.ty, FrameType::Response);
        (bind, reply)
    }

    pub(super) async fn bind_desktop(&self) {
        self.bind(EPOCH, Principal::Direct, Some(DESKTOP), None)
            .await;
    }

    pub(crate) async fn rebind_desktop(&self) {
        self.bind(EPOCH + 1, Principal::Direct, Some(DESKTOP), None)
            .await;
    }

    pub(super) async fn bind_basal(&self) {
        self.bind(
            EPOCH,
            Principal::Reserved {
                module_id: "basal".into(),
            },
            None,
            None,
        )
        .await;
    }

    pub(super) async fn request(&self, method: &str, params: Value) -> Frame {
        self.reply_to(frame(method, params)).await
    }

    pub(crate) async fn request_raw(&self, method: &str, params: &str) -> Frame {
        self.reply_to(frame_body(
            format!(r#"{{"method":"{method}","params":{params}}}"#).into_bytes(),
        ))
        .await
    }

    async fn reply_to(&self, frame: Frame) -> Frame {
        let mut replies = self.start_request_frame(frame).await;
        // The request task owns the last sender; a silent drop can't hang this test.
        let reply = replies.recv().await.expect("route reply");
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (CHANNEL, EPOCH, 1)
        );
        reply
    }

    pub(crate) async fn start_request(&self, method: &str, params: Value) -> mpsc::Receiver<Frame> {
        self.start_request_frame(frame(method, params)).await
    }

    async fn start_request_frame(&self, frame: Frame) -> mpsc::Receiver<Frame> {
        let (control, _) = mpsc::channel(1);
        let (route, replies) = mpsc::channel(1);
        handle_frame(
            frame,
            &Egress { control, route },
            &self.surface,
            &self.admin,
            &self.routes,
        )
        .await
        .unwrap();
        replies
    }

    pub(super) async fn signed_admin_params(&self, op: &Value) -> Value {
        self.signed_admin_params_raw(&op.to_string()).await
    }

    pub(crate) async fn signed_admin_params_raw(&self, body: &str) -> Value {
        let challenge = self.request(OP_ADMIN_CHALLENGE, json!({})).await;
        let challenge: Value = serde_json::from_slice(&challenge.body).unwrap();
        let nonce =
            decode_lower_hex_32(challenge["result"]["nonce_hex"].as_str().unwrap()).unwrap();
        let vault_id =
            decode_lower_hex_32(challenge["result"]["vault_id_hex"].as_str().unwrap()).unwrap();
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &vault_id,
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: body.as_bytes(),
        });
        json!({"op_body": body, "tag_hex": tag.iter().map(|b| format!("{b:02x}")).collect::<String>()})
    }
}

#[tokio::test]
async fn admin_status_reports_the_current_fleet_recovery_key_state() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for (id, conflict, known) in [
        (None, false, false),
        (None, false, true),
        (Some(ID), false, true),
        (None, true, true),
    ] {
        rig.admin
            .fleet_recovery()
            .set_status_for_test(id, conflict, known);
        let frame = rig
            .request(OP_OPERATOR_OP, json!({"op":"admin.status","v":1}))
            .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body["result"].get("fleet_recovery_key_id"),
            Some(&json!(id))
        );
        assert_eq!(
            body["result"].get("fleet_recovery_key_conflict"),
            Some(&json!(conflict))
        );
        assert_eq!(
            body["result"].get("fleet_recovery_key_known"),
            Some(&json!(known))
        );
    }
}

#[tokio::test]
async fn claude_token_inventory_samples_are_recorded_through_handlers() {
    use crate::claude_token_samples::{
        pin_sample, seed_inventory, DATED_ID, ENDS_AT_MS, REFRESHING_ID,
    };

    let rig = Rig::new(vec![]);
    for id in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    seed_inventory(&rig.store, &rig.db_path);
    rig.bind_desktop().await;
    // Capture status before creating the scoped reader's grants, which carry wall timestamps.
    let status = rig
        .request(OP_OPERATOR_OP, json!({"op":"admin.status","v":1}))
        .await;
    let connectors = rig.request("connectors.list", json!({})).await;

    let reader = "claude-sample-reader";
    for id in [DATED_ID, REFRESHING_ID] {
        rig.store
            .create_read_grant_audited(
                "reserved",
                reader,
                credentials_core::SelectorKind::Exact,
                id,
                GrantOperation::List,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    rig.bind(
        EPOCH,
        Principal::Reserved {
            module_id: reader.into(),
        },
        None,
        None,
    )
    .await;
    let scoped = rig.request(OP_LIST_SCOPED, json!({})).await;

    for (frame, filename, rows_key) in [
        (status, "admin-status.json", "credentials"),
        (connectors, "connectors-list.json", "rows"),
        (scoped, "list-scoped.json", "credentials"),
    ] {
        assert_eq!(frame.header.ty, FrameType::Response, "{filename}");
        let mut reply: Value = serde_json::from_slice(&frame.body).unwrap();
        let result = &reply["result"];
        let rows = result[rows_key].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{filename}");
        let row = |id| rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(row(DATED_ID)["token_ends_at_ms"], ENDS_AT_MS, "{filename}");
        assert!(
            row(REFRESHING_ID).get("token_ends_at_ms").is_none(),
            "{filename}"
        );
        if filename == "admin-status.json" {
            assert_eq!(result["token_ends_soon"], 1);
            assert_eq!(result["token_ends_soon_ids"], json!([DATED_ID]));
            historical_status_projection(&mut reply["result"]);
        } else if filename == "connectors-list.json" {
            crate::connectors::project_historical_inventory(&mut reply["result"]);
        }
        pin_sample(
            filename,
            (serde_json::to_string_pretty(&reply).unwrap() + "\n").as_bytes(),
        );
    }
}

fn frame(method: &str, params: Value) -> Frame {
    frame_body(serde_json::to_vec(&json!({"method": method, "params": params})).unwrap())
}

fn frame_body(body: Vec<u8>) -> Frame {
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        1,
        body,
    )
    .unwrap()
}

fn remove(id: &str) -> Value {
    json!({"op":"admin.remove", "v":1, "id":id})
}

fn seed_removal(rig: &Rig) -> String {
    rig.put_key();
    rig.store
        .create_read_grant_audited(
            "reserved",
            "fixture",
            SelectorKind::Exact,
            ID,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    admin_surface::apply_unlocked(
        &rig.store,
        credentials_core::AdminOpBody::MintHandle {
            v: 1,
            id: ID.into(),
        },
        "fixture",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap()["handle"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn operator_remove_requires_confirmed_on_the_desktop_route() {
    let rig = Rig::new(vec![]);
    let handle = seed_removal(&rig);
    let store = Arc::clone(&rig.store);
    let stand = StandIn::attach(
        &rig.admin,
        Ok(confirmed()),
        Some(Box::new(move || {
            assert!(
                store.meta(ID).is_ok(),
                "credential was removed before confirmation"
            );
        })),
    );
    rig.bind_desktop().await;

    let reply = rig.request(OP_OPERATOR_OP, remove(ID)).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({
            "result":{"removed":true,"handles_deleted":1},
        })
    );
    assert!(matches!(rig.store.meta(ID), Err(StoreOpError::NotFound)));
    assert!(matches!(
        rig.store.resolve_handle(&handle),
        Err(StoreOpError::NotFound)
    ));
    let requests = stand.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        serde_json::to_value(&requests[0]).unwrap(),
        json!({
            "op":"operator.confirm", "kind":"operation", "operation":"admin.remove",
            "summary":"Delete the sign-in apikey:operator-fixture. This can't be undone.",
            "route_channel":CHANNEL, "route_epoch":EPOCH,
        })
    );
}

#[tokio::test]
async fn a_lost_login_is_dropped_without_a_question_and_a_login_stays() {
    let rig = Rig::new(vec![]);
    let member = format!("fed-computer:{}", "a".repeat(32));
    rig.db()
        .execute(
            "INSERT INTO settings (name, value, updated_at_ms)
             VALUES ('federation.lost_logins', ?1, 0)",
            [json!([{"credential_id": ID, "home_member": member, "lost_at_ms": 0}]).to_string()],
        )
        .unwrap();
    let stand = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.bind_desktop().await;
    let ask = async || {
        let op = json!({"op":"admin.lost_login_drop","v":1,"credential_id":ID});
        let reply = rig.request(OP_OPERATOR_OP, op).await;
        serde_json::from_slice::<Value>(&reply.body).unwrap()
    };
    assert_eq!(ask().await, json!({"result":{"dropped":true}}));
    assert_eq!(ask().await["result"]["error"]["code"], "not_found");
    rig.put_key();
    assert_eq!(ask().await["result"]["error"]["code"], "not_found");
    assert!(rig.store.meta(ID).is_ok());
    assert!(stand.requests.lock().unwrap().is_empty());
}

async fn assert_remove_refusal(daemon_reply: Option<Result<Value, &'static str>>, error: Value) {
    let rig = Rig::new(vec![]);
    let handle = seed_removal(&rig);
    rig.bind_desktop().await;
    let stand = daemon_reply.map(|reply| StandIn::attach(&rig.admin, reply, None));
    let before = store_rows(&rig, false);
    assert_eq!(before["read_grants"].len(), 1);
    assert_eq!(before["handles"].len(), 1);
    let audit = rig.store.audit_tip().unwrap();

    let reply = rig.request(OP_OPERATOR_OP, remove(ID)).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({"result":{"error":error}})
    );
    assert!(
        store_rows(&rig, false) == before,
        "refusal changed the store"
    );
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert!(
        rig.engine.get(ID, None, true).await.is_ok(),
        "credential no longer serves"
    );
    assert!(rig.store.resolve_handle(&handle).is_ok_and(|id| id == ID));
    if let Some(stand) = stand {
        assert_eq!(stand.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn operator_remove_person_decline_preserves_record_handles_and_grants() {
    assert_remove_refusal(
        Some(Ok(refused("operator_declined", json!({"reason":"person"})))),
        json!({"code":"approval_declined","class":"permanent","reason":"person",
            "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}),
    )
    .await;
}

#[tokio::test]
async fn operator_remove_backoff_preserves_record_handles_grants_and_retry_delay() {
    assert_remove_refusal(
        Some(Ok(refused("operator_declined", json!({"reason":"backoff","retry_after_ms":725})))),
        json!({"code":"approval_declined","class":"permanent","reason":"backoff","retry_after_ms":725}),
    ).await;
}

#[tokio::test]
async fn operator_remove_unavailable_preserves_record_handles_and_grants() {
    for (reply, reason) in [
        (
            Ok(refused(
                "operator_presence_unavailable",
                json!({"reason":"no_presence"}),
            )),
            "no_presence",
        ),
        (
            Ok(refused(
                "operator_presence_unavailable",
                json!({"reason":"timeout"}),
            )),
            "timeout",
        ),
        (Err("timeout"), "timeout"),
        (Err("provider_error"), "provider_error"),
        (
            Ok(json!({"op":"operator.confirm","outcome":"not-confirmed"})),
            "provider_error",
        ),
    ] {
        assert_remove_refusal(
            Some(reply),
            json!({"code":"approval_unavailable","class":"transient","reason":reason,
                "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}),
        )
        .await;
    }
}

#[tokio::test]
async fn operator_remove_daemon_protocol_refusals_are_store_errors() {
    for code in ["operator_summary_invalid", "operator_request_not_permitted"] {
        let error = credentials_core::agent_secret::SecretError::StoreError.body();
        assert_eq!(error["error"]["code"], "store_error");
        assert_eq!(error["error"]["class"], "transient");
        assert_remove_refusal(Some(Ok(refused(code, Value::Null))), error["error"].clone()).await;
    }
}

#[tokio::test]
async fn operator_remove_without_daemon_is_refused() {
    assert_remove_refusal(
        None,
        json!({"code":"approval_unavailable","class":"transient","reason":"unsupported_platform",
            "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}),
    )
    .await;
}

#[tokio::test]
async fn operator_remove_missing_id_keeps_not_found_without_prompting() {
    let rig = Rig::new(vec![]);
    let stand = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.bind_desktop().await;
    assert_refusal(
        rig.request(OP_OPERATOR_OP, remove("apikey:missing")).await,
        "not_found",
        "permanent",
        "The requested item was not found.",
    );
    assert!(stand.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn operator_remove_protected_keys_keep_their_refusals_without_prompting() {
    use credentials_core::federation::VAULT_TRANSFER_ID;

    let rig = Rig::new(vec![]);
    rig.store
        .create(
            VAULT_TRANSFER_ID,
            &VaultRecord::new_static(CredentialKind::KemKey, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
    let stand = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.bind_desktop().await;
    let audit = rig.store.audit_tip().unwrap();
    for (id, code, message) in [
        (
            VAULT_TRANSFER_ID,
            "transfer_key_protected",
            "This operation is not permitted on the transfer key.",
        ),
        (
            "kem:vault-transfer:missing",
            "transfer_key_protected",
            "This operation is not permitted on the transfer key.",
        ),
        (
            "signing:policy-root:missing",
            "policy_root_protected",
            "The policy root cannot be changed by this operation.",
        ),
    ] {
        assert_refusal(
            rig.request(OP_OPERATOR_OP, remove(id)).await,
            code,
            "permanent",
            message,
        );
    }
    assert!(stand.requests.lock().unwrap().is_empty());
    assert!(rig.store.meta(VAULT_TRANSFER_ID).is_ok());
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
}

#[tokio::test]
async fn operator_remove_confirmation_does_not_gate_grant_revoke() {
    let rig = Rig::new(vec![]);
    seed_removal(&rig);
    let stand = StandIn::attach(
        &rig.admin,
        Ok(refused("operator_declined", json!({"reason":"person"}))),
        None,
    );
    rig.bind_desktop().await;
    let reply = rig.request(OP_OPERATOR_OP, json!({
        "op":"admin.grant_revoke_v2","v":2,"principal_kind":"reserved","principal_id":"fixture",
        "selector_kind":"exact","selector":ID,"operation":"read",
    })).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert!(serde_json::from_slice::<Value>(&reply.body).unwrap()["result"]["error"].is_null());
    assert!(store_rows(&rig, false)["read_grants"].is_empty());
    assert!(stand.requests.lock().unwrap().is_empty());
}

pub(super) fn reserved(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

fn assert_refusal(reply: Frame, code: &str, class: &str, message: &str) {
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({"result":{"error":{"code":code,"class":class,"message":message}}}),
    );
}

type StoreRows = BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>;

fn store_rows(rig: &Rig, normalize_local_values: bool) -> StoreRows {
    store_rows_with_sync_item(rig, normalize_local_values, None)
}

fn store_rows_with_sync_item(
    rig: &Rig,
    normalize_local_values: bool,
    fresh_item: Option<&str>,
) -> StoreRows {
    let db = rig.db();
    let mut list = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> 'audit_log'")
        .unwrap();
    let tables: Vec<String> = list
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let quote = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    tables
        .into_iter()
        .map(|table| {
            let fresh_item = fresh_item.filter(|_| {
                matches!(
                    table.as_str(),
                    "sync_owned_items" | "sync_name_backing" | "sync_retired_items"
                )
            });
            let quoted = quote(&table);
            let columns = db
                .prepare(&format!("SELECT * FROM {quoted} LIMIT 0"))
                .unwrap();
            let projected = columns
                .column_names()
                .map(|name| {
                    let column = quote(name);
                    // The encrypted value is opened and compared separately. Use the same
                    // placeholder for the fresh id in the item, backing and retirement rows.
                    let replacement = match (table.as_str(), name) {
                        (_, "item_id") => Some("''"),
                        ("sync_owned_items", "created_at_ms") => Some("0"),
                        ("sync_owned_items", "recovery_id") => {
                            Some("CASE WHEN recovery_id IS NOT NULL THEN '' END")
                        }
                        ("sync_owned_items", "envelope") => Some("X''"),
                        _ => None,
                    };
                    if let Some(replacement) = replacement.filter(|_| fresh_item.is_some()) {
                        return format!(
                            "CASE WHEN item_id = ?1 THEN {replacement} ELSE {column} END"
                        );
                    }
                    // Mutators read wall time, and opening each copy of the fixture
                    // mints a different sync recovery id and fleet rollback mark.
                    // Preserve NULL so a missing transition cannot compare equal
                    // to a recorded one.
                    if normalize_local_values
                        && matches!(
                            (table.as_str(), name),
                            ("credentials", "updated_at_ms")
                                | ("credential_plan_tiers", "observed_at_ms")
                                | ("enrolled_consumers", "revoked_at_ms")
                                | ("sync_state", "recovery_id")
                                | ("fleet_guard_state", "mark_number")
                        )
                    {
                        format!("CASE WHEN {column} IS NOT NULL THEN 0 END")
                    } else {
                        column
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let width = columns.column_count();
            let order = (1..=width)
                .map(|pos| pos.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let mut rows = db
                .prepare(&format!(
                    "SELECT {projected} FROM {quoted} ORDER BY {order}"
                ))
                .unwrap();
            let values = rows
                .query_map(rusqlite::params_from_iter(fresh_item), |row| {
                    (0..width).map(|pos| row.get(pos)).collect()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (table, values)
        })
        .collect()
}

fn parity_sync_backing(rig: &Rig) -> (String, i64) {
    rig.db().query_row(
        "SELECT item_id, version FROM sync_name_backing JOIN sync_owned_items USING (item_id, domain, name)
         WHERE domain = 'credential' AND name = ?1",
        [ID],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap()
}

fn parity_sync_replacement(rig: &Rig, original: &(String, i64)) -> String {
    let (fresh_id, version) = parity_sync_backing(rig);
    assert!(fresh_id != original.0, "replacement must have a fresh id");
    assert_eq!(version, 1);
    assert_eq!(parity_sync_retired_version(rig, &original.0), original.1);
    fresh_id
}

fn parity_sync_retired_version(rig: &Rig, id: &str) -> i64 {
    rig.db()
        .query_row(
            "SELECT version FROM sync_retired_items WHERE item_id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

fn parity_sync_value(rig: &Rig, id: &str) -> Option<credentials_core::secret::Secret<Vec<u8>>> {
    let (domain, name, version, envelope, born_in_recovery): (String, String, i64, Vec<u8>, bool) =
        rig.db()
            .query_row(
                "SELECT domain, name, version, envelope,
               sync_owned_items.recovery_id = sync_state.recovery_id
         FROM sync_owned_items JOIN sync_state ON singleton = 1 WHERE item_id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .unwrap()?;
    assert!(born_in_recovery);
    let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
    Some(credentials_core::secret::Secret::new(
        credentials_core::envelope::open(
            &key,
            &envelope,
            &credentials_core::RecordBinding {
                credential_id: &format!("sync-owned\0{id}\0{domain}\0{name}"),
                record_version: u64::try_from(version).unwrap(),
            },
        )
        .expect("open the replacement sync item")
        .to_vec(),
    ))
}

fn audit_fields(entry: &AuditEntry) -> (&str, Option<&str>, Option<&str>, bool, Option<&str>) {
    (
        &entry.op,
        entry.credential_id.as_deref(),
        entry.payload_hash.as_deref(),
        entry.alarm,
        entry.alarm_reason.as_deref(),
    )
}

fn oauth_record(adapter: &str, expires_at_ms: Option<i64>) -> VaultRecord {
    VaultRecord::new_oauth(
        "fixture",
        adapter,
        credentials_core::oauth::OAuthCredential {
            access_token: "inert-access".to_owned().into(),
            refresh_token: "inert-refresh".to_owned().into(),
            expires_at_ms,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"inert-access".to_vec(),
    )
}

#[tokio::test]
async fn operator_op_matches_admin_op_for_every_allowed_body() {
    check_operator_parity(|_, _| {}).await;
}

#[tokio::test]
async fn operator_bind_reactivate_at_approve_does_not_require_a_confirmer() {
    let operator = Rig::new(vec![]);
    operator.put_key();
    operator.bind_desktop().await;
    operator
        .store
        .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    operator
        .store
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    let reply = operator
        .request(
            OP_OPERATOR_OP,
            json!({"op":"admin.reactivate","v":1,"id":ID}),
        )
        .await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap()["result"]["state_changed"],
        true
    );
    assert!(operator.store.get(ID).is_ok());
}

#[tokio::test]
async fn operator_op_agent_secret_put_and_revoke_match_authenticated_admin() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        agent_secret::{deposit_plaintext, SecretMaterial},
        secret::Secret,
    };

    const NAME: &str = "desktop-parity";
    const GRANT: &str = "01HF7YAT000000000000000003";
    const MARKER: &str = "inert-put-parity-canary";
    let operator = Rig::new(vec![]);
    let admin = Rig::new(vec![]);
    operator.bind_desktop().await;
    admin.bind(EPOCH, Principal::Direct, None, None).await;
    let material = URL_SAFE_NO_PAD.encode(
        deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(
            MARKER.as_bytes().to_vec(),
        )))
        .expose(),
    );
    let put = json!({"op":"admin.secret_put","v":2,"name":NAME,"kind":"agent_api_key",
        "host":"x.test","location":"authorization_bearer","material_b64url":material});

    for (rig, method, params, actor) in [
        (
            &operator,
            OP_OPERATOR_OP,
            put.clone(),
            "operator_app:alfonso-desktop",
        ),
        (
            &admin,
            OP_ADMIN_OP,
            admin.signed_admin_params(&put).await,
            "route-admin",
        ),
    ] {
        let reply = rig.request(method, params).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let (kind, host, incarnation): (String, String, String) = rig
            .db()
            .query_row(
                "SELECT kind,host,incarnation FROM agent_secrets WHERE name=?1",
                [NAME],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        // Incarnations (and the audit payloads committing to them) are minted
        // independently. Compare each reply with the record its own apply created.
        assert_eq!(
            body,
            json!({"result":{"status":"stored","incarnation":incarnation}})
        );
        assert_eq!((kind.as_str(), host.as_str()), ("agent_api_key", "x.test"));
        let audit = rig.store.read_audit(None).unwrap();
        let entry = audit.last().unwrap();
        assert_eq!(entry.op, AuditOp::SecretStore.as_str());
        assert_eq!(entry.actor, actor);
        assert_eq!(
            entry.credential_id.as_deref(),
            Some("secret|desktop-parity")
        );
        assert!(entry.payload_hash.is_some());
        assert!(!entry.alarm);
        let debug = format!("{entry:?}");
        assert!(!debug.contains(MARKER) && !debug.contains(&material));

        // A shared incarnation lets us compare the revoke audit payload byte-for-byte.
        assert_eq!(rig.db().execute(
            "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256)
             VALUES (?1,?2,?3,'reserved:aft','head','fixture','scope','permanent',0,0,?4)",
            [GRANT, NAME, "0123456789abcdef0123456789abcdef", &"00".repeat(32)],
        ).unwrap(), 1);
        rig.db().execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.computer_removed_from_account', 'true', 0)",
            [],
        ).unwrap();
    }

    let revoke = json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":GRANT});
    let terminal = admin
        .request(OP_ADMIN_OP, admin.signed_admin_params(&revoke).await)
        .await;
    let desktop = operator.request(OP_OPERATOR_OP, revoke).await;
    assert_eq!(desktop.header.ty, FrameType::Response);
    assert_eq!(desktop.header.ty, terminal.header.ty);
    assert_eq!(desktop.body, terminal.body);
    assert_eq!(
        serde_json::from_slice::<Value>(&desktop.body).unwrap(),
        json!({"result":{"outcome":"revoked"}})
    );
    let desktop_audit = operator.store.read_audit(None).unwrap();
    let terminal_audit = admin.store.read_audit(None).unwrap();
    let (desktop, terminal) = (
        desktop_audit.last().unwrap(),
        terminal_audit.last().unwrap(),
    );
    assert_eq!(desktop.op, AuditOp::SecretGrantRevoke.as_str());
    assert_eq!(desktop.actor, "operator_app:alfonso-desktop");
    assert_eq!(terminal.actor, "route-admin");
    assert_eq!(audit_fields(desktop), audit_fields(terminal));
    for rig in [&operator, &admin] {
        let counts: (i64, i64) = rig
            .db()
            .query_row(
                "SELECT (SELECT count(*) FROM agent_secrets), (SELECT count(*) FROM secret_grants)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 0));
        assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
    }
}

#[tokio::test]
async fn operator_op_agent_secret_put_does_not_echo_material_in_debug_or_errors() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let marker = "inert-marker-not-canonical-base64url!";
    let body = json!({"op":"admin.secret_put","v":2,"name":"fixture","kind":"agent_api_key",
        "host":"x.test","location":"authorization_bearer","material_b64url":marker});
    let request = ReadRequest {
        method: OP_OPERATOR_OP.into(),
        params: body.clone(),
    };
    let typed: credentials_core::admin_ops::AdminOpBody =
        serde_json::from_value(body.clone()).unwrap();
    assert!(!format!("{request:?}").contains(marker));
    assert!(!format!("{typed:?}").contains(marker));
    let reply = rig.request(OP_OPERATOR_OP, body).await;
    assert_refusal(
        reply,
        "invalid_credential_id",
        "permanent",
        "The vault refused the operation.",
    );
    let malformed = json!({"op":"admin.secret_put","v":marker,"material_b64url":marker});
    let reply = rig.request(OP_OPERATOR_OP, malformed).await;
    assert_refusal(
        reply,
        "invalid_params",
        "permanent",
        "The operation parameters are invalid.",
    );
}

#[tokio::test]
async fn admin_op_unusable_key_keeps_diagnostics_and_material_out_of_the_reply() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let rig = Rig::new(vec![]);
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let before = rig.store.read_audit(None).unwrap();
    for key in ["abcdefghijklmno", "synthetic"] {
        let material = SecretMaterial::ApiKey(key.as_bytes().to_vec().into());
        let encoded = URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose());
        let op = json!({"op":"admin.secret_put","v":2,"name":"fixture","kind":"agent_api_key",
            "host":"x.test","location":"authorization_bearer","material_b64url":encoded});
        let typed: credentials_core::admin_ops::AdminOpBody =
            serde_json::from_value(op.clone()).unwrap();
        let debug = format!("{typed:?} {material:?}");
        assert!(!debug.contains(key));
        assert!(!debug.contains(&encoded));
        assert!(!debug.contains(&key.len().to_string()));
        let signed = rig.signed_admin_params(&op).await;
        let reply = rig.request(OP_ADMIN_OP, signed).await;
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            json!({
                "code":"admin_refused",
                "message":"secret_key_unusable/permanent: reason=too_short min_length=16",
            })
        );
        assert_eq!(rig.store.read_audit(None).unwrap(), before);
    }
}

#[tokio::test]
async fn operator_op_applies_agent_secret_put_v3_like_v2() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let audit = rig.store.read_audit(None).unwrap();
    // admin.secret_put v3 (a marked create) is dispatched like v2, so a body the
    // apply refuses gets the refusal v2 gets, rather than `operator_op_not_allowed`.
    // The desktop samples record a successful marked create.
    let v2 = json!({"op":"admin.secret_put","v":2,"name":"fixture","kind":"agent_api_key",
        "host":"x.test","location":"authorization_bearer","material_b64url":"inert"});
    let expected: Value =
        serde_json::from_slice(&rig.request(OP_OPERATOR_OP, v2.clone()).await.body).unwrap();
    assert!(
        expected["result"]["error"]["code"].is_string(),
        "{expected}"
    );
    assert_ne!(
        expected["result"]["error"]["code"],
        "operator_op_not_allowed"
    );
    for mark in [Some(true), None] {
        let mut body = v2.clone();
        body["v"] = json!(3);
        if let Some(mark) = mark {
            body["this_computer_only"] = json!(mark);
        }
        let reply: Value =
            serde_json::from_slice(&rig.request(OP_OPERATOR_OP, body).await.body).unwrap();
        assert_eq!(reply, expected);
    }
    let secrets: i64 = rig
        .db()
        .query_row("SELECT count(*) FROM agent_secrets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(secrets, 0);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
}

async fn check_operator_parity(mut capture: impl FnMut(&str, Frame)) {
    const CONDITION_ID: &str = "antigravity:operator-fixture";
    const CONSUMER: &str = "operator-fixture-consumer";
    let fixture = Rig::new(vec![]);
    fixture.put_key();
    fixture
        .store
        .create(CONDITION_ID, &oauth_record("antigravity", None))
        .unwrap();
    let incarnation = fixture.store.credential_incarnation(CONDITION_ID).unwrap();
    assert!(fixture
        .store
        .report_condition_in_incarnation(
            CONDITION_ID,
            1,
            &incarnation,
            ConditionReport {
                reason: "provider_ineligible",
                provider_status: 403,
                action_url: None,
            },
            AuditCtx::admin(AuditOp::ReportCondition),
            AuthEventPrincipal::Reserved("fixture"),
        )
        .unwrap());
    let _ = fixture.enroll(CONSUMER);
    let pending = fixture
        .store
        .propose_enrollment(
            "operator-fixture-pending",
            &enrollment_secret_hash(&"ad".repeat(32)).unwrap(),
        )
        .unwrap();
    for (kind, principal) in [("reserved", "fixture"), ("enrolled", CONSUMER)] {
        fixture
            .store
            .create_read_grant_audited(
                kind,
                principal,
                SelectorKind::Exact,
                ID,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    let operator = fixture.copy_fixture("operator");
    let admin = fixture.copy_fixture("admin");
    let original_sync_item = parity_sync_backing(&fixture);
    let mut fresh_items = None;
    let mut fresh_version = 1;
    StandIn::attach(&operator.admin, Ok(confirmed()), None);
    operator.bind_desktop().await;
    admin.bind(EPOCH, Principal::Direct, None, None).await;
    let initial_audit = fixture.store.read_audit(None).unwrap();
    let mut count = initial_audit.len();
    let mut presses = 0;
    for (body, expected_ops) in [
        (json!({"op":"admin.status","v":1}), [].as_slice()),
        (
            json!({"op":"admin.logout","v":1,"id":ID}),
            &[AuditOp::Invalidate],
        ),
        (
            json!({"op":"admin.reactivate","v":1,"id":ID}),
            &[AuditOp::Reactivate],
        ),
        (
            json!({"op":"admin.set_plan","v":2,"credential_id":ID,"plan_tier":"pro"}),
            &[AuditOp::SetPlan],
        ),
        (
            json!({"op":"admin.set_providers","v":2,"credential_id":ID,"mode":"add","provider_ids":["openai"]}),
            &[AuditOp::SetProviders],
        ),
        (
            json!({"op":"admin.clear_condition","v":1,"credential_id":CONDITION_ID}),
            &[AuditOp::ClearCondition],
        ),
        (
            json!({"op":"admin.grant_revoke_v2","v":2,"principal_kind":"reserved","principal_id":"fixture","selector_kind":"exact","selector":ID,"operation":"read"}),
            &[AuditOp::GrantRevoke],
        ),
        (
            json!({"op":"admin.enroll_deny","v":2,"request_id":pending.request_id}),
            &[AuditOp::EnrollDeny],
        ),
        (
            json!({"op":"admin.enroll_revoke","v":2,"name":CONSUMER}),
            &[AuditOp::GrantRevoke, AuditOp::EnrollRevoke],
        ),
        (remove(ID), &[AuditOp::Remove]),
    ] {
        let name = body["op"].as_str().unwrap().to_owned();
        let params = admin.signed_admin_params(&body).await;
        let terminal = admin.request(OP_ADMIN_OP, params).await;
        let desktop = operator.request(OP_OPERATOR_OP, body).await;
        assert_eq!(
            terminal.header.ty,
            FrameType::Response,
            "{name}: {}",
            String::from_utf8_lossy(&terminal.body)
        );
        assert_eq!(desktop.header.ty, FrameType::Response, "{name}");
        assert_eq!(desktop.body, terminal.body, "{name}");
        capture(&name, desktop);

        // The copied vaults have not finished checking which versions peers hold.
        // Setting the plan retires the old item; the provider edit raises the
        // replacement's version because it was created after the copy opened.
        if name == "admin.set_plan" {
            fresh_items = Some((
                parity_sync_replacement(&admin, &original_sync_item),
                parity_sync_replacement(&operator, &original_sync_item),
            ));
        }
        let (terminal_item, desktop_item) = match &fresh_items {
            Some((terminal, desktop)) => {
                if name == "admin.set_providers" {
                    fresh_version = 2;
                    assert_eq!(
                        parity_sync_backing(&admin),
                        (terminal.clone(), fresh_version)
                    );
                    assert_eq!(
                        parity_sync_backing(&operator),
                        (desktop.clone(), fresh_version)
                    );
                }
                let terminal_value = parity_sync_value(&admin, terminal);
                let desktop_value = parity_sync_value(&operator, desktop);
                if name == "admin.remove" {
                    assert!(terminal_value.is_none() && desktop_value.is_none());
                    assert_eq!(parity_sync_retired_version(&admin, terminal), fresh_version);
                    assert_eq!(
                        parity_sync_retired_version(&operator, desktop),
                        fresh_version
                    );
                } else {
                    assert!(
                        terminal_value.unwrap().expose() == desktop_value.unwrap().expose(),
                        "{name}: replacement sync values differ"
                    );
                }
                (Some(terminal.as_str()), Some(desktop.as_str()))
            }
            None => (None, None),
        };
        let mut terminal_rows = store_rows_with_sync_item(&admin, true, terminal_item);
        let mut desktop_rows = store_rows_with_sync_item(&operator, true, desktop_item);
        // Only a terminal revoke queues Approvals history. Compare all other
        // durable state, including the sequence counters for other tables.
        if matches!(
            name.as_str(),
            "admin.grant_revoke_v2" | "admin.enroll_revoke"
        ) {
            presses += 1;
        }
        assert_eq!(
            terminal_rows
                .remove("terminal_history_outbox")
                .unwrap()
                .len(),
            presses
        );
        assert_eq!(desktop_rows.remove("terminal_history_outbox"), Some(vec![]));
        let seq = terminal_rows.get_mut("sqlite_sequence").unwrap();
        let count_before = seq.len();
        seq.retain(|row| row[0] != rusqlite::types::Value::Text("terminal_history_outbox".into()));
        assert_eq!(count_before - seq.len(), usize::from(presses > 0));
        assert_eq!(
            desktop_rows.keys().collect::<Vec<_>>(),
            terminal_rows.keys().collect::<Vec<_>>(),
            "{name}"
        );
        for (table, rows) in desktop_rows {
            assert!(rows == terminal_rows[&table], "{name}: {table} differs");
        }

        let audit = admin.store.read_audit(None).unwrap();
        let desktop_audit = operator.store.read_audit(None).unwrap();
        assert_eq!(audit.len(), count + expected_ops.len(), "{name}");
        assert_eq!(desktop_audit.len(), audit.len(), "{name}");
        assert_eq!(
            &audit[..initial_audit.len()],
            initial_audit.as_slice(),
            "{name}"
        );
        assert_eq!(
            &desktop_audit[..initial_audit.len()],
            initial_audit.as_slice(),
            "{name}"
        );
        for ((desktop, terminal), op) in desktop_audit[count..]
            .iter()
            .zip(&audit[count..])
            .zip(expected_ops)
        {
            assert_eq!(terminal.op, op.as_str(), "{name}");
            assert_eq!(terminal.actor, "route-admin", "{name}");
            assert_eq!(desktop.actor, "operator_app:alfonso-desktop", "{name}");
            assert_eq!(audit_fields(desktop), audit_fields(terminal), "{name}");
        }
        count = audit.len();
    }
    assert_eq!(admin.store.verify_audit_chain().unwrap(), None);
    assert_eq!(operator.store.verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn operator_op_unadmitted_binds_and_bearer_params_are_uniform() {
    let rig = Rig::new(vec![]);
    rig.put_key();
    let enrolled_token = rig.enroll("fixture-consumer");
    let refused = serde_json::to_vec(&uniform_not_found()).unwrap();
    let scope = || ScopeStamp::new(reserved("prefrontal-core"), "agent", 1, ScopeKind::Head);
    let bad_binds = [
        (Principal::Direct, None, None),
        (Principal::Direct, Some("another-app"), None),
        (Principal::Direct, Some(DESKTOP), Some(scope())),
        (
            Principal::Direct,
            Some(DESKTOP),
            Some(ScopeStamp::new(
                reserved("callosum"),
                "federated",
                1,
                ScopeKind::Federated,
            )),
        ),
        (Principal::Direct, None, Some(scope())),
        (Principal::Unverified, Some(DESKTOP), None),
        (reserved("cingulate"), None, None),
        (reserved("cingulate"), Some(DESKTOP), None),
        (reserved("callosum"), None, None),
        (reserved("callosum"), Some(DESKTOP), None),
        (Principal::Unverified, None, None),
    ];
    for enabled in [false, true] {
        rig.store
            .set_secret_desktop_confirm_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        let audit = rig.store.read_audit(None).unwrap();
        let before = store_rows(&rig, false);
        for (principal, app, scope) in &bad_binds {
            rig.bind(EPOCH, principal.clone(), *app, scope.clone())
                .await;
            for params in [
                remove(ID),
                json!({"op":"admin.enroll_reissue", "v":1,"name":"fixture"}),
                json!(false),
            ] {
                let reply = rig.request(OP_OPERATOR_OP, params).await;
                assert_operator_carrier_required(reply.header.ty, &reply.body, OP_OPERATOR_OP);
            }
        }
        rig.bind_desktop().await;
        for token in [
            json!(enrolled_token),
            json!("inert-enrollment-token"),
            Value::Null,
        ] {
            for mut params in [
                remove(ID),
                json!({"op":"admin.enroll_reissue", "v":2,"name":"fixture-consumer"}),
            ] {
                params["enrollment_token"] = token.clone();
                let reply = rig.request(OP_OPERATOR_OP, params).await;
                assert_eq!(reply.header.ty, FrameType::Response);
                assert_eq!(reply.body, refused);
            }
        }
        assert!(
            store_rows(&rig, false) == before,
            "unadmitted callers changed the store"
        );
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    }
    let unknown = rig.request("operator.not_a_method", json!({})).await;
    assert_eq!(unknown.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&unknown.body).unwrap()["code"],
        "unknown_method"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn program_place_operator_op_admits_only_the_local_desktop() {
    use base64::Engine as _;
    use credentials_core::admin_ops::{AdminOpBody, SecretPutBody};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    use std::{fs, os::unix::fs::PermissionsExt};

    let rig = Rig::on_machine("11111111111111111111111111111111");
    rig.store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let key = SecretPutBody::programs_only(
        "fixture".into(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            deposit_plaintext(&SecretMaterial::ApiKey(b"test-only".to_vec().into())).expose(),
        ),
        None,
    );
    let created = credentials_core::admin_ops::apply_terminal(
        &rig.store,
        AdminOpBody::SecretPut(key),
        "offline-cli",
        credentials_core::admin_approval::ApprovalContext::Offline,
        None,
    )
    .unwrap();
    // The confirmation question is capped at 200 characters. Use one short canonical path
    // so macOS's temporary directory aliases don't put both paths in the question.
    let program_dir = TestTempDir::new("p");
    let path = program_dir.canonicalize().unwrap().join("p");
    #[cfg(target_os = "linux")]
    let bytes = b"\x7fELF synthetic program";
    #[cfg(target_os = "macos")]
    let bytes = b"\xcf\xfa\xed\xfe synthetic program";
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let stand = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let check = json!({"op":"admin.secret_program_check","v":1,"path":path});
    let send = |op| async {
        let reply = rig.request(OP_OPERATOR_OP, op).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&reply.body).unwrap()
    };
    rig.bind_desktop().await;
    let checked = send(check.clone()).await;
    let checked = &checked["result"];
    assert_eq!(checked["size"], bytes.len());
    let add = json!({"op":"admin.secret_program_add","v":1,"name":"fixture","incarnation":created["incarnation"],"path":path,"file":checked["file"],"sha256":checked["sha256"]});
    let added = send(add.clone()).await;
    let id = added["result"]["program"]["place_id"].as_str().unwrap();
    let confirm = json!({"op":"admin.secret_program_confirm","v":1,"name":"fixture","incarnation":created["incarnation"],"place_id":id,"file":checked["file"],"sha256":checked["sha256"]});
    let remove = json!({"op":"admin.secret_program_remove","v":1,"name":"fixture","incarnation":created["incarnation"],"place_id":id});
    assert_eq!(send(confirm.clone()).await, added);
    assert_eq!(stand.requests.lock().unwrap().len(), 1);
    assert_eq!(
        rig.store.read_audit(None).unwrap().last().unwrap().actor,
        "operator_app:alfonso-desktop"
    );

    let before = rig.store.audit_tip().unwrap();
    rig.bind(EPOCH, reserved("callosum"), Some(DESKTOP), None)
        .await;
    for op in [check, add, confirm, remove.clone()] {
        assert_eq!(send(op).await, uniform_not_found());
    }
    assert_eq!(rig.store.audit_tip().unwrap(), before);
    assert_eq!(stand.requests.lock().unwrap().len(), 1);

    rig.bind_desktop().await;
    assert_eq!(send(remove).await, json!({"result":{"removed":true}}));
    assert_eq!(stand.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn operator_op_stamp_never_waives_admin_proof_and_audits_its_own_actor() {
    let operator = Rig::new(vec![]);
    let admin = Rig::new(vec![]);
    StandIn::attach(&operator.admin, Ok(confirmed()), None);
    for rig in [&operator, &admin] {
        rig.put_key();
        rig.bind_desktop().await;
    }
    let op = remove(ID);
    let params = admin.signed_admin_params(&op).await;
    let mut unproved = params.clone();
    unproved["tag_hex"] = json!("00");
    let tip = admin.store.audit_tip().unwrap();
    let refused = admin.request(OP_ADMIN_OP, unproved).await;
    assert_eq!(refused.header.ty, FrameType::Error);
    let error = serde_json::from_slice::<Value>(&refused.body).unwrap();
    assert_eq!(error["code"], "admin_refused");
    assert_eq!(error["message"], "auth failed");
    assert_eq!(admin.store.audit_tip().unwrap(), tip);
    assert!(admin.store.meta(ID).is_ok());

    let original = admin.request(OP_ADMIN_OP, params).await;
    let desktop = operator.request(OP_OPERATOR_OP, op).await;
    assert_eq!(original.header.ty, FrameType::Response);
    assert_eq!(desktop.header.ty, FrameType::Response);
    assert_eq!(desktop.body, original.body);
    for (rig, actor) in [
        (&admin, "route-admin"),
        (&operator, "operator_app:alfonso-desktop"),
    ] {
        assert!(matches!(rig.store.meta(ID), Err(StoreOpError::NotFound)));
        let audit = rig.store.read_audit(None).unwrap();
        let row = audit.iter().find(|row| row.op == "remove").unwrap();
        assert_eq!(row.actor, actor);
        assert_eq!(row.credential_id.as_deref(), Some(ID));
        assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
    }
}

#[tokio::test]
async fn operator_op_accepts_params_at_the_size_cap_but_not_one_byte_over() {
    let rig = Rig::new(vec![]);
    StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.put_key();
    rig.bind_desktop().await;
    let tip = rig.store.audit_tip().unwrap();
    let cap = admin_surface::MAX_OP_BODY_LEN;
    let padded = |len| {
        let mut body = remove(ID);
        body["padding"] = json!("");
        body["padding"] = json!("x".repeat(len - body.to_string().len()));
        assert_eq!(body.to_string().len(), len);
        body
    };

    assert_refusal(
        rig.request(OP_OPERATOR_OP, padded(cap + 1)).await,
        "invalid_params",
        "permanent",
        "The operation parameters are invalid.",
    );
    assert!(rig.store.meta(ID).is_ok());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);

    let at_cap = rig.request(OP_OPERATOR_OP, padded(cap)).await;
    assert_eq!(at_cap.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&at_cap.body).unwrap(),
        json!({"result":{"removed":true,"handles_deleted":0}})
    );
    assert!(matches!(rig.store.meta(ID), Err(StoreOpError::NotFound)));
}

#[tokio::test]
async fn operator_op_allow_list_and_typed_failures_precede_writes() {
    check_operator_failures(|_, _| {}).await;
}

async fn check_operator_failures(mut capture: impl FnMut(&'static str, &Frame)) {
    let rig = Rig::new(vec![]);
    StandIn::attach(&rig.admin, Ok(confirmed()), None);
    rig.put_key();
    rig.bind_desktop().await;
    let root = "signing:policy-root:1";
    let (declared, _) = credentials_core::store::parse_declared_grants(
        "fixture",
        &json!({"v":1,
        "grants":[{"category":"llm-provider","operation":"read"}]}),
    );
    rig.store
        .record_declared_grants_seen("fixture", Some("fixture"), None, None, &declared, 0)
        .unwrap();
    let audit = rig.store.read_audit(None).unwrap();
    let before = store_rows(&rig, false);
    for (params, code, message) in [
        (
            json!({"op":"admin.remove","v":"must not echo this value","id":ID}),
            "invalid_params",
            "The operation parameters are invalid.",
        ),
        (
            json!({"op":"permissions.revoke","v":1,"id":"grt_01"}),
            "invalid_params",
            "The operation parameters are invalid.",
        ),
        (
            json!({"op":"admin.remove","v":99,"id":ID}),
            "op_version_unsupported",
            "This vault does not support that operation version.",
        ),
        (
            remove("apikey:missing"),
            "not_found",
            "The requested item was not found.",
        ),
        (
            json!({"op":"admin.set_plan","v":2,"credential_id":ID,"plan_tier":"INVALID"}),
            "invalid_plan_tier",
            "The plan tier is invalid.",
        ),
        (
            json!({"op":"admin.set_providers","v":2,"credential_id":ID,"mode":"add","provider_ids":["invalid provider"]}),
            "invalid_provider_id",
            "A provider ID is invalid.",
        ),
        (
            json!({"op":"admin.grant_revoke_v2","v":2,"principal_kind":"reserved","principal_id":"fixture","selector_kind":"category","selector":"llm-provider","operation":"read"}),
            "declared_grant",
            "This grant is managed by its module.",
        ),
        (
            remove(root),
            "policy_root_protected",
            "The policy root cannot be changed by this operation.",
        ),
        (
            remove("opaque:github-app-webhook:fixture"),
            "github_app_companion_protected",
            "The GitHub App companion cannot be changed by this operation.",
        ),
    ] {
        let frame = rig.request(OP_OPERATOR_OP, params).await;
        capture(code, &frame);
        assert_refusal(frame, code, "permanent", message);
    }
    rig.db().execute_batch(
        "CREATE TRIGGER refuse_delete BEFORE DELETE ON credentials BEGIN SELECT RAISE(FAIL, 'test store diagnostic'); END;",
    ).unwrap();
    let frame = rig.request(OP_OPERATOR_OP, remove(ID)).await;
    capture("store_error", &frame);
    assert_refusal(
        frame,
        "store_error",
        "transient",
        "The vault could not complete the operation.",
    );
    assert!(
        store_rows(&rig, false) == before,
        "refused requests changed the store"
    );
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
}

#[tokio::test]
async fn operator_op_checks_the_closed_allow_list_for_every_admin_body() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let audit = rig.store.read_audit(None).unwrap();
    let before = store_rows(&rig, false);
    for (mut body, allowed) in bodies::bodies() {
        let name = body["op"].as_str().unwrap().to_owned();
        let reply = rig.request(OP_OPERATOR_OP, body.clone()).await;
        assert_eq!(reply.header.ty, FrameType::Response, "{name}");
        let reply: Value = serde_json::from_slice(&reply.body).unwrap();
        let (code, message) = if allowed {
            (
                "op_version_unsupported",
                "This vault does not support that operation version.",
            )
        } else {
            (
                "operator_op_not_allowed",
                "This operation is not available from the desktop app.",
            )
        };
        assert_eq!(
            reply,
            json!({"result":{"error":{"code":code,"class":"permanent","message":message}}}),
            "{name}"
        );
        if !allowed {
            let op: credentials_core::admin_ops::AdminOpBody =
                serde_json::from_value(body.clone()).unwrap();
            body["v"] = json!(op.required_schema_version());
            assert_refusal(
                rig.request(OP_OPERATOR_OP, body).await,
                code,
                "permanent",
                message,
            );
        }
    }
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert!(
        store_rows(&rig, false) == before,
        "refused bodies changed the store"
    );
}

#[tokio::test]
async fn sync_resolve_requires_the_desktop_carrier_before_inspecting_params() {
    let direct = Rig::new(vec![]);
    direct.bind(EPOCH, Principal::Direct, None, None).await;
    let refused = direct.request("sync.resolve", json!({"bogus":true})).await;
    assert_operator_carrier_required(refused.header.ty, &refused.body, "sync.resolve");

    let desktop = Rig::new(vec![]);
    desktop.bind_desktop().await;
    let audit = desktop.store.read_audit(None).unwrap();
    for params in [
        json!({"id":"credential:opaque:example","keep":"A".repeat(32)}),
        json!({"id":"credential:opaque:example","keep":"a".repeat(32),"extra":true}),
    ] {
        let invalid = desktop.request("sync.resolve", params).await;
        assert_eq!(invalid.header.ty, FrameType::Error);
        let body: Value = serde_json::from_slice(&invalid.body).unwrap();
        assert_eq!(body["code"], "invalid_params");
        assert!(body.get("class").is_none());
    }
    let missing = desktop
        .request(
            "sync.resolve",
            json!({"id":"credential:opaque:example","keep":"a".repeat(32)}),
        )
        .await;
    assert_eq!(missing.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&missing.body).unwrap();
    assert_eq!(body["result"]["error"]["code"], "not_found");
    assert_eq!(body["result"]["error"]["class"], "permanent");
    assert!(desktop.store.read_audit(None).unwrap() == audit);
}

#[tokio::test]
async fn sync_resolve_rejects_malformed_candidates_on_each_carrier() {
    let desktop = Rig::new(vec![]);
    desktop.bind_desktop().await;
    let signed = Rig::new(vec![]);
    signed.bind(EPOCH, Principal::Direct, None, None).await;
    let keep = "a".repeat(32);
    let other = "b".repeat(32);
    let pair = |id: &str, version: u64| json!({"item_id":id,"version":version});
    for candidates in [
        json!([pair(&other, 1), pair(&"c".repeat(32), 1)]),
        json!([pair(&keep, 1), pair(&keep, 2)]),
        json!([pair(&keep, 1), pair(&"z".repeat(32), 1)]),
        json!([pair(&"B".repeat(32), 1), pair(&keep, 1)]),
        json!([pair(&other, 1), pair(&keep, 1)]),
        json!([pair(&keep, 1), pair(&other, 0)]),
        json!([pair(&keep, 1), pair(&other, 9_007_199_254_740_992)]),
        json!([pair(&keep, 1), {"item_id":other}]),
        json!([pair(&keep, 1), {"item_id":other,"version":"1"}]),
        json!([pair(&keep, 1), {"item_id":other,"version":1,"extra":true}]),
        json!([keep, other]),
        json!(null),
        json!(keep),
    ] {
        let mut params =
            json!({"id":"credential:opaque:example","keep":keep,"candidates":candidates});
        let invalid = desktop.request("sync.resolve", params.clone()).await;
        assert_eq!(invalid.header.ty, FrameType::Error, "{params}");
        let body: Value = serde_json::from_slice(&invalid.body).unwrap();
        assert_eq!(body["code"], "invalid_params", "{params}");
        assert!(body.get("class").is_none());

        params["op"] = json!("admin.sync_resolve");
        params["v"] = json!(1);
        let invalid = signed
            .request(OP_ADMIN_OP, signed.signed_admin_params(&params).await)
            .await;
        assert_eq!(invalid.header.ty, FrameType::Error, "{params}");
        let body: Value = serde_json::from_slice(&invalid.body).unwrap();
        assert_eq!(body["code"], "admin_refused", "{params}");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .starts_with("invalid_params/permanent"),
            "{body}"
        );
    }
}

#[tokio::test]
async fn sync_resolve_candidate_count_accepts_2_and_256_refuses_1_and_257() {
    let desktop = Rig::new(vec![]);
    desktop.bind_desktop().await;
    for (count, valid) in [(1, false), (2, true), (256, true), (257, false)] {
        let pairs: Vec<_> = (0..count)
            .map(|id| json!({"item_id":format!("{id:032x}"),"version":9_007_199_254_740_991_u64}))
            .collect();
        let reply = desktop
            .request(
                "sync.resolve",
                json!({
                    "id":"credential:opaque:example", "keep":pairs[0]["item_id"], "candidates":pairs
                }),
            )
            .await;
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        if valid {
            assert_eq!(reply.header.ty, FrameType::Response, "{count}");
            assert_eq!(body["result"]["error"]["code"], "not_found");
        } else {
            assert_eq!(reply.header.ty, FrameType::Error, "{count}");
            assert_eq!(body["code"], "invalid_params");
        }
    }
}

#[tokio::test]
async fn sync_resolve_signed_admin_checks_candidates_and_keeps_the_requested_copy() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};

    let rig = Rig::new(vec![]);
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let own_box = "c".repeat(32);
    let id = "opaque:example";
    for (writer, item, value) in [('a', '1', b"first"), ('b', '2', b"other")] {
        let owner = writer.to_string().repeat(32);
        let list = json!({"kind":"list","generation":"1","items":[{
            "item_id":item.to_string().repeat(32),"owner":owner,"name":{"domain":"credential","id":id},
            "version":1,"created_at_ms":1,"value":{"kind":"opaque","payload":STANDARD.encode(value),"provider_ids":[]}
        }],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        let outcome = rig
            .store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: &owner,
                    stream_key: "fixture",
                    writer_box: &owner,
                    own_box: &own_box,
                    generation: 1,
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap();
        assert_eq!(outcome, SyncApplyOutcome::Applied);
    }
    let mut op = json!({"op":"admin.sync_resolve","v":1,"id":"credential:opaque:example",
    "keep":"2".repeat(32),"candidates":[
        {"item_id":"1".repeat(32),"version":1}, {"item_id":"2".repeat(32),"version":2}
    ]});
    let stale = rig
        .request(OP_ADMIN_OP, rig.signed_admin_params(&op).await)
        .await;
    assert_eq!(stale.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&stale.body).unwrap();
    assert_eq!(body["code"], "admin_refused");
    assert!(body["message"]
        .as_str()
        .unwrap()
        .starts_with("not_found/permanent"));

    op["candidates"][1]["version"] = json!(1);
    let reply = rig
        .request(OP_ADMIN_OP, rig.signed_admin_params(&op).await)
        .await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({"result":{"status":"resolved"}})
    );
    assert!(rig.store.get(id).unwrap().payload.expose() == b"other");
    assert!(rig
        .store
        .sync_conflict_for("credential", id)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn sync_clear_signed_admin_only_clears_handover() {
    let rig = Rig::new(vec![]);
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let peer = "b".repeat(32);
    let db = rig.db();
    db.execute(
        "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active) VALUES
        (?1, 'pair', 'handover_unavailable', 2, 1), (?1, 'pair', 'retained_unreadable', 1, 1)",
        [&peer],
    )
    .unwrap();
    for (reason, allowed) in [
        ("retained_unreadable", false),
        ("handover_unavailable", true),
    ] {
        let op = json!({"op":"admin.sync_clear_condition","v":1,"peer":peer,"reason":reason});
        let reply = rig
            .request(OP_ADMIN_OP, rig.signed_admin_params(&op).await)
            .await;
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        if allowed {
            assert_eq!(reply.header.ty, FrameType::Response);
            assert_eq!(body["result"]["cleared"], true);
        } else {
            assert_eq!(reply.header.ty, FrameType::Error);
            assert!(body["message"]
                .as_str()
                .unwrap()
                .starts_with("invalid_params/permanent"));
        }
    }
    let (active, count): (i64, i64) = db
        .query_row(
            "SELECT active, count FROM sync_conditions WHERE reason = 'handover_unavailable'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((active, count), (0, 2));
    let retained_active: bool = db
        .query_row(
            "SELECT active FROM sync_conditions WHERE reason = 'retained_unreadable'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(retained_active);
}

#[tokio::test]
async fn operator_op_rebind_while_waiting_for_the_id_lock_writes_nothing() {
    let rig = Rig::new(vec![]);
    rig.put_key();
    rig.bind_desktop().await;
    let guard = rig.engine.acquire_admin_lock(ID).await;
    let tip = rig.store.audit_tip().unwrap();
    let bind = rig.admin.capture_operator_bind(CHANNEL, EPOCH).unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    let waiting = tokio::sync::Barrier::new(2);
    tokio::join!(
        async {
            let mutation = serve_operator(
                RouteRequest::decode(frame(
                    OP_OPERATOR_OP,
                    json!({"op":"admin.logout","v":1,"id":ID}),
                )),
                &writer,
                &rig.admin,
                &rig.surface,
                Some(&bind),
                &rig.routes,
            );
            tokio::pin!(mutation);
            tokio::select! {
                biased;
                _ = &mut mutation => panic!("the op did not wait for the credential lock"),
                _ = ready(()) => {},
            }
            waiting.wait().await;
            mutation.await.unwrap();
        },
        async {
            waiting.wait().await;
            rig.bind(EPOCH + 1, Principal::Direct, None, None).await;
            drop(guard);
        }
    );
    assert!(matches!(
        replies.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(rig.store.meta(ID).is_ok());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
}

#[test]
fn operator_op_rebind_after_worker_handoff_keeps_old_actor_and_drops_reply() {
    single_blocking_worker().block_on(async {
        let rig = Rig::new(vec![]);
        rig.put_key();
        rig.bind_desktop().await;
        let occupied = Arc::new(tokio::sync::Barrier::new(2));
        let worker_occupied = Arc::clone(&occupied);
        let runtime = tokio::runtime::Handle::current();
        let (release, wait) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            runtime.block_on(worker_occupied.wait());
            let _ = wait.blocking_recv();
        });
        occupied.wait().await;
        let bind = rig.admin.capture_operator_bind(CHANNEL, EPOCH).unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        let mutation = serve_operator(
            RouteRequest::decode(frame(
                OP_OPERATOR_OP,
                json!({"op":"admin.logout","v":1,"id":ID}),
            )),
            &writer,
            &rig.admin,
            &rig.surface,
            Some(&bind),
            &rig.routes,
        );
        tokio::pin!(mutation);
        tokio::select! {
            biased;
            _ = &mut mutation => panic!("blocking work completed while the pool was occupied"),
            _ = ready(()) => {},
        }
        // The worker has been submitted, but cannot run yet. Install the same state
        // a rebind installs without blocking on the occupied pool.
        rig.routes.remove(CHANNEL);
        rig.admin
            .record_bind_at(CHANNEL, EPOCH + 1, Principal::Direct, "");
        rig.routes.install(CHANNEL, EPOCH + 1);
        release.send(()).unwrap();
        blocker.await.unwrap();
        mutation.await.unwrap();
        assert!(matches!(
            replies.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(rig.store.get(ID), Err(StoreOpError::NeedsReauth)));
        let audit = rig.store.read_audit(None).unwrap();
        let row = audit
            .iter()
            .find(|row| row.op == "invalidate" && row.credential_id.as_deref() == Some(ID))
            .unwrap();
        assert_eq!(row.actor, "operator_app:alfonso-desktop");
    });
}

pub(super) fn single_blocking_worker() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

struct HeldRefresh {
    entered: tokio::sync::Barrier,
    release: tokio::sync::Barrier,
}

#[async_trait::async_trait]
impl RefreshAdapter for HeldRefresh {
    fn name(&self) -> &str {
        "held-operator-fixture"
    }

    async fn refresh(
        &self,
        credential: &credentials_core::oauth::OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.entered.wait().await;
        self.release.wait().await;
        Ok(RefreshedTokens {
            access_token: "inert-refreshed".to_owned().into(),
            refresh_token: credential.refresh_token.clone(),
            expires_at_ms: None,
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

#[test]
fn operator_op_serializes_remove_behind_an_in_flight_refresh() {
    single_blocking_worker().block_on(assert_remove_serializes_behind_refresh());
}

async fn assert_remove_serializes_behind_refresh() {
    let adapter = Arc::new(HeldRefresh {
        entered: tokio::sync::Barrier::new(2),
        release: tokio::sync::Barrier::new(2),
    });
    let rig = Rig::new(vec![adapter.clone()]);
    let prompt = Arc::new(tokio::sync::Notify::new());
    let prompted = Arc::clone(&prompt);
    StandIn::attach(
        &rig.admin,
        Ok(confirmed()),
        Some(Box::new(move || prompted.notify_one())),
    );
    let id = "oauth:operator-fixture";
    rig.store
        .create(id, &oauth_record(adapter.name(), Some(0)))
        .unwrap();
    rig.bind_desktop().await;
    let engine = Arc::clone(&rig.engine);
    let mut refresh = tokio::spawn(async move { engine.get(id, None, true).await });
    tokio::select! {
        _ = adapter.entered.wait() => {},
        _ = &mut refresh => panic!("the refresh did not enter the adapter"),
    }
    let bind = rig.admin.capture_operator_bind(CHANNEL, EPOCH).unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    let mutation = serve_operator(
        RouteRequest::decode(frame(OP_OPERATOR_OP, remove(id))),
        &writer,
        &rig.admin,
        &rig.surface,
        Some(&bind),
        &rig.routes,
    );
    tokio::pin!(mutation);
    tokio::select! {
        biased;
        _ = &mut mutation => panic!("the op completed before the refresh released its lock"),
        _ = prompt.notified() => {},
        // A remove that skips the computer's check would wait for the held lock
        // forever and hang this test; the guard turns that into a failure.
        _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {
            panic!("the remove never asked for the computer's check")
        }
    }
    // Drain the single blocking worker while the refresh still holds the id lock.
    // A remove submitted without waiting for the lock would run before this marker.
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    assert_eq!(rig.store.meta(id).unwrap().record_version, 1);
    adapter.release.wait().await;
    assert_eq!(refresh.await.unwrap().unwrap().record_version, 2);
    mutation.await.unwrap();
    let reply: Value = serde_json::from_slice(&replies.try_recv().unwrap().body).unwrap();
    assert_eq!(reply["result"]["removed"], true);
    assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
}
