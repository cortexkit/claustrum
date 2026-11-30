use std::future::ready;

use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::enrollment::decode_lower_hex_32;
use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::refresh_adapters::{
    HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens,
};
use credentials_core::store::StoreOpError;
use credentials_core::test_support::TestTempDir;
use serde_json::Value;
use subc_protocol::peer::{OperatorApp, RouteBindPeer};
use subc_protocol::scope::{ScopeKind, ScopeStamp};
use subc_protocol::Principal;

use super::*;

#[path = "operator_op_bodies.rs"]
mod bodies;

const CHANNEL: u16 = 7;
const EPOCH: u32 = 1;
const ID: &str = "apikey:operator-fixture";
const SEED: u8 = 89;
const DESKTOP: &str = "alfonso-desktop";

struct Rig {
    admin: Arc<admin_surface::AdminSurface>,
    surface: Arc<ReadSurface>,
    routes: Arc<RouteEpochs>,
    store: Arc<EncryptedStore>,
    engine: Arc<RefreshEngine>,
    db_path: PathBuf,
    _root: TestTempDir,
}

impl Rig {
    fn new(adapters: Vec<Arc<dyn RefreshAdapter>>) -> Self {
        let (surface, store, db_path, root) = tests::tmp_surface_with_store(SEED);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            adapters,
            Arc::new(test_support::NoHttp),
        ));
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let vault_id = credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap();
        let admin = Arc::new(admin_surface::AdminSurface::new(
            Arc::clone(&engine),
            AdminMacKey::derive(&key),
            vault_id,
            key.key_id(),
        ));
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

    async fn bind(
        &self,
        epoch: u32,
        principal: Principal,
        app: Option<&str>,
        scope: Option<ScopeStamp>,
    ) {
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: CHANNEL,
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
        let peer = RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1)));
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
        assert_eq!(replies.try_recv().unwrap().header.ty, FrameType::Response);
    }

    async fn bind_desktop(&self) {
        self.bind(EPOCH, Principal::Direct, Some(DESKTOP), None)
            .await;
    }

    async fn request(&self, method: &str, params: Value) -> Frame {
        let (control, _) = mpsc::channel(1);
        let (route, mut replies) = mpsc::channel(1);
        handle_frame(
            frame(method, params),
            &Egress { control, route },
            &self.surface,
            &self.admin,
            &self.routes,
        )
        .await
        .unwrap();
        // The request task owns the last sender; a silent drop can't hang this test.
        let reply = replies.recv().await.expect("route reply");
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (CHANNEL, EPOCH, 1)
        );
        reply
    }

    async fn signed_admin_params(&self, op: &Value) -> Value {
        let challenge = self.request(OP_ADMIN_CHALLENGE, json!({})).await;
        let challenge: Value = serde_json::from_slice(&challenge.body).unwrap();
        let nonce =
            decode_lower_hex_32(challenge["result"]["nonce_hex"].as_str().unwrap()).unwrap();
        let vault_id =
            decode_lower_hex_32(challenge["result"]["vault_id_hex"].as_str().unwrap()).unwrap();
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let body = op.to_string();
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &vault_id,
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: body.as_bytes(),
        });
        json!({"op_body": body, "tag_hex": tag.iter().map(|b| format!("{b:02x}")).collect::<String>()})
    }
}

fn frame(method: &str, params: Value) -> Frame {
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        CHANNEL,
        EPOCH,
        1,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap()
}

fn remove(id: &str) -> Value {
    json!({"op":"admin.remove", "v":1, "id":id})
}

fn reserved(module_id: &str) -> Principal {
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

#[tokio::test]
async fn operator_op_unadmitted_binds_and_bearer_params_are_uniform() {
    let rig = Rig::new(vec![]);
    rig.put_key();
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
            .set_secret_dev_desktop_approvals_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretDevDesktopApprovalsSet),
            )
            .unwrap();
        let audit = rig.store.audit_tip().unwrap();
        for (principal, app, scope) in &bad_binds {
            rig.bind(EPOCH, principal.clone(), *app, scope.clone())
                .await;
            for params in [
                remove(ID),
                json!({"op":"admin.enroll_reissue", "v":1,"name":"fixture"}),
                json!(false),
            ] {
                let reply = rig.request(OP_OPERATOR_OP, params).await;
                assert_eq!(reply.header.ty, FrameType::Response);
                assert_eq!(reply.body, refused);
            }
        }
        rig.bind_desktop().await;
        for token in [json!("inert-enrollment-token"), Value::Null] {
            let mut params = remove(ID);
            params["enrollment_token"] = token;
            assert_eq!(rig.request(OP_OPERATOR_OP, params).await.body, refused);
        }
        assert!(rig.store.meta(ID).is_ok());
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
    }
    let unknown = rig.request("operator.not_a_method", json!({})).await;
    assert_eq!(unknown.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&unknown.body).unwrap()["code"],
        "unknown_method"
    );
}

#[tokio::test]
async fn operator_op_stamp_never_waives_admin_proof_and_audits_its_own_actor() {
    let operator = Rig::new(vec![]);
    let admin = Rig::new(vec![]);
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
async fn operator_op_allow_list_and_typed_failures_precede_writes() {
    let rig = Rig::new(vec![]);
    rig.put_key();
    rig.bind_desktop().await;
    let root = admin_surface::apply_unlocked(
        &rig.store,
        credentials_core::admin_ops::AdminOpBody::PolicyRootInit { v: 1 },
        "fixture",
    )
    .unwrap();
    let (declared, _) = credentials_core::store::parse_declared_grants(
        "fixture",
        &json!({"v":1,
        "grants":[{"category":"llm-provider","operation":"read"}]}),
    );
    rig.store
        .record_declared_grants_seen("fixture", Some("fixture"), None, None, &declared, 0)
        .unwrap();
    let tip = rig.store.audit_tip().unwrap();
    for (params, code, message) in [
        (
            json!({"op":"permissions.revoke","v":1}),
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
            remove(root["credential_id"].as_str().unwrap()),
            "policy_root_protected",
            "The policy root cannot be changed by this operation.",
        ),
        (
            remove("opaque:github-app-webhook:fixture"),
            "github_app_companion_protected",
            "The GitHub App companion cannot be changed by this operation.",
        ),
    ] {
        assert_refusal(
            rig.request(OP_OPERATOR_OP, params).await,
            code,
            "permanent",
            message,
        );
    }
    rusqlite::Connection::open(&rig.db_path).unwrap().execute_batch(
        "CREATE TRIGGER refuse_delete BEFORE DELETE ON credentials BEGIN SELECT RAISE(FAIL, 'test store diagnostic'); END;",
    ).unwrap();
    assert_refusal(
        rig.request(OP_OPERATOR_OP, remove(ID)).await,
        "store_error",
        "transient",
        "The vault could not complete the operation.",
    );
    assert!(rig.store.meta(ID).is_ok());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
}

#[tokio::test]
async fn operator_op_checks_the_closed_allow_list_for_every_admin_body() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let audit = rig.store.audit_tip().unwrap();
    for (body, allowed) in bodies::bodies() {
        let name = body["op"].as_str().unwrap().to_owned();
        let reply = rig.request(OP_OPERATOR_OP, body).await;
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
    }
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert!(matches!(
        rig.store.meta("apikey:never-written"),
        Err(StoreOpError::NotFound)
    ));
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
    let mutation = serve_operator_op(
        RouteRequest::decode(frame(OP_OPERATOR_OP, remove(ID))),
        &writer,
        &rig.admin,
        Some(&bind),
        &rig.routes,
    );
    tokio::pin!(mutation);
    tokio::select! {
        biased;
        _ = &mut mutation => panic!("the op did not wait for the credential lock"),
        _ = ready(()) => {},
    }
    rig.bind(EPOCH + 1, Principal::Direct, None, None).await;
    drop(guard);
    mutation.await.unwrap();
    assert!(replies.try_recv().is_err());
    assert!(rig.store.meta(ID).is_ok());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
}

#[test]
fn operator_op_rebind_after_worker_handoff_keeps_old_actor_and_drops_reply() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let rig = Rig::new(vec![]);
        rig.put_key();
        rig.bind_desktop().await;
        let (entered, holding) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            let _ = wait.blocking_recv();
        });
        holding.await.unwrap();
        let bind = rig.admin.capture_operator_bind(CHANNEL, EPOCH).unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        let mutation = serve_operator_op(
            RouteRequest::decode(frame(OP_OPERATOR_OP, remove(ID))),
            &writer,
            &rig.admin,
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
        assert!(replies.try_recv().is_err());
        assert!(matches!(rig.store.meta(ID), Err(StoreOpError::NotFound)));
        let audit = rig.store.read_audit(None).unwrap();
        let row = audit.iter().find(|row| row.op == "remove").unwrap();
        assert_eq!(row.actor, "operator_app:alfonso-desktop");
    });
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
        })
    }
}

#[tokio::test]
async fn operator_op_serializes_remove_behind_an_in_flight_refresh() {
    let adapter = Arc::new(HeldRefresh {
        entered: tokio::sync::Barrier::new(2),
        release: tokio::sync::Barrier::new(2),
    });
    let rig = Rig::new(vec![adapter.clone()]);
    let id = "oauth:operator-fixture";
    rig.store
        .create(
            id,
            &VaultRecord::new_oauth(
                "fixture",
                adapter.name(),
                credentials_core::oauth::OAuthCredential {
                    access_token: "inert-access".to_owned().into(),
                    refresh_token: "inert-refresh".to_owned().into(),
                    expires_at_ms: Some(0),
                    token_url: String::new(),
                    client_id: None,
                    client_secret: None,
                    scopes: Vec::new(),
                },
                b"inert-access".to_vec(),
            ),
        )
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
    let mutation = serve_operator_op(
        RouteRequest::decode(frame(OP_OPERATOR_OP, remove(id))),
        &writer,
        &rig.admin,
        Some(&bind),
        &rig.routes,
    );
    tokio::pin!(mutation);
    tokio::select! {
        biased;
        _ = &mut mutation => panic!("the op completed before the refresh released its lock"),
        _ = ready(()) => {},
    }
    assert_eq!(rig.store.meta(id).unwrap().record_version, 1);
    adapter.release.wait().await;
    assert_eq!(refresh.await.unwrap().unwrap().record_version, 2);
    mutation.await.unwrap();
    let reply: Value = serde_json::from_slice(&replies.try_recv().unwrap().body).unwrap();
    assert_eq!(reply["result"]["removed"], true);
    assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
}
