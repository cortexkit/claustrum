//! Prepare and seal passkey recovery files on routes the daemon attests as the desktop app.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{
        recovery_key_id, seal_passkey_file, validate_passkey_credential_id, PrfOutput,
        RecoveryAudit, RecoveryFileKind, RecoveryKey, RecoveryRowError, PASSKEY_RP_ID,
    },
    secret::Secret,
    store::EncryptedStore,
};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};

use crate::{
    blocking_task, desktop_confirm, operator_admission,
    recovery_create_route::{is_key_id, Refusal},
    recovery_create_table::CreateSurface,
    ModuleError, RouteEpochs,
};

pub(crate) const PREPARE: &str = "recovery.passkey_prepare";
pub(crate) const SEAL: &str = "recovery.passkey_seal";
const PASSKEY_REQUEST_LIFETIME_LIMIT_MS: u64 = 600_000;
const PASSKEY_REQUESTS_MAX: usize = 4;
const SEAL_SUMMARY: &str = "Make a recovery file that your passkey opens";

struct PasskeyRequest {
    id: String,
    prf_input: [u8; 32],
    recovery_key_id: String,
    prepared_at: Instant,
    create_request_id: Option<String>,
}

type DrawRequest = dyn Fn() -> Result<([u8; 16], [u8; 32]), Refusal> + Send + Sync;

/// Entries are shared across desktop routes, in insertion order. Nothing here
/// survives daemon restart or holds the recovery key itself.
pub(crate) struct PasskeyRequests {
    entries: Mutex<VecDeque<PasskeyRequest>>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    draw: Box<DrawRequest>,
    #[cfg(test)]
    pub(crate) before_seal: Option<Box<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) fail_create_seal: bool,
}

impl Default for PasskeyRequests {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            clock: Box::new(Instant::now),
            draw: Box::new(draw_request),
            #[cfg(test)]
            before_seal: None,
            #[cfg(test)]
            fail_create_seal: false,
        }
    }
}

impl PasskeyRequests {
    fn lock_open(&self) -> (Instant, MutexGuard<'_, VecDeque<PasskeyRequest>>) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let now = (self.clock)();
        let lifetime = Duration::from_millis(PASSKEY_REQUEST_LIFETIME_LIMIT_MS);
        entries.retain(|entry| now.duration_since(entry.prepared_at) < lifetime);
        (now, entries)
    }

    fn insert(
        &self,
        recovery_key_id: String,
        create: Option<(&str, Duration)>,
    ) -> Result<Value, Refusal> {
        let (id, prf_input) = (self.draw)()?;
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let (prepared_at, mut entries) = self.lock_open();
        // Never replace a live request on an ID collision.
        if entries.iter().any(|entry| entry.id == id) {
            return Err(Refusal::Store);
        }
        let lifetime = Duration::from_millis(PASSKEY_REQUEST_LIFETIME_LIMIT_MS);
        let expires_at_ms =
            display_expiry_ms(create.map_or(lifetime, |(_, remaining)| remaining.min(lifetime)))?;
        let entry = PasskeyRequest {
            id,
            prf_input,
            recovery_key_id,
            prepared_at,
            create_request_id: create.map(|(id, _)| id.into()),
        };
        let reply = json!({
            "request_id": entry.id,
            "rp_id": PASSKEY_RP_ID,
            "prf_input_b64url": URL_SAFE_NO_PAD.encode(entry.prf_input),
            "recovery_key_id": entry.recovery_key_id,
            "expires_at_ms": expires_at_ms,
        });
        if entries.len() == PASSKEY_REQUESTS_MAX {
            entries.pop_front();
        }
        entries.push_back(entry);
        Ok(reply)
    }

    fn claim(&self, id: &str) -> Option<PasskeyRequest> {
        let (_, mut entries) = self.lock_open();
        let position = entries.iter().position(|entry| entry.id == id)?;
        entries.remove(position)
    }
}

fn draw_request() -> Result<([u8; 16], [u8; 32]), Refusal> {
    let rng = SystemRandom::new();
    let (mut id, mut prf_input) = ([0; 16], [0; 32]);
    rng.fill(&mut id).map_err(|_| Refusal::Store)?;
    rng.fill(&mut prf_input).map_err(|_| Refusal::Store)?;
    Ok((id, prf_input))
}

fn display_expiry_ms(remaining: Duration) -> Result<u64, Refusal> {
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Store)?
        .as_millis();
    u64::try_from(wall_ms + remaining.as_millis()).map_err(|_| Refusal::Store)
}

pub(crate) async fn prepare(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    params: &Value,
) -> Result<Option<Value>, ModuleError> {
    if operator_admission::admitted_bind(bind, &routes.0, header, params).is_none() {
        return Ok(None);
    }
    let create_id = match params.as_object() {
        Some(object) if object.is_empty() => None,
        Some(object) if object.len() == 1 => {
            let Some(id) = object
                .get("create_request_id")
                .and_then(Value::as_str)
                .filter(|id| is_key_id(id))
            else {
                return Ok(Some(Refusal::InvalidParams.body()));
            };
            Some(id.to_owned())
        }
        _ => return Ok(Some(Refusal::InvalidParams.body())),
    };
    let store = Arc::clone(store);
    let routes = Arc::clone(routes);
    blocking_task(move || {
        let reply = if let Some(id) = create_id.as_deref() {
            routes
                .create_requests()
                .with_open(id, CreateSurface::Desktop, |key, remaining| {
                    routes.5.insert(recovery_key_id(key), Some((id, remaining)))
                })
        } else {
            read_key(&store).and_then(|key| routes.5.insert(recovery_key_id(&key), None))
        }
        .unwrap_or_else(Refusal::body);
        Some(reply)
    })
    .await
}

pub(crate) async fn seal(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    confirmation: Option<&dyn desktop_confirm::OperatorConfirmation>,
    params: Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, &params)?;
    let Some((id, inputs)) = SealInputs::decode(params) else {
        return Some(Refusal::InvalidParams.body());
    };
    let Some(request) = routes.5.claim(&id) else {
        return Some(Refusal::RequestUnknown.body());
    };

    if let Some(create_id) = request.create_request_id {
        let task_routes = Arc::clone(routes);
        let task = bind.while_live(&routes.0, || {
            tokio::task::spawn_blocking(move || {
                task_routes
                    .create_requests()
                    .record_file(
                        &create_id,
                        CreateSurface::Desktop,
                        RecoveryFileKind::Passkey,
                        |key| {
                            // A failed seal must not record a file for the pending create request.
                            #[cfg(test)]
                            if task_routes.5.fail_create_seal {
                                return Err(Refusal::Store);
                            }
                            if recovery_key_id(key) != request.recovery_key_id {
                                return Err(Refusal::RequestUnknown);
                            }
                            let file = Secret::new(
                                seal_passkey_file(
                                    key,
                                    &inputs.credential_id,
                                    &request.prf_input,
                                    &inputs.prf_output,
                                )
                                .map_err(|_| Refusal::Store)?,
                            );
                            Ok(file)
                        },
                    )
                    .map(|file| {
                        file_reply(
                            &request.recovery_key_id,
                            &inputs.credential_id,
                            file.expose(),
                        )
                    })
            })
        })?;
        return Some(
            task.await
                .unwrap_or(Err(Refusal::Store))
                .unwrap_or_else(Refusal::body),
        );
    }

    let read = Arc::clone(store);
    let expected_id = request.recovery_key_id.clone();
    let preflight = blocking_task(move || read_matching_key(&read, &expected_id).map(drop))
        .await
        .unwrap_or(Err(Refusal::Store));
    if let Err(refusal) = preflight {
        return Some(refusal.body());
    }
    bind.while_live(&routes.0, || ())?;
    let confirm = OperatorConfirmRequest::new(SEAL_SUMMARY, header.channel, header.epoch);
    if let Err(refusal) = desktop_confirm::require_confirmation(confirmation, confirm, SEAL).await {
        return Some(refusal);
    }

    let read = Arc::clone(store);
    let expected_id = request.recovery_key_id.clone();
    let post_approval = blocking_task(move || read_matching_key(&read, &expected_id).map(drop))
        .await
        .unwrap_or(Err(Refusal::Store));
    if let Err(refusal) = post_approval {
        return Some(refusal.body());
    }

    let store = Arc::clone(store);
    let actor = bind.actor();
    let task_routes = Arc::clone(routes);
    // The epoch lock guards the hand-off, not the store work or reply delivery.
    let task = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(hook) = &task_routes.5.before_seal {
                hook();
            }
            let _guard = task_routes
                .recovery_change_lock()
                .lock()
                .map_err(|_| Refusal::Store)?;
            let key = read_matching_key(&store, &request.recovery_key_id)?;
            seal_and_record(
                &store,
                actor,
                &request.recovery_key_id,
                &request.prf_input,
                &inputs.credential_id,
                &inputs.prf_output,
                &key,
            )
        })
    })?;
    Some(
        task.await
            .unwrap_or(Err(Refusal::Store))
            .unwrap_or_else(Refusal::body),
    )
}

struct SealInputs {
    credential_id: Vec<u8>,
    prf_output: PrfOutput,
}

impl SealInputs {
    fn decode(mut params: Value) -> Option<(String, Self)> {
        let object = params.as_object_mut()?;
        let Value::String(encoded_prf) = object.remove("prf_output_b64url")? else {
            return None;
        };
        let encoded_prf = Secret::new(encoded_prf);
        if object.len() != 2 {
            return None;
        }
        let id = object.remove("request_id")?;
        let Value::String(id) = id else { return None };
        if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }

        // URL_SAFE_NO_PAD rejects padding, non-alphabet characters and nonzero trailing bits.
        let credential_id = URL_SAFE_NO_PAD
            .decode(object.get("credential_id_b64url")?.as_str()?)
            .ok()?;
        validate_passkey_credential_id(credential_id.len()).ok()?;
        let mut prf = Secret::new([0; 32]).into_inner();
        if URL_SAFE_NO_PAD
            .decode_slice(encoded_prf.expose(), &mut *prf)
            .ok()?
            != prf.len()
        {
            return None;
        }
        let prf_output = PrfOutput::new(*prf);
        prf_output.is_usable().then_some((
            id,
            Self {
                credential_id,
                prf_output,
            },
        ))
    }
}

pub(crate) fn read_matching_key(
    store: &EncryptedStore,
    expected_id: &str,
) -> Result<RecoveryKey, Refusal> {
    let key = read_key(store)?;
    if recovery_key_id(&key) != expected_id {
        return Err(Refusal::KeyChanged);
    }
    Ok(key)
}

pub(crate) fn seal_and_record(
    store: &EncryptedStore,
    actor: &str,
    id: &str,
    prf_input: &[u8; 32],
    credential_id: &[u8],
    prf_output: &PrfOutput,
    key: &RecoveryKey,
) -> Result<Value, Refusal> {
    let file = Secret::new(
        seal_passkey_file(key, credential_id, prf_input, prf_output).map_err(|_| Refusal::Store)?,
    );
    store
        .append_recovery_audit(RecoveryAudit::PasskeyExported { key, actor })
        .map_err(|_| Refusal::Store)?;

    Ok(file_reply(id, credential_id, file.expose()))
}

fn file_reply(id: &str, credential_id: &[u8], file: &[u8]) -> Value {
    let credential_hash = digest(&SHA256, credential_id);
    let suffix: String = credential_hash.as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    json!({
        "file_b64url": URL_SAFE_NO_PAD.encode(file),
        "file_name": format!("cortexkit-recovery-{}-{suffix}.ckrec", &id[..8]),
        "recovery_key_id": id,
    })
}

pub(crate) fn read_key(store: &EncryptedStore) -> Result<RecoveryKey, Refusal> {
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        return Err(Refusal::Unfinished);
    }
    store
        .read_confirmed_recovery_key()
        .map_err(|error| match error {
            RecoveryRowError::Unreadable => Refusal::Unreadable,
            _ => Refusal::Store,
        })?
        .ok_or(Refusal::NoRecoveryKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use credentials_core::{
        admin_auth::AdminMacKey,
        audit::{AlarmReason, AuditCtx, AuditEntry, AuditOp},
        key::{MasterKey, MASTER_KEY_LEN},
        recovery::{
            overwrite_confirmed_recovery_envelope_for_test, PasskeyFile, RecoveryChange,
            RecoveryChangeActor,
        },
        test_support::TestTempDir,
        RefreshEngine,
    };
    use subc_protocol::{
        error_codes,
        scope::{ScopeKind, ScopeStamp},
        session::OperatorConfirmReply,
        Frame, FrameType, Principal, PROTOCOL_VERSION,
    };
    use tokio::sync::{mpsc, oneshot};

    use crate::{
        admin_surface::AdminSurface, assert_operator_carrier_required, control_flags, handle_frame,
        read_surface::ReadSurface, tests::tmp_surface_with_store, uniform_not_found, Egress,
    };

    const DESKTOP: u16 = 1;
    const PRF_OUTPUT: [u8; 32] = [19; 32];

    type ConfirmationResult = Result<OperatorConfirmReply, desktop_confirm::ConfirmFailure>;
    type Prompt = (OperatorConfirmRequest, oneshot::Sender<ConfirmationResult>);

    struct Prompts(mpsc::UnboundedSender<Prompt>);

    #[async_trait::async_trait]
    impl desktop_confirm::OperatorConfirmation for Prompts {
        async fn confirm(&self, request: OperatorConfirmRequest) -> ConfirmationResult {
            let (answer, response) = oneshot::channel();
            self.0.send((request, answer)).unwrap();
            response.await.unwrap()
        }
    }

    fn confirmed() -> ConfirmationResult {
        Ok(
            serde_json::from_value(json!({"op":"operator.confirm", "outcome":"confirmed"}))
                .unwrap(),
        )
    }

    async fn expect_confirmation(
        prompts: &mut mpsc::UnboundedReceiver<Prompt>,
        replies: &mut mpsc::Receiver<Frame>,
        epoch: u32,
    ) -> oneshot::Sender<ConfirmationResult> {
        let (prompt, answer) = tokio::select! {
            prompt = prompts.recv() => prompt.unwrap(),
            _ = replies.recv() => panic!("the route finished before asking for confirmation"),
        };
        let expected = OperatorConfirmRequest::new(
            "Make a recovery file that your passkey opens",
            DESKTOP,
            epoch,
        );
        let prompt = serde_json::to_value(prompt).unwrap();
        assert!(prompt.get("kind").is_none());
        assert_eq!(prompt, serde_json::to_value(expected).unwrap());
        answer
    }

    fn answer_confirmation(
        answer: oneshot::Sender<ConfirmationResult>,
        result: ConfirmationResult,
    ) {
        assert!(answer.send(result).is_ok(), "confirmation waiter dropped");
    }

    fn seal_params(request_id: &Value, credential_id: &[u8]) -> Value {
        json!({
            "request_id": request_id,
            "credential_id_b64url": URL_SAFE_NO_PAD.encode(credential_id),
            "prf_output_b64url": URL_SAFE_NO_PAD.encode(PRF_OUTPUT),
        })
    }

    fn result_body(frame: Frame, channel: u16, epoch: u32) -> Value {
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(frame.header.channel, channel);
        assert_eq!(frame.header.epoch, epoch);
        assert_eq!(frame.header.corr, 7);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    }

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<AdminSurface>,
        store: Arc<EncryptedStore>,
        routes: Arc<RouteEpochs>,
        db: PathBuf,
        _dir: TestTempDir,
    }

    impl Rig {
        fn new(requests: PasskeyRequests) -> Self {
            let seed = 73;
            let (surface, store, db, dir) = tmp_surface_with_store(seed);
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
            let admin = Arc::new(AdminSurface::new(
                engine,
                AdminMacKey::derive(&key),
                credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
                key.key_id(),
            ));
            let rig = Self {
                surface,
                admin,
                store,
                routes: Arc::new(RouteEpochs {
                    5: requests,
                    ..RouteEpochs::default()
                }),
                db,
                _dir: dir,
            };
            rig.bind(
                DESKTOP,
                Principal::Direct,
                "",
                Some("alfonso-desktop"),
                None,
            );
            rig
        }

        fn bind(
            &self,
            channel: u16,
            principal: Principal,
            harness: &str,
            app: Option<&str>,
            scope: Option<&ScopeStamp>,
        ) {
            self.routes.install(channel, 1);
            self.admin.record_connector_bind(
                channel,
                1,
                principal,
                harness,
                app.map(str::to_owned),
                scope,
                None,
                None,
            );
        }

        fn stage_key(&self) -> String {
            let key = RecoveryKey::new([42; 32]);
            self.store
                .stage_recovery_key(RecoveryChange::Created, &key)
                .unwrap();
            recovery_key_id(&key)
        }

        fn confirm_key(&self) {
            self.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }

        fn prompts(&self) -> mpsc::UnboundedReceiver<Prompt> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.admin
                .attach_desktop_confirmation(Arc::new(Prompts(tx)));
            rx
        }

        fn rebind_desktop(&self, epoch: u32) {
            self.routes.install(DESKTOP, epoch);
            self.admin.record_connector_bind(
                DESKTOP,
                epoch,
                Principal::Direct,
                "",
                Some("alfonso-desktop".into()),
                None,
                None,
                None,
            );
        }

        fn passkey_audit(&self) -> Vec<AuditEntry> {
            self.store
                .read_audit(None)
                .unwrap()
                .into_iter()
                .filter(|row| row.op == "recovery_key_passkey_exported")
                .collect()
        }

        async fn dispatch_op(
            &self,
            method: &str,
            channel: u16,
            epoch: u32,
            params: Value,
        ) -> mpsc::Receiver<Frame> {
            let (route, rx) = mpsc::channel(1);
            let (control, _control_rx) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                channel,
                epoch,
                7,
                serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
            )
            .unwrap();
            handle_frame(
                frame,
                &Egress { route, control },
                &self.surface,
                &self.admin,
                &self.routes,
            )
            .await
            .unwrap();
            rx
        }

        async fn dispatch(&self, channel: u16, params: Value) -> mpsc::Receiver<Frame> {
            self.dispatch_op(PREPARE, channel, 1, params).await
        }

        async fn reply(&self, channel: u16, params: Value) -> Frame {
            let response = self.dispatch(channel, params).await.recv().await.unwrap();
            assert_eq!(response.header.channel, channel);
            assert_eq!(response.header.epoch, 1);
            assert_eq!(response.header.corr, 7);
            response
        }

        async fn result(&self, params: Value) -> Value {
            result_body(self.reply(DESKTOP, params).await, DESKTOP, 1)
        }

        async fn seal_result(&self, epoch: u32, params: Value) -> Value {
            let mut replies = self.dispatch_op(SEAL, DESKTOP, epoch, params).await;
            result_body(replies.recv().await.unwrap(), DESKTOP, epoch)
        }

        fn open_ids(&self) -> Vec<String> {
            self.routes
                .5
                .lock_open()
                .1
                .iter()
                .map(|r| r.id.clone())
                .collect()
        }
    }

    fn assert_refusal(reply: Value, code: &str, class: &str) {
        assert_eq!(reply, json!({"error": {"code": code, "class": class}}));
    }

    #[tokio::test]
    async fn passkey_request_alive_below_600000_ms_and_fifth_prepare_evicts() {
        let start = Instant::now();
        let elapsed_ms = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&elapsed_ms);
        let rig = Rig::new(PasskeyRequests {
            clock: Box::new(move || start + Duration::from_millis(clock.load(Ordering::Relaxed))),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let reply = rig.result(json!({})).await;
            ids.push(reply["request_id"].as_str().unwrap().to_owned());
        }
        assert_eq!(rig.open_ids(), ids);
        // Even when all four entries have the same timestamp, the first is oldest.
        let reply = rig.result(json!({})).await;
        ids.push(reply["request_id"].as_str().unwrap().to_owned());
        assert_eq!(rig.open_ids(), ids[1..]);
        let seal = |i: usize| rig.seal_result(1, seal_params(&json!(ids[i]), &[1]));
        assert_refusal(seal(0).await, "request_unknown", "permanent");

        elapsed_ms.store(599_999, Ordering::Relaxed);
        assert_eq!(seal(1).await["error"]["code"], "approval_unavailable");
        elapsed_ms.store(600_000, Ordering::Relaxed);
        assert_refusal(seal(2).await, "request_unknown", "permanent");
        assert!(rig.open_ids().is_empty());
    }

    #[tokio::test]
    async fn passkey_prepare_refuses_phone_scoped_and_enrollment_token_without_touching_requests() {
        let rig = Rig::new(PasskeyRequests::default());
        rig.stage_key();
        rig.confirm_key();
        let existing = rig.result(json!({})).await["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let callosum = Principal::Reserved {
            module_id: "callosum".into(),
        };
        rig.store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        rig.store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        rig.bind(
            2,
            callosum,
            "fed-phone:11111111111111111111111111111111",
            None,
            None,
        );
        assert!(matches!(
            rig.admin.route_caller(2),
            crate::federation::RouteCaller::Phone(_)
        ));
        let stamp = ScopeStamp::new(Principal::Direct, "agent", 1, ScopeKind::Head);
        rig.bind(
            3,
            Principal::Direct,
            "",
            Some("alfonso-desktop"),
            Some(&stamp),
        );
        let before = rig.store.audit_tip().unwrap();
        let valid_seal = seal_params(&json!(existing), &[1]);
        for channel in [2, 3] {
            for (method, params) in [
                (PREPARE, json!({})),
                (PREPARE, json!({"enrollment_token": "fixture"})),
                (PREPARE, json!(false)),
                (SEAL, valid_seal.clone()),
                (SEAL, json!({"enrollment_token": "fixture"})),
                (SEAL, json!(false)),
            ] {
                let reply = rig
                    .dispatch_op(method, channel, 1, params)
                    .await
                    .recv()
                    .await
                    .unwrap();
                assert_operator_carrier_required(reply.header.ty, &reply.body, method);
                assert_eq!(rig.open_ids().as_slice(), std::slice::from_ref(&existing));
            }
        }
        for (method, params) in [
            (PREPARE, json!({"enrollment_token": null})),
            (SEAL, {
                let mut params = valid_seal;
                params["enrollment_token"] = Value::Null;
                params
            }),
        ] {
            let reply = rig
                .dispatch_op(method, DESKTOP, 1, params)
                .await
                .recv()
                .await
                .unwrap();
            assert_eq!(reply.header.ty, FrameType::Response);
            assert_eq!(
                serde_json::from_slice::<Value>(&reply.body).unwrap(),
                uniform_not_found()
            );
        }
        assert_eq!(rig.open_ids(), [existing]);
        assert_eq!(rig.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn passkey_prepare_checks_params_and_recovery_rows_in_order() {
        let rig = Rig::new(PasskeyRequests::default());
        for params in [json!(null), json!([]), json!(false), json!({"extra": 1})] {
            assert_eq!(
                rig.result(params).await,
                json!({"error": {"code": "invalid_params", "class": "permanent"}})
            );
        }
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "no_recovery_key", "class": "permanent"}})
        );
        rig.stage_key();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_change_unfinished", "class": "transient"}})
        );
        rig.confirm_key();
        let db = rusqlite::Connection::open(&rig.db).unwrap();
        assert_eq!(
            overwrite_confirmed_recovery_envelope_for_test(&db, &[0]).unwrap(),
            1
        );
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_key_unreadable", "class": "permanent"}})
        );
        rig.stage_key();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_change_unfinished", "class": "transient"}})
        );
        rig.store.discard_pending_recovery_key().unwrap();
        // The pending-row lookup only needs the name column; opening the confirmed row needs the envelope column.
        db.execute(
            "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope",
            [],
        )
        .unwrap();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        db.execute(
            "ALTER TABLE vault_secrets RENAME TO unavailable_vault_secrets",
            [],
        )
        .unwrap();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        assert!(rig.open_ids().is_empty());
    }

    #[tokio::test]
    async fn passkey_prepare_random_failure_records_no_request() {
        let draws = AtomicU64::new(0);
        let rig = Rig::new(PasskeyRequests {
            draw: Box::new(move || {
                if draws.fetch_add(1, Ordering::Relaxed) < 4 {
                    draw_request()
                } else {
                    Err(Refusal::Store)
                }
            }),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        for _ in 0..4 {
            assert!(rig.result(json!({})).await.get("request_id").is_some());
        }
        let open = rig.open_ids();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        assert_eq!(rig.open_ids(), open);
    }

    #[tokio::test]
    async fn passkey_prepare_drops_reply_after_epoch_retirement() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let finish_rx = Mutex::new(finish_rx);
        let rig = Rig::new(PasskeyRequests {
            draw: Box::new(move || {
                entered_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                finish_rx.lock().unwrap().recv().unwrap();
                draw_request()
            }),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        let mut replies = rig.dispatch(DESKTOP, json!({})).await;
        tokio::select! {
            entered = entered_rx => entered.unwrap(),
            _ = replies.recv() => panic!("the route finished before prepare drew randomness"),
        }
        rig.routes.install(DESKTOP, 2);
        finish_tx.send(()).unwrap();
        assert!(replies.recv().await.is_none());
    }

    #[tokio::test]
    async fn passkey_prepare_sends_only_public_fields_without_writes() {
        let rig = Rig::new(PasskeyRequests::default());
        let id = rig.stage_key();
        rig.confirm_key();
        let tip = rig.store.audit_tip().unwrap();
        let wall_start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let reply = rig.result(json!({})).await;
        let wall_end = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert_eq!(reply.as_object().unwrap().len(), 5);
        assert_eq!(reply["rp_id"], "recovery.cortexkit.io");
        assert_eq!(reply["recovery_key_id"], id);
        let expires_at = u128::from(reply["expires_at_ms"].as_u64().unwrap()) - 600_000;
        assert!((wall_start..=wall_end).contains(&expires_at));
        let request_id = reply["request_id"].as_str().unwrap();
        assert_eq!(request_id.len(), 32);
        assert!(request_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let prf_input = reply["prf_input_b64url"].as_str().unwrap();
        assert_eq!(prf_input.len(), 43);
        let decoded = URL_SAFE_NO_PAD.decode(prf_input).unwrap();
        let open = rig.routes.5.lock_open().1;
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, request_id);
        assert_eq!(open[0].prf_input.as_slice(), decoded);
        assert_eq!(open[0].recovery_key_id, id);
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        assert_eq!(
            recovery_key_id(&rig.store.read_confirmed_recovery_key().unwrap().unwrap()),
            id
        );
        assert!(!rig.store.has_pending_recovery_key().unwrap());
    }

    #[tokio::test]
    async fn passkey_seal_accepts_1023_and_refuses_invalid_params_without_claiming() {
        use sha2::{Digest, Sha256};

        let rig = Rig::new(PasskeyRequests::default());
        let id = rig.stage_key();
        rig.confirm_key();
        let prepare = rig.result(json!({})).await;
        let request_id = &prepare["request_id"];
        let ids = rig.open_ids();
        let valid = seal_params(request_id, &[1]);
        let mut invalid = vec![json!(null), json!([]), json!(false), json!({})];
        for field in ["request_id", "credential_id_b64url", "prf_output_b64url"] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            invalid.push(missing);
            let mut non_string = valid.clone();
            non_string[field] = json!(1);
            invalid.push(non_string);
        }
        for (field, value) in [
            ("extra", json!(1)),
            ("request_id", json!("0".repeat(31))),
            ("request_id", json!("A".repeat(32))),
            ("request_id", json!("g".repeat(32))),
            ("credential_id_b64url", json!("AQ==")),
            ("credential_id_b64url", json!("AR")),
            ("credential_id_b64url", json!("/w")),
            ("prf_output_b64url", json!(URL_SAFE_NO_PAD.encode([19; 31]))),
            ("prf_output_b64url", json!(URL_SAFE_NO_PAD.encode([19; 33]))),
            // What a passkey without the PRF extension can return.
            ("prf_output_b64url", json!(URL_SAFE_NO_PAD.encode([0; 32]))),
            (
                "prf_output_b64url",
                json!(format!("{}=", URL_SAFE_NO_PAD.encode(PRF_OUTPUT))),
            ),
            (
                "prf_output_b64url",
                json!(format!("{}N", &URL_SAFE_NO_PAD.encode(PRF_OUTPUT)[..42])),
            ),
        ] {
            let mut params = valid.clone();
            params[field] = value;
            invalid.push(params);
        }
        invalid.push(seal_params(request_id, &[]));
        invalid.push(seal_params(request_id, &[1; 1024]));
        let before = rig.store.audit_tip().unwrap();
        for params in invalid {
            assert_refusal(
                rig.seal_result(1, params).await,
                "invalid_params",
                "permanent",
            );
            assert_eq!(rig.open_ids(), ids);
        }
        assert_eq!(rig.store.audit_tip().unwrap(), before);

        let mut prompts = rig.prompts();
        rig.rebind_desktop(2);
        let credential_id = [1; 1023];
        let params = seal_params(request_id, &credential_id);
        let mut replies = rig.dispatch_op(SEAL, DESKTOP, 2, params.clone()).await;
        let answer = expect_confirmation(&mut prompts, &mut replies, 2).await;
        assert!(rig.open_ids().is_empty());
        answer_confirmation(answer, confirmed());
        let reply = result_body(replies.recv().await.unwrap(), DESKTOP, 2);
        assert_eq!(reply.as_object().unwrap().len(), 3);
        assert_eq!(reply["recovery_key_id"], id);
        let hash = format!("{:x}", Sha256::digest(credential_id));
        assert_eq!(
            reply["file_name"],
            format!("cortexkit-recovery-{}-{}.ckrec", &id[..8], &hash[..8])
        );
        let file = PasskeyFile::from_bytes(
            URL_SAFE_NO_PAD
                .decode(reply["file_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(file.credential_id(), credential_id);
        assert_eq!(
            file.prf_input().as_slice(),
            URL_SAFE_NO_PAD
                .decode(prepare["prf_input_b64url"].as_str().unwrap())
                .unwrap()
        );
        assert_eq!(file.header_id(), id);
        assert!(file.open(&PrfOutput::new(PRF_OUTPUT)).unwrap().expose() == &[42; 32]);
        let rows = rig.passkey_audit();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].actor, "operator_app:alfonso-desktop");
        assert_eq!(rows[0].payload_hash.as_deref(), Some(id.as_str()));
        assert_eq!(rows[0].credential_id, None);
        assert!(rows[0].alarm);
        assert_eq!(
            rows[0].alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
        assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
        assert_refusal(
            rig.seal_result(2, params).await,
            "request_unknown",
            "permanent",
        );
    }

    #[tokio::test]
    async fn passkey_seal_claim_is_exclusive_while_confirmation_is_pending() {
        let rig = Rig::new(PasskeyRequests::default());
        rig.stage_key();
        rig.confirm_key();
        let prepare = rig.result(json!({})).await;
        let params = seal_params(&prepare["request_id"], &[1]);
        let mut prompts = rig.prompts();
        let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params.clone()).await;
        let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
        tokio::select! {
            result = rig.seal_result(1, params) => assert_refusal(result, "request_unknown", "permanent"),
            _ = prompts.recv() => panic!("a competing seal prompted for the claimed request"),
        }
        assert!(rig.passkey_audit().is_empty());
        answer_confirmation(answer, confirmed());
        let reply = result_body(replies.recv().await.unwrap(), DESKTOP, 1);
        assert!(reply["file_b64url"].is_string());
        assert_eq!(rig.passkey_audit().len(), 1);
    }

    #[tokio::test]
    async fn passkey_seal_consumes_requests_on_decline_unavailable_and_append_failure() {
        let rig = Rig::new(PasskeyRequests::default());
        rig.stage_key();
        rig.confirm_key();
        let mut prompts = rig.prompts();
        let decline = serde_json::from_value(json!({
            "code": error_codes::OPERATOR_DECLINED,
            "message": "declined",
            "detail": {"reason": "person"},
        }))
        .unwrap();
        let db = rusqlite::Connection::open(&rig.db).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_passkey_audit BEFORE INSERT ON audit_log
             WHEN NEW.op = 'recovery_key_passkey_exported'
             BEGIN SELECT RAISE(ABORT, 'test blocks the append'); END;",
        )
        .unwrap();
        let before = rig.store.audit_tip().unwrap();
        for (confirmation, expected) in [
            (
                Err(desktop_confirm::ConfirmFailure::Refused(decline)),
                json!({"error": {"code": "approval_declined", "class": "permanent", "reason": "person",
                    "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}}),
            ),
            (
                Err(desktop_confirm::ConfirmFailure::Unavailable("timeout")),
                json!({"error": {"code": "approval_unavailable", "class": "transient", "reason": "timeout",
                    "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}}),
            ),
            (
                confirmed(),
                json!({"error": {"code": "store_error", "class": "transient"}}),
            ),
        ] {
            let prepare = rig.result(json!({})).await;
            let params = seal_params(&prepare["request_id"], &[1]);
            let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params.clone()).await;
            let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
            answer_confirmation(answer, confirmation);
            assert_eq!(
                result_body(replies.recv().await.unwrap(), DESKTOP, 1),
                expected
            );
            assert_eq!(rig.store.audit_tip().unwrap(), before);
            tokio::select! {
                result = rig.seal_result(1, params) => assert_refusal(result, "request_unknown", "permanent"),
                _ = prompts.recv() => panic!("a consumed request prompted again"),
            }
        }
    }

    #[tokio::test]
    async fn passkey_seal_checks_recovery_rows_before_and_after_confirmation() {
        type RowFault = (&'static str, &'static str, fn(&Rig));
        let faults: [RowFault; 5] =
            [
                ("recovery_change_unfinished", "transient", |rig| {
                    rig.stage_key();
                }),
                ("no_recovery_key", "permanent", |rig| {
                    rusqlite::Connection::open(&rig.db)
                        .unwrap()
                        .execute("DELETE FROM vault_secrets", [])
                        .unwrap();
                }),
                ("recovery_key_unreadable", "permanent", |rig| {
                    let db = rusqlite::Connection::open(&rig.db).unwrap();
                    assert_eq!(
                        overwrite_confirmed_recovery_envelope_for_test(&db, &[0]).unwrap(),
                        1
                    );
                }),
                ("recovery_key_changed", "permanent", |rig| {
                    rig.store
                        .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([43; 32]))
                        .unwrap();
                    rig.confirm_key();
                }),
                ("store_error", "transient", |rig| {
                    rusqlite::Connection::open(&rig.db).unwrap().execute(
                    "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope", [],
                ).unwrap();
                }),
            ];
        for (code, class, change) in faults {
            for after_prompt in [false, true] {
                let rig = Rig::new(PasskeyRequests::default());
                rig.stage_key();
                rig.confirm_key();
                let prepare = rig.result(json!({})).await;
                let params = seal_params(&prepare["request_id"], &[1]);
                let mut prompts = rig.prompts();
                if !after_prompt {
                    change(&rig);
                }
                let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params.clone()).await;
                if after_prompt {
                    let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
                    change(&rig);
                    answer_confirmation(answer, confirmed());
                }
                let reply = tokio::select! {
                    reply = replies.recv() => reply.unwrap(),
                    _ = prompts.recv() => panic!("a recovery row refusal must not prompt"),
                };
                assert_refusal(result_body(reply, DESKTOP, 1), code, class);
                assert!(rig.passkey_audit().is_empty());
                assert_refusal(
                    rig.seal_result(1, params).await,
                    "request_unknown",
                    "permanent",
                );
            }
        }
    }

    #[tokio::test]
    async fn passkey_seal_refuses_replacement_after_post_approval_read() {
        let (entered_tx, entered_rx) = oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let finish_rx = Mutex::new(finish_rx);
        let rig = Rig::new(PasskeyRequests {
            before_seal: Some(Box::new(move || {
                entered_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                finish_rx.lock().unwrap().recv().unwrap();
            })),
            ..PasskeyRequests::default()
        });
        let original = rig.stage_key();
        rig.confirm_key();
        let prepare = rig.result(json!({})).await;
        assert_eq!(prepare["recovery_key_id"], original);

        let mut prompts = rig.prompts();
        let params = seal_params(&prepare["request_id"], &[1]);
        let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params).await;
        let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
        answer_confirmation(answer, confirmed());
        tokio::select! {
            entered = entered_rx => entered.unwrap(),
            _ = replies.recv() => panic!("the route finished before the seal was handed off"),
        }

        let routes = Arc::clone(&rig.routes);
        let store = Arc::clone(&rig.store);
        tokio::task::spawn_blocking(move || {
            let _guard = routes.recovery_change_lock().lock().unwrap();
            let replacement = RecoveryKey::new([43; 32]);
            store
                .stage_recovery_key(RecoveryChange::Replaced, &replacement)
                .unwrap();
            store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        })
        .await
        .unwrap();
        finish_tx.send(()).unwrap();

        let reply = result_body(replies.recv().await.unwrap(), DESKTOP, 1);
        assert_eq!(
            reply.get("error"),
            Some(&json!({"code": "recovery_key_changed", "class": "permanent"}))
        );
        assert!(rig.passkey_audit().is_empty());
    }

    #[tokio::test]
    async fn passkey_seal_retirement_during_confirmation_prevents_handoff_and_reply() {
        let rig = Rig::new(PasskeyRequests::default());
        rig.stage_key();
        rig.confirm_key();
        let prepare = rig.result(json!({})).await;
        let params = seal_params(&prepare["request_id"], &[1]);
        let mut prompts = rig.prompts();
        let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params.clone()).await;
        let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
        let before = rig.store.audit_tip().unwrap();
        rig.rebind_desktop(2);
        answer_confirmation(answer, confirmed());
        assert!(replies.recv().await.is_none());
        assert_eq!(rig.store.audit_tip().unwrap(), before);
        assert_refusal(
            rig.seal_result(2, params).await,
            "request_unknown",
            "permanent",
        );
    }

    #[tokio::test]
    async fn passkey_seal_retirement_after_handoff_preserves_commit_but_drops_reply() {
        let (entered_tx, entered_rx) = oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let finish_rx = Mutex::new(finish_rx);
        let rig = Rig::new(PasskeyRequests {
            before_seal: Some(Box::new(move || {
                entered_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                finish_rx.lock().unwrap().recv().unwrap();
            })),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        let prepare = rig.result(json!({})).await;
        let params = seal_params(&prepare["request_id"], &[1]);
        let mut prompts = rig.prompts();
        let mut replies = rig.dispatch_op(SEAL, DESKTOP, 1, params.clone()).await;
        let answer = expect_confirmation(&mut prompts, &mut replies, 1).await;
        answer_confirmation(answer, confirmed());
        tokio::select! {
            entered = entered_rx => entered.unwrap(),
            _ = replies.recv() => panic!("the route finished before the seal was handed off"),
        }
        assert!(rig.passkey_audit().is_empty());
        rig.rebind_desktop(2);
        finish_tx.send(()).unwrap();
        assert!(replies.recv().await.is_none());
        assert_eq!(rig.passkey_audit().len(), 1);
        assert_refusal(
            rig.seal_result(2, params).await,
            "request_unknown",
            "permanent",
        );
    }

    #[test]
    fn passkey_seal_request_debug_omits_params() {
        let params = seal_params(&json!("0".repeat(32)), &[1]);
        let request = crate::ReadRequest {
            method: SEAL.into(),
            params,
        };
        assert_eq!(
            format!("{request:?}"),
            "ReadRequest { method: \"recovery.passkey_seal\", .. }"
        );
    }
}
