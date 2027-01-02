//! Generate and keep recovery keys on admitted desktop and admin routes.

use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use claustrum_outbound::admin_refusal::RecoveryReason;
use credentials_core::{
    recovery::{
        encode_words, generate_recovery_key, has_recovery_key, prune_other_wraps, recovery_key_id,
        RecoveryChange, RecoveryChangeActor, RecoveryFileKind, RecoveryHealError, RecoveryKey,
    },
    store::EncryptedStore,
    usable::open_store_read_only,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};

use crate::{
    admin_surface::{asked_too_soon_detail, refused, AdminOutcome, AdminSurface, RecoveryAdminOp},
    blocking_task,
    desktop_confirm::{self, AdminConfirmRefusal, DesktopConfirmRefusal, OperatorConfirmation},
    operator_admission,
    read_surface::ReadSurface,
    recovery_create_table::{CreateSurface, RecoveryBaseline, CREATE_REQUEST_LIFETIME_LIMIT_MS},
    RouteEpochs,
};

pub(crate) const PREPARE: &str = "recovery.key_create_prepare";
pub(crate) const CONFIRM: &str = "recovery.key_create_confirm";
pub(crate) const NO_KEY_DETAIL: &str = "no recovery key kept: run ck auth recovery-key create";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    InvalidParams,
    RequestUnknown,
    KeyMismatch,
    Unfinished,
    KeyExists,
    NoRecoveryKey,
    NoRecoveryChange,
    KeyChanged,
    Unreadable,
    PasswordRejected,
    Busy,
    FileLimitReached,
    Store,
    Approval(DesktopConfirmRefusal),
    RouteClosed,
}

impl Refusal {
    pub(crate) fn parts(&self) -> (&'static str, &'static str, Option<&str>) {
        let (code, class) = match self {
            Self::InvalidParams => ("invalid_params", "permanent"),
            Self::RequestUnknown => RecoveryReason::RequestUnknown.parts(),
            Self::KeyMismatch => RecoveryReason::KeyMismatch.parts(),
            Self::Unfinished => RecoveryReason::ChangeUnfinished.parts(),
            Self::KeyExists => RecoveryReason::KeyExists.parts(),
            Self::NoRecoveryKey => RecoveryReason::NoKey.parts(),
            Self::NoRecoveryChange => ("no_recovery_change", "permanent"),
            Self::KeyChanged => RecoveryReason::KeyChanged.parts(),
            Self::Unreadable => RecoveryReason::KeyUnreadable.parts(),
            Self::PasswordRejected => RecoveryReason::PasswordRejected.parts(),
            Self::Busy => RecoveryReason::Busy.parts(),
            Self::FileLimitReached => RecoveryReason::FileLimitReached.parts(),
            Self::Store => ("store_error", "transient"),
            Self::Approval(refusal) => return refusal.parts(),
            Self::RouteClosed => {
                return ("approval_unavailable", "transient", Some("route_closed"))
            }
        };
        (code, class, None)
    }

    pub(crate) fn body(self) -> Value {
        if let Self::Approval(refusal) = self {
            return refusal.body();
        }
        let (code, class, reason) = self.parts();
        let mut reply = json!({"error": {"code": code, "class": class}});
        if let Some(reason) = reason {
            reply["error"]["reason"] = json!(reason);
        }
        reply
    }
}

/// The caller supplies authority from its admitted route, never from request parameters.
pub(crate) trait RecoveryRoute: Sync {
    fn actor(&self) -> RecoveryChangeActor;
    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T>;
    async fn confirm(&self, summary: &'static str, method: &'static str) -> Result<(), Refusal>;
}

pub(crate) struct DesktopRoute<'a> {
    pub(crate) routes: &'a RouteEpochs,
    pub(crate) bind: &'a operator_admission::OperatorBind,
    pub(crate) header: EnvelopeHeader,
    pub(crate) confirmation: Option<&'a dyn OperatorConfirmation>,
}

impl RecoveryRoute for DesktopRoute<'_> {
    fn actor(&self) -> RecoveryChangeActor {
        RecoveryChangeActor::AlfonsoDesktop
    }

    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        self.bind.while_live(&self.routes.0, action)
    }

    async fn confirm(&self, summary: &'static str, method: &'static str) -> Result<(), Refusal> {
        let prompt = OperatorConfirmRequest::new(summary, self.header.channel, self.header.epoch);
        desktop_confirm::confirm_desktop(self.confirmation, prompt, method)
            .await
            .map_err(Refusal::Approval)
    }
}

struct AdminRoute<'a> {
    admin: &'a AdminSurface,
    channel: u16,
    epoch: u32,
}

impl RecoveryRoute for AdminRoute<'_> {
    fn actor(&self) -> RecoveryChangeActor {
        RecoveryChangeActor::RouteAdmin
    }

    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        self.admin.while_direct(self.channel, self.epoch, action)
    }

    async fn confirm(&self, summary: &'static str, _method: &'static str) -> Result<(), Refusal> {
        let prompt = OperatorConfirmRequest::new(summary, self.channel, self.epoch);
        desktop_confirm::confirm_admin(self.admin.desktop_confirmation(), prompt)
            .await
            .map_err(|error| {
                Refusal::Approval(match error {
                    AdminConfirmRefusal::Declined(decline) => DesktopConfirmRefusal::Declined {
                        reason: decline.reason().into(),
                        retry_after_ms: decline.retry_after_ms(),
                        wrong_password: false,
                    },
                    AdminConfirmRefusal::Unavailable(reason) => {
                        DesktopConfirmRefusal::Unavailable(reason)
                    }
                })
            })
    }
}

pub(crate) async fn serve_admin(
    op: RecoveryAdminOp,
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    admin: &AdminSurface,
    header: EnvelopeHeader,
) -> AdminOutcome {
    let route = AdminRoute {
        admin,
        channel: header.channel,
        epoch: header.epoch,
    };
    let data_dir = admin.login_data_dir();
    let result = match op {
        RecoveryAdminOp::Prepare { replace } => {
            prepare_request(surface, routes, data_dir, &route, replace)
                .await
                .map(|reply| with_fleet_key(reply, admin))
        }
        RecoveryAdminOp::PasswordFile {
            password,
            create_request_id,
        } => {
            crate::recovery_file_route::password_file_request(
                surface.store(),
                routes,
                &route,
                password,
                create_request_id.as_deref(),
            )
            .await
        }
        RecoveryAdminOp::Confirm {
            request_id,
            recovery_key_id,
        } => {
            confirm_request(
                surface,
                routes,
                data_dir,
                &route,
                &request_id,
                &recovery_key_id,
            )
            .await
        }
        RecoveryAdminOp::Transfer(op) => {
            return crate::recovery_transfer::local::serve_admin(
                op, surface, routes, admin, header,
            )
            .await;
        }
    };
    match result {
        Ok(reply) => AdminOutcome::Ok(reply),
        Err(error) => {
            let (code, class, reason) = error.parts();
            let refusal = refused(code, class, None);
            if let Refusal::Approval(DesktopConfirmRefusal::Declined {
                reason,
                retry_after_ms,
                ..
            }) = &error
            {
                if reason == "backoff" {
                    return refusal.with_detail(&asked_too_soon_detail(*retry_after_ms));
                }
            }
            match reason {
                Some(reason) => refusal.with_detail(&format!("reason={reason}")),
                None => refusal,
            }
        }
    }
}

pub(crate) fn desktop_reply(result: Result<Value, Refusal>) -> Option<Value> {
    match result {
        Err(Refusal::RouteClosed) => None,
        other => Some(other.unwrap_or_else(Refusal::body)),
    }
}

#[cfg(test)]
type BlockingHook = Box<dyn Fn() + Send + Sync>;
#[cfg(test)]
type StageHook = Box<dyn Fn(&EncryptedStore) + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ConfirmHooks {
    before_handoff: Option<fn(&RouteEpochs)>,
    pub(crate) before_lock: Option<BlockingHook>,
    pub(crate) after_stage: Option<StageHook>,
    pub(crate) after_first_publish_error: Option<BlockingHook>,
    pub(crate) before_heal: Option<BlockingHook>,
    after_heal: Option<BlockingHook>,
}

pub(crate) async fn prepare(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    admin: &AdminSurface,
    params: &Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, params)?;
    let Some(replace) = params
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("replace")?.as_bool())
    else {
        return Some(Refusal::InvalidParams.body());
    };
    let route = DesktopRoute {
        routes,
        bind,
        header,
        confirmation: admin.desktop_confirmation(),
    };
    desktop_reply(
        prepare_request(surface, routes, admin.login_data_dir(), &route, replace)
            .await
            .map(|reply| with_fleet_key(reply, admin)),
    )
}

/// Name the recovery key that the person's other computers agree on. The key just made is
/// always another one, so whoever shows it can say that the person will have two.
fn with_fleet_key(mut reply: Value, admin: &AdminSurface) -> Value {
    if let (Some(id), _) = admin.fleet_recovery().status() {
        reply["fleet_recovery_key_id"] = json!(id);
    }
    reply
}

pub(crate) async fn prepare_request(
    surface: &ReadSurface,
    routes: &RouteEpochs,
    data_dir: Option<&Path>,
    route: &impl RecoveryRoute,
    replace: bool,
) -> Result<Value, Refusal> {
    let data_dir = data_dir.ok_or(Refusal::Store)?.to_path_buf();
    let store = Arc::clone(surface.store());
    let read = Arc::clone(&store);
    let baseline = blocking_task(move || preflight(&read, &data_dir, replace))
        .await
        .unwrap_or(Err(Refusal::Store))?;

    route.while_live(|| ()).ok_or(Refusal::RouteClosed)?;
    let summary = match &baseline {
        RecoveryBaseline::NoKey => "Create a recovery key",
        RecoveryBaseline::Readable(_) => "Replace the recovery key",
        RecoveryBaseline::Unreadable(_) => "Replace the unreadable recovery key",
    };
    route.confirm(summary, PREPARE).await?;

    let (baseline, key) = blocking_task(move || {
        check_baseline(&store, &baseline)?;
        let key = generate_recovery_key().map_err(|_| Refusal::Store)?;
        Ok((baseline, key))
    })
    .await
    .unwrap_or(Err(Refusal::Store))?;
    route
        .while_live(|| {
            prepare_reply(
                routes,
                key,
                replace,
                baseline,
                CreateSurface::for_actor(route.actor()),
            )
        })
        .ok_or(Refusal::RouteClosed)?
}

fn confirmed_exists(data_dir: &Path) -> Result<bool, Refusal> {
    let conn = open_store_read_only(&data_dir.join("store.db")).map_err(|_| Refusal::Store)?;
    has_recovery_key(&conn).map_err(|_| Refusal::Store)
}

pub(crate) fn no_key_confirmed(data_dir: &Path) -> bool {
    confirmed_exists(data_dir) == Ok(false)
}

fn preflight(
    store: &EncryptedStore,
    data_dir: &Path,
    replace: bool,
) -> Result<RecoveryBaseline, Refusal> {
    require_no_pending(store)?;
    if replace {
        match confirmed_baseline(store)? {
            RecoveryBaseline::NoKey => Err(Refusal::NoRecoveryKey),
            baseline => Ok(baseline),
        }
    } else if confirmed_exists(data_dir)? {
        Err(Refusal::KeyExists)
    } else {
        Ok(RecoveryBaseline::NoKey)
    }
}

fn prepare_reply(
    routes: &RouteEpochs,
    key: RecoveryKey,
    replace: bool,
    baseline: RecoveryBaseline,
    surface: CreateSurface,
) -> Result<Value, Refusal> {
    let mut id = [0; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| Refusal::Store)?;
    let request_id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Store)?
        .as_millis();
    let expires_at_ms = u64::try_from(wall_ms + u128::from(CREATE_REQUEST_LIFETIME_LIMIT_MS))
        .map_err(|_| Refusal::Store)?;
    let recovery_key_id = recovery_key_id(&key);
    let words = encode_words(&key);
    routes
        .create_requests()
        .insert(request_id.clone(), key, replace, baseline, surface)
        .map_err(|_| Refusal::Store)?;
    Ok(json!({"request_id": request_id, "words": words.expose(),
        "recovery_key_id": recovery_key_id, "expires_at_ms": expires_at_ms}))
}

fn require_no_pending(store: &EncryptedStore) -> Result<(), Refusal> {
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        Err(Refusal::Unfinished)
    } else {
        Ok(())
    }
}

fn confirmed_baseline(store: &EncryptedStore) -> Result<RecoveryBaseline, Refusal> {
    store
        .confirmed_recovery_key_state()
        .map_err(|_| Refusal::Store)
}

fn check_baseline(store: &EncryptedStore, baseline: &RecoveryBaseline) -> Result<(), Refusal> {
    require_no_pending(store)?;
    if &confirmed_baseline(store)? != baseline {
        return Err(Refusal::KeyChanged);
    }
    Ok(())
}

pub(crate) fn is_key_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn confirm_ids(params: &Value) -> Option<(&str, &str)> {
    let object = params.as_object().filter(|object| object.len() == 2)?;
    let request = object.get("request_id")?.as_str()?;
    let key = object.get("recovery_key_id")?.as_str()?;
    Some((request, key))
}

pub(crate) async fn confirm(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    admin: &AdminSurface,
    params: &Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, params)?;
    let Some((request_id, expected_id)) = confirm_ids(params) else {
        return Some(Refusal::InvalidParams.body());
    };
    let route = DesktopRoute {
        routes,
        bind,
        header,
        confirmation: admin.desktop_confirmation(),
    };
    desktop_reply(
        confirm_request(
            surface,
            routes,
            admin.login_data_dir(),
            &route,
            request_id,
            expected_id,
        )
        .await,
    )
}

pub(crate) async fn confirm_request(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    data_dir: Option<&Path>,
    route: &impl RecoveryRoute,
    request_id: &str,
    expected_id: &str,
) -> Result<Value, Refusal> {
    if !is_key_id(request_id) || !is_key_id(expected_id) {
        return Err(Refusal::InvalidParams);
    }
    let actor = route.actor();
    let request = routes
        .create_requests()
        .take(request_id, CreateSurface::for_actor(actor))
        .ok_or(Refusal::RequestUnknown)?;
    let id = recovery_key_id(&request.key);
    if id != expected_id {
        return Err(Refusal::KeyMismatch);
    }
    let data_dir = data_dir.ok_or(Refusal::Store)?.to_path_buf();

    #[cfg(test)]
    if let Some(hook) = &routes.confirm_hooks().before_handoff {
        hook(routes);
    }
    let surface = Arc::clone(surface);
    let task_routes = Arc::clone(routes);
    let task = route
        .while_live(|| {
            tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(hook) = &task_routes.confirm_hooks().before_lock {
                    hook();
                }
                let _guard = task_routes
                    .recovery_change_lock()
                    .lock()
                    .map_err(|_| Refusal::Store)?;
                let change = if request.replace {
                    RecoveryChange::Replaced
                } else {
                    RecoveryChange::Created
                };
                keep_key(
                    &surface,
                    &task_routes,
                    &data_dir,
                    &request.key,
                    &request.baseline,
                    change,
                    KeepAudit {
                        actor,
                        files: &request.files,
                    },
                )?;
                Ok(json!({"recovery_key_id": id}))
            })
        })
        .ok_or(Refusal::RouteClosed)?;
    task.await.unwrap_or(Err(Refusal::Store))
}

pub(crate) fn require_lease(store: &EncryptedStore) -> Result<(), Refusal> {
    if store.is_fenced_out() {
        Err(Refusal::Unfinished)
    } else {
        Ok(())
    }
}

pub(crate) struct KeepAudit<'a> {
    pub(crate) actor: RecoveryChangeActor,
    pub(crate) files: &'a [RecoveryFileKind],
}

/// Keep a recovery key while the caller holds the recovery change lock.
pub(crate) fn keep_key(
    surface: &ReadSurface,
    routes: &RouteEpochs,
    data_dir: &Path,
    key: &RecoveryKey,
    baseline: &RecoveryBaseline,
    change: RecoveryChange,
    audit: KeepAudit<'_>,
) -> Result<(), Refusal> {
    check_keep_baseline(surface.store(), baseline)?;
    keep_key_after_baseline(surface, routes, data_dir, key, change, audit)
}

/// Check the exact confirmed row and pending flag while holding the recovery change lock.
pub(crate) fn check_keep_baseline(
    store: &EncryptedStore,
    baseline: &RecoveryBaseline,
) -> Result<(), Refusal> {
    require_lease(store)?;
    if let Err(refusal) = check_baseline(store, baseline) {
        require_lease(store)?;
        return Err(refusal);
    }
    require_lease(store)
}

/// Publish only after the caller has checked the baseline under the same change lock.
pub(crate) fn keep_key_after_baseline(
    surface: &ReadSurface,
    routes: &RouteEpochs,
    data_dir: &Path,
    key: &RecoveryKey,
    change: RecoveryChange,
    audit: KeepAudit<'_>,
) -> Result<(), Refusal> {
    let store = surface.store();
    require_lease(store)?;
    let mut heal_detail = None;
    let result = stage_and_commit(
        store,
        routes,
        data_dir,
        key,
        change,
        audit,
        &mut heal_detail,
    );
    let no_key = no_key_confirmed(data_dir);
    let result = require_lease(store).and(result);
    surface.update_recovery_health_details(no_key, heal_detail, result.is_ok());
    surface.note_earlier_recovery_key(data_dir);
    result
}

fn stage_and_commit(
    store: &EncryptedStore,
    _routes: &RouteEpochs,
    data_dir: &Path,
    key: &RecoveryKey,
    change: RecoveryChange,
    audit: KeepAudit<'_>,
    heal_detail: &mut Option<RecoveryHealError>,
) -> Result<(), Refusal> {
    if store.stage_recovery_key(change, key).is_err() {
        require_lease(store)?;
        return Err(Refusal::Store);
    }
    #[cfg(test)]
    if let Some(hook) = &_routes.confirm_hooks().after_stage {
        hook(store);
    }
    require_lease(store)?;
    if store.publish_recovery_wrap(data_dir, key).is_err() {
        require_lease(store)?;
        #[cfg(test)]
        if let Some(hook) = &_routes.confirm_hooks().after_first_publish_error {
            hook();
        }
        // A visible rename is not necessarily durable. Retry publication, not heal.
        require_lease(store)?;
        if store.publish_recovery_wrap(data_dir, key).is_err() {
            return Err(Refusal::Unfinished);
        }
    }

    require_lease(store)?;
    if store
        .confirm_recovery_key_with_files(audit.actor, audit.files)
        .is_err()
    {
        require_lease(store)?;
        #[cfg(test)]
        if let Some(hook) = &_routes.confirm_hooks().before_heal {
            hook();
        }
        require_lease(store)?;
        *heal_detail = store
            .heal_recovery_with_files(data_dir, audit.actor, audit.files)
            .err();
        require_lease(store)?;
        #[cfg(test)]
        if let Some(hook) = &_routes.confirm_hooks().after_heal {
            hook();
        }
        // Heal can keep or discard the pending row and then fail checking the kept wrap.
        // Only a conclusive read can tell the caller it is safe to discard the words.
        require_no_pending(store).map_err(|_| Refusal::Unfinished)?;
        let kept = store
            .read_confirmed_recovery_key()
            .map_err(|_| Refusal::Unfinished)?;
        require_lease(store)?;
        if kept.as_ref().map(recovery_key_id).as_deref() != Some(recovery_key_id(key).as_str()) {
            return Err(Refusal::Store);
        }
    }
    if change == RecoveryChange::Replaced {
        require_lease(store)?;
        if prune_other_wraps(data_dir, store.key_id()).is_err() {
            tracing::warn!(target: "claustrum.recovery", "could not prune obsolete recovery wraps");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    mod file_choice {
        include!("../../credentials-module/tests/support/recovery_file_choice.rs");

        mod admin_plane {
            include!("../../credentials-module/tests/support/recovery_admin_plane.rs");
        }
    }

    mod status_tests {
        include!("../../credentials-module/tests/support/recovery_status.rs");
    }

    mod transfer_tests {
        include!("recovery_transfer/local_route_tests.rs");

        mod local_checks {
            include!("recovery_transfer/local_checks_tests.rs");
        }
    }

    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::{Barrier, Mutex},
    };

    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{
        admin_auth::AdminMacKey,
        fleet::RECORD_KEY_ID,
        key::{MasterKey, MASTER_KEY_LEN},
        record::{CredentialKind, VaultRecord},
        recovery::{
            derive_engram_key, inject_wrap_file_fault, inject_wrap_file_fault_after,
            overwrite_confirmed_recovery_envelope_for_test, read_own_wrap_file, read_status,
            read_words, RecoveryHealError, WrapFileFault, WrapRead,
        },
        test_support::TestTempDir,
        RefreshEngine,
    };
    use subc_protocol::{
        peer::{CallerAttestation, CallerClaim, CallerOrigin},
        session::OperatorConfirmReply,
        Frame, FrameType, Principal, PROTOCOL_VERSION,
    };
    use tokio::sync::{mpsc, oneshot, watch};

    use crate::{
        assert_operator_carrier_required, control_flags,
        federation::{
            hub::{stand_in::StandIn, Hub, HubError, HubEvent, RECOVERY_KEY},
            hub_recovery_key,
        },
        handle_frame, health_report_with_usage,
        hub_tasks::AbortOnDrop,
        tests::tmp_surface_with_store,
        uniform_not_found, Egress, ModuleControlResponse,
    };

    const DESKTOP: u16 = 1;
    const SEED: u8 = 74;

    type Answer = Result<OperatorConfirmReply, desktop_confirm::ConfirmFailure>;
    type Prompt = (OperatorConfirmRequest, oneshot::Sender<Answer>);

    struct Prompts(mpsc::UnboundedSender<Prompt>);

    #[async_trait::async_trait]
    impl desktop_confirm::OperatorConfirmation for Prompts {
        async fn confirm(&self, request: OperatorConfirmRequest) -> Answer {
            let (answer, response) = oneshot::channel();
            self.0.send((request, answer)).unwrap();
            response.await.unwrap()
        }
    }

    fn approve(answer: oneshot::Sender<Answer>) {
        let reply = serde_json::from_value(json!({"op":"operator.confirm", "outcome":"confirmed"}))
            .unwrap();
        assert!(answer.send(Ok(reply)).is_ok());
    }

    async fn with_hang_guard<T>(activity: &str, wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(30), wait)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {activity}"))
    }

    async fn expect_prompt(
        prompts: &mut mpsc::UnboundedReceiver<Prompt>,
        replies: &mut mpsc::Receiver<Frame>,
        summary: &str,
        epoch: u32,
    ) -> oneshot::Sender<Answer> {
        expect_prompt_on(prompts, replies, summary, DESKTOP, epoch).await
    }

    async fn expect_prompt_on(
        prompts: &mut mpsc::UnboundedReceiver<Prompt>,
        replies: &mut mpsc::Receiver<Frame>,
        summary: &str,
        channel: u16,
        epoch: u32,
    ) -> oneshot::Sender<Answer> {
        let (prompt, answer) = with_hang_guard(&format!("operator.confirm for `{summary}`"), async {
            tokio::select! {
                prompt = prompts.recv() => prompt.expect("the stand-in confirmer disconnected"),
                _ = replies.recv() => panic!("the route finished without operator.confirm for `{summary}`"),
            }
        }).await;
        crate::operator_admission::assert_portable_summary(&prompt.summary);
        let expected = OperatorConfirmRequest::new(summary, channel, epoch);
        assert_eq!(
            serde_json::to_value(prompt).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        answer
    }

    async fn reply(mut rx: mpsc::Receiver<Frame>, channel: u16, epoch: u32) -> Frame {
        let frame = rx.recv().await.expect("route reply");
        assert_eq!(
            (frame.header.channel, frame.header.epoch, frame.header.corr),
            (channel, epoch, 7)
        );
        assert!(rx.recv().await.is_none());
        frame
    }

    async fn result(rx: mpsc::Receiver<Frame>, epoch: u32) -> Value {
        let frame = reply(rx, DESKTOP, epoch).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].take()
    }

    fn params(prepared: &Value) -> Value {
        json!({"request_id": prepared["request_id"], "recovery_key_id": prepared["recovery_key_id"]})
    }

    fn assert_refusal(reply: Value, code: &str, class: &str) {
        assert_eq!(reply.as_object().map(|object| object.len()), Some(1));
        let mut expected = json!({"code":code,"class":class});
        if code == "recovery_busy" {
            expected["detail"] = json!({"causes":[{"code":code,"group":"wait","started":"no"}]});
        }
        assert_eq!(reply["error"], expected);
    }

    fn sql(data_dir: &Path, sql: &str) {
        rusqlite::Connection::open(data_dir.join("store.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn master_key() -> MasterKey {
        MasterKey::from_bytes([SEED; MASTER_KEY_LEN])
    }

    #[test]
    fn health_names_an_earlier_recovery_key_until_the_desktop_makes_a_new_one() {
        let rig = Rig::new(ConfirmHooks::default());
        let id = rig.seed_key();
        assert!(!rig.health().contains("counts again"));
        // The store of today's folder was put back: the wrap belongs to a newer key.
        credentials_core::recovery::write_wrap_file(
            rig.dir(),
            &RecoveryKey::new([43; 32]),
            &master_key(),
        )
        .unwrap();
        let rig = rig.restart();
        let said = format!("The recovery key with the ID {id} counts again");
        assert!(rig.health().contains(&said), "{}", rig.health());

        let baseline = confirmed_baseline(&rig.store).unwrap_or_else(|_| panic!("no baseline"));
        let kept = keep_key(
            &rig.surface,
            &rig.routes,
            rig.dir(),
            &RecoveryKey::new([44; 32]),
            &baseline,
            RecoveryChange::Replaced,
            KeepAudit {
                actor: RecoveryChangeActor::AlfonsoDesktop,
                files: &[],
            },
        );
        assert!(kept.is_ok());
        assert!(!rig.health().contains("counts again"));
    }

    /// A reply without the values that differ from run to run, and without the words.
    fn fixed(mut reply: Value) -> Value {
        for (member, value) in [
            ("request_id", json!(format!("{:032x}", 1))),
            ("recovery_key_id", json!(format!("{:032x}", 2))),
            ("words", json!("<recovery-words>")),
            ("expires_at_ms", json!(1_800_000_600_000_i64)),
            ("vault_opened_at_ms", json!(1_800_000_000_000_i64)),
        ] {
            if reply.get(member).is_some_and(|value| !value.is_null()) {
                reply[member] = value;
            }
        }
        reply
    }

    /// The other computers' key arrives and goes while the vault runs, so nothing else than the
    /// next probe may be needed for the right advice.
    #[tokio::test]
    async fn a_missing_key_points_to_the_key_of_the_other_computers() {
        let rig = Rig::new(ConfirmHooks::default());
        let fleet = rig.admin.fleet_recovery();
        let other = "c".repeat(32);
        let codes = || {
            rig.surface
                .recovery_health_details()
                .map(|(cause, _)| cause.code)
                .collect::<Vec<_>>()
        };
        assert_eq!(codes(), ["recovery_key_absent"]);
        assert!(rig.health().contains(NO_KEY_DETAIL));

        fleet.set_for_test(Some(&other), false);
        assert_eq!(codes(), ["recovery_key_elsewhere"]);
        let health = rig.health();
        assert!(
            health.contains(&credentials_core::recovery::use_fleet_key(&other)),
            "{health}"
        );
        assert!(!health.contains(NO_KEY_DETAIL), "{health}");

        // The app may still make a second key, but the reply names the key it stands beside.
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(false, &mut prompts).await;
        assert_eq!(prepared["fleet_recovery_key_id"], other);
        assert_ne!(prepared["recovery_key_id"], other);
        let mut status = crate::recovery_status_route::status(&rig.store, rig.dir(), &fleet)
            .unwrap_or_else(|_| panic!("no status"));
        assert_eq!(status["fleet_recovery_key_id"], other);
        assert_eq!(
            status
                .as_object_mut()
                .unwrap()
                .remove("recovery_opens_with"),
            Some(json!([]))
        );
        assert!(status.get("recovery_lock").is_none());
        assert!(status.get("recovery_lock_waiting").is_none());
        let samples = json!({
            "prepare": {
                "request": {"method": "recovery.key_create_prepare", "params": {"replace": false}},
                "reply": {"result": fixed(prepared)},
            },
            "status_after_it": {
                "request": {"method": "recovery.status", "params": {}},
                "reply": {"result": fixed(status)},
            },
        });
        let samples = serde_json::to_string_pretty(&samples).unwrap() + "\n";
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../credentials-module/tests/fixtures/recovery-create-fleet-key-v1/samples.json");
        if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(&path, &samples).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), samples);

        fleet.set_for_test(None, false);
        assert!(rig.health().contains(NO_KEY_DETAIL));
        let prepared = rig.prepare(false, &mut prompts).await;
        assert!(prepared.get("fleet_recovery_key_id").is_none());

        fleet.set_for_test(Some(&other), false);
        rig.seed_key();
        assert!(!rig.health().contains(&other));
    }

    fn wrap_path(dir: &Path, master: &MasterKey) -> PathBuf {
        dir.join("recovery")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()))
    }

    fn damage_confirmed_row(dir: &Path) {
        overwrite_confirmed_row(dir, b"damaged fixture");
    }

    fn overwrite_confirmed_row(dir: &Path, envelope: &[u8]) {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        assert_eq!(
            overwrite_confirmed_recovery_envelope_for_test(&conn, envelope).unwrap(),
            1
        );
    }

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<AdminSurface>,
        store: Arc<EncryptedStore>,
        routes: Arc<RouteEpochs>,
        root: TestTempDir,
    }

    impl Rig {
        fn new(hooks: ConfirmHooks) -> Self {
            Self::new_with_routes(RouteEpochs {
                8: hooks,
                ..Default::default()
            })
        }

        fn new_with_routes(routes: RouteEpochs) -> Self {
            let (surface, store, _, root) = tmp_surface_with_store(SEED);
            let surface = Arc::into_inner(surface).expect("owned fixture surface");
            Self::with_routes(surface, store, root, routes, None)
        }

        fn hooked(make_hooks: impl FnOnce(&Path) -> ConfirmHooks) -> Self {
            let (surface, store, _, root) = tmp_surface_with_store(SEED);
            let surface = Arc::into_inner(surface).expect("owned fixture surface");
            let routes = RouteEpochs {
                8: make_hooks(root.path()),
                ..Default::default()
            };
            Self::with_routes(surface, store, root, routes, None)
        }

        fn with_routes(
            surface: ReadSurface,
            store: Arc<EncryptedStore>,
            root: TestTempDir,
            routes: RouteEpochs,
            heal_detail: Option<RecoveryHealError>,
        ) -> Self {
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let key = master_key();
            let admin = AdminSurface::new(
                engine,
                AdminMacKey::derive(&key),
                credentials_core::vault_id_for(root.path()).unwrap(),
                key.key_id(),
            )
            .with_login_data_dir(root.path().to_path_buf());
            let surface =
                surface.with_recovery_health_details(heal_detail, no_key_confirmed(root.path()));
            surface.note_earlier_recovery_key(root.path());
            surface.set_fleet_recovery(admin.fleet_recovery());
            let rig = Self {
                surface: Arc::new(surface),
                admin: Arc::new(admin),
                store,
                routes: Arc::new(routes),
                root,
            };
            rig.bind(DESKTOP, 1, Some("alfonso-desktop"));
            rig
        }

        fn dir(&self) -> &Path {
            self.root.path()
        }

        fn bind(&self, channel: u16, epoch: u32, app: Option<&str>) {
            self.routes.install(channel, epoch);
            self.admin.record_connector_bind(
                channel,
                epoch,
                Principal::Direct,
                "",
                app.map(str::to_owned),
                None,
                None,
                None,
            );
        }

        fn prompts(&self) -> mpsc::UnboundedReceiver<Prompt> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.admin
                .attach_desktop_confirmation(Arc::new(Prompts(tx)));
            rx
        }

        fn seed_key(&self) -> String {
            let key = RecoveryKey::new([42; 32]);
            self.store
                .stage_recovery_key(RecoveryChange::Created, &key)
                .unwrap();
            self.store.publish_recovery_wrap(self.dir(), &key).unwrap();
            self.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
            let no_key = no_key_confirmed(self.dir());
            self.surface
                .update_recovery_health_details(no_key, None, true);
            recovery_key_id(&key)
        }

        fn obsolete_wrap(&self) -> PathBuf {
            let other = MasterKey::from_bytes([93; MASTER_KEY_LEN]);
            credentials_core::recovery::write_wrap_file(
                self.dir(),
                &RecoveryKey::new([31; 32]),
                &other,
            )
            .unwrap();
            wrap_path(self.dir(), &other)
        }

        fn assert_status(&self, id: Option<&str>, pending: bool) {
            let status = read_status(self.dir()).unwrap();
            assert_eq!(status.key_id.as_deref(), id);
            assert_eq!(status.change_pending, pending);
        }

        fn health(&self) -> String {
            let ModuleControlResponse::HealthCheck { detail, .. } =
                health_report_with_usage(&self.surface)
            else {
                panic!("health response");
            };
            detail.unwrap_or_default()
        }

        fn restart(self) -> Self {
            let Self {
                surface,
                admin,
                store,
                routes,
                root,
            } = self;
            drop((surface, admin, store, routes));
            let descriptor = StorageDescriptor {
                module_id: credentials_core::contract::MODULE_ID.into(),
                storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("store.db").to_str().unwrap().into(),
                },
            };
            let store = Arc::new(
                EncryptedStore::open(open_sqlite(&descriptor).unwrap(), master_key()).unwrap(),
            );
            let heal = store
                .heal_recovery(root.path(), RecoveryChangeActor::Vault)
                .err();
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let surface = ReadSurface::new(
                engine,
                crate::limiter::FetchLimiter::new(Default::default()),
            );
            Self::with_routes(surface, store, root, RouteEpochs::default(), heal)
        }

        async fn dispatch(
            &self,
            method: &str,
            channel: u16,
            epoch: u32,
            params: Value,
        ) -> mpsc::Receiver<Frame> {
            let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
            self.dispatch_bytes(channel, epoch, body).await
        }

        async fn dispatch_bytes(
            &self,
            channel: u16,
            epoch: u32,
            body: Vec<u8>,
        ) -> mpsc::Receiver<Frame> {
            let (route, rx) = mpsc::channel(1);
            let (control, _rx) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                channel,
                epoch,
                7,
                body,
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

        async fn prepare(
            &self,
            replace: bool,
            prompts: &mut mpsc::UnboundedReceiver<Prompt>,
        ) -> Value {
            let mut replies = self
                .dispatch(PREPARE, DESKTOP, 1, json!({"replace":replace}))
                .await;
            let summary = if replace {
                "Replace the recovery key"
            } else {
                "Create a recovery key"
            };
            approve(expect_prompt(prompts, &mut replies, summary, 1).await);
            let prepared = result(replies, 1).await;
            let confirm = params(&prepared);
            let (request, key) = confirm_ids(&confirm).expect("prepare returns both ids");
            assert!(is_key_id(request) && is_key_id(key));
            assert!(prepared["expires_at_ms"].as_u64().is_some());
            prepared
        }

        async fn confirm(&self, prepared: &Value) -> Value {
            result(
                self.dispatch(CONFIRM, DESKTOP, 1, params(prepared)).await,
                1,
            )
            .await
        }
    }

    fn opened_key(prepared: &mut Value) -> RecoveryKey {
        let Value::String(words) = prepared["words"].take() else {
            panic!("recovery words")
        };
        let words = credentials_core::secret::Secret::new(words);
        assert_eq!(words.expose().split(' ').count(), 24);
        assert!(words
            .expose()
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b' '));
        let key = read_words(|line| {
            line.push_str(words.expose());
            Ok(line.len())
        })
        .unwrap();
        assert_eq!(
            Some(recovery_key_id(&key).as_str()),
            prepared["recovery_key_id"].as_str()
        );
        key
    }

    fn assert_wrap_opens(rig: &Rig, key: &RecoveryKey) {
        let WrapRead::Present(wrap) = read_own_wrap_file(rig.dir(), rig.store.key_id()).unwrap()
        else {
            panic!("expected a current wrap");
        };
        assert!(wrap
            .open(key)
            .is_ok_and(|opened| opened.as_bytes() == master_key().as_bytes()));
    }

    #[tokio::test]
    async fn prepare_is_read_only_and_confirm_keeps_the_words_on_a_new_epoch() {
        let rig = Rig::new(ConfirmHooks::default());
        let mut prompts = rig.prompts();
        assert!(rig.health().contains(NO_KEY_DETAIL));
        let snapshot = || {
            let db = fs::read(rig.dir().join("store.db")).unwrap();
            let wal = fs::read(rig.dir().join("store.db-wal")).ok();
            let wraps = fs::read_dir(rig.dir().join("recovery"))
                .map(|iter| iter.count())
                .ok();
            (db, wal, rig.store.audit_tip().unwrap(), wraps)
        };
        let before = snapshot();
        let mut prepared = rig.prepare(false, &mut prompts).await;
        assert!(
            snapshot() == before,
            "prepare changed the store, audit or wraps"
        );
        let key = opened_key(&mut prepared);

        rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
        let response = result(
            rig.dispatch(CONFIRM, DESKTOP, 2, params(&prepared)).await,
            2,
        )
        .await;
        assert_eq!(
            response,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        assert_wrap_opens(&rig, &key);
        assert!(!rig.health().contains(NO_KEY_DETAIL));
        let audit = rig.store.read_audit(None).unwrap();
        let created = audit
            .iter()
            .find(|row| row.op == "recovery_key_created")
            .unwrap();
        assert_eq!(created.actor, "operator_app:alfonso-desktop");
    }

    #[tokio::test]
    async fn confirm_replies_before_hub_publication_and_the_publisher_retries_after_failure() {
        const OWN_BOX: &str = "11111111111111111111111111111111";
        let rig = Rig::new(ConfirmHooks::default());
        let old_id = rig.seed_key();
        let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );
        rig.store
            .create(
                RECORD_KEY_ID,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    pem.into_bytes(),
                    None,
                ),
            )
            .unwrap();

        let hub = StandIn::new();
        let (_resets, reset_rx) = watch::channel(());
        let publisher = hub.client(OWN_BOX);
        let _task = AbortOnDrop(tokio::spawn(hub_recovery_key::publish(
            Arc::clone(&rig.store),
            Arc::new(publisher),
            reset_rx,
        )));
        let peer = hub.client("22222222222222222222222222222222");
        let wait_for_id = async |id: String| {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut events = peer.watch_bucket(RECOVERY_KEY).await.unwrap();
                loop {
                    if let HubEvent::Entry(entry) = events.next().await.unwrap().unwrap() {
                        let envelope: Value = serde_json::from_slice(&entry.value).unwrap();
                        let body: Value =
                            serde_json::from_str(envelope["body"].as_str().unwrap()).unwrap();
                        if body["recovery_key_id"] == id {
                            break;
                        }
                    }
                }
            })
            .await
            .expect("the hub did not receive the confirmed fingerprint");
        };
        wait_for_id(old_id).await;

        let mut delayed = hub.delay_next_write(RECOVERY_KEY, OWN_BOX);
        let prepared = rig.prepare(true, &mut rig.prompts()).await;
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), delayed.wait_parked())
            .await
            .expect("the publisher did not send the replacement fingerprint");
        hub.set_online(false);
        assert_eq!(delayed.deliver().await, Err(HubError::Unavailable));

        hub.set_online(true);
        wait_for_id(prepared["recovery_key_id"].as_str().unwrap().to_owned()).await;
    }

    #[tokio::test]
    async fn prepare_checks_admission_then_params_pending_and_existence() {
        let rig = Rig::new(ConfirmHooks::default());
        rig.bind(2, 1, None);
        let unstamped = reply(
            rig.dispatch(PREPARE, 2, 1, json!({"replace":null})).await,
            2,
            1,
        )
        .await;
        assert_operator_carrier_required(unstamped.header.ty, &unstamped.body, PREPARE);
        let prepare =
            |params| async { result(rig.dispatch(PREPARE, DESKTOP, 1, params).await, 1).await };
        let refused = prepare(json!({"enrollment_token": "fixture", "replace":null})).await;
        assert_eq!(refused, uniform_not_found()["result"]);
        assert_refusal(
            prepare(json!({"replace":true})).await,
            "no_recovery_key",
            "permanent",
        );

        rig.seed_key();
        damage_confirmed_row(rig.dir());
        assert_refusal(
            prepare(json!({"replace":false})).await,
            "recovery_key_exists",
            "permanent",
        );
        sql(
            rig.dir(),
            "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope",
        );
        assert_refusal(
            prepare(json!({"replace":true})).await,
            "store_error",
            "transient",
        );
        sql(
            rig.dir(),
            "ALTER TABLE vault_secrets RENAME COLUMN unavailable_envelope TO envelope",
        );

        rig.store
            .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([10; 32]))
            .unwrap();
        for malformed in [
            json!({}),
            json!({"replace":"true"}),
            json!({"replace":true,"other":true}),
        ] {
            assert_refusal(prepare(malformed).await, "invalid_params", "permanent");
        }
        for replace in [false, true] {
            assert_refusal(
                prepare(json!({"replace":replace})).await,
                "recovery_change_unfinished",
                "transient",
            );
        }
    }

    #[tokio::test]
    async fn replace_an_unreadable_key_publishes_and_keeps_a_new_key() {
        use crate::recovery_status_route::STATUS;

        let rig = Rig::new(ConfirmHooks {
            after_stage: Some(Box::new(|store| {
                assert!(store.has_pending_recovery_key().unwrap())
            })),
            ..Default::default()
        });
        let old = rig.seed_key();
        damage_confirmed_row(rig.dir());
        let status =
            || async { result(rig.dispatch(STATUS, DESKTOP, 1, json!({})).await, 1).await };
        assert_eq!(status().await["recovery_key_unreadable"], true);

        let mut prompts = rig.prompts();
        let mut replies = rig
            .dispatch(PREPARE, DESKTOP, 1, json!({"replace":true}))
            .await;
        approve(
            expect_prompt(
                &mut prompts,
                &mut replies,
                "Replace the unreadable recovery key",
                1,
            )
            .await,
        );
        let mut prepared = result(replies, 1).await;
        let key = opened_key(&mut prepared);
        let id = recovery_key_id(&key);
        assert_ne!(id, old);
        assert_eq!(rig.confirm(&prepared).await, json!({"recovery_key_id": id}));
        assert_wrap_opens(&rig, &key);
        let audit = rig.store.read_audit(None).unwrap();
        let replaced = audit
            .iter()
            .find(|row| row.op == "recovery_key_replaced")
            .unwrap();
        assert_eq!(replaced.actor, "operator_app:alfonso-desktop");
        assert_eq!(replaced.payload_hash.as_deref(), Some(id.as_str()));
        let report = status().await;
        assert_eq!(report["recovery_key_id"], id);
        assert_eq!(report["recovery_key_unreadable"], false);
        assert_eq!(report["recovery_change_pending"], false);
        assert_eq!(report["kept_at_ms"], replaced.ts_ms);
    }

    #[tokio::test]
    async fn unreadable_replacement_checks_its_digest_after_approval_and_at_confirm() {
        for change_during_approval in [true, false] {
            let rig = Rig::new(ConfirmHooks::default());
            rig.seed_key();
            damage_confirmed_row(rig.dir());
            let mut prompts = rig.prompts();
            let mut replies = rig
                .dispatch(PREPARE, DESKTOP, 1, json!({"replace":true}))
                .await;
            let answer = expect_prompt(
                &mut prompts,
                &mut replies,
                "Replace the unreadable recovery key",
                1,
            )
            .await;
            let change = || overwrite_confirmed_row(rig.dir(), b"differently damaged fixture");
            let before = rig.store.audit_tip().unwrap();
            if change_during_approval {
                change();
                approve(answer);
                assert_refusal(
                    result(replies, 1).await,
                    "recovery_key_changed",
                    "permanent",
                );
            } else {
                approve(answer);
                let prepared = result(replies, 1).await;
                assert!(confirm_ids(&params(&prepared)).is_some());
                change();
                assert_refusal(
                    rig.confirm(&prepared).await,
                    "recovery_key_changed",
                    "permanent",
                );
            }
            assert!(!rig.store.has_pending_recovery_key().unwrap());
            assert_eq!(rig.store.audit_tip().unwrap(), before);
        }
    }

    #[tokio::test]
    async fn prepare_refusals_do_not_evict_any_open_request() {
        let rig = Rig::new(ConfirmHooks::default());
        let unavailable = result(
            rig.dispatch(PREPARE, DESKTOP, 1, json!({"replace":false}))
                .await,
            1,
        )
        .await;
        assert_eq!(
            unavailable,
            json!({"error":{"code":"approval_unavailable", "class":"transient", "reason":"unsupported_platform",
                "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}})
        );
        let mut prompts = rig.prompts();
        let mut prepared = Vec::new();
        for _ in 0..4 {
            prepared.push(rig.prepare(false, &mut prompts).await);
        }

        let mut declined = rig
            .dispatch(PREPARE, DESKTOP, 1, json!({"replace":false}))
            .await;
        let decline = expect_prompt(&mut prompts, &mut declined, "Create a recovery key", 1).await;
        let error = serde_json::from_value(json!({"code":"operator_declined", "message":"fixture", "detail":{"reason":"backoff", "retry_after_ms":17}})).unwrap();
        assert!(decline
            .send(Err(desktop_confirm::ConfirmFailure::Refused(error)))
            .is_ok());
        assert_eq!(
            result(declined, 1).await,
            json!({"error":{"code":"approval_declined", "class":"permanent", "reason":"backoff", "retry_after_ms":17}})
        );

        let mut retired = rig
            .dispatch(PREPARE, DESKTOP, 1, json!({"replace":false}))
            .await;
        let answer = expect_prompt(&mut prompts, &mut retired, "Create a recovery key", 1).await;
        rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
        approve(answer);
        assert!(retired.recv().await.is_none());
        assert_eq!(
            result(
                rig.dispatch(CONFIRM, DESKTOP, 2, params(&prepared[0]))
                    .await,
                2
            )
            .await,
            json!({"recovery_key_id": prepared[0]["recovery_key_id"]})
        );
    }

    #[tokio::test]
    async fn prepare_keeps_its_baseline_across_approval() {
        for commit in [false, true] {
            let rig = Rig::new(ConfirmHooks::default());
            let mut prompts = rig.prompts();
            let mut replies = rig
                .dispatch(PREPARE, DESKTOP, 1, json!({"replace":false}))
                .await;
            let answer =
                expect_prompt(&mut prompts, &mut replies, "Create a recovery key", 1).await;
            if commit {
                rig.seed_key();
            } else {
                rig.store
                    .stage_recovery_key(RecoveryChange::Created, &RecoveryKey::new([42; 32]))
                    .unwrap();
            }
            approve(answer);
            let (code, class) = if commit {
                ("recovery_key_changed", "permanent")
            } else {
                ("recovery_change_unfinished", "transient")
            };
            assert_refusal(result(replies, 1).await, code, class);
        }
    }

    #[tokio::test]
    async fn confirm_claims_only_after_admission_and_valid_params_but_consumes_mismatches() {
        let rig = Rig::new(ConfirmHooks::default());
        let mut prompts = rig.prompts();
        let mismatch = rig.prepare(false, &mut prompts).await;
        let mut mismatched = params(&mismatch);
        mismatched["recovery_key_id"] = json!("0".repeat(32));
        assert_refusal(
            result(rig.dispatch(CONFIRM, DESKTOP, 1, mismatched).await, 1).await,
            "recovery_key_mismatch",
            "permanent",
        );
        assert_refusal(rig.confirm(&mismatch).await, "request_unknown", "permanent");

        let prepared = rig.prepare(false, &mut prompts).await;
        rig.bind(2, 1, None);
        let response = reply(rig.dispatch(CONFIRM, 2, 1, params(&prepared)).await, 2, 1).await;
        assert_operator_carrier_required(response.header.ty, &response.body, CONFIRM);
        let mut unadmitted = params(&prepared);
        unadmitted["enrollment_token"] = json!("fixture");
        assert_eq!(
            result(rig.dispatch(CONFIRM, DESKTOP, 1, unadmitted).await, 1).await,
            uniform_not_found()["result"]
        );
        for bad_id in [
            json!(17),
            json!("G".repeat(32)),
            json!("a".repeat(31)),
            json!("A".repeat(32)),
        ] {
            let mut malformed = params(&prepared);
            malformed["recovery_key_id"] = bad_id;
            assert_refusal(
                result(rig.dispatch(CONFIRM, DESKTOP, 1, malformed).await, 1).await,
                "invalid_params",
                "permanent",
            );
        }
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        assert_refusal(rig.confirm(&prepared).await, "request_unknown", "permanent");
    }

    #[tokio::test]
    async fn retired_confirm_before_handoff_does_not_write() {
        let rig = Rig::new(ConfirmHooks {
            before_handoff: Some(|routes| routes.install(DESKTOP, 2)),
            ..Default::default()
        });
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(false, &mut prompts).await;
        let tip = rig.store.audit_tip().unwrap();
        let mut replies = rig.dispatch(CONFIRM, DESKTOP, 1, params(&prepared)).await;
        assert!(replies.recv().await.is_none());
        rig.assert_status(None, false);
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        assert!(!rig.dir().join("recovery").exists());
    }

    #[tokio::test]
    async fn competing_confirms_keep_exactly_one_key_and_wrap() {
        let barrier = Barrier::new(2);
        let rig = Rig::new(ConfirmHooks {
            before_lock: Some(Box::new(move || {
                barrier.wait();
            })),
            ..Default::default()
        });
        let mut prompts = rig.prompts();
        let mut a = rig.prepare(false, &mut prompts).await;
        let mut b = rig.prepare(false, &mut prompts).await;
        let (first, second) = tokio::join!(rig.confirm(&a), rig.confirm(&b));
        let (winner, success, refusal) = if first["recovery_key_id"].is_string() {
            (&mut a, first, second)
        } else {
            (&mut b, second, first)
        };
        assert_eq!(
            success,
            json!({"recovery_key_id":winner["recovery_key_id"]})
        );
        assert_refusal(refusal, "recovery_key_changed", "permanent");
        let key = opened_key(winner);
        rig.assert_status(Some(&recovery_key_id(&key)), false);
        assert_wrap_opens(&rig, &key);
        assert_eq!(fs::read_dir(rig.dir().join("recovery")).unwrap().count(), 1);
    }

    fn pause() -> (
        BlockingHook,
        oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, waiting) = oneshot::channel();
        let entered = Mutex::new(Some(entered));
        let (release, resume) = std::sync::mpsc::channel();
        let resume = Mutex::new(resume);
        let hook = Box::new(move || {
            entered.lock().unwrap().take().unwrap().send(()).unwrap();
            let _ = resume.lock().unwrap().recv();
        });
        (hook, waiting, release)
    }

    async fn reached(waiting: oneshot::Receiver<()>, replies: &mut mpsc::Receiver<Frame>) {
        tokio::select! {
            reached = waiting => reached.unwrap(),
            _ = replies.recv() => panic!("the route finished before reaching the hook"),
        }
    }

    async fn start_seal(
        rig: &Rig,
        request: &Value,
        prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    ) -> mpsc::Receiver<Frame> {
        let mut seal = rig
            .dispatch(
                crate::recovery_passkey_route::SEAL,
                DESKTOP,
                1,
                json!({
                    "request_id":request["request_id"],
                    "credential_id_b64url":URL_SAFE_NO_PAD.encode([1]),
                    "prf_output_b64url":URL_SAFE_NO_PAD.encode([3; 32]),
                }),
            )
            .await;
        approve(
            expect_prompt(
                prompts,
                &mut seal,
                "Make a recovery file that your passkey opens",
                1,
            )
            .await,
        );
        seal
    }

    #[tokio::test]
    async fn seal_and_replace_hold_the_same_lock_in_both_orders() {
        for replace_first in [true, false] {
            let (hook, waiting, resume) = pause();
            let mut routes = RouteEpochs::default();
            if replace_first {
                routes.5.before_seal = Some(hook);
            } else {
                routes.8.before_lock = Some(hook);
            }
            let rig = Rig::new_with_routes(routes);
            let old = rig.seed_key();
            let obsolete = rig.obsolete_wrap();
            let passkey = result(
                rig.dispatch(
                    crate::recovery_passkey_route::PREPARE,
                    DESKTOP,
                    1,
                    json!({}),
                )
                .await,
                1,
            )
            .await;
            let mut prompts = rig.prompts();
            // A fifth create prepare evicts a create entry, never the existing passkey request.
            let mut prepared = Vec::new();
            for _ in 0..5 {
                prepared.push(rig.prepare(true, &mut prompts).await);
            }
            assert_refusal(
                rig.confirm(&prepared[0]).await,
                "request_unknown",
                "permanent",
            );
            let current = &prepared[4];
            if replace_first {
                let mut seal = start_seal(&rig, &passkey, &mut prompts).await;
                reached(waiting, &mut seal).await;
                assert_eq!(
                    rig.confirm(current).await,
                    json!({"recovery_key_id":current["recovery_key_id"]})
                );
                resume.send(()).unwrap();
                assert_refusal(result(seal, 1).await, "recovery_key_changed", "permanent");
            } else {
                let mut confirm = rig.dispatch(CONFIRM, DESKTOP, 1, params(current)).await;
                reached(waiting, &mut confirm).await;
                let sealed = result(start_seal(&rig, &passkey, &mut prompts).await, 1).await;
                assert_eq!(sealed["recovery_key_id"], old);
                assert!(sealed["file_b64url"].is_string());
                resume.send(()).unwrap();
                assert_eq!(
                    result(confirm, 1).await,
                    json!({"recovery_key_id":current["recovery_key_id"]})
                );
                let audit = rig.store.read_audit(None).unwrap();
                let seal_seq = audit
                    .iter()
                    .find(|row| row.op == "recovery_key_passkey_exported")
                    .unwrap()
                    .seq;
                let replace_seq = audit
                    .iter()
                    .find(|row| row.op == "recovery_key_replaced")
                    .unwrap()
                    .seq;
                assert!(seal_seq < replace_seq);
            }
            assert!(!obsolete.exists());
        }
    }

    #[tokio::test]
    async fn derived_key_waiting_to_take_the_lock_releases_the_replacement() {
        let (hook, waiting, resume) = pause();
        let mut routes = RouteEpochs::default();
        routes.6.before_derived_key = Some(hook);
        let rig = Rig::new_with_routes(routes);
        rig.seed_key();
        rig.routes.install(2, 1);
        let attestation = CallerAttestation::new(
            "engram-test",
            1,
            1,
            CallerClaim::Own,
            true,
            CallerOrigin::Release,
            "approved",
        )
        .unwrap();
        rig.admin.record_connector_bind(
            2,
            1,
            Principal::Reserved {
                module_id: "engram".into(),
            },
            "engram",
            None,
            None,
            Some(&attestation),
            None,
        );
        let mut prompts = rig.prompts();
        let mut prepared = rig.prepare(true, &mut prompts).await;
        let mut derived = rig
            .dispatch(
                crate::recovery_route::DERIVED_KEY,
                2,
                1,
                json!({"purpose":"engram/recovery-copy/v1"}),
            )
            .await;
        reached(waiting, &mut derived).await;
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id":prepared["recovery_key_id"]})
        );
        resume.send(()).unwrap();
        let frame = reply(derived, 2, 1).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let body = serde_json::from_slice::<Value>(&frame.body).unwrap();
        assert_eq!(
            body["result"]["recovery_key_id"],
            prepared["recovery_key_id"]
        );
        let derived = derive_engram_key(&opened_key(&mut prepared));
        let expected =
            credentials_core::secret::Secret::new(URL_SAFE_NO_PAD.encode(derived.expose()));
        assert!(body["result"]["key_b64url"].as_str() == Some(expected.expose()));
    }

    const REFUSE_COMMIT: &str = "CREATE TRIGGER refuse_replacement BEFORE INSERT ON audit_log
        WHEN NEW.op = 'recovery_key_replaced'
        BEGIN SELECT RAISE(ABORT, 'fixture rejects confirm commit'); END";
    const ALLOW_COMMIT: &str = "DROP TRIGGER refuse_replacement";

    fn no_heal() -> BlockingHook {
        Box::new(|| panic!("a publish or lease failure must not run heal"))
    }

    #[tokio::test]
    async fn confirm_recheck_refusals_consume_the_request_without_staging() {
        for unreadable in [false, true] {
            let rig = Rig::new(ConfirmHooks {
                after_stage: Some(Box::new(|_| panic!("must not stage"))),
                ..Default::default()
            });
            let old = rig.seed_key();
            let obsolete = rig.obsolete_wrap();
            let mut prompts = rig.prompts();
            let prepared = rig.prepare(true, &mut prompts).await;
            let (code, class) = if unreadable {
                damage_confirmed_row(rig.dir());
                ("recovery_key_changed", "permanent")
            } else {
                sql(
                    rig.dir(),
                    "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope",
                );
                ("store_error", "transient")
            };
            assert_refusal(rig.confirm(&prepared).await, code, class);
            assert_refusal(rig.confirm(&prepared).await, "request_unknown", "permanent");
            rig.assert_status(Some(&old), false);
            assert!(obsolete.exists());
        }
    }

    #[tokio::test]
    async fn stage_failure_rolls_back_and_does_not_prune() {
        let rig = Rig::new(ConfirmHooks {
            before_heal: Some(no_heal()),
            ..Default::default()
        });
        let old = rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        rig.surface
            .update_recovery_health_details(false, Some(RecoveryHealError::Io), false);
        sql(
            rig.dir(),
            "CREATE TRIGGER refuse_stage BEFORE INSERT ON vault_secrets
            BEGIN SELECT RAISE(ABORT, 'fixture rejects stage'); END",
        );
        assert_refusal(rig.confirm(&prepared).await, "store_error", "transient");
        rig.assert_status(Some(&old), false);
        assert!(obsolete.exists());
        assert_wrap_opens(&rig, &RecoveryKey::new([42; 32]));
        assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
        rig.restart().assert_status(Some(&old), false);
    }

    #[tokio::test]
    async fn failed_commit_can_heal_to_success_and_prune() {
        let rig = Rig::hooked(|dir| {
            let dir = dir.to_path_buf();
            ConfirmHooks {
                before_heal: Some(Box::new(move || sql(&dir, ALLOW_COMMIT))),
                ..Default::default()
            }
        });
        rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        rig.surface
            .update_recovery_health_details(false, Some(RecoveryHealError::Io), false);
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        sql(rig.dir(), REFUSE_COMMIT);
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        assert!(!obsolete.exists());
        assert!(!rig.health().contains(RecoveryHealError::Io.health_detail()));
        let audit = rig.store.read_audit(None).unwrap();
        assert_eq!(
            audit
                .iter()
                .find(|row| row.op == "recovery_key_replaced")
                .unwrap()
                .actor,
            "operator_app:alfonso-desktop"
        );
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn failed_heal_with_an_opening_wrap_reports_pending() {
        let rig = Rig::new(ConfirmHooks::default());
        let old = rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let mut prepared = rig.prepare(true, &mut prompts).await;
        sql(rig.dir(), REFUSE_COMMIT);
        assert_refusal(
            rig.confirm(&prepared).await,
            "recovery_change_unfinished",
            "transient",
        );
        let key = opened_key(&mut prepared);
        assert_wrap_opens(&rig, &key);
        rig.assert_status(Some(&old), true);
        assert!(obsolete.exists());
        assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
        sql(rig.dir(), ALLOW_COMMIT);
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn failed_discard_with_a_nonopening_wrap_reports_pending() {
        let rig = Rig::hooked(|dir| {
            let dir = dir.to_path_buf();
            ConfirmHooks {
                before_heal: Some(Box::new(move || {
                    credentials_core::recovery::write_wrap_file(
                        &dir,
                        &RecoveryKey::new([42; 32]),
                        &master_key(),
                    )
                    .unwrap();
                    sql(
                        &dir,
                        "CREATE TRIGGER refuse_discard BEFORE DELETE ON vault_secrets
                         BEGIN SELECT RAISE(ABORT, 'fixture rejects discard'); END",
                    );
                })),
                ..Default::default()
            }
        });
        let old = rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        sql(rig.dir(), REFUSE_COMMIT);
        assert_refusal(
            rig.confirm(&prepared).await,
            "recovery_change_unfinished",
            "transient",
        );
        rig.assert_status(Some(&old), true);
        assert!(obsolete.exists());
        assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
        sql(rig.dir(), "DROP TRIGGER refuse_discard");
        rig.restart().assert_status(Some(&old), false);
    }

    #[tokio::test]
    async fn heal_error_after_discard_is_visible_live_and_recomputed_on_restart() {
        for arm_across_restart in [false, true] {
            let fault = Arc::new(Mutex::new(None));
            let rig = Rig::hooked(|dir| {
                let dir = dir.to_path_buf();
                let fault = Arc::clone(&fault);
                ConfirmHooks {
                    before_heal: Some(Box::new(move || {
                        credentials_core::recovery::write_wrap_file(
                            &dir,
                            &RecoveryKey::new([42; 32]),
                            &master_key(),
                        )
                        .unwrap();
                        // Pending's read succeeds but it cannot open the kept key's wrap.
                        // After discard, the second read fails while checking the kept key.
                        *fault.lock().unwrap() =
                            Some(inject_wrap_file_fault_after(&dir, WrapFileFault::Read, 1));
                    })),
                    ..Default::default()
                }
            });
            let old = rig.seed_key();
            let obsolete = rig.obsolete_wrap();
            let mut prompts = rig.prompts();
            let prepared = rig.prepare(true, &mut prompts).await;
            sql(rig.dir(), REFUSE_COMMIT);
            assert_refusal(rig.confirm(&prepared).await, "store_error", "transient");
            rig.assert_status(Some(&old), false);
            assert!(obsolete.exists());
            assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
            if !arm_across_restart {
                drop(fault.lock().unwrap().take());
            }
            let restarted = rig.restart();
            restarted.assert_status(Some(&old), false);
            assert_eq!(
                restarted
                    .health()
                    .contains(RecoveryHealError::Io.health_detail()),
                arm_across_restart
            );
        }
    }

    #[tokio::test]
    async fn heal_error_after_keeping_the_key_reports_success_with_a_live_health_detail() {
        let fault = Arc::new(Mutex::new(None));
        let rig = Rig::hooked(|dir| {
            let dir = dir.to_path_buf();
            let fault = Arc::clone(&fault);
            ConfirmHooks {
                before_heal: Some(Box::new(move || {
                    sql(&dir, ALLOW_COMMIT);
                    *fault.lock().unwrap() =
                        Some(inject_wrap_file_fault_after(&dir, WrapFileFault::Read, 1));
                })),
                ..Default::default()
            }
        });
        rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        sql(rig.dir(), REFUSE_COMMIT);
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
        assert!(!obsolete.exists());
        drop(fault.lock().unwrap().take());
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn post_heal_read_failure_cannot_declare_words_void() {
        let rig = Rig::hooked(|dir| {
            let before = dir.to_path_buf();
            let after = before.clone();
            ConfirmHooks {
                before_heal: Some(Box::new(move || sql(&before, ALLOW_COMMIT))),
                after_heal: Some(Box::new(move || {
                    sql(
                        &after,
                        "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope",
                    )
                })),
                ..Default::default()
            }
        });
        rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        sql(rig.dir(), REFUSE_COMMIT);
        assert_refusal(
            rig.confirm(&prepared).await,
            "recovery_change_unfinished",
            "transient",
        );
        assert!(obsolete.exists());
        sql(
            rig.dir(),
            "ALTER TABLE vault_secrets RENAME COLUMN unavailable_envelope TO envelope",
        );
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn prune_failure_does_not_void_committed_words() {
        let rig = Rig::new(ConfirmHooks::default());
        rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        fs::remove_file(&obsolete).unwrap();
        fs::create_dir(&obsolete).unwrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        assert!(obsolete.is_dir());
        assert!(!rig.health().contains("recovery maintenance failed"));
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn publish_error_after_rename_retries_without_heal() {
        for retry_succeeds in [false, true] {
            let fault = Arc::new(Mutex::new(None));
            let rig = Rig::new(ConfirmHooks {
                after_first_publish_error: Some(Box::new({
                    let fault = Arc::clone(&fault);
                    move || {
                        if retry_succeeds {
                            drop(fault.lock().unwrap().take());
                        }
                    }
                })),
                before_heal: Some(no_heal()),
                ..Default::default()
            });
            let old = rig.seed_key();
            let obsolete = rig.obsolete_wrap();
            let mut prompts = rig.prompts();
            let mut prepared = rig.prepare(true, &mut prompts).await;
            let key = opened_key(&mut prepared);
            *fault.lock().unwrap() = Some(inject_wrap_file_fault(
                rig.dir(),
                WrapFileFault::ParentSyncAfterRename,
            ));
            let answer = rig.confirm(&prepared).await;
            if retry_succeeds {
                assert_eq!(
                    answer,
                    json!({"recovery_key_id": prepared["recovery_key_id"]})
                );
                rig.assert_status(prepared["recovery_key_id"].as_str(), false);
                assert!(!obsolete.exists());
            } else {
                assert_refusal(answer, "recovery_change_unfinished", "transient");
                rig.assert_status(Some(&old), true);
                assert!(obsolete.exists());
            }
            assert!(!rig.health().contains("recovery maintenance failed"));
            assert_wrap_opens(&rig, &key);
            drop(fault.lock().unwrap().take());
            rig.restart()
                .assert_status(prepared["recovery_key_id"].as_str(), false);
        }
    }

    #[tokio::test]
    async fn publish_error_before_rename_can_retry_and_commit() {
        let rig = Rig::hooked(|dir| {
            let destination = wrap_path(dir, &master_key());
            ConfirmHooks {
                after_first_publish_error: Some(Box::new(move || {
                    fs::remove_dir(&destination).unwrap();
                })),
                before_heal: Some(no_heal()),
                ..Default::default()
            }
        });
        rig.seed_key();
        let obsolete = rig.obsolete_wrap();
        let mut prompts = rig.prompts();
        let prepared = rig.prepare(true, &mut prompts).await;
        // A regular file cannot replace a directory, so publication fails before the rename.
        let destination = wrap_path(rig.dir(), &master_key());
        fs::remove_file(&destination).unwrap();
        fs::create_dir(&destination).unwrap();
        assert_eq!(
            rig.confirm(&prepared).await,
            json!({"recovery_key_id": prepared["recovery_key_id"]})
        );
        assert!(!obsolete.exists());
        rig.assert_status(prepared["recovery_key_id"].as_str(), false);
        rig.restart()
            .assert_status(prepared["recovery_key_id"].as_str(), false);
    }

    #[tokio::test]
    async fn lease_loss_after_stage_leaves_pending_for_the_new_writer() {
        for observe_before_publish in [false, true] {
            let rig = Rig::hooked(|dir| {
                let dir = dir.to_path_buf();
                ConfirmHooks {
                    after_stage: Some(Box::new(move |store| {
                        // Model another writer publishing its newer fence epoch on a
                        // separate connection. The first rejected write sets the store's fenced-out state.
                        sql(
                            &dir,
                            "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
                        );
                        if observe_before_publish {
                            assert!(store.discard_pending_recovery_key().is_err());
                            assert!(store.is_fenced_out());
                        }
                    })),
                    before_heal: Some(no_heal()),
                    ..Default::default()
                }
            });
            let old = rig.seed_key();
            let obsolete = rig.obsolete_wrap();
            let mut prompts = rig.prompts();
            let mut prepared = rig.prepare(true, &mut prompts).await;
            let key = opened_key(&mut prepared);
            assert_refusal(
                rig.confirm(&prepared).await,
                "recovery_change_unfinished",
                "transient",
            );
            assert!(rig.store.is_fenced_out());
            rig.assert_status(Some(&old), true);
            assert!(obsolete.exists());
            assert!(!rig.health().contains("recovery maintenance failed"));
            if observe_before_publish {
                assert_wrap_opens(&rig, &RecoveryKey::new([42; 32]));
                rig.restart().assert_status(Some(&old), false);
            } else {
                assert_wrap_opens(&rig, &key);
                rig.restart()
                    .assert_status(prepared["recovery_key_id"].as_str(), false);
            }
        }
    }

    #[tokio::test]
    async fn lost_confirm_reply_does_not_mean_discard_the_words() {
        for leave_pending in [false, true] {
            let (hook, waiting, resume) = pause();
            let rig = Rig::new(ConfirmHooks {
                before_lock: Some(hook),
                before_heal: Some(no_heal()),
                ..Default::default()
            });
            let mut prompts = rig.prompts();
            let prepared = rig.prepare(false, &mut prompts).await;
            let fault = leave_pending
                .then(|| inject_wrap_file_fault(rig.dir(), WrapFileFault::ParentSyncAfterRename));
            let mut lost = rig.dispatch(CONFIRM, DESKTOP, 1, params(&prepared)).await;
            reached(waiting, &mut lost).await;
            rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
            resume.send(()).unwrap();
            assert!(lost.recv().await.is_none());
            if leave_pending {
                rig.assert_status(None, true);
                drop(fault);
                rig.restart()
                    .assert_status(prepared["recovery_key_id"].as_str(), false);
            } else {
                let retry = result(
                    rig.dispatch(CONFIRM, DESKTOP, 2, params(&prepared)).await,
                    2,
                )
                .await;
                assert_refusal(retry, "request_unknown", "permanent");
                rig.assert_status(prepared["recovery_key_id"].as_str(), false);
            }
        }
    }
}
