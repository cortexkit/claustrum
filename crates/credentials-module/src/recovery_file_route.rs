//! Show a kept key's words, or seal a password file for a kept or prepared key.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{
        encode_words, recovery_key_id, seal_export_file, RecoveryAudit, RecoveryChangeActor,
        RecoveryFileKind,
    },
    secret::Secret,
    store::EncryptedStore,
};
use serde_json::{json, Value};
use subc_protocol::EnvelopeHeader;

use crate::{
    blocking_task,
    desktop_confirm::OperatorConfirmation,
    operator_admission,
    recovery_create_route::{desktop_reply, is_key_id, DesktopRoute, RecoveryRoute, Refusal},
    recovery_create_table::CreateSurface,
    recovery_passkey_route::{read_key, read_matching_key},
    RouteEpochs,
};

pub(crate) const PASSWORD_FILE_CREATE: &str = "recovery.password_file_create";
pub(crate) const KEY_WORDS: &str = "recovery.key_words";
const PASSWORD_SUMMARY: &str = "Make a password-protected file of this vault's recovery key";
const WORDS_SUMMARY: &str = "Show this vault's recovery key words";
const MIN_EXPORT_PASSWORD_SCALARS: usize = 12;
const MAX_EXPORT_PASSWORD_BYTES: usize = 1_024;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct FileHooks {
    pub(crate) after_password_move: Option<fn(&Value)>,
    // Called with the key-derivation permit held; returning false makes the seal fail.
    pub(crate) before_password_seal: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

pub(crate) async fn password_file(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    confirmation: Option<&dyn OperatorConfirmation>,
    mut params: Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, &params)?;
    let Some(Value::String(password)) = params
        .as_object_mut()
        .and_then(|object| object.remove("password"))
    else {
        return Some(Refusal::InvalidParams.body());
    };
    let password = Secret::new(password);
    #[cfg(test)]
    if let Some(hook) = routes.file_hooks().after_password_move {
        hook(&params);
    }
    let create_id = match params.as_object() {
        Some(object) if object.is_empty() => None,
        Some(object) if object.len() == 1 => {
            let Some(id) = object.get("create_request_id").and_then(Value::as_str) else {
                return Some(Refusal::InvalidParams.body());
            };
            Some(id)
        }
        _ => return Some(Refusal::InvalidParams.body()),
    };
    let route = DesktopRoute {
        routes,
        bind,
        header,
        confirmation,
    };
    desktop_reply(password_file_request(store, routes, &route, password, create_id).await)
}

enum Source {
    Kept { id: String },
    Create { request_id: String },
}

async fn preflight_id(store: &Arc<EncryptedStore>) -> Result<String, Refusal> {
    let read = Arc::clone(store);
    blocking_task(move || read_key(&read).map(|key| recovery_key_id(&key)))
        .await
        .unwrap_or(Err(Refusal::Store))
}

pub(crate) async fn password_file_request(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    route: &impl RecoveryRoute,
    password: Secret<String>,
    create_id: Option<&str>,
) -> Result<Value, Refusal> {
    if create_id.is_some_and(|id| !is_key_id(id)) {
        return Err(Refusal::InvalidParams);
    }
    if password.expose().len() > MAX_EXPORT_PASSWORD_BYTES
        || password
            .expose()
            .chars()
            .take(MIN_EXPORT_PASSWORD_SCALARS)
            .count()
            < MIN_EXPORT_PASSWORD_SCALARS
    {
        return Err(Refusal::PasswordRejected);
    }
    let source = if let Some(request_id) = create_id {
        Source::Create {
            request_id: request_id.into(),
        }
    } else {
        Source::Kept {
            id: preflight_id(store).await?,
        }
    };
    let permit = routes.try_acquire_kdf_permit().ok_or(Refusal::Busy)?;
    if matches!(source, Source::Kept { .. }) {
        route.while_live(|| ()).ok_or(Refusal::RouteClosed)?;
        route
            .confirm(PASSWORD_SUMMARY, PASSWORD_FILE_CREATE)
            .await?;
    }

    let store = Arc::clone(store);
    let routes = Arc::clone(routes);
    let actor = route.actor();
    let task = route
        .while_live(|| {
            tokio::task::spawn_blocking(move || {
                // The worker, not the reply waiter, owns the permit after hand-off.
                let _permit = permit;
                seal_password_file(&store, &routes, actor, source, &password)
            })
        })
        .ok_or(Refusal::RouteClosed)?;
    task.await.unwrap_or(Err(Refusal::Store))
}

fn seal_password_file(
    store: &EncryptedStore,
    routes: &RouteEpochs,
    actor: RecoveryChangeActor,
    source: Source,
    password: &Secret<String>,
) -> Result<Value, Refusal> {
    let seal = |key| {
        #[cfg(test)]
        if routes
            .file_hooks()
            .before_password_seal
            .as_ref()
            .is_some_and(|hook| !hook())
        {
            return Err(Refusal::Store);
        }
        seal_export_file(key, password)
            .map(Secret::new)
            .map_err(|_| Refusal::Store)
    };
    let (id, file) = match source {
        Source::Kept { id } => {
            let _guard = routes
                .recovery_change_lock()
                .lock()
                .map_err(|_| Refusal::Store)?;
            let key = recheck_kept_key(store, &id)?;
            let file = seal(&key)?;
            store
                .append_recovery_audit(RecoveryAudit::Exported { key: &key, actor })
                .map_err(|_| Refusal::Store)?;
            (id, file)
        }
        Source::Create { request_id } => {
            let surface = CreateSurface::for_actor(actor);
            let requests = routes.create_requests();
            let key = requests.copy_key_for_file(&request_id, surface)?;
            let id = recovery_key_id(&key);
            let file = seal(&key)?;
            requests.record_file(
                &request_id,
                surface,
                RecoveryFileKind::Password,
                |open_key| {
                    if recovery_key_id(open_key) != id {
                        return Err(Refusal::RequestUnknown);
                    }
                    Ok(())
                },
            )?;
            (id, file)
        }
    };
    Ok(json!({
        "file_b64url": URL_SAFE_NO_PAD.encode(file.expose()),
        "file_name": format!("cortexkit-recovery-{}-password.ckrec", &id[..8]),
        "recovery_key_id": id,
    }))
}

pub(crate) async fn key_words(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    confirmation: Option<&dyn OperatorConfirmation>,
    params: &Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, params)?;
    if !params.as_object().is_some_and(|object| object.is_empty()) {
        return Some(Refusal::InvalidParams.body());
    }
    let route = DesktopRoute {
        routes,
        bind,
        header,
        confirmation,
    };
    desktop_reply(show_words(store, routes, &route).await)
}

async fn show_words(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    route: &impl RecoveryRoute,
) -> Result<Value, Refusal> {
    let id = preflight_id(store).await?;
    route.while_live(|| ()).ok_or(Refusal::RouteClosed)?;
    route.confirm(WORDS_SUMMARY, KEY_WORDS).await?;
    let store = Arc::clone(store);
    let routes = Arc::clone(routes);
    let actor = route.actor();
    let task = route
        .while_live(|| {
            tokio::task::spawn_blocking(move || {
                let _guard = routes
                    .recovery_change_lock()
                    .lock()
                    .map_err(|_| Refusal::Store)?;
                let key = recheck_kept_key(&store, &id)?;
                store
                    .append_recovery_audit(RecoveryAudit::WordsShown { key: &key, actor })
                    .map_err(|_| Refusal::Store)?;
                let words = encode_words(&key);
                Ok(json!({"words": words.expose(), "recovery_key_id": id}))
            })
        })
        .ok_or(Refusal::RouteClosed)?;
    task.await.unwrap_or(Err(Refusal::Store))
}

fn recheck_kept_key(
    store: &EncryptedStore,
    id: &str,
) -> Result<credentials_core::recovery::RecoveryKey, Refusal> {
    read_matching_key(store, id).map_err(|refusal| match refusal {
        Refusal::NoRecoveryKey | Refusal::Unreadable => Refusal::KeyChanged,
        other => other,
    })
}
