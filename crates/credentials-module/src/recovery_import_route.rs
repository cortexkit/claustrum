//! Import a recovery key on a daemon-stamped desktop route.

use std::{path::PathBuf, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{
        read_words, recovery_key_id, ExportFile, PasskeyFile, RecoveryChange, RecoveryKey,
        RecoveryRowError,
    },
    secret::Secret,
    store::EncryptedStore,
};
use serde_json::{json, Map, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader};

use crate::{
    admin_surface::AdminSurface,
    blocking_task, desktop_confirm,
    federation::hub_recovery_key::FleetRecovery,
    operator_admission,
    read_surface::ReadSurface,
    recovery_create_route::{keep_key, require_lease, Refusal},
    recovery_create_table::RecoveryBaseline,
    recovery_status_route, RouteEpochs,
};

pub(crate) const IMPORT: &str = "recovery.key_import";
const MAX_IMPORT_WORDS_BYTES: usize = 512;
const MAX_IMPORT_FILE_BYTES: usize = 16_384;
const MAX_IMPORT_PASSWORD_BYTES: usize = 4_096;
const IMPORT_PRF_BYTES_LIMIT: usize = 32;

#[cfg(test)]
type BlockingHook = Box<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ImportHooks {
    pub(crate) while_kdf_permit_held: Option<BlockingHook>,
    pub(crate) before_handoff: Option<fn(&RouteEpochs)>,
    pub(crate) before_lock: Option<BlockingHook>,
    pub(crate) fail_commit_status_read: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

enum Source {
    Words(Secret<String>),
    Password(Secret<Vec<u8>>, Secret<String>),
    Passkey(Secret<Vec<u8>>, Secret<[u8; IMPORT_PRF_BYTES_LIMIT]>),
}

struct ImportRequest {
    expect_id: String,
    source: Source,
}

fn take_secret(params: &mut Map<String, Value>, field: &str) -> Option<Secret<String>> {
    match params.remove(field)? {
        Value::String(value) => Some(Secret::new(value)),
        _ => None,
    }
}

fn decode_file(encoded: Secret<String>) -> Option<Secret<Vec<u8>>> {
    let encoded = encoded.expose();
    if encoded.len() > (MAX_IMPORT_FILE_BYTES * 4).div_ceil(3) {
        return None;
    }
    let len = encoded.len() * 3 / 4;
    let mut decoded = Secret::new(vec![0; len]).into_inner();
    if URL_SAFE_NO_PAD.decode_slice(encoded, decoded.as_mut_slice()) != Ok(len) {
        return None;
    }
    Some(Secret::new(std::mem::take(&mut *decoded)))
}

fn decode_prf(encoded: Secret<String>) -> Option<Secret<[u8; IMPORT_PRF_BYTES_LIMIT]>> {
    let encoded = encoded.expose();
    if encoded.len() != (IMPORT_PRF_BYTES_LIMIT * 4).div_ceil(3) {
        return None;
    }
    let mut decoded = Secret::new([0; IMPORT_PRF_BYTES_LIMIT]).into_inner();
    if URL_SAFE_NO_PAD.decode_slice(encoded, decoded.as_mut_slice()) != Ok(IMPORT_PRF_BYTES_LIMIT) {
        return None;
    }
    Some(Secret::new(std::mem::take(&mut *decoded)))
}

fn parse_params(params: Value) -> Option<ImportRequest> {
    let Value::Object(mut params) = params else {
        return None;
    };
    let Value::String(expect_id) = params.remove("expect_id")? else {
        return None;
    };
    if expect_id.len() != 32
        || !expect_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let source = match params.len() {
        1 => {
            let words = take_secret(&mut params, "words")?;
            if words.expose().len() > MAX_IMPORT_WORDS_BYTES {
                return None;
            }
            Source::Words(words)
        }
        2 if params.contains_key("password_file_b64url") => {
            let password = take_secret(&mut params, "password")?;
            if password.expose().len() > MAX_IMPORT_PASSWORD_BYTES {
                return None;
            }
            Source::Password(
                decode_file(take_secret(&mut params, "password_file_b64url")?)?,
                password,
            )
        }
        2 => Source::Passkey(
            decode_file(take_secret(&mut params, "passkey_file_b64url")?)?,
            decode_prf(take_secret(&mut params, "prf_output_b64url")?)?,
        ),
        _ => return None,
    };
    Some(ImportRequest { expect_id, source })
}

enum OpenRefusal {
    StoreState(Refusal),
    FileInvalid,
    InputInvalid,
    Busy,
}

impl OpenRefusal {
    fn body(self) -> Value {
        let (code, class) = match self {
            Self::StoreState(refusal) => return refusal.body(),
            Self::FileInvalid => ("recovery_file_invalid", "permanent"),
            Self::InputInvalid => ("recovery_input_invalid", "permanent"),
            Self::Busy => ("recovery_busy", "transient"),
        };
        json!({"error": {"code": code, "class": class}})
    }
}

fn require_no_pending(store: &EncryptedStore) -> Result<(), Refusal> {
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        return Err(Refusal::Unfinished);
    }
    Ok(())
}

fn open_source(source: Source, routes: &RouteEpochs) -> Result<RecoveryKey, OpenRefusal> {
    match source {
        Source::Words(words) => {
            let mut words = words.into_inner();
            // Read the entire phrase at once so the decoder sees any trailing words.
            read_words(|line| {
                std::mem::swap(line, &mut *words);
                Ok(line.len())
            })
        }
        Source::Password(bytes, password) => {
            let mut bytes = bytes.into_inner();
            let file = ExportFile::from_bytes(std::mem::take(&mut *bytes))
                .map_err(|_| OpenRefusal::FileInvalid)?;
            let _permit = routes.try_acquire_kdf_permit().ok_or(OpenRefusal::Busy)?;
            #[cfg(test)]
            if let Some(hook) = &routes.import_hooks().while_kdf_permit_held {
                hook();
            }
            file.open(&password)
        }
        Source::Passkey(bytes, prf) => {
            let mut bytes = bytes.into_inner();
            let file = PasskeyFile::from_bytes(std::mem::take(&mut *bytes))
                .map_err(|_| OpenRefusal::FileInvalid)?;
            file.open(&prf)
        }
    }
    .map_err(|_| OpenRefusal::InputInvalid)
}

struct StatusView {
    data_dir: PathBuf,
    fleet: Arc<FleetRecovery>,
}

impl StatusView {
    fn read(&self, store: &EncryptedStore) -> Result<Value, Refusal> {
        recovery_status_route::status(store, &self.data_dir, &self.fleet)
    }
}

enum Preflight {
    AlreadyKept(Value),
    Confirm(RecoveryBaseline),
}

fn preflight(
    store: &EncryptedStore,
    routes: &RouteEpochs,
    view: &StatusView,
    expect_id: &str,
) -> Result<Preflight, Refusal> {
    let _guard = routes
        .recovery_change_lock()
        .lock()
        .map_err(|_| Refusal::Store)?;
    require_no_pending(store)?;
    let baseline = store
        .confirmed_recovery_key_state()
        .map_err(|_| Refusal::Store)?;
    let status = view.read(store)?;
    if matches!(&baseline, RecoveryBaseline::Readable(id) if id == expect_id) {
        Ok(Preflight::AlreadyKept(status))
    } else {
        Ok(Preflight::Confirm(baseline))
    }
}

pub(crate) async fn serve(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    admin: &AdminSurface,
    params: Value,
) -> Option<Value> {
    let bind = operator_admission::admitted_bind(bind, &routes.0, header, &params)?;
    let Some(ImportRequest { expect_id, source }) = parse_params(params) else {
        return Some(Refusal::InvalidParams.body());
    };

    let store = Arc::clone(surface.store());
    let open_routes = Arc::clone(routes);
    let key = match blocking_task(move || {
        require_no_pending(&store).map_err(OpenRefusal::StoreState)?;
        open_source(source, &open_routes)
    })
    .await
    .unwrap_or(Err(OpenRefusal::StoreState(Refusal::Store)))
    {
        Ok(key) => key,
        Err(refusal) => return Some(refusal.body()),
    };
    if recovery_key_id(&key) != expect_id {
        return Some(Refusal::KeyMismatch.body());
    }

    let Some(data_dir) = admin.login_data_dir().map(PathBuf::from) else {
        return Some(Refusal::Store.body());
    };
    let view = StatusView {
        data_dir,
        fleet: admin.fleet_recovery(),
    };
    let store = Arc::clone(surface.store());
    let read_routes = Arc::clone(routes);
    let read_id = expect_id.clone();
    let (baseline, view) = match blocking_task(move || {
        preflight(&store, &read_routes, &view, &read_id).map(|result| (result, view))
    })
    .await
    .unwrap_or(Err(Refusal::Store))
    {
        Ok((Preflight::AlreadyKept(status), _)) => return bind.while_live(&routes.0, || status),
        Ok((Preflight::Confirm(baseline), view)) => (baseline, view),
        Err(refusal) => return Some(refusal.body()),
    };

    bind.while_live(&routes.0, || ())?;
    let summary = match &baseline {
        RecoveryBaseline::NoKey => "Use your other computers' recovery key on this vault",
        RecoveryBaseline::Readable(_) => {
            "Replace this vault's recovery key with your other computers' key"
        }
        RecoveryBaseline::Unreadable(_) => {
            "Replace this vault's unreadable recovery key with your other computers' key"
        }
    };
    let prompt = OperatorConfirmRequest::new(summary, header.channel, header.epoch);
    if let Err(refusal) =
        desktop_confirm::require_confirmation(admin.desktop_confirmation(), prompt, IMPORT).await
    {
        return Some(refusal);
    }

    #[cfg(test)]
    if let Some(hook) = &routes.import_hooks().before_handoff {
        hook(routes);
    }
    let surface = Arc::clone(surface);
    let task_routes = Arc::clone(routes);
    let task = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            commit(&surface, &task_routes, &view, &key, &baseline, &expect_id)
        })
    })?;
    Some(
        task.await
            .unwrap_or(Err(Refusal::Store))
            .unwrap_or_else(Refusal::body),
    )
}

fn commit(
    surface: &ReadSurface,
    routes: &RouteEpochs,
    view: &StatusView,
    key: &RecoveryKey,
    baseline: &RecoveryBaseline,
    expect_id: &str,
) -> Result<Value, Refusal> {
    #[cfg(test)]
    if let Some(hook) = &routes.import_hooks().before_lock {
        hook();
    }
    let store = surface.store();
    let lock = routes.recovery_change_lock().lock();
    require_lease(store)?;
    let _guard = lock.map_err(|_| Refusal::Store)?;
    let pending = require_no_pending(store);
    require_lease(store)?;
    pending?;
    let matches = store.confirmed_recovery_key_matches(key);
    require_lease(store)?;
    let read_refusal = match matches {
        Ok(true) => Refusal::Store,
        Ok(false) | Err(RecoveryRowError::Unreadable) => {
            let change = if matches!(baseline, RecoveryBaseline::NoKey) {
                RecoveryChange::Imported
            } else {
                RecoveryChange::Replaced
            };
            // Confirming the row notifies the fleet fingerprint publisher's store-write subscription.
            let kept = keep_key(
                surface,
                routes,
                &view.data_dir,
                key,
                baseline,
                change,
                expect_id,
            );
            require_lease(store)?;
            kept?;
            Refusal::Unfinished
        }
        Err(_) => return Err(Refusal::Store),
    };
    #[cfg(test)]
    let status = if routes
        .import_hooks()
        .fail_commit_status_read
        .as_ref()
        .is_some_and(|fail| fail())
    {
        Err(Refusal::Store)
    } else {
        view.read(store)
    };
    #[cfg(not(test))]
    let status = view.read(store);
    require_lease(store)?;
    let status = status.map_err(|_| read_refusal)?;
    if status["recovery_key_id"] != expect_id || status["recovery_change_pending"] != false {
        return Err(Refusal::Unfinished);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000000000000000000000000000";

    fn password_params(encoded: String, password: String) -> Value {
        json!({"expect_id": ID, "password_file_b64url": encoded, "password": password})
    }

    fn passkey_params(encoded: String, prf: String) -> Value {
        json!({"expect_id": ID, "passkey_file_b64url": encoded, "prf_output_b64url": prf})
    }

    fn prf_bytes(len: usize) -> String {
        URL_SAFE_NO_PAD.encode(vec![0; len])
    }

    #[test]
    fn import_words_validation_accepts_512_bytes_and_refuses_513() {
        let phrase = "é".repeat(256);
        assert!(parse_params(json!({"expect_id": ID, "words": phrase})).is_some());
        assert!(parse_params(json!({"expect_id": ID, "words": phrase + "a"})).is_none());
    }

    #[test]
    fn import_password_validation_accepts_4096_bytes_and_refuses_4097() {
        let password = "é".repeat(2048);
        assert!(parse_params(password_params("AA".into(), password.clone())).is_some());
        assert!(parse_params(password_params("AA".into(), password + "a")).is_none());
    }

    #[test]
    fn import_file_validation_accepts_16384_decoded_bytes_and_refuses_16385() {
        let routes = RouteEpochs::default();
        let at_limit = URL_SAFE_NO_PAD.encode(vec![0; 16_384]);
        let above_limit = URL_SAFE_NO_PAD.encode(vec![0; 16_385]);
        for params in [
            password_params(at_limit.clone(), "password".into()),
            passkey_params(at_limit, prf_bytes(32)),
        ] {
            let request = parse_params(params).expect("size valid at step 1");
            assert!(matches!(
                open_source(request.source, &routes),
                Err(OpenRefusal::FileInvalid)
            ));
        }
        assert!(parse_params(password_params(above_limit.clone(), "password".into())).is_none());
        assert!(parse_params(passkey_params(above_limit, prf_bytes(32))).is_none());
    }

    #[test]
    fn import_prf_validation_accepts_32_bytes_and_refuses_31_and_33() {
        for (len, accepted) in [(31, false), (32, true), (33, false)] {
            assert_eq!(
                parse_params(passkey_params("AA".into(), prf_bytes(len))).is_some(),
                accepted
            );
        }
    }

    #[test]
    fn import_parameter_validation_requires_canonical_unpadded_base64url() {
        assert!(parse_params(passkey_params("_w".into(), prf_bytes(32))).is_some());
        for encoded in ["_w==", "_x", "/w"] {
            assert!(parse_params(password_params(encoded.into(), "password".into())).is_none());
            assert!(parse_params(passkey_params(encoded.into(), prf_bytes(32))).is_none());
        }
        let prf = prf_bytes(32);
        assert!(parse_params(passkey_params("AA".into(), format!("{prf}="))).is_none());
        assert!(parse_params(passkey_params("AA".into(), prf[..42].to_owned() + "B")).is_none());
        assert!(parse_params(passkey_params("AA".into(), prf[..42].to_owned() + "/")).is_none());
    }

    #[test]
    fn import_parameter_validation_requires_exact_members_and_lowercase_id() {
        for params in [
            json!({"words": "phrase"}),
            json!({"expect_id": "0000000000000000000000000000000A", "words": "phrase"}),
            json!({"expect_id": ID, "words": "phrase", "password": "password"}),
            json!({"expect_id": ID, "password_file_b64url": "AA", "prf_output_b64url": prf_bytes(32)}),
            json!({"expect_id": ID, "passkey_file_b64url": "AA", "password": "password"}),
            json!({"expect_id": ID, "words": null}),
        ] {
            assert!(parse_params(params).is_none());
        }

        let mut password_with_words = password_params("AA".into(), "password".into());
        password_with_words["words"] = json!("phrase");
        assert!(
            parse_params(password_with_words).is_none(),
            "a complete password-file source cannot include words"
        );

        let mut passkey_with_password = passkey_params("AA".into(), prf_bytes(32));
        passkey_with_password["password"] = json!("password");
        assert!(
            parse_params(passkey_with_password).is_none(),
            "a complete passkey-file source cannot include a password"
        );

        let mut passkey_with_unknown_member = passkey_params("AA".into(), prf_bytes(32));
        passkey_with_unknown_member["x"] = json!(1);
        assert!(
            parse_params(passkey_with_unknown_member).is_none(),
            "a complete passkey-file source cannot include an unknown member"
        );
    }
}
