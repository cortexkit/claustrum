//! Import a recovery key on a daemon-stamped desktop route.

use std::{path::PathBuf, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{
        read_words, recovery_key_id, ExportFile, PasskeyFile, PrfOutput, RecoveryChange,
        RecoveryChangeActor, RecoveryKey, RecoveryRowError,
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
    recovery_create_route::{
        check_keep_baseline, keep_key_after_baseline, require_lease, KeepAudit, Refusal,
    },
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
    pub(crate) after_transfer_committing_record: Option<BlockingHook>,
    pub(crate) fail_commit_status_read: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

enum Source {
    Words(Secret<String>),
    Password(Secret<Vec<u8>>, Secret<String>),
    Passkey(Secret<Vec<u8>>, PrfOutput),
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

fn decode_prf(encoded: Secret<String>) -> Option<PrfOutput> {
    let encoded = encoded.expose();
    if encoded.len() != (IMPORT_PRF_BYTES_LIMIT * 4).div_ceil(3) {
        return None;
    }
    let mut decoded = Secret::new([0; IMPORT_PRF_BYTES_LIMIT]).into_inner();
    if URL_SAFE_NO_PAD.decode_slice(encoded, decoded.as_mut_slice()) != Ok(IMPORT_PRF_BYTES_LIMIT) {
        return None;
    }
    Some(PrfOutput::new(*decoded))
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

pub(crate) struct StatusView {
    pub(crate) data_dir: PathBuf,
    pub(crate) fleet: Arc<FleetRecovery>,
}

impl StatusView {
    fn read(&self, store: &EncryptedStore) -> Result<Value, Refusal> {
        recovery_status_route::status(store, &self.data_dir, &self.fleet)
    }
}

pub(crate) enum Preflight {
    AlreadyKept(Value),
    Confirm(RecoveryBaseline),
}

pub(crate) fn preflight(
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
        RecoveryBaseline::NoKey => "Use the recovery key from your other computers",
        RecoveryBaseline::Readable(_) => {
            "Replace the recovery key with the one from your other computers"
        }
        RecoveryBaseline::Unreadable(_) => {
            "Replace the unreadable recovery key with the one from your other computers"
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
            check_keep_baseline(store, baseline)?;
            return keep_import_after_baseline(
                surface,
                routes,
                view,
                key,
                baseline,
                expect_id,
                RecoveryChangeActor::AlfonsoDesktop,
            );
        }
        Err(_) => return Err(Refusal::Store),
    };
    read_commit_status(store, routes, view, expect_id, read_refusal)
}

/// Both imports use the same staged write, publication, heal, audit and status reread.
/// The caller still holds the change lock from the successful baseline check.
pub(crate) fn keep_import_after_baseline(
    surface: &ReadSurface,
    routes: &RouteEpochs,
    view: &StatusView,
    key: &RecoveryKey,
    baseline: &RecoveryBaseline,
    expect_id: &str,
    actor: RecoveryChangeActor,
) -> Result<Value, Refusal> {
    let change = if matches!(baseline, RecoveryBaseline::NoKey) {
        RecoveryChange::Imported
    } else {
        RecoveryChange::Replaced
    };
    // Confirming the row notifies the fleet fingerprint publisher's store-write subscription.
    let kept = keep_key_after_baseline(
        surface,
        routes,
        &view.data_dir,
        key,
        change,
        KeepAudit { actor, files: &[] },
    );
    let store = surface.store();
    require_lease(store)?;
    kept?;
    read_commit_status(store, routes, view, expect_id, Refusal::Unfinished)
}

fn read_commit_status(
    store: &EncryptedStore,
    #[cfg_attr(not(test), allow(unused_variables))] routes: &RouteEpochs,
    view: &StatusView,
    expect_id: &str,
    read_refusal: Refusal,
) -> Result<Value, Refusal> {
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

#[cfg(test)]
mod daemon_tests {
    use super::*;
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        fs,
        path::Path,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc as blocking_channel, Mutex,
        },
    };

    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{
        admin_auth::AdminMacKey,
        audit::AuditOp,
        key::MasterKey,
        recovery::{
            encode_words, inject_wrap_file_fault, overwrite_confirmed_recovery_envelope_for_test,
            read_own_wrap_file, read_status, seal_export_file, seal_passkey_file, write_wrap_file,
            RecoveryChangeActor, RecoveryHealError, WrapFileFault, WrapRead,
        },
        test_support::{log_capture::CapturedLogs, TestTempDir},
        RefreshEngine,
    };
    use subc_protocol::{
        session::OperatorConfirmReply, Frame, FrameType, Principal, PROTOCOL_VERSION,
    };
    use tokio::sync::{mpsc, oneshot};

    use crate::{
        control_flags, handle_frame, health_report_with_usage,
        recovery_create_route::{no_key_confirmed, ConfirmHooks, NO_KEY_DETAIL},
        tests::tmp_surface_with_store,
        Egress, ModuleControlResponse,
    };

    const DESKTOP: u16 = 1;
    const SECOND_DESKTOP: u16 = 2;
    const JOIN: &str = "Use the recovery key from your other computers";
    const REPLACE: &str = "Replace the recovery key with the one from your other computers";
    const UNREADABLE: &str =
        "Replace the unreadable recovery key with the one from your other computers";
    const PASSWORD: &str = "test export password\né";
    const OTHER_ID: &str = "00000000000000000000000000000000";
    const UNFINISHED: (&str, &str) = ("recovery_change_unfinished", "transient");
    const STORE_ERROR: (&str, &str) = ("store_error", "transient");
    const BAD_PARAMS: (&str, &str) = ("invalid_params", "permanent");
    const BAD_FILE: (&str, &str) = ("recovery_file_invalid", "permanent");
    const BAD_INPUT: (&str, &str) = ("recovery_input_invalid", "permanent");
    const MISMATCH: (&str, &str) = ("recovery_key_mismatch", "permanent");
    const CHANGED: (&str, &str) = ("recovery_key_changed", "permanent");
    const REFUSE_CONFIRM: &str = "CREATE TRIGGER refuse_import_confirm BEFORE INSERT ON audit_log
        WHEN NEW.op = 'recovery_key_replaced'
        BEGIN SELECT RAISE(ABORT, 'fixture rejects confirm'); END";
    const ALLOW_CONFIRM: &str = "DROP TRIGGER refuse_import_confirm";

    type Answer = Result<OperatorConfirmReply, desktop_confirm::ConfirmFailure>;
    type Prompt = (OperatorConfirmRequest, oneshot::Sender<Answer>);

    struct Supervisor(mpsc::UnboundedSender<Prompt>);

    #[async_trait::async_trait]
    impl desktop_confirm::OperatorConfirmation for Supervisor {
        async fn confirm(&self, request: OperatorConfirmRequest) -> Answer {
            let (answer, response) = oneshot::channel();
            self.0.send((request, answer)).unwrap();
            response.await.unwrap()
        }
    }

    fn answer(sender: oneshot::Sender<Answer>, reply: Answer) {
        assert!(
            sender.send(reply).is_ok(),
            "route stopped awaiting confirmation"
        );
    }

    fn approve(sender: oneshot::Sender<Answer>) {
        answer(
            sender,
            Ok(
                serde_json::from_value(json!({"op":"operator.confirm", "outcome":"confirmed"}))
                    .unwrap(),
            ),
        );
    }

    struct Call {
        replies: mpsc::Receiver<Frame>,
        channel: u16,
    }

    impl Call {
        async fn frame(mut self) -> Frame {
            let frame = self.replies.recv().await.expect("route reply");
            assert_eq!(
                (frame.header.channel, frame.header.epoch, frame.header.corr),
                (self.channel, 1, 7)
            );
            assert!(
                self.replies.recv().await.is_none(),
                "second reply to one request"
            );
            frame
        }

        async fn result(self) -> Value {
            let frame = self.frame().await;
            assert_eq!(frame.header.ty, FrameType::Response);
            serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].take()
        }
    }

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<AdminSurface>,
        store: Arc<EncryptedStore>,
        routes: Arc<RouteEpochs>,
        prompts: mpsc::UnboundedReceiver<Prompt>,
        root: TestTempDir,
    }

    #[derive(PartialEq, Eq)]
    struct RecoveryFilesAndRows {
        rows: Vec<(String, Vec<u8>)>,
        wraps: BTreeMap<String, Vec<u8>>,
        audit_tip: Option<(i64, String)>,
    }

    impl Rig {
        fn new() -> Self {
            Self::with_hooks(|_| (ImportHooks::default(), ConfirmHooks::default()))
        }

        fn with_hooks(hooks: impl FnOnce(&Path) -> (ImportHooks, ConfirmHooks)) -> Self {
            let (surface, store, _, root) = tmp_surface_with_store(74);
            let (import_hooks, confirm_hooks) = hooks(root.path());
            let routes = RouteEpochs {
                8: confirm_hooks,
                9: import_hooks,
                ..Default::default()
            };
            Self::assemble(
                Arc::into_inner(surface).expect("owned test surface"),
                store,
                routes,
                root,
                None,
            )
        }

        fn assemble(
            surface: ReadSurface,
            store: Arc<EncryptedStore>,
            routes: RouteEpochs,
            root: TestTempDir,
            heal_detail: Option<RecoveryHealError>,
        ) -> Self {
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let key = master();
            let admin = AdminSurface::new(
                engine,
                AdminMacKey::derive(&key),
                credentials_core::vault_id_for(root.path()).unwrap(),
                key.key_id(),
            )
            .with_login_data_dir(root.path().to_path_buf());
            let (tx, prompts) = mpsc::unbounded_channel();
            admin.attach_desktop_confirmation(Arc::new(Supervisor(tx)));
            let surface =
                surface.with_recovery_health_details(heal_detail, no_key_confirmed(root.path()));
            let rig = Self {
                surface: Arc::new(surface),
                admin: Arc::new(admin),
                store,
                routes: Arc::new(routes),
                prompts,
                root,
            };
            rig.bind(DESKTOP, Some("alfonso-desktop"));
            rig.bind(SECOND_DESKTOP, Some("alfonso-desktop"));
            rig
        }

        fn dir(&self) -> &Path {
            self.root.path()
        }

        fn bind(&self, channel: u16, app: Option<&str>) {
            self.routes.install(channel, 1);
            self.admin.record_connector_bind(
                channel,
                1,
                Principal::Direct,
                "",
                app.map(str::to_owned),
                None,
                None,
                None,
            );
        }

        async fn dispatch(&self, method: &str, channel: u16, params: Value) -> Call {
            let (route, replies) = mpsc::channel(1);
            let (control, _rx) = mpsc::channel(1);
            let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                channel,
                1,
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
            Call { replies, channel }
        }

        async fn import(&self, params: Value) -> Call {
            self.dispatch(IMPORT, DESKTOP, params).await
        }

        async fn prompt(&mut self, call: &mut Call, summary: &str) -> oneshot::Sender<Answer> {
            let (request, answer) = tokio::select! {
                prompt = self.prompts.recv() => prompt.unwrap(),
                _ = call.replies.recv() => panic!("the route finished without an operator.confirm request"),
            };
            crate::operator_admission::assert_portable_summary(&request.summary);
            assert_eq!(
                serde_json::to_value(request).unwrap(),
                serde_json::to_value(OperatorConfirmRequest::new(summary, call.channel, 1))
                    .unwrap()
            );
            answer
        }

        async fn no_prompt<T>(&mut self, finish: impl std::future::Future<Output = T>) -> T {
            tokio::select! {
                biased;
                _ = self.prompts.recv() => panic!("unexpected operator.confirm request"),
                result = finish => result,
            }
        }

        async fn refuse(&mut self, call: Call, (code, class): (&str, &str)) {
            let mut expected = json!({"error":{"code":code,"class":class}});
            let group = match code {
                "recovery_input_invalid" | "recovery_file_invalid" => Some("input"),
                "recovery_busy" => Some("wait"),
                _ => None,
            };
            if let Some(group) = group {
                expected["error"]["detail"] =
                    json!({"causes":[{"code":code,"group":group,"started":"no"}]});
            }
            assert_eq!(self.no_prompt(call.result()).await, expected);
        }

        async fn approved_import(&mut self, params: Value, summary: &str) -> Call {
            let mut call = self.import(params).await;
            approve(self.prompt(&mut call, summary).await);
            call
        }

        async fn live_status(&mut self) -> Value {
            let call = self
                .dispatch(recovery_status_route::STATUS, DESKTOP, json!({}))
                .await;
            self.no_prompt(call.result()).await
        }

        fn keep(&self, key: &RecoveryKey, change: RecoveryChange) {
            self.store.stage_recovery_key(change, key).unwrap();
            self.store.publish_recovery_wrap(self.dir(), key).unwrap();
            self.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }

        fn overwrite_confirmed(&self, envelope: &[u8]) {
            assert_eq!(
                overwrite_confirmed_recovery_envelope_for_test(&self.sql(), envelope).unwrap(),
                1
            );
        }

        fn sql(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(self.dir().join("store.db")).unwrap()
        }

        fn wraps(&self) -> BTreeMap<String, Vec<u8>> {
            match fs::read_dir(self.dir().join("recovery")) {
                Ok(entries) => entries
                    .map(|entry| {
                        let entry = entry.unwrap();
                        (
                            entry.file_name().into_string().unwrap(),
                            fs::read(entry.path()).unwrap(),
                        )
                    })
                    .collect(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
                Err(error) => panic!("read recovery directory: {error}"),
            }
        }

        fn snapshot(&self) -> RecoveryFilesAndRows {
            let rows = self
                .sql()
                .prepare("SELECT name, envelope FROM vault_secrets ORDER BY name")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            RecoveryFilesAndRows {
                rows,
                wraps: self.wraps(),
                audit_tip: self.store.audit_tip().unwrap(),
            }
        }

        fn assert_unchanged(&self, before: &RecoveryFilesAndRows) {
            assert!(
                self.snapshot() == *before,
                "recovery row, wrap or audit tip changed"
            );
        }

        fn assert_cli_status(&self, id: Option<&str>, pending: bool) {
            let status = read_status(self.dir()).unwrap();
            assert_eq!(status.key_id.as_deref(), id);
            assert_eq!(status.change_pending, pending);
        }

        fn health(&self) -> String {
            let ModuleControlResponse::HealthCheck { detail, .. } =
                health_report_with_usage(&self.surface)
            else {
                panic!("expected a health report");
            };
            detail.unwrap_or_default()
        }

        fn assert_wrap_opens(&self, key: &RecoveryKey) {
            let WrapRead::Present(wrap) =
                read_own_wrap_file(self.dir(), self.store.key_id()).unwrap()
            else {
                panic!("expected a current wrap");
            };
            let words = encode_words(key);
            let decoded = read_words(|line| {
                line.push_str(words.expose());
                Ok(line.len())
            })
            .unwrap();
            assert!(
                wrap.open(&decoded)
                    .is_ok_and(|opened| opened.as_bytes() == master().as_bytes()),
                "the kept words did not open the master-key wrap"
            );
        }

        fn obsolete_wrap(&self) -> PathBuf {
            let obsolete = MasterKey::from_bytes([93; 32]);
            write_wrap_file(self.dir(), &old_key(), &obsolete).unwrap();
            self.dir().join("recovery").join(wrap_name(&obsolete))
        }

        fn assert_single_keep(
            &self,
            previous_rows: usize,
            op: credentials_core::audit::AuditOp,
            id: &str,
        ) -> i64 {
            let audit = self.store.read_audit(None).unwrap();
            assert_eq!(audit.len(), previous_rows + 1);
            let keep = audit.last().unwrap();
            assert_eq!(keep.op, op.as_str());
            assert_eq!(keep.actor, "operator_app:alfonso-desktop");
            assert_eq!(keep.payload_hash.as_deref(), Some(id));
            keep.ts_ms
        }

        fn audit_count(&self) -> usize {
            self.store.read_audit(None).unwrap().len()
        }

        fn restart(self) -> Self {
            let Self {
                surface,
                admin,
                store,
                routes,
                prompts,
                root,
            } = self;
            drop((surface, admin, store, routes, prompts));
            let descriptor = StorageDescriptor {
                module_id: credentials_core::contract::MODULE_ID.into(),
                storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: root.join("store.db").to_str().unwrap().into(),
                },
            };
            let store = Arc::new(
                EncryptedStore::open(open_sqlite(&descriptor).unwrap(), master()).unwrap(),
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
            Self::assemble(surface, store, RouteEpochs::default(), root, heal)
        }
    }

    fn master() -> MasterKey {
        MasterKey::from_bytes([74; 32])
    }

    fn wrap_name(master: &MasterKey) -> String {
        format!("master-key.{}.wrapped", master.key_id().to_hex())
    }

    fn imported_key() -> RecoveryKey {
        RecoveryKey::new([67; 32])
    }

    fn old_key() -> RecoveryKey {
        RecoveryKey::new([42; 32])
    }

    fn words(key: &RecoveryKey) -> Value {
        json!({"expect_id":recovery_key_id(key),"words":encode_words(key).expose()})
    }

    fn password_file(key: &RecoveryKey) -> Vec<u8> {
        seal_export_file(key, &Secret::new(PASSWORD.to_owned()))
            .unwrap()
            .to_vec()
    }

    fn password_params(id: &str, file: &[u8], password: &str) -> Value {
        json!({"expect_id":id,"password_file_b64url":URL_SAFE_NO_PAD.encode(file),"password":password})
    }

    fn passkey_file(key: &RecoveryKey) -> Vec<u8> {
        seal_passkey_file(
            key,
            b"test credential id",
            &[19; 32],
            &PrfOutput::new([23; 32]),
        )
        .unwrap()
    }

    fn passkey_params(id: &str, file: &[u8], prf: &[u8]) -> Value {
        json!({"expect_id":id,"passkey_file_b64url":URL_SAFE_NO_PAD.encode(file),"prf_output_b64url":URL_SAFE_NO_PAD.encode(prf)})
    }

    fn assert_success(reply: &Value, id: &str) {
        assert_eq!(reply["recovery_key_id"], id);
        assert_eq!(reply["recovery_change_pending"], false);
        assert_eq!(reply["recovery_key_unreadable"], false);
    }

    fn pause_once() -> (
        BlockingHook,
        oneshot::Receiver<()>,
        blocking_channel::Sender<()>,
    ) {
        let (entered, waiting) = oneshot::channel();
        let (release, resume) = blocking_channel::channel();
        let hold = Mutex::new(Some((entered, resume)));
        let hook = Box::new(move || {
            let first = hold.lock().unwrap().take();
            if let Some((entered, resume)) = first {
                let _ = entered.send(());
                let _ = resume.recv();
            }
        });
        (hook, waiting, release)
    }

    async fn reached(waiting: oneshot::Receiver<()>, call: &mut Call) {
        tokio::select! {
            reached = waiting => reached.unwrap(),
            _ = call.replies.recv() => panic!("the route finished before reaching the hook"),
        }
    }

    #[tokio::test]
    async fn admission_params_pending_and_source_errors_take_precedence_in_order() {
        let mut rig = Rig::new();
        let key = imported_key();
        rig.store
            .stage_recovery_key(RecoveryChange::Imported, &old_key())
            .unwrap();
        let before = rig.snapshot();
        rig.bind(SECOND_DESKTOP, None);
        let unstamped = rig.dispatch(IMPORT, SECOND_DESKTOP, json!({})).await;
        let frame = rig.no_prompt(unstamped.frame()).await;
        crate::assert_operator_carrier_required(frame.header.ty, &frame.body, IMPORT);

        let bound_to_another_caller = rig
            .import(json!({"enrollment_token": "fixture", "words": null}))
            .await;
        assert_eq!(
            rig.no_prompt(bound_to_another_caller.result()).await,
            crate::uniform_not_found()["result"]
        );
        let malformed = rig.import(json!({"expect_id":OTHER_ID,"words":null})).await;
        rig.refuse(malformed, BAD_PARAMS).await;
        let unopenable = rig
            .import(json!({"expect_id":OTHER_ID,"words":"not a phrase"}))
            .await;
        rig.refuse(unopenable, UNFINISHED).await;
        rig.assert_unchanged(&before);

        let mut rig = Rig::new();
        let before = rig.snapshot();
        rig.sql()
            .execute_batch("ALTER TABLE vault_secrets RENAME TO unavailable_vault_secrets")
            .unwrap();
        let unopenable = rig
            .import(json!({"expect_id":OTHER_ID,"words":"not a phrase"}))
            .await;
        rig.refuse(unopenable, STORE_ERROR).await;
        rig.sql()
            .execute_batch("ALTER TABLE unavailable_vault_secrets RENAME TO vault_secrets")
            .unwrap();
        let unopenable = rig
            .import(json!({"expect_id":OTHER_ID,"words":"not a phrase"}))
            .await;
        rig.refuse(unopenable, BAD_INPUT).await;
        let mut params = words(&key);
        params["expect_id"] = json!(OTHER_ID);
        let mismatch = rig.import(params).await;
        rig.refuse(mismatch, MISMATCH).await;
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn parameter_boundaries_and_base64_refuse_before_opening_or_prompting() {
        let mut rig = Rig::new();
        let before = rig.snapshot();
        let word_limit = "é".repeat(256);
        let password_limit = "é".repeat(2048);
        for (params, error) in [
            (json!({"expect_id":OTHER_ID,"words":word_limit}), BAD_INPUT),
            (
                json!({"expect_id":OTHER_ID,"words":word_limit + "a"}),
                BAD_PARAMS,
            ),
            (password_params(OTHER_ID, &[0], &password_limit), BAD_FILE),
            (
                password_params(OTHER_ID, &[0], &(password_limit + "a")),
                BAD_PARAMS,
            ),
        ] {
            let call = rig.import(params).await;
            rig.refuse(call, error).await;
        }
        for (len, error) in [(16_384, BAD_FILE), (16_385, BAD_PARAMS)] {
            let file = vec![0; len];
            for params in [
                password_params(OTHER_ID, &file, PASSWORD),
                passkey_params(OTHER_ID, &file, &[0; 32]),
            ] {
                let call = rig.import(params).await;
                rig.refuse(call, error).await;
            }
        }
        for (len, error) in [(31, BAD_PARAMS), (32, BAD_FILE), (33, BAD_PARAMS)] {
            let call = rig
                .import(passkey_params(OTHER_ID, &[0], &vec![0; len]))
                .await;
            rig.refuse(call, error).await;
        }
        for encoded in ["_w==", "_x", "/w"] {
            for (field, mut params) in [
                (
                    "password_file_b64url",
                    password_params(OTHER_ID, &[0], PASSWORD),
                ),
                (
                    "passkey_file_b64url",
                    passkey_params(OTHER_ID, &[0], &[0; 32]),
                ),
            ] {
                params[field] = json!(encoded);
                let call = rig.import(params).await;
                rig.refuse(call, BAD_PARAMS).await;
            }
        }
        let prefix = "A".repeat(42);
        for suffix in ["A=", "B", "/"] {
            let mut params = passkey_params(OTHER_ID, &[0], &[0; 32]);
            params["prf_output_b64url"] = json!(format!("{prefix}{suffix}"));
            let call = rig.import(params).await;
            rig.refuse(call, BAD_PARAMS).await;
        }
        for params in [
            json!(null),
            json!({"words":"phrase"}),
            json!({"expect_id":"0000000000000000000000000000000A","words":"phrase"}),
            json!({"expect_id":OTHER_ID,"words":"phrase","password_file_b64url":"AA","password":PASSWORD}),
            json!({"expect_id":OTHER_ID,"passkey_file_b64url":"AA","prf_output_b64url":URL_SAFE_NO_PAD.encode([0; 32]),"extra":true}),
        ] {
            let call = rig.import(params).await;
            rig.refuse(call, BAD_PARAMS).await;
        }
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn file_structure_and_authenticated_input_fail_at_distinct_steps() {
        let mut rig = Rig::new();
        let before = rig.snapshot();
        let key = imported_key();
        let id = recovery_key_id(&key);
        let export = password_file(&key);
        let passkey = passkey_file(&key);
        const KDF_START: usize = b"ck-recovery-export/v1\n".len();
        const SALT_START: usize = KDF_START + 13;
        const NONCE_START: usize = SALT_START + 16;
        const CIPHERTEXT_START: usize = NONCE_START + 24;
        let mut changed_kdf = export.clone();
        changed_kdf[KDF_START] ^= 1;

        for params in [
            password_params(&id, &export[..export.len() - 1], PASSWORD),
            password_params(&id, &changed_kdf, PASSWORD),
            passkey_params(&id, &passkey[..passkey.len() - 1], &[23; 32]),
        ] {
            let call = rig.import(params).await;
            rig.refuse(call, BAD_FILE).await;
        }
        for offset in [SALT_START, NONCE_START, CIPHERTEXT_START] {
            let mut altered = export.clone();
            altered[offset] ^= 1;
            let call = rig.import(password_params(&id, &altered, PASSWORD)).await;
            rig.refuse(call, BAD_INPUT).await;
        }
        let mut altered_passkey = passkey.clone();
        *altered_passkey.last_mut().unwrap() ^= 1;
        let extra_line = format!("{}\nextra", encode_words(&key).expose());
        for params in [
            password_params(&id, &export, "wrong password"),
            passkey_params(OTHER_ID, &passkey, &[24; 32]),
            passkey_params(&id, &altered_passkey, &[23; 32]),
            json!({"expect_id": id,"words":extra_line}),
        ] {
            let call = rig.import(params).await;
            rig.refuse(call, BAD_INPUT).await;
        }
        let call = rig
            .import(passkey_params(OTHER_ID, &passkey, &[23; 32]))
            .await;
        rig.refuse(call, MISMATCH).await;
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn supervisor_refusals_do_not_stage_or_write() {
        let mut rig = Rig::new();
        let before = rig.snapshot();
        for (provider_code, reason, code, class, group) in [
            (
                "operator_declined",
                Some("person"),
                "approval_declined",
                "permanent",
                Some("permission"),
            ),
            (
                "operator_presence_unavailable",
                Some("no_presence"),
                "approval_unavailable",
                "transient",
                Some("wait"),
            ),
            (
                "operator_request_not_permitted",
                None,
                "store_error",
                "transient",
                None,
            ),
            (
                "operator_summary_invalid",
                None,
                "store_error",
                "transient",
                None,
            ),
        ] {
            let mut call = rig.import(words(&imported_key())).await;
            let sender = rig.prompt(&mut call, JOIN).await;
            let provider = serde_json::from_value(json!({"code":provider_code,"message":"test supervisor refusal","detail":reason.map(|reason| json!({"reason":reason}))})).unwrap();
            answer(
                sender,
                Err(desktop_confirm::ConfirmFailure::Refused(provider)),
            );
            let mut expected = json!({"error":{"code":code,"class":class}});
            if let Some(reason) = reason {
                expected["error"]["reason"] = json!(reason);
            }
            if let Some(group) = group {
                expected["error"]["detail"] =
                    json!({"causes":[{"code":code,"group":group,"started":"no"}]});
            }
            assert_eq!(rig.no_prompt(call.result()).await, expected);
            rig.assert_unchanged(&before);
        }
    }

    #[tokio::test]
    async fn password_kdf_permit_is_not_held_while_operator_confirm_waits() {
        let (hook, waiting, release) = pause_once();
        let mut rig = Rig::with_hooks(|_| {
            (
                ImportHooks {
                    while_kdf_permit_held: Some(hook),
                    ..Default::default()
                },
                ConfirmHooks::default(),
            )
        });
        let key = imported_key();
        let id = recovery_key_id(&key);
        let file = password_file(&key);
        let params = password_params(&id, &file, PASSWORD);
        let before = rig.snapshot();
        let mut first = rig.import(params.clone()).await;
        rig.no_prompt(reached(waiting, &mut first)).await;

        let second = rig.dispatch(IMPORT, SECOND_DESKTOP, params.clone()).await;
        rig.refuse(second, ("recovery_busy", "transient")).await;
        let malformed = rig
            .dispatch(
                IMPORT,
                SECOND_DESKTOP,
                password_params(&id, &file[..file.len() - 1], PASSWORD),
            )
            .await;
        rig.refuse(malformed, BAD_FILE).await;
        rig.assert_unchanged(&before);

        release.send(()).unwrap();
        let pending_first = rig.prompt(&mut first, JOIN).await;
        let mut retry = rig.dispatch(IMPORT, SECOND_DESKTOP, params.clone()).await;
        let pending_retry = rig.prompt(&mut retry, JOIN).await;
        assert!(matches!(
            first.replies.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        rig.assert_unchanged(&before);

        for (call, sender) in [(first, pending_first), (retry, pending_retry)] {
            answer(
                sender,
                Err(desktop_confirm::ConfirmFailure::Unavailable("no_presence")),
            );
            assert_eq!(
                rig.no_prompt(call.result()).await,
                json!({"error":{"code":"approval_unavailable","class":"transient","reason":"no_presence",
                    "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}})
            );
        }
        let wrong = rig
            .import(password_params(&id, &file, "wrong password"))
            .await;
        rig.refuse(wrong, BAD_INPUT).await;
        rig.assert_unchanged(&before);
        let after_wrong = rig.approved_import(params, JOIN).await;
        assert_success(&rig.no_prompt(after_wrong.result()).await, &id);
    }

    #[tokio::test]
    async fn preflight_checks_again_for_pending_and_refuses_a_read_error_without_prompting() {
        for (plant_pending, wrong_id, refusal) in [
            (true, false, UNFINISHED),
            (true, true, MISMATCH),
            (false, false, STORE_ERROR),
        ] {
            let (hook, waiting, release) = pause_once();
            let mut rig = Rig::with_hooks(|_| {
                (
                    ImportHooks {
                        while_kdf_permit_held: Some(hook),
                        ..Default::default()
                    },
                    ConfirmHooks::default(),
                )
            });
            rig.keep(&old_key(), RecoveryChange::Created);
            let original = rig.snapshot();
            let key = imported_key();
            let id = recovery_key_id(&key);
            let params = password_params(
                if wrong_id { OTHER_ID } else { &id },
                &password_file(&key),
                PASSWORD,
            );
            let mut call = rig.import(params).await;
            rig.no_prompt(reached(waiting, &mut call)).await;
            if plant_pending {
                rig.store
                    .stage_recovery_key(RecoveryChange::Replaced, &old_key())
                    .unwrap();
            } else {
                rig.sql()
                    .execute_batch("ALTER TABLE audit_log RENAME TO unavailable_audit_log")
                    .unwrap();
            }
            if plant_pending {
                let before = rig.snapshot();
                release.send(()).unwrap();
                rig.refuse(call, refusal).await;
                rig.assert_unchanged(&before);
                rig.assert_cli_status(Some(&recovery_key_id(&old_key())), true);
            } else {
                release.send(()).unwrap();
                rig.refuse(call, refusal).await;
                rig.sql()
                    .execute_batch("ALTER TABLE unavailable_audit_log RENAME TO audit_log")
                    .unwrap();
                rig.assert_unchanged(&original);
            }
        }
    }

    async fn succeeds_on_each_baseline(key: &RecoveryKey, params: Value) {
        let id = recovery_key_id(key);
        let unreadable_detail = RecoveryHealError::UnopenableConfirmed.health_detail();
        for (summary, cleared_detail, op) in [
            (JOIN, Some(NO_KEY_DETAIL), AuditOp::RecoveryKeyImported),
            (REPLACE, None, AuditOp::RecoveryKeyReplaced),
            (
                UNREADABLE,
                Some(unreadable_detail),
                AuditOp::RecoveryKeyReplaced,
            ),
        ] {
            let mut rig = Rig::new();
            if summary != JOIN {
                rig.keep(&old_key(), RecoveryChange::Created);
                if summary == UNREADABLE {
                    rig.overwrite_confirmed(b"unopenable confirmed row");
                }
                rig = rig.restart();
                rig.obsolete_wrap();
                assert_eq!(rig.wraps().len(), 2);
            }
            let before = rig.live_status().await;
            assert_eq!(before["recovery_key_unreadable"], summary == UNREADABLE);
            assert_eq!(
                before["recovery_key_id"],
                if summary == REPLACE {
                    json!(recovery_key_id(&old_key()))
                } else {
                    Value::Null
                }
            );
            if let Some(detail) = cleared_detail {
                assert!(rig.health().contains(detail));
            }
            let audit_count = rig.audit_count();
            let imported = rig.approved_import(params.clone(), summary).await;
            let reply = rig.no_prompt(imported.result()).await;
            assert_success(&reply, &id);
            assert_eq!(reply, rig.live_status().await);
            rig.assert_cli_status(Some(&id), false);
            rig.assert_wrap_opens(key);
            assert_eq!(
                rig.wraps().into_keys().collect::<Vec<_>>(),
                [wrap_name(&master())]
            );
            assert_eq!(
                reply["kept_at_ms"],
                rig.assert_single_keep(audit_count, op, &id)
            );
            if let Some(detail) = cleared_detail {
                assert!(!rig.health().contains(detail));
            }
        }
    }

    #[tokio::test]
    async fn words_join_and_replace_readable_and_unreadable_keys() {
        let key = imported_key();
        succeeds_on_each_baseline(&key, words(&key)).await;
    }

    #[tokio::test]
    async fn password_file_joins_and_replaces_readable_and_unreadable_keys() {
        let key = imported_key();
        let params = password_params(&recovery_key_id(&key), &password_file(&key), PASSWORD);
        succeeds_on_each_baseline(&key, params).await;
    }

    #[tokio::test]
    async fn desktop_sealed_passkey_file_joins_and_replaces_readable_and_unreadable_keys() {
        use crate::recovery_passkey_route::{PREPARE, SEAL};

        let key = imported_key();
        let mut sender = Rig::new();
        sender.keep(&key, RecoveryChange::Created);
        let prepare = sender.dispatch(PREPARE, DESKTOP, json!({})).await;
        let prepared = sender.no_prompt(prepare.result()).await;
        let mut seal = sender
            .dispatch(
                SEAL,
                DESKTOP,
                json!({
                    "request_id": prepared["request_id"],
                    "credential_id_b64url": URL_SAFE_NO_PAD.encode(b"desktop test credential"),
                    "prf_output_b64url": URL_SAFE_NO_PAD.encode([23; 32]),
                }),
            )
            .await;
        approve(
            sender
                .prompt(&mut seal, "Make a recovery file that your passkey opens")
                .await,
        );
        let sealed = sender.no_prompt(seal.result()).await;
        let params = json!({
            "expect_id": sealed["recovery_key_id"],
            "passkey_file_b64url": sealed["file_b64url"],
            "prf_output_b64url": URL_SAFE_NO_PAD.encode([23; 32]),
        });
        succeeds_on_each_baseline(&key, params).await;
    }

    #[tokio::test]
    async fn phone_sealed_passkey_file_joins_and_replaces_readable_and_unreadable_keys() {
        // The live phone-seal fixture preserves the file emitted by the phone route.
        let fixture: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/recovery-passkey-phone-v2/seal.success.json"
        ))
        .unwrap();
        let key = RecoveryKey::new(std::array::from_fn(|i| i as u8));
        let prf: [u8; 32] = std::array::from_fn(|i| 32 + i as u8);
        let params = json!({
            "expect_id": fixture["result"]["recovery_key_id"],
            "passkey_file_b64url": fixture["result"]["file_b64url"],
            "prf_output_b64url": URL_SAFE_NO_PAD.encode(prf),
        });
        succeeds_on_each_baseline(&key, params).await;
    }

    #[tokio::test]
    async fn already_kept_returns_live_status_without_a_check_or_write() {
        let mut rig = Rig::new();
        let key = imported_key();
        rig.keep(&key, RecoveryChange::Created);
        rig.obsolete_wrap();
        let before = rig.snapshot();
        let call = rig.import(words(&key)).await;
        let reply = rig.no_prompt(call.result()).await;
        assert_success(&reply, &recovery_key_id(&key));
        assert_eq!(reply, rig.live_status().await);
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn a_readable_id_change_or_unreadable_digest_change_during_confirmation_refuses() {
        for unreadable in [false, true] {
            let mut rig = Rig::new();
            rig.keep(&old_key(), RecoveryChange::Created);
            let summary = if unreadable {
                rig.overwrite_confirmed(b"first unreadable row");
                UNREADABLE
            } else {
                REPLACE
            };
            let mut call = rig.import(words(&imported_key())).await;
            let sender = rig.prompt(&mut call, summary).await;
            if unreadable {
                rig.overwrite_confirmed(b"different unreadable row");
            } else {
                rig.keep(&RecoveryKey::new([84; 32]), RecoveryChange::Replaced);
            }
            let before = rig.snapshot();
            approve(sender);
            rig.refuse(call, CHANGED).await;
            rig.assert_unchanged(&before);
        }
    }

    #[tokio::test]
    async fn pending_change_during_confirmation_precedes_the_already_kept_exit() {
        let mut rig = Rig::new();
        let key = imported_key();
        let mut call = rig.import(words(&key)).await;
        let sender = rig.prompt(&mut call, JOIN).await;
        rig.keep(&key, RecoveryChange::Imported);
        rig.store
            .stage_recovery_key(RecoveryChange::Replaced, &old_key())
            .unwrap();
        let before = rig.snapshot();
        approve(sender);
        rig.refuse(call, UNFINISHED).await;
        rig.assert_unchanged(&before);
    }

    fn observe_fence(store: &EncryptedStore, dir: &Path) {
        assert_eq!(
            rusqlite::Connection::open(dir.join("store.db"))
                .unwrap()
                .execute(
                    "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
                    []
                )
                .unwrap(),
            1
        );
        assert!(
            !store.is_fenced_out(),
            "lease change has not reached the old writer"
        );
        assert!(store.discard_pending_recovery_key().is_err());
        assert!(store.is_fenced_out(), "a rejected write latched the fence");
    }

    #[tokio::test]
    async fn observed_fence_precedes_both_changed_baseline_and_already_kept_at_commit() {
        for already_kept in [false, true] {
            let (hook, waiting, release) = pause_once();
            let mut rig = Rig::with_hooks(|_| {
                (
                    ImportHooks {
                        before_lock: Some(hook),
                        ..Default::default()
                    },
                    ConfirmHooks::default(),
                )
            });
            let key = imported_key();
            let mut call = rig.approved_import(words(&key), JOIN).await;
            rig.no_prompt(reached(waiting, &mut call)).await;
            let kept = if already_kept { key } else { old_key() };
            rig.keep(&kept, RecoveryChange::Imported);
            let before = rig.snapshot();
            observe_fence(&rig.store, rig.dir());
            release.send(()).unwrap();
            rig.refuse(call, UNFINISHED).await;
            rig.assert_unchanged(&before);
            rig.assert_cli_status(Some(&recovery_key_id(&kept)), false);
        }
    }

    fn count_stages(stages: &Arc<AtomicUsize>) -> ConfirmHooks {
        let stages = Arc::clone(stages);
        let mut hooks = ConfirmHooks::default();
        hooks.after_stage = Some(Box::new(move |_| {
            stages.fetch_add(1, Ordering::SeqCst);
        }));
        hooks
    }

    #[tokio::test]
    async fn double_submit_by_words_keeps_once_and_both_calls_return_the_new_status() {
        let (hook, waiting, release) = pause_once();
        let stages = Arc::new(AtomicUsize::new(0));
        let mut rig = Rig::with_hooks(|_| {
            (
                ImportHooks {
                    before_lock: Some(hook),
                    ..Default::default()
                },
                count_stages(&stages),
            )
        });
        let key = imported_key();
        let id = recovery_key_id(&key);
        let audit_count = rig.audit_count();
        let mut first = rig.approved_import(words(&key), JOIN).await;
        rig.no_prompt(reached(waiting, &mut first)).await;
        let mut second = rig.dispatch(IMPORT, SECOND_DESKTOP, words(&key)).await;
        approve(rig.prompt(&mut second, JOIN).await);
        let second_reply = rig.no_prompt(second.result()).await;
        assert_success(&second_reply, &id);
        let kept = rig.snapshot();
        release.send(()).unwrap();
        assert_eq!(rig.no_prompt(first.result()).await, second_reply);
        rig.assert_unchanged(&kept);
        assert_eq!(stages.load(Ordering::SeqCst), 1);
        rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyImported, &id);
        rig.assert_wrap_opens(&key);
        assert_eq!(rig.wraps().len(), 1);
    }

    #[tokio::test]
    async fn retirement_before_handoff_drops_the_import_without_writing() {
        let mut rig = Rig::with_hooks(|_| {
            (
                ImportHooks {
                    before_handoff: Some(|routes| routes.install(DESKTOP, 2)),
                    ..Default::default()
                },
                ConfirmHooks::default(),
            )
        });
        let before = rig.snapshot();
        let mut call = rig.approved_import(words(&imported_key()), JOIN).await;
        assert!(rig.no_prompt(call.replies.recv()).await.is_none());
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn retirement_after_scheduling_loses_the_reply_but_commits_once() {
        let (hook, waiting, release) = pause_once();
        let stages = Arc::new(AtomicUsize::new(0));
        let mut rig = Rig::with_hooks(|_| {
            (
                ImportHooks {
                    before_lock: Some(hook),
                    ..Default::default()
                },
                count_stages(&stages),
            )
        });
        let key = imported_key();
        let id = recovery_key_id(&key);
        let audit_count = rig.audit_count();
        let mut call = rig.approved_import(words(&key), JOIN).await;
        rig.no_prompt(reached(waiting, &mut call)).await;
        rig.routes.install(DESKTOP, 2);
        release.send(()).unwrap();
        assert!(rig.no_prompt(call.replies.recv()).await.is_none());
        assert_eq!(stages.load(Ordering::SeqCst), 1);
        rig.assert_cli_status(Some(&id), false);
        rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyImported, &id);
        let before = rig.snapshot();
        let resend = rig.dispatch(IMPORT, SECOND_DESKTOP, words(&key)).await;
        assert_success(&rig.no_prompt(resend.result()).await, &id);
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn failed_commit_status_read_after_writing_is_unfinished_then_resends_without_a_check() {
        let fail = Arc::new(AtomicBool::new(true));
        let mut rig = Rig::with_hooks(|_| {
            let fail = Arc::clone(&fail);
            (
                ImportHooks {
                    fail_commit_status_read: Some(Box::new(move || fail.load(Ordering::SeqCst))),
                    ..Default::default()
                },
                ConfirmHooks::default(),
            )
        });
        let key = imported_key();
        let id = recovery_key_id(&key);
        let audit_count = rig.audit_count();
        let call = rig.approved_import(words(&key), JOIN).await;
        rig.refuse(call, UNFINISHED).await;
        rig.assert_cli_status(Some(&id), false);
        rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyImported, &id);
        let before = rig.snapshot();
        fail.store(false, Ordering::SeqCst);
        let resend = rig.import(words(&key)).await;
        let reply = rig.no_prompt(resend.result()).await;
        assert_success(&reply, &id);
        assert_eq!(reply, rig.live_status().await);
        rig.assert_unchanged(&before);
    }

    #[tokio::test]
    async fn failed_commit_status_read_on_already_kept_exit_is_store_error_without_writing() {
        let mut rig = Rig::with_hooks(|_| {
            (
                ImportHooks {
                    fail_commit_status_read: Some(Box::new(|| true)),
                    ..Default::default()
                },
                ConfirmHooks::default(),
            )
        });
        let key = imported_key();
        let mut call = rig.import(words(&key)).await;
        let sender = rig.prompt(&mut call, JOIN).await;
        rig.keep(&key, RecoveryChange::Imported);
        let before = rig.snapshot();
        approve(sender);
        rig.refuse(call, STORE_ERROR).await;
        rig.assert_unchanged(&before);
        rig.assert_cli_status(Some(&recovery_key_id(&key)), false);
    }

    #[tokio::test]
    async fn stage_failure_rolls_back_without_publishing_or_pruning() {
        let mut rig = Rig::new();
        let old = old_key();
        let id = recovery_key_id(&old);
        rig.keep(&old, RecoveryChange::Created);
        rig.obsolete_wrap();
        let before = rig.snapshot();
        rig.sql()
            .execute_batch(
                "CREATE TRIGGER reject_import_stage BEFORE INSERT ON vault_secrets
            BEGIN SELECT RAISE(ABORT, 'fixture rejects stage'); END",
            )
            .unwrap();
        let failed = rig.approved_import(words(&imported_key()), REPLACE).await;
        rig.refuse(failed, STORE_ERROR).await;
        rig.assert_unchanged(&before);
        rig.assert_cli_status(Some(&id), false);
        rig.sql()
            .execute_batch("DROP TRIGGER reject_import_stage")
            .unwrap();
        let restarted = rig.restart();
        restarted.assert_cli_status(Some(&id), false);
        restarted.assert_wrap_opens(&old);
    }

    #[tokio::test]
    async fn publication_error_after_rename_retries_or_leaves_pending_for_restart() {
        for retry_succeeds in [true, false] {
            let fault = Arc::new(Mutex::new(None));
            let attempted_retry = Arc::new(AtomicBool::new(false));
            let mut rig = Rig::with_hooks(|dir| {
                let dir = dir.to_path_buf();
                let stage_fault = Arc::clone(&fault);
                let retry_fault = Arc::clone(&fault);
                let attempted_retry = Arc::clone(&attempted_retry);
                let mut hooks = ConfirmHooks::default();
                hooks.after_stage = Some(Box::new(move |store| {
                    assert!(store.has_pending_recovery_key().unwrap());
                    *stage_fault.lock().unwrap() = Some(inject_wrap_file_fault(
                        &dir,
                        WrapFileFault::ParentSyncAfterRename,
                    ));
                }));
                hooks.after_first_publish_error = Some(Box::new(move || {
                    attempted_retry.store(true, Ordering::SeqCst);
                    if retry_succeeds {
                        drop(retry_fault.lock().unwrap().take());
                    }
                }));
                (ImportHooks::default(), hooks)
            });
            let old = old_key();
            let key = imported_key();
            let old_id = recovery_key_id(&old);
            let id = recovery_key_id(&key);
            rig.keep(&old, RecoveryChange::Created);
            let obsolete = rig.obsolete_wrap();
            let audit_count = rig.audit_count();
            let call = rig.approved_import(words(&key), REPLACE).await;
            if retry_succeeds {
                assert_success(&rig.no_prompt(call.result()).await, &id);
                rig.assert_cli_status(Some(&id), false);
                rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyReplaced, &id);
                assert!(!obsolete.exists());
            } else {
                rig.refuse(call, UNFINISHED).await;
                rig.assert_cli_status(Some(&old_id), true);
                assert_eq!(rig.audit_count(), audit_count);
                assert!(obsolete.exists());
            }
            assert!(
                attempted_retry.load(Ordering::SeqCst),
                "publication must try to recover from its first failure"
            );
            rig.assert_wrap_opens(&key);
            drop(fault.lock().unwrap().take());
            let restarted = rig.restart();
            restarted.assert_cli_status(Some(&id), false);
            restarted.assert_wrap_opens(&key);
        }
    }

    #[tokio::test]
    async fn failed_confirm_heal_can_keep_discard_or_leave_the_change_pending() {
        #[derive(Clone, Copy)]
        enum Heal {
            Keep,
            Discard,
            Pending,
        }
        for outcome in [Heal::Keep, Heal::Discard, Heal::Pending] {
            let reached_heal = Arc::new(AtomicBool::new(false));
            let mut rig = Rig::with_hooks(|dir| {
                let dir = dir.to_path_buf();
                let reached_heal = Arc::clone(&reached_heal);
                let mut hooks = ConfirmHooks::default();
                hooks.before_heal = Some(Box::new(move || {
                    reached_heal.store(true, Ordering::SeqCst);
                    if matches!(outcome, Heal::Keep) {
                        rusqlite::Connection::open(dir.join("store.db"))
                            .unwrap()
                            .execute_batch(ALLOW_CONFIRM)
                            .unwrap();
                    } else if matches!(outcome, Heal::Discard) {
                        write_wrap_file(&dir, &old_key(), &master()).unwrap();
                    }
                }));
                (ImportHooks::default(), hooks)
            });
            let old = old_key();
            let key = imported_key();
            let old_id = recovery_key_id(&old);
            let id = recovery_key_id(&key);
            rig.keep(&old, RecoveryChange::Created);
            let obsolete = rig.obsolete_wrap();
            rig.sql().execute_batch(REFUSE_CONFIRM).unwrap();
            let audit_count = rig.audit_count();
            let call = rig.approved_import(words(&key), REPLACE).await;
            let (restarted_id, reopened_with) = match outcome {
                Heal::Keep => {
                    assert_success(&rig.no_prompt(call.result()).await, &id);
                    rig.assert_cli_status(Some(&id), false);
                    rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyReplaced, &id);
                    assert!(!obsolete.exists());
                    (&id, &key)
                }
                Heal::Discard => {
                    rig.refuse(call, STORE_ERROR).await;
                    rig.assert_cli_status(Some(&old_id), false);
                    assert!(obsolete.exists());
                    assert_eq!(rig.audit_count(), audit_count);
                    rig.sql().execute_batch(ALLOW_CONFIRM).unwrap();
                    (&old_id, &old)
                }
                Heal::Pending => {
                    rig.refuse(call, UNFINISHED).await;
                    rig.assert_cli_status(Some(&old_id), true);
                    assert!(obsolete.exists());
                    assert_eq!(rig.audit_count(), audit_count);
                    assert!(rig.health().contains(RecoveryHealError::Io.health_detail()));
                    rig.sql().execute_batch(ALLOW_CONFIRM).unwrap();
                    (&id, &key)
                }
            };
            assert!(
                reached_heal.load(Ordering::SeqCst),
                "confirm failure must run heal"
            );
            rig.assert_wrap_opens(reopened_with);
            let restarted = rig.restart();
            restarted.assert_cli_status(Some(restarted_id), false);
            restarted.assert_wrap_opens(reopened_with);
        }
    }

    #[tokio::test]
    async fn fence_observed_after_staging_prevents_publication_and_restart_keeps_old_words() {
        let mut rig = Rig::with_hooks(|dir| {
            let dir = dir.to_path_buf();
            let mut hooks = ConfirmHooks::default();
            hooks.after_stage = Some(Box::new(move |store| {
                assert!(store.has_pending_recovery_key().unwrap());
                observe_fence(store, &dir);
            }));
            (ImportHooks::default(), hooks)
        });
        let old = old_key();
        let id = recovery_key_id(&old);
        rig.keep(&old, RecoveryChange::Created);
        rig.obsolete_wrap();
        let before = rig.snapshot();
        let call = rig.approved_import(words(&imported_key()), REPLACE).await;
        rig.refuse(call, UNFINISHED).await;
        rig.assert_cli_status(Some(&id), true);
        let after = rig.snapshot();
        assert_eq!(after.rows.len(), before.rows.len() + 1);
        assert!(after.wraps == before.wraps);
        assert_eq!(after.audit_tip, before.audit_tip);
        assert!(rig.store.is_fenced_out());
        let restarted = rig.restart();
        restarted.assert_cli_status(Some(&id), false);
        restarted.assert_wrap_opens(&old);
    }

    thread_local! {
        static PRUNE_SUBSCRIBER: RefCell<Option<tracing::dispatcher::DefaultGuard>> = const { RefCell::new(None) };
    }

    #[tokio::test]
    async fn prune_failure_leaves_an_obsolete_wrap_but_warns_and_returns_success() {
        let logs = CapturedLogs::new();
        let mut rig = Rig::with_hooks(|_| {
            let logs = logs.clone();
            // The stage and status hooks delimit warning capture on the blocking commit thread.
            let mut hooks = ConfirmHooks::default();
            hooks.after_stage = Some(Box::new(move |_| {
                PRUNE_SUBSCRIBER.with(|slot| {
                    assert!(slot.borrow_mut().replace(logs.on_this_thread()).is_none());
                })
            }));
            (
                ImportHooks {
                    fail_commit_status_read: Some(Box::new(|| {
                        PRUNE_SUBSCRIBER.with(|slot| drop(slot.borrow_mut().take()));
                        false
                    })),
                    ..Default::default()
                },
                hooks,
            )
        });
        rig.keep(&old_key(), RecoveryChange::Created);
        let obsolete = rig.obsolete_wrap();
        fs::remove_file(&obsolete).unwrap();
        fs::create_dir(&obsolete).unwrap();
        let key = imported_key();
        let id = recovery_key_id(&key);
        let audit_count = rig.audit_count();
        let call = rig.approved_import(words(&key), REPLACE).await;
        assert_success(&rig.no_prompt(call.result()).await, &id);
        let warnings = logs.lines_where(|line| {
            line.target == "claustrum.recovery" && line.level == tracing::Level::WARN
        });
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(obsolete.is_dir());
        rig.assert_single_keep(audit_count, AuditOp::RecoveryKeyReplaced, &id);
        rig.assert_cli_status(Some(&id), false);
        rig.assert_wrap_opens(&key);
    }

    #[tokio::test]
    async fn running_fingerprint_publisher_sends_the_replaced_key_id() {
        use crate::{
            federation::{
                hub::{stand_in::StandIn, Hub, HubEvent, HubWatch, RECOVERY_KEY},
                hub_recovery_key,
            },
            hub_tasks::AbortOnDrop,
            tests::federation_fixture_support::wait_for_signal,
        };
        use base64::engine::general_purpose::STANDARD;
        use credentials_core::{
            fleet::RECORD_KEY_ID,
            record::{CredentialKind, VaultRecord},
        };

        async fn next_fingerprint(events: &mut dyn HubWatch) -> Value {
            loop {
                if let HubEvent::Entry(entry) =
                    wait_for_signal(events.next()).await.unwrap().unwrap()
                {
                    let signed: Value = serde_json::from_slice(&entry.value).unwrap();
                    let body: Value =
                        serde_json::from_str(signed["body"].as_str().unwrap()).unwrap();
                    return body["recovery_key_id"].clone();
                }
            }
        }

        let mut rig = Rig::new();
        let old = old_key();
        rig.keep(&old, RecoveryChange::Created);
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
        let peer = hub.client("22222222222222222222222222222222");
        let mut events = peer.watch_bucket(RECOVERY_KEY).await.unwrap();
        let (_resets, reset_rx) = tokio::sync::watch::channel(());
        let _task = AbortOnDrop(tokio::spawn(hub_recovery_key::publish(
            Arc::clone(&rig.store),
            Arc::new(hub.client("11111111111111111111111111111111")),
            reset_rx,
        )));
        assert_eq!(
            next_fingerprint(events.as_mut()).await,
            recovery_key_id(&old)
        );
        let key = imported_key();
        let id = recovery_key_id(&key);
        let call = rig.approved_import(words(&key), REPLACE).await;
        assert_success(&rig.no_prompt(call.result()).await, &id);
        assert_eq!(next_fingerprint(events.as_mut()).await, id);
    }
}
