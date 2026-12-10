use super::*;

#[cfg(debug_assertions)]
mod samples {
    include!("recovery_file_choice_samples.rs");
}
use crate::{
    recovery_file_route::{password_file_request, FileHooks, KEY_WORDS, PASSWORD_FILE_CREATE},
    recovery_passkey_route as passkey,
    recovery_status_route::STATUS,
};
use credentials_core::{
    audit::{AlarmReason, AuditEntry},
    recovery::{seal_export_file, ExportFile, PasskeyFile},
    secret::Secret,
};

const PASSWORD: &str = "fixture-password";
const PASSWORD_PROMPT: &str = "Make a password-protected file of this vault's recovery key";
const WORDS_PROMPT: &str = "Show this vault's recovery key words";
const PASSKEY_CREDENTIAL: [u8; 3] = [1, 2, 3];
const PASSKEY_PRF: [u8; 32] = [19; 32];

fn rig_at(configure: impl FnOnce(&Path) -> RouteEpochs) -> Rig {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = TestTempDir::new(format!(
        "ck-recovery-file-choice-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = Arc::new(EncryptedStore::open(sqlite, master_key()).unwrap());
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let surface = ReadSurface::new(
        engine,
        crate::limiter::FetchLimiter::new(Default::default()),
    );
    let routes = configure(root.path());
    Rig::with_routes(surface, store, root, routes, None)
}

fn fresh_rig() -> Rig {
    rig_at(|_| RouteEpochs::default())
}

async fn request(rig: &Rig, method: &str, params: Value) -> mpsc::Receiver<Frame> {
    rig.dispatch(method, DESKTOP, 1, params).await
}

async fn without_prompt(
    replies: mpsc::Receiver<Frame>,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) -> Value {
    with_hang_guard("the route reply without approval", async {
        tokio::select! {
            reply = result(replies, 1) => reply,
            _ = prompts.recv() => panic!("the route asked an unexpected approval prompt"),
        }
    })
    .await
}

fn pause_password_seal() -> (FileHooks, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (started, worker_started) = oneshot::channel();
    let (release, worker_release) = oneshot::channel();
    let signals = Mutex::new(Some((started, worker_release)));
    let hooks = FileHooks {
        before_password_seal: Some(Box::new(move || {
            let (started, worker_release) = signals.lock().unwrap().take().unwrap();
            // A failed assertion drops the release sender so the runtime can shut down.
            started.send(()).is_ok() && worker_release.blocking_recv().is_ok()
        })),
        ..Default::default()
    };
    (hooks, worker_started, release)
}

fn password_params(create: &Value) -> Value {
    json!({"create_request_id": create["request_id"], "password": PASSWORD})
}

fn seal_params(prepared: &Value) -> Value {
    json!({
        "request_id": prepared["request_id"],
        "credential_id_b64url": URL_SAFE_NO_PAD.encode(PASSKEY_CREDENTIAL),
        "prf_output_b64url": URL_SAFE_NO_PAD.encode(PASSKEY_PRF),
    })
}

async fn passkey_prepare(
    rig: &Rig,
    create: &Value,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) -> Value {
    without_prompt(
        request(
            rig,
            passkey::PREPARE,
            json!({"create_request_id": create["request_id"]}),
        )
        .await,
        prompts,
    )
    .await
}

async fn passkey_file(
    rig: &Rig,
    create: &Value,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) -> Value {
    let prepared = passkey_prepare(rig, create, prompts).await;
    assert_eq!(prepared["recovery_key_id"], create["recovery_key_id"]);
    without_prompt(
        request(rig, passkey::SEAL, seal_params(&prepared)).await,
        prompts,
    )
    .await
}

fn file_bytes(reply: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(reply["file_b64url"].as_str().expect("sealed file reply"))
        .unwrap()
}

fn assert_password_file(file: &Value, id: &str, password: &str) {
    assert_eq!(file["recovery_key_id"], id);
    assert_eq!(
        file["file_name"],
        format!("cortexkit-recovery-{}-password.ckrec", &id[..8])
    );
    let key = ExportFile::from_bytes(file_bytes(file))
        .unwrap()
        .open(&Secret::new(password.into()))
        .unwrap();
    assert_eq!(recovery_key_id(&key), id);
}

async fn status(rig: &Rig) -> Value {
    result(request(rig, STATUS, json!({})).await, 1).await
}

fn assert_no_file_times(status: &Value) {
    for kind in ["passkey_file_made_at_ms", "password_file_made_at_ms"] {
        assert_eq!(status.get(kind), Some(&Value::Null));
    }
}

fn assert_audit(rig: &Rig, id: &str, actor: &str, names: &[&str]) -> Vec<AuditEntry> {
    let mut rows = rig.store.read_audit(None).unwrap();
    rows.sort_by_key(|row| row.seq);
    assert_eq!(
        rows.iter().map(|row| row.op.as_str()).collect::<Vec<_>>(),
        names
    );
    for row in &rows {
        assert_eq!(row.payload_hash.as_deref(), Some(id));
        assert_eq!(row.actor, actor);
        assert!(row.alarm);
        assert_eq!(
            row.alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
    }
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
    rows
}

#[tokio::test]
async fn both_file_kinds_open_to_prepared_key_and_only_confirm_records_them() {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    let id = create["recovery_key_id"].as_str().unwrap();
    let password = without_prompt(
        request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
        &mut prompts,
    )
    .await;
    assert_password_file(&password, id, PASSWORD);
    let passkey = passkey_file(&rig, &create, &mut prompts).await;
    let opened = PasskeyFile::from_bytes(file_bytes(&passkey))
        .unwrap()
        .open(&Secret::new(PASSKEY_PRF))
        .unwrap();
    assert_eq!(recovery_key_id(&opened), id);
    assert_eq!(passkey["recovery_key_id"], id);
    let before = status(&rig).await;
    assert!(before["recovery_key_id"].is_null());
    assert_no_file_times(&before);
    assert!(rig.store.read_audit(None).unwrap().is_empty());

    // Neither file nor confirm asks for another check.
    assert_eq!(
        without_prompt(request(&rig, CONFIRM, params(&create)).await, &mut prompts).await
            ["recovery_key_id"],
        id
    );
    let rows = assert_audit(
        &rig,
        id,
        "operator_app:alfonso-desktop",
        &[
            "recovery_key_created",
            "recovery_key_exported",
            "recovery_key_passkey_exported",
        ],
    );
    let after = status(&rig).await;
    assert_eq!(after["recovery_key_id"], id);
    assert_eq!(after["password_file_made_at_ms"], rows[1].ts_ms);
    assert_eq!(after["passkey_file_made_at_ms"], rows[2].ts_ms);
}

#[tokio::test]
async fn abandoned_create_files_leave_no_audit_or_status_evidence() {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    assert!(without_prompt(
        request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
        &mut prompts
    )
    .await["file_b64url"]
        .is_string());
    assert!(passkey_file(&rig, &create, &mut prompts).await["file_b64url"].is_string());
    let rig = rig.restart();
    rig.assert_status(None, false);
    assert_no_file_times(&status(&rig).await);
    assert!(rig.store.read_audit(None).unwrap().is_empty());
}

#[tokio::test]
async fn shared_file_limit_accepts_eight_refuses_nine_and_preserves_create() {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    for _ in 0..7 {
        assert!(passkey_file(&rig, &create, &mut prompts).await["file_b64url"].is_string());
    }
    assert!(without_prompt(
        request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
        &mut prompts
    )
    .await["file_b64url"]
        .is_string());
    assert_refusal(
        passkey_file(&rig, &create, &mut prompts).await,
        "file_limit_reached",
        "permanent",
    );
    assert_refusal(
        without_prompt(
            request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
            &mut prompts,
        )
        .await,
        "file_limit_reached",
        "permanent",
    );
    assert_eq!(
        rig.confirm(&create).await["recovery_key_id"],
        create["recovery_key_id"]
    );
    let expected = [
        vec!["recovery_key_created"],
        vec!["recovery_key_passkey_exported"; 7],
        vec!["recovery_key_exported"],
    ]
    .concat();
    assert_audit(
        &rig,
        create["recovery_key_id"].as_str().unwrap(),
        "operator_app:alfonso-desktop",
        &expected,
    );
}

#[tokio::test]
async fn seal_failures_leave_the_create_confirmable_without_either_file_row() {
    let mut routes = RouteEpochs {
        10: FileHooks {
            before_password_seal: Some(Box::new(|| false)),
            ..Default::default()
        },
        ..Default::default()
    };
    routes.5.fail_create_seal = true;
    let rig = rig_at(|_| routes);
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    let password = without_prompt(
        request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
        &mut prompts,
    )
    .await;
    assert_refusal(password, "store_error", "transient");
    assert_refusal(
        passkey_file(&rig, &create, &mut prompts).await,
        "store_error",
        "transient",
    );
    assert_eq!(
        rig.confirm(&create).await["recovery_key_id"],
        create["recovery_key_id"]
    );
    assert_audit(
        &rig,
        create["recovery_key_id"].as_str().unwrap(),
        "operator_app:alfonso-desktop",
        &["recovery_key_created"],
    );
    assert_no_file_times(&status(&rig).await);
}

#[tokio::test]
async fn confirm_taking_first_refuses_passkey_and_password_even_during_kdf() {
    let (hooks, worker_started, release) = pause_password_seal();
    let rig = rig_at(|_| RouteEpochs {
        10: hooks,
        ..Default::default()
    });
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    let passkey = passkey_prepare(&rig, &create, &mut prompts).await;
    let mut password = request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await;
    with_hang_guard(
        "the create password seal worker to start without approval",
        async {
            tokio::select! {
                signal = worker_started => signal.unwrap(),
                _ = password.recv() => panic!("password seal did not reach the worker"),
                _ = prompts.recv() => panic!("password seal unexpectedly asked for approval"),
            }
        },
    )
    .await;
    let confirmed = with_hang_guard(
        "confirm while the password seal worker is paused",
        rig.confirm(&create),
    )
    .await;
    release.send(()).unwrap();
    assert_eq!(confirmed["recovery_key_id"], create["recovery_key_id"]);
    assert_refusal(
        without_prompt(password, &mut prompts).await,
        "request_unknown",
        "permanent",
    );
    assert_refusal(
        without_prompt(
            request(&rig, passkey::SEAL, seal_params(&passkey)).await,
            &mut prompts,
        )
        .await,
        "request_unknown",
        "permanent",
    );
    assert_no_file_times(&status(&rig).await);
    assert_audit(
        &rig,
        create["recovery_key_id"].as_str().unwrap(),
        "operator_app:alfonso-desktop",
        &["recovery_key_created"],
    );
}

#[tokio::test]
async fn deferred_files_and_keep_roll_back_together_then_live_heal_retries_the_same_rows() {
    for one_shot in [true, false] {
        let rig = rig_at(|dir| {
            let dir = dir.to_path_buf();
            let hooks = ConfirmHooks {
                before_heal: Some(Box::new(move || {
                    let state = read_status(&dir).unwrap();
                    assert!(state.change_pending);
                    assert!(state.key_id.is_none());
                    let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
                    let count = conn
                        .query_row("SELECT count(*) FROM audit_log", [], |row| {
                            row.get::<_, i64>(0)
                        })
                        .unwrap();
                    assert_eq!(
                        count, 0,
                        "neither the keep nor the first file row may survive rollback"
                    );
                    if one_shot {
                        conn.execute_batch("DROP TRIGGER refuse_second_file")
                            .unwrap();
                    }
                })),
                ..Default::default()
            };
            RouteEpochs {
                8: hooks,
                ..Default::default()
            }
        });
        let mut prompts = rig.prompts();
        let create = rig.prepare(false, &mut prompts).await;
        let id = create["recovery_key_id"].as_str().unwrap();
        assert!(passkey_file(&rig, &create, &mut prompts).await["file_b64url"].is_string());
        assert!(without_prompt(
            request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
            &mut prompts
        )
        .await["file_b64url"]
            .is_string());
        sql(
            rig.dir(),
            "CREATE TRIGGER refuse_second_file BEFORE INSERT ON audit_log
            WHEN NEW.op = 'recovery_key_exported'
            BEGIN SELECT RAISE(ABORT, 'fixture rejects second file row'); END",
        );
        let reply = rig.confirm(&create).await;
        if one_shot {
            assert_eq!(reply["recovery_key_id"], id);
            rig.assert_status(Some(id), false);
            assert_audit(
                &rig,
                id,
                "operator_app:alfonso-desktop",
                &[
                    "recovery_key_created",
                    "recovery_key_passkey_exported",
                    "recovery_key_exported",
                ],
            );
        } else {
            assert_refusal(reply, "recovery_change_unfinished", "transient");
            rig.assert_status(None, true);
            assert!(rig.store.read_audit(None).unwrap().is_empty());
            let rig = rig.restart();
            rig.assert_status(Some(id), false);
            assert_no_file_times(&status(&rig).await);
            assert_audit(&rig, id, "vault", &["recovery_key_created"]);
        }
    }
}

fn supervisor_refuses(answer: oneshot::Sender<Answer>, code: &str, reason: &str) {
    let error = serde_json::from_value(
        json!({"code":code,"message":"fixture refusal","detail":{"reason":reason}}),
    )
    .unwrap();
    assert!(answer
        .send(Err(desktop_confirm::ConfirmFailure::Refused(error)))
        .is_ok());
}

#[tokio::test]
async fn password_bounds_busy_and_decline_leave_no_plain_request_password_or_row() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static PASSWORD_MOVES: AtomicUsize = AtomicUsize::new(0);
    let moved = |params: &Value| {
        assert!(params.get("password").is_none());
        PASSWORD_MOVES.fetch_add(1, Ordering::Relaxed);
    };
    let rig = rig_at(|_| RouteEpochs {
        10: FileHooks {
            after_password_move: Some(moved),
            ..Default::default()
        },
        ..Default::default()
    });
    let id = rig.seed_key();
    let mut prompts = rig.prompts();
    let audit_before = rig.store.read_audit(None).unwrap();
    for (params, error) in [
        (
            json!({"password":PASSWORD,"create_request_id":"bad"}),
            "invalid_params",
        ),
        (
            json!({"password":PASSWORD,"create_request_id":null}),
            "invalid_params",
        ),
        (json!({"password":PASSWORD,"extra":true}), "invalid_params"),
        (json!({"password":"é".repeat(11)}), "password_rejected"),
        (
            json!({"password":format!("{}a", "é".repeat(512))}),
            "password_rejected",
        ),
        (
            json!({"password":PASSWORD, "create_request_id":"00".repeat(16)}),
            "request_unknown",
        ),
    ] {
        assert_refusal(
            without_prompt(
                request(&rig, PASSWORD_FILE_CREATE, params).await,
                &mut prompts,
            )
            .await,
            error,
            "permanent",
        );
    }
    let permit = rig.routes.try_acquire_kdf_permit().unwrap();
    assert_refusal(
        without_prompt(
            request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await,
            &mut prompts,
        )
        .await,
        "recovery_busy",
        "transient",
    );
    assert_eq!(PASSWORD_MOVES.load(Ordering::Relaxed), 7);
    drop(permit);
    let mut declined = request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await;
    let answer = expect_prompt(&mut prompts, &mut declined, PASSWORD_PROMPT, 1).await;
    assert!(
        rig.routes.try_acquire_kdf_permit().is_none(),
        "the prompt does not own the permit"
    );
    supervisor_refuses(answer, "operator_declined", "person");
    assert_eq!(
        without_prompt(declined, &mut prompts).await,
        json!({"error":{"code":"approval_declined","class":"permanent","reason":"person"}})
    );
    assert!(rig.routes.try_acquire_kdf_permit().is_some());
    assert_eq!(rig.store.read_audit(None).unwrap(), audit_before);

    for password in ["é".repeat(12), "é".repeat(512)] {
        let mut replies = request(&rig, PASSWORD_FILE_CREATE, json!({"password":password})).await;
        approve(expect_prompt(&mut prompts, &mut replies, PASSWORD_PROMPT, 1).await);
        assert_password_file(&without_prompt(replies, &mut prompts).await, &id, &password);
    }
    let rows = rig.store.read_audit(None).unwrap();
    let exports: Vec<_> = rows
        .iter()
        .filter(|row| row.op == "recovery_key_exported")
        .collect();
    assert_eq!(exports.len(), 2);
    for row in exports {
        assert_eq!(row.actor, "operator_app:alfonso-desktop");
        assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
        assert_eq!(
            row.alarm_reason.as_deref(),
            Some(AlarmReason::AdminWrite.as_str())
        );
    }
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn desktop_file_ops_match_create_admission_before_parsing_params() {
    let rig = fresh_rig();
    rig.bind(2, 1, None);
    for (method, invalid) in [
        (
            PASSWORD_FILE_CREATE,
            json!({"password": PASSWORD, "create_request_id": null}),
        ),
        (KEY_WORDS, json!({"extra": true})),
    ] {
        let frame = reply(rig.dispatch(method, 2, 1, invalid.clone()).await, 2, 1).await;
        assert_operator_carrier_required(frame.header.ty, &frame.body, method);
        let mut token = invalid.clone();
        token["enrollment_token"] = json!("fixture");
        assert_eq!(
            result(request(&rig, method, token).await, 1).await,
            uniform_not_found()["result"]
        );
        assert_refusal(
            result(request(&rig, method, invalid).await, 1).await,
            "invalid_params",
            "permanent",
        );
    }
    assert!(rig.store.read_audit(None).unwrap().is_empty());
}

#[tokio::test]
async fn kept_password_rechecks_pending_and_key_identity_at_handoff() {
    for keep_replacement in [false, true] {
        let rig = fresh_rig();
        rig.seed_key();
        let mut prompts = rig.prompts();
        let mut replies = request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await;
        let answer = expect_prompt(&mut prompts, &mut replies, PASSWORD_PROMPT, 1).await;
        let replacement = RecoveryKey::new([87; 32]);
        rig.store
            .stage_recovery_key(RecoveryChange::Replaced, &replacement)
            .unwrap();
        if keep_replacement {
            rig.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }
        let before = rig.store.read_audit(None).unwrap();
        approve(answer);
        let (code, class) = if keep_replacement {
            ("recovery_key_changed", "permanent")
        } else {
            ("recovery_change_unfinished", "transient")
        };
        assert_refusal(without_prompt(replies, &mut prompts).await, code, class);
        assert!(rig.routes.try_acquire_kdf_permit().is_some());
        assert_eq!(rig.store.read_audit(None).unwrap(), before);
    }
}

#[tokio::test]
async fn before_handoff_route_close_drops_the_permit_without_an_export() {
    let rig = fresh_rig();
    rig.seed_key();
    let mut prompts = rig.prompts();
    let mut replies = request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await;
    let answer = expect_prompt(&mut prompts, &mut replies, PASSWORD_PROMPT, 1).await;
    rig.routes.remove(DESKTOP);
    approve(answer);
    assert!(replies.recv().await.is_none());
    assert!(rig.routes.try_acquire_kdf_permit().is_some());
    assert_eq!(rig.store.read_audit(None).unwrap().len(), 1);
}

#[tokio::test]
async fn after_handoff_route_close_leaves_import_busy_until_seal_worker_exits() {
    let (hooks, worker_started, release) = pause_password_seal();
    let rig = rig_at(|_| RouteEpochs {
        10: hooks,
        ..Default::default()
    });
    let id = rig.seed_key();
    let mut prompts = rig.prompts();
    let import_key = RecoveryKey::new([43; 32]);
    let import_file = seal_export_file(&import_key, &Secret::new(PASSWORD.into())).unwrap();
    let mut replies = request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await;
    approve(expect_prompt(&mut prompts, &mut replies, PASSWORD_PROMPT, 1).await);
    with_hang_guard("the kept-key password seal worker to start", async {
        tokio::select! {
            signal = worker_started => signal.unwrap(),
            _ = replies.recv() => panic!("password seal did not reach the worker"),
        }
    })
    .await;
    rig.routes.remove(DESKTOP);
    rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
    let import = rig.dispatch(crate::recovery_import_route::IMPORT, DESKTOP, 2, json!({
        "expect_id": recovery_key_id(&import_key), "password_file_b64url": URL_SAFE_NO_PAD.encode(import_file), "password": PASSWORD,
    })).await;
    let busy = with_hang_guard("the competing import's busy reply", async {
        tokio::select! {
            reply = result(import, 2) => Some(reply),
            _ = prompts.recv() => None,
        }
    })
    .await;
    release.send(()).unwrap();
    assert_refusal(
        busy.expect("busy import must not ask for approval"),
        "recovery_busy",
        "transient",
    );
    let RouteEpochs(.., permit) = rig.routes.as_ref();
    let _free = with_hang_guard(
        "the password seal worker to release the permit",
        permit.acquire(),
    )
    .await
    .unwrap();
    assert!(replies.recv().await.is_none());
    let rows = rig.store.read_audit(None).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|row| row.op == "recovery_key_exported"
            && row.payload_hash.as_deref() == Some(id.as_str())));
}

#[tokio::test]
async fn key_words_exact_approval_and_audit_and_no_row_on_decline() {
    let rig = fresh_rig();
    let id = rig.seed_key();
    let mut prompts = rig.prompts();
    let mut declined = request(&rig, KEY_WORDS, json!({})).await;
    supervisor_refuses(
        expect_prompt(&mut prompts, &mut declined, WORDS_PROMPT, 1).await,
        "operator_declined",
        "person",
    );
    assert_eq!(
        without_prompt(declined, &mut prompts).await["error"]["code"],
        "approval_declined"
    );
    assert_eq!(rig.store.read_audit(None).unwrap().len(), 1);

    let mut replies = request(&rig, KEY_WORDS, json!({})).await;
    approve(expect_prompt(&mut prompts, &mut replies, WORDS_PROMPT, 1).await);
    let mut words = without_prompt(replies, &mut prompts).await;
    assert_eq!(recovery_key_id(&opened_key(&mut words)), id);
    let rows = rig.store.read_audit(None).unwrap();
    assert_eq!(rows.len(), 2);
    let shown = rows
        .iter()
        .find(|row| row.op == "recovery_key_words_shown")
        .unwrap();
    assert_eq!(shown.actor, "operator_app:alfonso-desktop");
    assert_eq!(shown.payload_hash.as_deref(), Some(id.as_str()));
    assert_eq!(
        shown.alarm_reason.as_deref(),
        Some(AlarmReason::AdminWrite.as_str())
    );
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
}

// Test the shared route handlers without the admin wire dispatcher.
struct ApprovedRoute(RecoveryChangeActor);

impl RecoveryRoute for ApprovedRoute {
    fn actor(&self) -> RecoveryChangeActor {
        self.0
    }

    fn while_live<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        Some(action())
    }

    async fn confirm(&self, _: &'static str, method: &'static str) -> Result<(), Refusal> {
        assert_eq!(method, PREPARE, "a create request must not prompt again");
        Ok(())
    }
}

async fn shared_prepare(rig: &Rig, route: &ApprovedRoute, replace: bool) -> Value {
    prepare_request(&rig.surface, &rig.routes, Some(rig.dir()), route, replace)
        .await
        .unwrap()
}

async fn shared_confirm(
    rig: &Rig,
    route: &ApprovedRoute,
    create: &Value,
) -> Result<Value, Refusal> {
    let confirm = params(create);
    let (request, key) = confirm_ids(&confirm).unwrap();
    confirm_request(
        &rig.surface,
        &rig.routes,
        Some(rig.dir()),
        route,
        request,
        key,
    )
    .await
}

#[tokio::test]
async fn unavailable_approval_reasons_pass_through_and_create_needs_no_new_check() {
    let desktop = ApprovedRoute(RecoveryChangeActor::AlfonsoDesktop);
    let rig = fresh_rig();
    rig.seed_key();
    let create = shared_prepare(&rig, &desktop, true).await;
    let unavailable = result(
        request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await,
        1,
    )
    .await;
    assert_eq!(
        unavailable,
        json!({"error":{"code":"approval_unavailable","class":"transient","reason":"unsupported_platform"}})
    );
    assert!(rig.routes.try_acquire_kdf_permit().is_some());
    assert_eq!(rig.store.read_audit(None).unwrap().len(), 1);
    assert!(result(
        request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
        1
    )
    .await["file_b64url"]
        .is_string());
    assert_eq!(
        rig.confirm(&create).await["recovery_key_id"],
        create["recovery_key_id"]
    );

    let mut prompts = rig.prompts();
    let create = rig.prepare(true, &mut prompts).await;
    let audit_before = rig.store.read_audit(None).unwrap();
    for reason in [
        "no_presence",
        "operator_prompt_setup_required",
        "provider_error",
        "root_user",
        "unsupported_platform",
    ] {
        let mut replies = request(&rig, PASSWORD_FILE_CREATE, json!({"password":PASSWORD})).await;
        supervisor_refuses(
            expect_prompt(&mut prompts, &mut replies, PASSWORD_PROMPT, 1).await,
            "operator_presence_unavailable",
            reason,
        );
        assert_eq!(
            without_prompt(replies, &mut prompts).await,
            json!({"error":{"code":"approval_unavailable","class":"transient","reason":reason}})
        );
        assert!(rig.routes.try_acquire_kdf_permit().is_some());
    }
    assert_eq!(rig.store.read_audit(None).unwrap(), audit_before);
    assert!(passkey_file(&rig, &create, &mut prompts).await["file_b64url"].is_string());
    assert_eq!(
        rig.confirm(&create).await["recovery_key_id"],
        create["recovery_key_id"]
    );
}

#[tokio::test]
async fn create_requests_are_surface_scoped_and_share_oldest_first_eviction() {
    let rig = fresh_rig();
    let admin = ApprovedRoute(RecoveryChangeActor::RouteAdmin);
    let mut prompts = rig.prompts();
    let oldest = shared_prepare(&rig, &admin, false).await;
    let desktop = rig.prepare(false, &mut prompts).await;
    let admin_create = shared_prepare(&rig, &admin, false).await;
    let _fourth = rig.prepare(false, &mut prompts).await;
    let _fifth = rig.prepare(false, &mut prompts).await;
    assert_eq!(
        shared_confirm(&rig, &admin, &oldest).await,
        Err(Refusal::RequestUnknown)
    );
    assert_eq!(
        shared_confirm(&rig, &admin, &desktop).await,
        Err(Refusal::RequestUnknown)
    );
    assert_eq!(
        password_file_request(
            &rig.store,
            &rig.routes,
            &admin,
            Secret::new(PASSWORD.into()),
            desktop["request_id"].as_str()
        )
        .await,
        Err(Refusal::RequestUnknown)
    );
    assert_refusal(
        rig.confirm(&admin_create).await,
        "request_unknown",
        "permanent",
    );
    assert_refusal(
        passkey_prepare(&rig, &admin_create, &mut prompts).await,
        "request_unknown",
        "permanent",
    );
    assert_refusal(
        without_prompt(
            request(&rig, PASSWORD_FILE_CREATE, password_params(&admin_create)).await,
            &mut prompts,
        )
        .await,
        "request_unknown",
        "permanent",
    );
    let file = password_file_request(
        &rig.store,
        &rig.routes,
        &admin,
        Secret::new(PASSWORD.into()),
        admin_create["request_id"].as_str(),
    )
    .await
    .unwrap();
    let id = admin_create["recovery_key_id"].as_str().unwrap();
    assert_password_file(&file, id, PASSWORD);
    assert_eq!(
        shared_confirm(&rig, &admin, &admin_create).await.unwrap()["recovery_key_id"],
        id
    );
    assert_eq!(
        shared_confirm(&rig, &admin, &admin_create).await,
        Err(Refusal::RequestUnknown)
    );
    assert_audit(
        &rig,
        id,
        "route-admin",
        &["recovery_key_created", "recovery_key_exported"],
    );

    // On a fresh vault the correctly scoped desktop request can also finish once.
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let desktop = rig.prepare(false, &mut prompts).await;
    assert_eq!(
        shared_confirm(&rig, &admin, &desktop).await,
        Err(Refusal::RequestUnknown)
    );
    assert!(passkey_file(&rig, &desktop, &mut prompts).await["file_b64url"].is_string());
    assert_eq!(
        rig.confirm(&desktop).await["recovery_key_id"],
        desktop["recovery_key_id"]
    );
    assert_refusal(rig.confirm(&desktop).await, "request_unknown", "permanent");
    assert_audit(
        &rig,
        desktop["recovery_key_id"].as_str().unwrap(),
        "operator_app:alfonso-desktop",
        &["recovery_key_created", "recovery_key_passkey_exported"],
    );
}

#[tokio::test(start_paused = true)]
async fn expired_create_id_refuses_new_and_already_bound_files() {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let create = rig.prepare(false, &mut prompts).await;
    let prepared = passkey_prepare(&rig, &create, &mut prompts).await;
    tokio::time::advance(std::time::Duration::from_millis(
        CREATE_REQUEST_LIFETIME_LIMIT_MS,
    ))
    .await;
    assert_refusal(
        passkey_prepare(&rig, &create, &mut prompts).await,
        "request_unknown",
        "permanent",
    );
    assert_refusal(
        without_prompt(
            request(&rig, passkey::SEAL, seal_params(&prepared)).await,
            &mut prompts,
        )
        .await,
        "request_unknown",
        "permanent",
    );
    assert_refusal(
        without_prompt(
            request(&rig, PASSWORD_FILE_CREATE, password_params(&create)).await,
            &mut prompts,
        )
        .await,
        "request_unknown",
        "permanent",
    );
    assert!(rig.store.read_audit(None).unwrap().is_empty());
}
