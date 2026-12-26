use super::*;
use crate::federation::OutboundError;
use cortexkit_role_agent_data::{errors::allowed_refusals, Op};
use cortexkit_role_llm_runner::{session_ref, SessionIdentity};
use credentials_core::store::agent_moves::fixtures;
use std::collections::BTreeMap;

#[path = "agent_move_recordings.rs"]
mod recordings;

const RESTORE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ARCHIVE: &str = "cccccccccccccccccccccccccccccccc";

#[derive(Default)]
struct OfflineDoor(Mutex<DoorData>);

#[derive(Default)]
struct DoorData {
    admitted: BTreeMap<String, String>,
    cuts: BTreeMap<String, BTreeMap<String, String>>,
    read_requests: Vec<Value>,
    read_overrides: BTreeMap<String, Result<Value, OutboundError>>,
    import_pending: bool,
    lose_admit_reply_once: bool,
}

fn digest(text: &str) -> String {
    let bytes = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn read_reply(bytes: &str) -> Value {
    let end = bytes.len() / 2;
    json!({"bytes":bytes,"fromOffset":0,"endOffset":end,"streamEnd":end,"floor":0,"digest":digest(bytes)})
}

fn door_refusal(body: Value) -> OutboundError {
    OutboundError::ModuleRefused {
        code: body["code"].as_str().unwrap_or("unrecognised").into(),
        message: "synthetic outbound error".into(),
        refusal: Some(body),
    }
}

fn read_refusal(code: &str) -> OutboundError {
    door_refusal(
        json!({"code":code,"message":"door diagnostics","detail":{"ref":"not for callers"}}),
    )
}

impl OfflineDoor {
    fn seal(&self, cut: &str) {
        let mut data = self.0.lock().unwrap();
        let admitted = data.admitted.clone();
        data.cuts.insert(cut.into(), admitted);
    }

    fn restore(&self, cut: &str, archive: &str) {
        let mut data = self.0.lock().unwrap();
        let items = data.cuts[archive].clone();
        data.cuts.insert(cut.into(), items);
    }

    fn override_read(&self, agent: &str, reply: Result<Value, OutboundError>) {
        let session = agent_moves::session_ref(agent, fixtures::CUT);
        self.0.lock().unwrap().read_overrides.insert(session, reply);
    }
}

#[async_trait::async_trait]
impl Door for OfflineDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        let mut data = self.0.lock().unwrap();
        let session = params["sessionRef"].as_str().unwrap();
        match method {
            "session.admit" => {
                assert_eq!(params["fromOffset"], 0);
                if let Some(bytes) = data.admitted.get(session) {
                    return Err(serde_json::from_value(json!({"code":"offset_mismatch","message":"already admitted","detail":{"expectedOffset":bytes.len()/2}})).unwrap());
                }
                let bytes = params["bytes"].as_str().unwrap().to_owned();
                let end = bytes.len() / 2;
                data.admitted.insert(session.into(), bytes);
                if std::mem::take(&mut data.lose_admit_reply_once) {
                    return Err(door::unavailable());
                }
                Ok(json!({"durableOffset":end,"cloudOffset":0,"cloudBackup":false}))
            }
            "session.read" => {
                assert_eq!(params["fromOffset"], 0);
                data.read_requests.push(params.clone());
                let bytes = if let Some(cut) = params["cutId"].as_str() {
                    let decode_refusal = |error| door::decode_door_error(error, true);
                    if let Some(reply) = data.read_overrides.get(session) {
                        return reply.clone().map_err(decode_refusal);
                    }
                    let items = data
                        .cuts
                        .get(cut)
                        .ok_or_else(|| decode_refusal(read_refusal("cut_not_published")))?;
                    if data.import_pending {
                        return Err(decode_refusal(read_refusal("cut_import_pending")));
                    }
                    items.get(session)
                } else {
                    data.admitted.get(session)
                }
                .ok_or_else(|| {
                    door::decode_door_error(
                        read_refusal("cut_item_missing"),
                        params.get("cutId").is_some(),
                    )
                })?;
                let end = bytes.len() / 2;
                assert!(params["limit"].as_u64().unwrap() >= end as u64);
                Ok(read_reply(bytes))
            }
            _ => panic!("unexpected door method {method}"),
        }
    }
}

async fn run_move(
    door: &dyn Door,
    store: &Arc<EncryptedStore>,
    op: Op,
    params: Value,
) -> Result<Value, ErrorBody> {
    let body = json!({"method":op.method(),"params":params});
    let result = dispatch(
        &serde_json::to_vec(&body).unwrap(),
        store,
        &PolicyTokens::default(),
        &AgentAppWrites::default(),
        door,
    )
    .await;
    if let Err(error) = &result {
        assert!(allowed_refusals(op).contains(&error.code));
    }
    result
}

async fn record(
    samples: &mut Vec<Value>,
    door: &OfflineDoor,
    side: &str,
    store: &Arc<EncryptedStore>,
    op: Op,
    cut: &str,
    extra: Value,
) -> Value {
    let params = match op {
        Op::Describe => json!({}),
        Op::Busy => json!({"refs":[{"ref_kind":"agent","ref":fixtures::AGENT}]}),
        _ => fixtures::request(op, cut, extra).params(),
    };
    let body = json!({"method":op.method(),"params":params});
    let value = match run_move(door, store, op, params).await {
        Ok(reply) => json!({"result":reply}),
        Err(error) => json!({"error":error}),
    };
    samples.push(json!({"side":side,"request":body,"reply":value}));
    value
}

fn copy_store(
    db_path: &std::path::Path,
    label: &str,
    seed: u8,
) -> (
    credentials_core::test_support::TestTempDir,
    Arc<EncryptedStore>,
) {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        key::MasterKey,
    };
    let root = credentials_core::test_support::TestTempDir::new(label);
    let copy = root.join("store.db");
    rusqlite::Connection::open(db_path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let store = open_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: copy.to_str().unwrap().into(),
        },
    })
    .unwrap();
    (
        root,
        Arc::new(EncryptedStore::open(store, MasterKey::from_bytes([seed; 32])).unwrap()),
    )
}

#[tokio::test]
async fn agent_move_offline_copied_stores_and_recorded_client_samples() {
    let mut cases = BTreeMap::new();
    for (name, app, abort, archive, missing) in [
        ("move-with-app", true, None, false, false),
        ("move-without-app", false, None, false, false),
        ("abort-before-import", true, Some(false), false, false),
        ("abort-after-import", true, Some(true), false, false),
        ("archive-and-restore", true, None, true, false),
        ("restore-without-epoch", true, None, true, true),
    ] {
        let door = OfflineDoor::default();
        let (_source_read, original_source, source_db, _source_root) =
            crate::tests::tmp_surface_with_store(151);
        let (_target_read, original_target, target_db, _target_root) =
            crate::tests::tmp_surface_with_store(152);
        original_source
            .seed_agent_move_epoch_for_tests(fixtures::BOX)
            .unwrap();
        if !missing {
            original_target
                .seed_agent_move_epoch_for_tests(fixtures::BOX)
                .unwrap();
        }
        if app {
            fixtures::provision(&original_source);
        }
        let (_source_copy, source) =
            copy_store(&source_db, &format!("move-sample-source-{name}"), 151);
        let (_target_copy, target) =
            copy_store(&target_db, &format!("move-sample-target-{name}"), 152);
        let mut samples = Vec::new();
        let cut = fixtures::CUT;
        let mut run = async |side, store, op, cut, extra| {
            record(&mut samples, &door, side, store, op, cut, extra).await
        };
        let expected_session = session_ref(&SessionIdentity {
            runner: "claustrum",
            harness: "agent",
            session: &format!("{}:{cut}", fixtures::AGENT),
        });
        run("source", &source, Op::Describe, cut, json!({})).await;
        run("source", &source, Op::Busy, cut, json!({})).await;
        let prepare = run("source", &source, Op::Prepare, cut, json!({})).await;
        assert_eq!(
            prepare["result"]["items"].as_array().unwrap().len(),
            usize::from(app)
        );
        if app {
            assert_eq!(
                prepare["result"]["items"][0]["sessionRef"],
                expected_session
            );
            assert!(door
                .0
                .lock()
                .unwrap()
                .admitted
                .contains_key(&expected_session));
        }
        if abort != Some(false) {
            let export = run("source", &source, Op::Export, cut, json!({})).await;
            if app {
                assert_eq!(export["result"]["items"][0]["sessionRef"], expected_session);
            }
            door.seal(cut);
        }
        let receiving = if archive { RESTORE } else { cut };
        let restore = if archive {
            json!({"sourceCutId":cut})
        } else {
            json!({})
        };
        if archive {
            assert_eq!(
                run(
                    "source",
                    &source,
                    Op::Release,
                    cut,
                    json!({"archive":ARCHIVE})
                )
                .await["result"]["enforced"],
                true
            );
            door.restore(receiving, cut);
        }
        if abort != Some(false) {
            assert_eq!(
                run("receiver", &target, Op::Diverged, receiving, json!({})).await["result"]
                    ["refs"][0]["state"],
                "at_cut"
            );
            door.0.lock().unwrap().read_requests.clear();
            let imported = run("receiver", &target, Op::Import, receiving, restore.clone()).await;
            {
                let data = door.0.lock().unwrap();
                let [read] = data.read_requests.as_slice() else {
                    panic!("expected one session.read during import");
                };
                assert_eq!(read["sessionRef"], expected_session);
                assert_eq!(read["cutId"], receiving);
            }
            assert_eq!(
                imported["result"]["items"].as_array().unwrap().len(),
                usize::from(app)
            );
            if app {
                assert_eq!(
                    imported["result"]["items"][0]["sessionRef"],
                    expected_session
                );
                assert_eq!(
                    imported["result"]["items"][0]["digest"],
                    prepare["result"]["items"][0]["digest"]
                );
            }
            if missing {
                assert_eq!(
                    imported["result"]["items"][0]["dropped"],
                    json!({"fleet_key_unavailable":1})
                );
            }
            assert!(!target.github_app_present(fixtures::APP_ID).unwrap());
        }
        if abort.is_some() {
            assert!(run("receiver", &target, Op::Abort, receiving, restore)
                .await
                .get("result")
                .is_some());
            assert!(run("source", &source, Op::Abort, cut, json!({}))
                .await
                .get("result")
                .is_some());
            assert_eq!(source.github_app_present(fixtures::APP_ID).unwrap(), app);
            assert!(!target.github_app_present(fixtures::APP_ID).unwrap());
        } else {
            assert!(run("receiver", &target, Op::Activate, receiving, restore)
                .await
                .get("result")
                .is_some());
            if !archive {
                assert_eq!(
                    run(
                        "source",
                        &source,
                        Op::Release,
                        cut,
                        json!({"holder":"test-holder","holderBox":ARCHIVE})
                    )
                    .await["result"]["enforced"],
                    true
                );
            }
            assert!(!source.github_app_present(fixtures::APP_ID).unwrap());
            assert_eq!(
                target.github_app_present(fixtures::APP_ID).unwrap(),
                app && !missing
            );
        }
        run("source", &source, Op::Status, cut, json!({})).await;
        run("receiver", &target, Op::Status, receiving, json!({})).await;
        assert_eq!(
            original_source
                .github_app_present(fixtures::APP_ID)
                .unwrap(),
            app
        );
        assert!(!original_target
            .github_app_present(fixtures::APP_ID)
            .unwrap());
        cases.insert(name, samples);
    }
    assert_samples(serde_json::to_value(cases).unwrap());
}

fn assert_samples(samples: Value) {
    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/claustrum-agent-move-v1");
    let checksum = |bytes: &str| {
        let hash: String = ring::digest::digest(&ring::digest::SHA256, bytes.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{hash}  samples.json\n")
    };
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
        std::fs::write(dir.join("SHA256SUMS"), checksum(&bytes)).unwrap();
        std::fs::write(dir.join("samples.json"), bytes).unwrap();
        return;
    }
    let bytes = std::fs::read_to_string(dir.join("samples.json")).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        checksum(&bytes)
    );
    let pinned: Value = serde_json::from_str(&bytes).unwrap();
    fn normalized(mut value: Value) -> Value {
        for records in value.as_object_mut().unwrap().values_mut() {
            for record in records.as_array_mut().unwrap() {
                if let Some(items) = record["reply"]["result"]["items"].as_array_mut() {
                    for item in items {
                        if let Some(hash) = item.get_mut("digest") {
                            assert!(cortexkit_role_agent_data::refs::is_digest(
                                hash.as_str().unwrap()
                            ));
                            *hash = json!("encrypted-stream-digest");
                        }
                    }
                }
            }
        }
        value
    }
    assert_eq!(normalized(samples), normalized(pinned));
}

#[tokio::test]
async fn agent_move_route_rejects_the_published_bad_requests() {
    let vectors: Value =
        serde_json::from_str(cortexkit_role_agent_data::vectors::file("requests.json").unwrap())
            .unwrap();
    let (_surface, store, _db, _root) = crate::tests::tmp_surface_with_store(153);
    let moves = AgentAppWrites::default();
    let tokens = PolicyTokens::default();
    let door = OfflineDoor::default();
    for rejected in vectors["refused"].as_array().unwrap() {
        let mut params = rejected["params"].clone();
        if let Some(count) = rejected["expand_refs"].as_u64() {
            params["refs"] = Value::Array(
                (0..count)
                    .map(|i| json!({"ref_kind":"agent", "ref":format!("agent_{i:016x}")}))
                    .collect(),
            );
        }
        let body =
            serde_json::to_vec(&json!({"method":rejected["method"],"params":params})).unwrap();
        let error = dispatch(&body, &store, &tokens, &moves, &door)
            .await
            .expect_err(rejected["name"].as_str().unwrap());
        assert_eq!(
            error.code.as_str(),
            rejected["code"].as_str().unwrap(),
            "{}",
            rejected["name"]
        );
    }
    assert!(door.0.lock().unwrap().admitted.is_empty());
}

#[tokio::test]
async fn agent_move_prepare_resumes_the_same_ciphertext_after_a_lost_admit_reply() {
    let (_surface, store, _db, _root) = crate::tests::tmp_surface_with_store(154);
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(&store);
    let door = OfflineDoor::default();
    door.0.lock().unwrap().lose_admit_reply_once = true;
    let mut samples = Vec::new();
    let failed = record(
        &mut samples,
        &door,
        "source",
        &store,
        Op::Prepare,
        fixtures::CUT,
        json!({}),
    )
    .await;
    assert_eq!(failed["error"]["code"], "unavailable");
    let admitted = door.0.lock().unwrap().admitted.clone();
    let retry = record(
        &mut samples,
        &door,
        "source",
        &store,
        Op::Prepare,
        fixtures::CUT,
        json!({}),
    )
    .await;
    let item = &retry["result"]["items"][0];
    assert_eq!(
        item["digest"],
        digest(&admitted[item["sessionRef"].as_str().unwrap()])
    );
    assert_eq!(door.0.lock().unwrap().admitted, admitted);
    assert_eq!(
        record(
            &mut samples,
            &door,
            "source",
            &store,
            Op::Prepare,
            fixtures::CUT,
            json!({})
        )
        .await,
        retry
    );
}

async fn published_app_cut() -> OfflineDoor {
    let (_surface, source, _db, _root) = crate::tests::tmp_surface_with_store(158);
    source
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(&source);
    let door = OfflineDoor::default();
    for op in [Op::Prepare, Op::Export] {
        run_move(&door, &source, op, move_params(&[fixtures::AGENT]))
            .await
            .unwrap();
    }
    door.seal(fixtures::CUT);
    door
}

fn move_params(agents: &[&str]) -> Value {
    let refs: Vec<_> = agents
        .iter()
        .map(|agent| json!({"ref_kind":"agent","ref":agent}))
        .collect();
    json!({"cutId":fixtures::CUT,"refs":refs})
}

async fn assert_no_import(door: &OfflineDoor, target: &Arc<EncryptedStore>) {
    assert_eq!(
        run_move(door, target, Op::Status, move_params(&[fixtures::AGENT]))
            .await
            .unwrap(),
        json!({"step":"none"})
    );
    assert!(!target.github_app_present(fixtures::APP_ID).unwrap());
    assert!(!target.github_app_creation_check(fixtures::AGENT).unwrap());
}

#[tokio::test]
async fn agent_move_terminal_door_refusals_do_not_stage_or_retry() {
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(159);
    target
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    let door = published_app_cut().await;
    for (code, expected) in [
        ("cut_takeover_closed", RefusalCode::ParticipantFailed),
        ("cut_range_not_local", RefusalCode::ParticipantFailed),
        ("below_floor", RefusalCode::ParticipantFailed),
        ("offset_out_of_range", RefusalCode::ParticipantFailed),
        ("record_too_large", RefusalCode::ParticipantFailed),
        ("invalid_request", RefusalCode::ParticipantFailed),
        ("caller_forbidden", RefusalCode::ParticipantFailed),
        ("stream_label_too_long", RefusalCode::ParticipantFailed),
        ("response_too_large", RefusalCode::ParticipantFailed),
        ("future_door_code", RefusalCode::ParticipantFailed),
        ("cut_digest_mismatch", RefusalCode::DigestMismatch),
        ("verify_failed", RefusalCode::DigestMismatch),
    ] {
        door.override_read(fixtures::OTHER_AGENT, Err(read_refusal(code)));
        let params = move_params(&[fixtures::AGENT, fixtures::OTHER_AGENT]);
        door.0.lock().unwrap().read_requests.clear();
        let error = run_move(&door, &target, Op::Import, params.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, expected, "{code}");
        assert!(!error.code.retryable(), "{code}");
        assert!(!error.message.contains("door diagnostics"), "{code}");
        let detail = match (expected, code) {
            (RefusalCode::ParticipantFailed, "future_door_code") => {
                Some(json!({"reason":"session_door:unknown_refusal"}))
            }
            (RefusalCode::ParticipantFailed, _) => {
                Some(json!({"reason":format!("session_door:{code}")}))
            }
            _ => None,
        };
        assert_eq!(error.detail, detail, "{code}");
        {
            let data = door.0.lock().unwrap();
            let sessions: Vec<_> = data
                .read_requests
                .iter()
                .map(|r| &r["sessionRef"])
                .collect();
            assert_eq!(
                sessions,
                [
                    &json!(agent_moves::session_ref(fixtures::AGENT, fixtures::CUT)),
                    &json!(agent_moves::session_ref(
                        fixtures::OTHER_AGENT,
                        fixtures::CUT
                    )),
                ]
            );
        }
        assert_no_import(&door, &target).await;
        assert_eq!(
            run_move(&door, &target, Op::Diverged, params)
                .await
                .unwrap(),
            json!({"refs":[{"state":"at_cut"},{"state":"unknown"}]}),
            "{code}"
        );
    }
}

#[tokio::test]
async fn agent_move_read_byte_integrity_and_unsupported_format_remain_distinct() {
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(160);
    let door = OfflineDoor::default();
    let params = move_params(&[fixtures::AGENT]);
    for (field, invalid) in [
        ("streamEnd", Value::Null),
        ("fromOffset", json!(1)),
        ("floor", json!(1)),
        ("endOffset", json!(0)),
        ("bytes", json!("0")),
        ("bytes", json!("zz")),
        ("digest", json!(digest("01"))),
    ] {
        let mut reply = read_reply("00");
        reply[field] = invalid;
        door.override_read(fixtures::AGENT, Ok(reply));
        let error = run_move(&door, &target, Op::Import, params.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, RefusalCode::DigestMismatch, "{field}");
        assert_eq!(
            run_move(&door, &target, Op::Diverged, params.clone())
                .await
                .unwrap(),
            json!({"refs":[{"state":"unknown"}]}),
            "{field}"
        );
        assert_no_import(&door, &target).await;
    }
    door.override_read(fixtures::AGENT, Ok(read_reply("00")));
    for op in [Op::Diverged, Op::Import] {
        let error = run_move(&door, &target, op, params.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, RefusalCode::IncompatibleVersion);
    }
    assert_no_import(&door, &target).await;
}

#[tokio::test]
async fn agent_move_reads_retry_while_the_published_cut_is_import_pending() {
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(161);
    target
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    let door = published_app_cut().await;
    let params = move_params(&[fixtures::AGENT, fixtures::OTHER_AGENT]);
    door.0.lock().unwrap().import_pending = true;
    for op in [Op::Diverged, Op::Import] {
        let error = run_move(&door, &target, op, params.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, RefusalCode::CutNotReady);
        assert!(error.code.retryable());
    }
    assert_no_import(&door, &target).await;

    door.0.lock().unwrap().import_pending = false;
    assert_eq!(
        run_move(&door, &target, Op::Diverged, params.clone())
            .await
            .unwrap(),
        json!({"refs":[{"state":"at_cut"},{"state":"at_cut"}]})
    );
    let imported = run_move(&door, &target, Op::Import, params.clone())
        .await
        .unwrap();
    let [item] = imported["items"].as_array().unwrap().as_slice() else {
        panic!("a cut with one App must stage exactly one item");
    };
    assert_eq!(
        item["sessionRef"],
        agent_moves::session_ref(fixtures::AGENT, fixtures::CUT)
    );
    assert!(!target.github_app_present(fixtures::APP_ID).unwrap());
    run_move(&door, &target, Op::Activate, params)
        .await
        .unwrap();
    assert!(target.github_app_present(fixtures::APP_ID).unwrap());
}

#[tokio::test]
async fn agent_move_unstructured_transport_and_transient_door_errors_are_retryable() {
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(162);
    let door = OfflineDoor::default();
    let params = move_params(&[fixtures::AGENT]);
    for failure in [
        read_refusal("unavailable"),
        read_refusal("lease_unavailable"),
        read_refusal("cut_not_published"),
        OutboundError::Unavailable("connection dropped".into()),
        OutboundError::ModuleRefused {
            code: "unrecognised".into(),
            message: "unstructured".into(),
            refusal: None,
        },
        door_refusal(json!({"code":"cut_item_missing"})),
        door_refusal(json!(["cut_item_missing", "not an ERROR object"])),
    ] {
        door.override_read(fixtures::AGENT, Err(failure));
        for op in [Op::Diverged, Op::Import] {
            let error = run_move(&door, &target, op, params.clone())
                .await
                .unwrap_err();
            assert_eq!(error.code, RefusalCode::CutNotReady);
            assert!(error.code.retryable());
        }
        assert_no_import(&door, &target).await;
    }
}

#[tokio::test]
async fn agent_move_diverged_preserves_adjacent_comparisons_and_optional_absence() {
    const EMPTY_AGENT: &str = "agent_0000000000000001";
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(163);
    target
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(&target);
    let door = published_app_cut().await;
    door.override_read(
        fixtures::OTHER_AGENT,
        Err(read_refusal("cut_takeover_closed")),
    );
    let params = move_params(&[EMPTY_AGENT, fixtures::OTHER_AGENT, fixtures::AGENT]);
    assert_eq!(
        run_move(&door, &target, Op::Diverged, params.clone())
            .await
            .unwrap(),
        json!({"refs":[{"state":"at_cut"},{"state":"unknown"},{"state":"at_cut"}]})
    );

    door.override_read(fixtures::AGENT, Err(read_refusal("cut_item_missing")));
    let reply = run_move(&door, &target, Op::Diverged, params)
        .await
        .unwrap();
    assert_eq!(reply["refs"].as_array().unwrap().len(), 3);
    assert_eq!(reply["refs"][0], json!({"state":"at_cut"}));
    assert_eq!(reply["refs"][1], json!({"state":"unknown"}));
    assert_eq!(reply["refs"][2]["state"], "advanced");
    let params = move_params(&[fixtures::AGENT]);
    let error = run_move(&door, &target, Op::Import, params)
        .await
        .unwrap_err();
    assert_eq!(error.code, RefusalCode::LocalAdvanced);
    assert!(target.github_app_present(fixtures::APP_ID).unwrap());
}

#[tokio::test]
async fn agent_move_import_and_cross_agent_conversion_exclude_one_another_until_abort() {
    use fixtures::OTHER_AGENT;
    let (_surface, source, _db, _root) = crate::tests::tmp_surface_with_store(156);
    let (_surface, target, _db, _root) = crate::tests::tmp_surface_with_store(157);
    source
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    target
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(&source);
    let door = OfflineDoor::default();
    let mut samples = Vec::new();
    for op in [Op::Prepare, Op::Export] {
        assert!(record(
            &mut samples,
            &door,
            "source",
            &source,
            op,
            fixtures::CUT,
            json!({})
        )
        .await
        .get("result")
        .is_some());
    }
    door.seal(fixtures::CUT);
    let moves = AgentAppWrites::default();
    let tokens = PolicyTokens::default();
    let request = |op: Op| {
        serde_json::to_vec(&json!({"method":op.method(),"params":fixtures::request(op, fixtures::CUT, json!({})).params()})).unwrap()
    };
    let import = request(Op::Import);

    let converting = moves.begin_create(OTHER_AGENT).unwrap();
    assert!(!target.github_app_creation_check(OTHER_AGENT).unwrap());
    let error = dispatch(&import, &target, &tokens, &moves, &door)
        .await
        .unwrap_err();
    assert_eq!(error.code, RefusalCode::Busy);
    assert_eq!(
        error.detail.unwrap()["refs"][0]["reason_code"],
        "github_app_creation"
    );
    drop(converting);
    dispatch(&import, &target, &tokens, &moves, &door)
        .await
        .unwrap();
    let converting = moves.begin_create(OTHER_AGENT).unwrap();
    assert!(
        matches!(target.github_app_creation_check(OTHER_AGENT), Err(error) if error.to_string().contains(fixtures::CUT))
    );
    drop(converting);

    dispatch(&request(Op::Abort), &target, &tokens, &moves, &door)
        .await
        .unwrap();
    let _converting = moves.begin_create(OTHER_AGENT).unwrap();
    assert!(!target.github_app_creation_check(OTHER_AGENT).unwrap());
}

#[tokio::test]
async fn a_caller_that_may_not_move_agent_data_changes_nothing() {
    let (surface, admin, store, _db, _root) = crate::tests::scoped_rig_with_db(158);
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    let before = store.audit_tip().unwrap();
    let body = json!({"method": Op::Release.method(), "params": move_params(&[fixtures::AGENT])});
    for (admitted, refused) in [(false, true), (true, false)] {
        let frame = Frame::build_with_version(
            subc_protocol::PROTOCOL_VERSION,
            FrameType::Request,
            crate::control_flags(),
            2,
            1,
            7,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        serve(frame, writer, surface.clone(), admin.clone(), admitted)
            .await
            .unwrap();
        let reply = replies.recv().await.unwrap();
        let code = serde_json::from_slice::<Value>(&reply.body).unwrap()["code"].clone();
        // The admitted caller gets past the gate, whatever the vault then answers.
        assert_eq!(code == "caller_forbidden", refused, "{admitted}: {code}");
        if refused {
            assert_eq!(reply.header.ty, FrameType::Error);
            assert_eq!(store.audit_tip().unwrap(), before);
        }
    }
}

#[test]
fn agent_move_manifest_and_bind_limit_the_service_to_entorhinal() {
    let m = crate::manifest("claustrum", None);
    assert!(m
        .capabilities
        .unwrap()
        .provides
        .contains(&"agent-data/v1".into()));
    let providers = serde_json::to_value(m.provides).unwrap();
    assert!(providers.as_array().unwrap().iter().any(|entry| entry == &json!({"role":"internal_service",
        "service_id":"agent-data","transport":"bulk","agent_facing":false,"operations":REQUIRED_OPS})));
    let target = RouteTarget::InternalService {
        module_id: "claustrum".into(),
        service_id: SERVICE_ID.into(),
    };
    let binds = MoveBinds::default();
    binds.bind(2, 1, &target, &Principal::Direct, true);
    assert_eq!(binds.admitted(2, 1), Some(false));
    let entorhinal = Principal::Reserved {
        module_id: "entorhinal".into(),
    };
    binds.bind(2, 2, &target, &entorhinal, false);
    assert_eq!(binds.admitted(2, 1), None);
    assert_eq!(binds.admitted(2, 2), Some(false));
    binds.bind(2, 3, &target, &entorhinal, true);
    assert_eq!(binds.admitted(2, 3), Some(true));
    binds.remove(2);
    assert_eq!(binds.admitted(2, 3), None);
}

#[tokio::test]
async fn agent_move_frozen_provider_report_keeps_the_existing_refusal_bytes() {
    use crate::{federation::ingress::ScopedCaller, read_surface::ReportAuthFailureParams};
    use credentials_core::{
        audit::{AuditCtx, AuditOp},
        store::{GrantOperation, SelectorKind},
    };
    const APP: &str = "github_app:agent-move";
    let (surface, store, _db, _root) = crate::tests::tmp_surface_with_store(155);
    store
        .seed_agent_move_epoch_for_tests(fixtures::BOX)
        .unwrap();
    fixtures::provision(&store);
    store
        .create_read_grant_audited(
            "reserved",
            "reporter",
            SelectorKind::Exact,
            APP,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let prepare = fixtures::request(Op::Prepare, fixtures::CUT, json!({}));
    assert!(matches!(
        store.agent_move_begin_prepare(&prepare).unwrap(),
        SourceWork::Items(_)
    ));
    let caller = ScopedCaller::hand_only(Some(Principal::Reserved {
        module_id: "reporter".into(),
    }));
    let params = ReportAuthFailureParams {
        handle: None,
        credential_id: Some(APP.into()),
        enrollment_token: None,
        provider_status: 401,
        record_version: store.meta(APP).unwrap().record_version,
        reporter_source: None,
    };
    let actual = surface.report_auth_failure_reply(1, &caller, &params).await;
    assert_eq!(
        serde_json::to_string(&actual).unwrap(),
        r#"{"accepted":false,"error":{"class":"transient","code":"refresh_failed"}}"#
    );
    let event = store.recent_auth_events(1).unwrap().pop().unwrap();
    assert!(!event.applied);
    assert!(event.detail.unwrap().contains(fixtures::CUT));
    assert!(store.github_app_present(fixtures::APP_ID).unwrap());
}
