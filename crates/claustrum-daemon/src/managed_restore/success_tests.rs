use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_restore::{
    answer::AnswerResult,
    call::Call,
    folder::DOCUMENT_NAME,
    plan::LostHere,
    run::{Phase, RestoreRunReply},
};
use credentials_core::{
    agent_secret::{
        self, ApprovalEnvelope, ApprovalItem, SecretFlowApproval, SecretMaterial, SecretPut,
        SecretScope, SecretSender, UseTarget, USE_ENVELOPE_TAG,
    },
    audit::{AuditCtx, AuditOp},
    catalog::PROVIDER_CATALOG,
    contract::MODULE_ID,
    record::{CredentialKind, VaultRecord},
    refresh_adapters::meta,
    store::{
        mint_handle,
        module_secrets::{ModuleSecretError, ModuleSecretOwner},
        DeclaredGrantSet, DesktopApproval, DesktopApprovalCheck, DesktopApprovalOp, EncryptedStore,
        EntryApprovalSelector, EntryFlowUse, EntryFlowUseSelector, GrantOperation,
    },
    test_support::approver_texts,
    usable::open_store_read_only,
    OAuthCredential, SelectorKind, StoreOpError,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    check::{CheckedBinding, Outcome},
    place::PlaceInputs,
    test_support::{
        assert_refusal, destination_state, fixture_source_key, record_restore_event, wire,
        with_copy_verified_observer, with_restore_controls, Fixture, RestoreEvent, INHERITED_EPOCH,
        MACHINE, OLD_MACHINE,
    },
};

const COLLISION: &str = "opaque:fixture.late-collision";
const ROTATING: &str = "oauth:anthropic:fixture-rotating";
const REUSABLE: &str = "oauth:meta:fixture-reusable";
const OTHER_MODULE: &str = "synthetic-other";
const SYSTEM_MODULE: &str = "callosum";
const SOURCE_IDENTITY: &str = "identity.current";
const LIVE_IDENTITY: &str = "identity";
const ALLOWED: &str = "fixture.allowed";
const NOT_APPROVED: &str = "fixture.not-approved";
const SOURCE_VALUE: &[u8] = b"synthetic-private-value";
const LIVE_VALUE: &[u8] = b"synthetic-live-value";
const REUSABLE_SESSION: &str = r#"{"identity_token":"synthetic-reusable","refresh_token":null}"#;
const API: &str = "apikey:openai";
const CHAT: &str = "opaque:broca-deployment:0";
const WEBSITE: &str = "fixture-website";
const SUDO: &str = "fixture-sudo";
const OTHER_SUDO: &str = "fixture-sudo-elsewhere";
const OTHER_MACHINE: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
const RETIRED: &str = "oauth:meta:fixture-retired";
const SITE_ORIGIN: &str = "https://restore.example";
const FLOW_HOST: &str = "api.openai.com";
const APPROVAL_TIME: i64 = 1_700_000_000_000;

#[test]
fn same_computer_handoff_verifies_its_source_and_restores_with_a_different_key() {
    let mut fixture = Fixture::new();
    for machine in [None, Some(OLD_MACHINE)] {
        fixture.write_handoff_from(machine, true);
        let check = fixture.call(Phase::Check);
        let reply = fixture.same_computer_reply(Phase::Check);
        assert_refusal(
            &fixture.run(&check, &reply, true),
            &check,
            "folder_unreadable",
        );
    }
    fixture.write_handoff_from(Some(MACHINE), true);
    let check = fixture.call(Phase::Check);
    let replacement = fixture.reply(Phase::Check, &fixture.live);
    assert_refusal(
        &fixture.run(&check, &replacement, true),
        &check,
        "folder_unreadable",
    );
    let same_computer = fixture.same_computer_reply(Phase::Check);
    let preview = fixture.run(&check, &same_computer, true);
    assert_success(
        &preview,
        &check,
        AnswerResult::WouldPlace,
        1,
        Some(copied_bytes(&fixture)),
        None,
    );
    let place = fixture.call(Phase::Place);
    let reply = fixture.same_computer_reply(Phase::Place);
    let placed = place_run(
        &fixture,
        &place,
        &reply,
        &preview.checked.unwrap(),
        &mut || Some(serde_json::to_vec(&reply).unwrap()),
    );
    assert_success(
        &placed,
        &place,
        AnswerResult::Placed,
        1,
        None,
        Some(json!([{"code": "restore_unreadable", "group": "disk", "values": {"count": 1}}])),
    );
    assert!(fixture
        .live
        .destination()
        .store()
        .get(super::test_support::ITEM)
        .is_ok());
}

#[tokio::test]
async fn same_computer_restore_recreates_missing_items_without_replacing_live_rows() {
    let mut fixture = Fixture::build(
        false,
        |source| {
            seed_same_computer_items(source, SOURCE_VALUE);
            create_opaque(source, COLLISION);
            source.settle_local_programs(Some(OTHER_MACHINE)).unwrap();
            save_password(source, OTHER_SUDO, sudo_password(SOURCE_VALUE));
            source.settle_local_programs(Some(MACHINE)).unwrap();
        },
        |backup| {
            assert_eq!(
                backup
                    .execute(
                        "UPDATE agent_secrets SET this_computer_only=1 WHERE name=?1",
                        [SUDO]
                    )
                    .unwrap(),
                1
            );
        },
    );
    fixture.use_same_master_key();
    fixture.write_handoff_from(Some(MACHINE), true);
    let destination = fixture.live.destination();
    let live = destination.store();
    seed_same_computer_items(live, LIVE_VALUE);
    live.create(COLLISION, &opaque(LIVE_VALUE)).unwrap();
    let occupied = live.credential_incarnation(COLLISION).unwrap();
    let retired_id = live.credential_incarnation(RETIRED).unwrap();
    live.retire_and_revoke_all_audited(RETIRED, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    let deleted_id = live.credential_incarnation(API).unwrap();
    let module = ModuleSecretOwner::new(MODULE_ID).unwrap();
    let handle = mint_handle().unwrap();
    live.put_handle_hash(&handle.hash, API, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    assert_eq!(live.resolve_handle(&handle.raw).unwrap(), API);
    live.create_read_grant_audited(
        "reserved",
        "model-runner",
        SelectorKind::Exact,
        API,
        GrantOperation::Read,
        AuditCtx::admin(AuditOp::GrantCreate),
    )
    .unwrap();
    live.set_federation_self_member_audited(
        &format!("fed-computer:{MACHINE}"),
        AuditCtx::admin(AuditOp::FederationSelfSet),
    )
    .unwrap();
    live.set_secret_desktop_confirm_audited(
        true,
        AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
    )
    .unwrap();

    let clock = || APPROVAL_TIME;
    let mut granted_use = approver_texts::call(
        WEBSITE,
        Some("agent-A"),
        UseTarget::SiteLogin {
            origin: SITE_ORIGIN.into(),
        },
    );
    granted_use.sender = SecretSender::Cerebellum;
    let agent_request = live.secret_use(&granted_use, clock).unwrap().reply;
    let authorized = approve(
        live,
        &agent_request,
        "hour",
        APPROVAL_TIME as u64 + 3_600_000,
    );
    assert_eq!(
        live.commit_desktop_approval(authorized, clock).unwrap()["results"][0]["outcome"],
        "granted"
    );
    assert_eq!(
        live.secret_use(&granted_use, clock).unwrap().reply["status"],
        "released"
    );
    let mut pending = approver_texts::call(
        WEBSITE,
        Some("agent-B"),
        UseTarget::SiteLogin {
            origin: SITE_ORIGIN.into(),
        },
    );
    pending.sender = SecretSender::Cerebellum;
    pending.scope.scope_ref = "another-session".into();
    let pending_request = live.secret_use(&pending, clock).unwrap().reply;
    let unanswered = approve(
        live,
        &pending_request,
        "hour",
        APPROVAL_TIME as u64 + 3_600_000,
    );

    let flow = approver_texts::flow();
    let flow_request = live
        .request_entry_flow_approval(
            &SecretFlowApproval {
                name: "restore-flow-key".into(),
                flow: flow.clone(),
                methods: Some(vec!["GET".into()]),
                target: UseTarget::ApiKey {
                    scheme: "https".into(),
                    host: FLOW_HOST.into(),
                    port: 443,
                    path: "/v1".into(),
                    query: None,
                },
            },
            &EntryApprovalSelector::Credential(API.into()),
            PROVIDER_CATALOG,
            clock,
        )
        .unwrap();
    let authorization = approve(live, &flow_request, "version", 0);
    assert_eq!(
        live.commit_desktop_approval(authorization, clock).unwrap()["results"][0]["outcome"],
        "granted"
    );
    let flow_use = EntryFlowUse {
        selector: EntryFlowUseSelector::Credential(API.into()),
        flow,
        scheme: "https".into(),
        host: FLOW_HOST.into(),
        port: 443,
        path: "/v1/models".into(),
        query: None,
        method: "GET".into(),
    };
    assert_eq!(
        live.use_flow_entry(&flow_use, PROVIDER_CATALOG, clock)
            .await
            .unwrap()["status"],
        "released"
    );

    for id in [API, CHAT, ROTATING] {
        live.remove_audited(id, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    for name in [WEBSITE, SUDO] {
        live.secret_operator_delete_audited(name, "fixture")
            .unwrap();
    }
    live.delete_module_secret(&module, ALLOWED, None).unwrap();

    let check = fixture.call(Phase::Check);
    let preview = fixture.run(&check, &fixture.same_computer_reply(Phase::Check), true);
    assert_success(
        &preview,
        &check,
        AnswerResult::WouldPlace,
        5,
        Some(copied_bytes(&fixture)),
        None,
    );
    assert!(matches!(live.get(API), Err(StoreOpError::NotFound)));
    let place = fixture.call(Phase::Place);
    let reply = fixture.same_computer_reply(Phase::Place);
    let binding = preview.checked.unwrap();
    let placed = place_run(&fixture, &place, &reply, &binding, &mut || {
        Some(serde_json::to_vec(&reply).unwrap())
    });
    assert_success(
        &placed,
        &place,
        AnswerResult::Placed,
        5,
        None,
        Some(json!([
            {"code": "restore_sign_in_again", "group": "sign_in", "values": {"count": 1}}
        ])),
    );
    assert!(live.get(API).unwrap().payload.expose() == SOURCE_VALUE);
    assert!(live
        .read_grant_covers(
            "reserved",
            "model-runner",
            API,
            GrantOperation::Read,
            &DeclaredGrantSet::default()
        )
        .unwrap());
    assert!(matches!(
        live.resolve_handle(&handle.raw),
        Err(StoreOpError::NotFound)
    ));
    assert!(live
        .use_flow_entry(&flow_use, PROVIDER_CATALOG, clock)
        .await
        .is_err());
    let agent_retry = live.secret_use(&granted_use, clock).unwrap().reply;
    assert_eq!(agent_retry["status"], "approval_required");
    assert_ne!(agent_retry["request_id"], agent_request["request_id"]);
    let late = live.commit_desktop_approval(unanswered, clock).unwrap();
    assert_eq!(late["results"][0]["outcome"], "refused");
    let pending_retry = live.secret_use(&pending, clock).unwrap().reply;
    assert_eq!(pending_retry["status"], "approval_required");
    assert_ne!(pending_retry["request_id"], pending_request["request_id"]);
    assert!(live.get(CHAT).unwrap().payload.expose() == SOURCE_VALUE);
    assert!(live.get(COLLISION).unwrap().payload.expose() == LIVE_VALUE);
    assert_eq!(live.credential_incarnation(COLLISION).unwrap(), occupied);
    assert_ne!(live.credential_incarnation(API).unwrap(), deleted_id);
    assert_eq!(live.credential_incarnation(RETIRED).unwrap(), retired_id);
    assert!(matches!(live.get(ROTATING), Err(StoreOpError::NotFound)));
    assert!(
        live.get_module_secret(&module, ALLOWED)
            .unwrap()
            .value
            .expose()
            == SOURCE_VALUE
    );
    let conn = fixture.inspect_destination();
    let retired_state: String = conn
        .query_row(
            "SELECT state FROM credentials WHERE credential_id=?1",
            [RETIRED],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retired_state, "retired");
    assert_saved_password(&conn, WEBSITE, website_password(SOURCE_VALUE), false);
    let sudo_id = assert_saved_password(&conn, SUDO, sudo_password(SOURCE_VALUE), true);
    let owners: String = conn
        .query_row(
            "SELECT value FROM settings WHERE name='secret.local_program_rows'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&owners).unwrap()[&sudo_id],
        MACHINE
    );
    assert!(!conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name=?1)",
            [OTHER_SUDO],
            |row| row.get::<_, bool>(0)
        )
        .unwrap());

    live.remove_audited(API, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let before = destination_state(&conn);
    let replay = fixture.run(&place, &reply, false);
    assert_eq!(replay.answer, placed.answer);
    assert!(matches!(live.get(API), Err(StoreOpError::NotFound)));
    assert_eq!(destination_state(&conn), before);
    let replacement = fixture.reply(Phase::Place, &fixture.live);
    assert_refusal(
        &fixture.run(&place, &replacement, false),
        &place,
        "plan_changed",
    );
}

#[test]
fn managed_run_preserves_the_source_and_live_identity_and_replays_its_receipt() {
    restore_with_identity_check(true);
}

#[test]
fn legacy_backup_without_source_id_restores_portable_items_and_replays() {
    restore_with_identity_check(false);
}

fn restore_with_identity_check(known_source: bool) {
    let mut fixture = Fixture::with_seed(true, seed_replacement).with_historical_entries();
    if !known_source {
        use sha2::{Digest, Sha256};
        let path = fixture.prepared.join(DOCUMENT_NAME);
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(doc.as_object_mut().unwrap().remove("computer").is_some());
        let bytes = serde_json::to_vec(&doc).unwrap();
        fs::write(path, &bytes).unwrap();
        fixture.document_digest = format!("{:x}", Sha256::digest(&bytes));
    }
    let prepared = tree(&fixture.prepared);
    let database_bytes = fs::metadata(&fixture.database).unwrap().len();
    let wrap_bytes = fs::metadata(&fixture.wrap).unwrap().len();
    assert!(database_bytes > 0 && wrap_bytes > 0);
    assert_ne!(database_bytes, wrap_bytes);
    assert!(fixture.wrap.parent() == Some(fixture.prepared.join("backup-wraps").as_path()));

    let db = fixture.inspect_destination();
    let destination = fixture.live.destination();
    let live = destination.store();
    let before = destination_state(&db);
    assert_eq!(before.1, 0);
    assert!(live.list_all_module_secrets().unwrap().is_empty());
    let writes = live.subscribe_writes();

    let check = fixture.call(Phase::Check);
    let check_reply = replacement_reply(&fixture, Phase::Check, 2, known_source);
    let mismatch = replacement_reply(&fixture, Phase::Check, 2, !known_source);
    let rejected = fixture.run(&check, &mismatch, true);
    super::test_support::assert_refusal(&rejected, &check, "folder_unreadable");
    assert_eq!(destination_state(&db), before);
    let (preview, events) = with_copy_verified_observer(
        {
            let scratch = fixture.scratch.clone();
            let database = fixture.database.file_name().unwrap().to_owned();
            let wrap = fixture.wrap.file_name().unwrap().to_owned();
            move || assert_copy_layout(&scratch, &database, &wrap)
        },
        || fixture.run(&check, &check_reply, true),
    );
    assert_eq!(events, [RestoreEvent::CopyVerified]);
    assert_success(
        &preview,
        &check,
        AnswerResult::WouldPlace,
        3,
        Some(database_bytes + wrap_bytes),
        None,
    );
    assert_eq!(
        preview.answer.sentence,
        "The restore would bring back 3 credentials. The backup contains 1 damaged item."
    );
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(tree(&fixture.prepared) == prepared);
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());

    // Both rows arrive after the check. The collision must not overwrite live bytes;
    // the distinct live identity must survive even though the source identity is excluded.
    let collision = opaque(LIVE_VALUE);
    assert!(live.create(COLLISION, &collision).is_ok());
    put_module_item(live, SYSTEM_MODULE, LIVE_IDENTITY, LIVE_VALUE);
    let before_place = destination_state(&db);
    let writes = live.subscribe_writes();
    let place = fixture.call(Phase::Place);
    let reply = replacement_reply(&fixture, Phase::Place, 2, known_source);
    let placed = {
        let binding = preview.checked.unwrap();
        let mut fresh = Some(
            serde_json::to_vec(&replacement_reply(&fixture, Phase::Place, 3, known_source))
                .unwrap(),
        );
        let (placed, events) = with_restore_controls(false, || {
            place_run(&fixture, &place, &reply, &binding, &mut || {
                record_restore_event(RestoreEvent::Callback);
                fresh.take()
            })
        });
        assert_eq!(
            events,
            [
                RestoreEvent::CopyVerified,
                RestoreEvent::Callback,
                RestoreEvent::Apply
            ]
        );
        assert!(fresh.is_none());
        placed
    };
    assert_replacement_placed(&placed, &place);
    let after_place = destination_state(&db);
    assert_eq!(after_place.1, 2);
    assert!(after_place.2 > before_place.2);
    assert_eq!(after_place.3, before_place.3 + 1);
    assert!(writes.has_changed().unwrap());
    assert_placed_rows(live, &collision);
    assert!(tree(&fixture.prepared) == prepared);
    assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());

    assert_receipt_replays(fixture, &placed, &place, &reply);
}

#[test]
fn full_and_empty_runs_report_exact_credential_counts() {
    for (count, this_computer) in [(260_u64, false), (0, false), (0, true)] {
        let mut fixture = Fixture::with_seed(false, |source| {
            for index in 0..count {
                create_opaque(source, &format!("opaque:fixture.bulk-{index:03}"));
            }
        });
        if this_computer {
            fixture.write_handoff_from(Some(MACHINE), true);
        }
        let reply_for = |phase| {
            if this_computer {
                fixture.same_computer_reply(phase)
            } else {
                fixture.reply(phase, &fixture.live)
            }
        };
        let check = fixture.call(Phase::Check);
        let preview = fixture.run(&check, &reply_for(Phase::Check), true);
        assert_success(
            &preview,
            &check,
            if count == 0 {
                AnswerResult::Nothing
            } else {
                AnswerResult::WouldPlace
            },
            count,
            (count != 0).then(|| copied_bytes(&fixture)),
            None,
        );
        let place = fixture.call(Phase::Place);
        let reply = reply_for(Phase::Place);
        let binding = preview.checked.unwrap();
        let mut fresh_reply = reply_for(Phase::Place);
        fresh_reply.confirmed_at_ms = Some(3);
        let mut fresh = Some(serde_json::to_vec(&fresh_reply).unwrap());
        let outcome = place_run(&fixture, &place, &reply, &binding, &mut || fresh.take());
        assert!(fresh.is_none());
        assert_success(
            &outcome,
            &place,
            if count == 0 {
                AnswerResult::Nothing
            } else {
                AnswerResult::Placed
            },
            count,
            None,
            None,
        );
        assert_eq!(fixture.run(&place, &reply, false).answer, outcome.answer);
        assert!(outcome.checked.is_none());
        let (_, credentials, _, receipts) = destination_state(&fixture.inspect_destination());
        assert_eq!(credentials, i64::try_from(count).unwrap());
        assert_eq!(receipts, 1);
        assert!(fs::read_dir(&fixture.scratch).unwrap().next().is_none());
    }
}

fn seed_same_computer_items(store: &EncryptedStore, value: &[u8]) {
    store
        .create(
            API,
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", value.to_vec(), None),
        )
        .unwrap();
    store.create(CHAT, &opaque(value)).unwrap();
    let rotating = login("anthropic", "synthetic-rotating", i64::MAX);
    let mut reusable = login(meta::ADAPTER_NAME, REUSABLE_SESSION, 1);
    let oauth = reusable.oauth.as_mut().unwrap();
    oauth.token_url = meta::KEY_URL.into();
    oauth.client_id = Some(meta::CLIENT_ID.into());
    for (id, record) in [(ROTATING, rotating), (RETIRED, reusable)] {
        store
            .create_audited(id, &record, AuditCtx::admin(AuditOp::Login))
            .unwrap();
    }
    put_module_item(store, MODULE_ID, ALLOWED, value);
    store.settle_local_programs(Some(MACHINE)).unwrap();
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    save_password(store, WEBSITE, website_password(value));
    save_password(store, SUDO, sudo_password(value));
}

fn website_password(value: &[u8]) -> SecretMaterial {
    SecretMaterial::SiteLogin {
        username: "fixture-user".to_owned().into(),
        password: String::from_utf8(value.to_vec()).unwrap().into(),
        otpauth: None,
    }
}

fn sudo_password(value: &[u8]) -> SecretMaterial {
    SecretMaterial::LocalProgram(String::from_utf8(value.to_vec()).unwrap().into())
}

fn approve(
    store: &EncryptedStore,
    request: &Value,
    duration: &str,
    expires: u64,
) -> DesktopApproval {
    assert_eq!(request["status"], "approval_required");
    let statement = URL_SAFE_NO_PAD
        .decode(request["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items: vec![ApprovalItem {
            request_id: request["request_id"].as_str().unwrap().into(),
            statement_sha256: format!("{:x}", Sha256::digest(statement)),
        }],
        decision: "allow".into(),
        duration: duration.into(),
        grant_expires_at_ms: expires,
        device_fingerprint: MACHINE.into(),
        issued_at_ms: APPROVAL_TIME as u64,
    };
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            APPROVAL_TIME,
        )
        .unwrap()
    else {
        panic!("expected a prompt");
    };
    plan
}

fn save_password(store: &EncryptedStore, name: &str, material: SecretMaterial) {
    let local = matches!(material, SecretMaterial::LocalProgram(_));
    let put = SecretPut {
        kind: if local { "local_program" } else { "site_login" }.into(),
        name: name.into(),
        host: None,
        path_prefix: None,
        port: None,
        location: None,
        origin: (!local).then(|| SITE_ORIGIN.into()),
        rules: None,
        origins: None,
        program: local.then(|| "sudo".into()),
        r#use: local.then(|| "sudo_password".into()),
        targets: local.then(|| json!([{"user": "root"}])),
        material_b64url: URL_SAFE_NO_PAD
            .encode(agent_secret::deposit_plaintext(&material).expose()),
    };
    store.secret_put_audited(&put, "fixture").unwrap();
}

fn assert_saved_password(
    conn: &rusqlite::Connection,
    name: &str,
    expected: SecretMaterial,
    marked: bool,
) -> String {
    let (id, kind, origin, scope_json, envelope, mark): (String, String, Option<String>, Option<String>, Vec<u8>, bool) = conn.query_row(
        "SELECT incarnation, kind, origin, scope_json, envelope, this_computer_only FROM agent_secrets WHERE name=?1",
        [name], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
    ).unwrap();
    let scope = SecretScope::from_columns(
        &kind,
        None,
        None,
        None,
        origin.as_deref(),
        scope_json.as_deref(),
    )
    .unwrap();
    match &scope {
        SecretScope::SiteLogin { origin } => assert_eq!(origin, SITE_ORIGIN),
        SecretScope::LocalProgram { targets, .. } => assert_eq!(
            targets,
            &[agent_secret::LocalProgramTarget::Sudo {
                user: "root".into()
            }]
        ),
        _ => panic!("expected a saved password"),
    }
    let actual = agent_secret::open(&fixture_source_key(), &id, name, &scope, &envelope).unwrap();
    assert!(
        agent_secret::deposit_plaintext(&actual).expose()
            == agent_secret::deposit_plaintext(&expected).expose()
    );
    assert_eq!(mark, marked);
    id
}

fn seed_replacement(source: &EncryptedStore) {
    create_opaque(source, COLLISION);
    let rotating = login("anthropic", "synthetic-rotating", i64::MAX);
    let mut reusable = login(meta::ADAPTER_NAME, REUSABLE_SESSION, 1);
    let oauth = reusable.oauth.as_mut().unwrap();
    oauth.token_url = meta::KEY_URL.into();
    oauth.client_id = Some(meta::CLIENT_ID.into());
    for (id, record) in [(ROTATING, rotating), (REUSABLE, reusable)] {
        assert!(source
            .create_audited(id, &record, AuditCtx::admin(AuditOp::Login))
            .is_ok());
    }
    put_module_item(source, MODULE_ID, ALLOWED, SOURCE_VALUE);
    put_module_item(source, OTHER_MODULE, NOT_APPROVED, SOURCE_VALUE);
    put_module_item(source, SYSTEM_MODULE, SOURCE_IDENTITY, SOURCE_VALUE);
}

fn login(adapter: &str, refresh: &str, end: i64) -> VaultRecord {
    VaultRecord::new_oauth(
        "login",
        adapter,
        OAuthCredential {
            access_token: "synthetic-access".to_owned().into(),
            refresh_token: refresh.to_owned().into(),
            expires_at_ms: Some(end),
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        SOURCE_VALUE.to_vec(),
    )
}

fn put_module_item(store: &EncryptedStore, owner: &str, name: &str, value: &[u8]) {
    let owner = ModuleSecretOwner::new(owner).unwrap();
    assert!(store
        .put_module_secret(&owner, name, value, None, Some(false))
        .is_ok());
}

fn replacement_reply(
    fixture: &Fixture,
    phase: Phase,
    confirmed_at_ms: u64,
    known_source: bool,
) -> RestoreRunReply {
    let mut reply = fixture.reply(phase, &fixture.live);
    reply.confirmed_at_ms = Some(confirmed_at_ms);
    let plan = reply.plan.as_mut().unwrap();
    plan.joined = true;
    if known_source {
        plan.lost.as_mut().unwrap().account_device = Some("33".repeat(32));
    } else {
        plan.lost = None;
    }
    let other = plan
        .modules
        .iter_mut()
        .find(|row| row.module == OTHER_MODULE)
        .unwrap();
    let mut system = other.clone();
    system.module = SYSTEM_MODULE.into();
    other.lost_here =
        vec![LostHere::from_all("credentials", vec!["synthetic-loss".into()], None).unwrap()];
    plan.modules.push(system);
    plan.secrets
        .insert(SYSTEM_MODULE.into(), vec!["identity.".into()]);
    reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
    reply
}

fn assert_placed_rows(live: &EncryptedStore, collision: &VaultRecord) {
    assert!(live.get(COLLISION).unwrap() == *collision);
    assert!(matches!(live.get(ROTATING), Err(StoreOpError::NotFound)));
    let reusable = live.get(REUSABLE).unwrap();
    assert!(reusable.oauth.as_ref().unwrap().refresh_token.expose() == REUSABLE_SESSION);

    let allowed = ModuleSecretOwner::new(MODULE_ID).unwrap();
    let other = ModuleSecretOwner::new(OTHER_MODULE).unwrap();
    let system = ModuleSecretOwner::new(SYSTEM_MODULE).unwrap();
    assert!(
        live.get_module_secret(&allowed, ALLOWED)
            .unwrap()
            .value
            .expose()
            == SOURCE_VALUE
    );
    assert!(matches!(
        live.get_module_secret(&other, NOT_APPROVED),
        Err(ModuleSecretError::NotFound)
    ));
    assert!(matches!(
        live.get_module_secret(&system, SOURCE_IDENTITY),
        Err(ModuleSecretError::NotFound)
    ));
    assert!(
        live.get_module_secret(&system, LIVE_IDENTITY)
            .unwrap()
            .value
            .expose()
            == LIVE_VALUE
    );
    assert_eq!(live.list_all_module_secrets().unwrap().len(), 2);
}

fn assert_replacement_placed(outcome: &Outcome, call: &Call) {
    assert_success(
        outcome,
        call,
        AnswerResult::Placed,
        2,
        None,
        Some(json!([
            {"code": "restore_sign_in_again", "group": "sign_in", "values": {"count": 1}},
            {"code": "restore_unreadable", "group": "disk", "values": {"count": 1}}
        ])),
    );
    assert!(outcome.checked.is_none());
}

fn assert_receipt_replays(
    mut fixture: Fixture,
    placed: &Outcome,
    place: &Call,
    place_reply: &RestoreRunReply,
) {
    fixture.remove_copy_inputs();
    let db = fixture.inspect_destination();
    let before = destination_state(&db);
    let writes = fixture.live.destination().store().subscribe_writes();
    let (replay, events) = with_restore_controls(false, || fixture.run(place, place_reply, false));
    assert!(events.is_empty());
    assert_replacement_placed(&replay, place);
    assert_eq!(replay.answer, placed.answer);
    let check = fixture.call(Phase::Check);
    let known_source = place_reply.plan.as_ref().unwrap().lost.is_some();
    let changed = replacement_reply(&fixture, Phase::Check, 4, !known_source);
    super::test_support::assert_refusal(
        &fixture.run(&check, &changed, false),
        &check,
        "plan_changed",
    );
    let fresh = replacement_reply(&fixture, Phase::Check, 4, known_source);
    let (preview, events) = with_restore_controls(false, || fixture.run(&check, &fresh, false));
    assert!(events.is_empty());
    assert_success(&preview, &check, AnswerResult::WouldPlace, 2, Some(0), None);
    assert!(preview.checked.is_none());
    assert_eq!(destination_state(&db), before);
    assert!(!writes.has_changed().unwrap());
    assert!(!fixture.prepared.exists() && !fixture.scratch.exists());
}

fn assert_copy_layout(parent: &Path, database: &OsStr, wrap: &OsStr) {
    let mut roots = fs::read_dir(parent).unwrap();
    let root = roots.next().unwrap().unwrap().path();
    assert!(roots.next().is_none());
    let copied_db = root.join("database").join(database);
    let copied_wrap = root.join("recovery").join(wrap);
    assert!(tree(&root).into_keys().eq([
        root.join("database"),
        copied_db.clone(),
        root.join("recovery"),
        copied_wrap,
        root.join(DOCUMENT_NAME),
    ]));
    let db = open_store_read_only(&copied_db).unwrap();
    let epoch: i64 = db
        .query_row("SELECT epoch FROM cortexkit_fence", [], |row| row.get(0))
        .unwrap();
    assert_eq!(epoch, INHERITED_EPOCH);
}

fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut contents = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            contents.extend(tree(&path));
            contents.insert(path, None);
        } else {
            let bytes = fs::read(&path).unwrap();
            contents.insert(path, Some(bytes));
        }
    }
    contents
}

fn create_opaque(store: &EncryptedStore, id: &str) {
    assert!(store.create(id, &opaque(SOURCE_VALUE)).is_ok());
}

fn opaque(value: &[u8]) -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::Opaque,
        "synthetic-provenance",
        value.to_vec(),
        None,
    )
}

fn copied_bytes(fixture: &Fixture) -> u64 {
    fs::metadata(&fixture.database).unwrap().len() + fs::metadata(&fixture.wrap).unwrap().len()
}

fn place_run(
    fixture: &Fixture,
    call: &Call,
    reply: &RestoreRunReply,
    binding: &CheckedBinding,
    callback: &mut dyn FnMut() -> Option<Vec<u8>>,
) -> Outcome {
    fixture.run_with_place(
        call,
        reply,
        true,
        Some(PlaceInputs::new(Some(binding), callback)),
    )
}

fn assert_success(
    outcome: &Outcome,
    call: &Call,
    result: AnswerResult,
    restored: u64,
    needs_bytes: Option<u64>,
    todo: Option<Value>,
) {
    assert_eq!(outcome.answer.result, result, "{}", outcome.answer.code);
    assert!(!outcome.cleanup_failed);
    let line = wire(outcome, call, 0);
    assert_eq!(
        line["comes_back"],
        json!([{"what": "credentials", "count": restored}])
    );
    assert_eq!(
        line.get("needs_bytes"),
        needs_bytes.map(Value::from).as_ref()
    );
    assert_eq!(line.get("todo"), todo.as_ref());
    assert!(line.get("lost_here").is_none());
}
