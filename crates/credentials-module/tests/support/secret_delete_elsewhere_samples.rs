use std::{fs, path::Path};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-module/tests/fixtures/secret-delete-elsewhere-v1"
);

pub(super) fn exchange(method: &str, params: Value, body: Value) -> Value {
    json!({"request":{"method":method,"params":params},"frame":"Response","body":body})
}

pub(super) fn canonical(mut value: Value) -> Vec<u8> {
    value.sort_all_objects();
    serde_json::to_vec(&value).unwrap()
}

pub(super) fn pin(inputs: &Value, samples: &Value) {
    fn pretty(value: &Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(value).unwrap();
        bytes.push(b'\n');
        bytes
    }

    let files = [
        ("inputs.json", pretty(inputs)),
        ("samples.json", pretty(samples)),
    ];
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    let dir = Path::new(DIR);
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    for (name, bytes) in files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .chain([("SHA256SUMS", sums.as_bytes())])
    {
        let path = dir.join(name);
        if emit {
            fs::write(path, bytes).unwrap();
        } else {
            let pinned = fs::read(path).unwrap();
            assert!(
                pinned == bytes,
                "{name} differs; regenerate with CK_EMIT_SECRET_VECTORS=1"
            );
        }
    }
}

const SAMPLE_PROFILE: &str = "secret-delete-elsewhere-v1";
const SAMPLE_SUDO_INCARNATION: &str = "00000000000000000000000000000071";

fn sample_scope() -> SecretScope {
    SecretScope::LocalProgram {
        program: agent_secret::LocalProgram::Sudo,
        r#use: agent_secret::LocalProgramUse::SudoPassword,
        targets: vec![agent_secret::LocalProgramTarget::Sudo {
            user: "root".into(),
        }],
    }
}

async fn capture(route: Route, rig: &Rig, method: &str, params: Value) -> Value {
    let (kind, mut body) = route.frame(rig, method, params.clone()).await;
    assert_eq!(kind, FrameType::Response, "{route:?} {method}: {body}");
    if method == LIST_OP {
        crate::test_support::project_legacy_secret_list(&mut body["result"]);
    }
    exchange(method, params, body)
}

fn payload(exchange: &Value) -> &Value {
    &exchange["body"]["result"]
}

fn base64_bytes(value: &Value) -> Vec<u8> {
    sc_unb64(value.as_str().unwrap())
}

fn exact_json(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

fn assert_sample_prepare(request: &Value, fp: &str) -> Value {
    let decoded = statement(request, V3);
    let expected = json!({
        "all_computers": true,
        "items": [{"item_id":format!("{:032x}",1),"version":1},{"item_id":format!("{:032x}",2),"version":2}],
        "member_id": SELF_MEMBER,
        "request_expires_at_ms": NOW + 600_000,
        "request_id": request["request_id"],
        "secret": {"computer":computer(fp),"kind":"local_program","name":"sudo"},
        "v": V3,
    });
    assert_eq!(decoded, expected);
    assert_eq!(request["expires_at_ms"], NOW + 600_000);
    assert_eq!(
        base64_bytes(&request["statement_b64url"]),
        canonical(expected)
    );
    decoded
}

async fn capture_sample_prepare(
    route: Route,
    rig: &Rig,
    list: &Value,
    fp: &str,
    number: u8,
) -> Value {
    let params = reviewed(payload(list), fp);
    assert_eq!(
        params,
        json!({"name":"sudo","computer":computer(fp),"items":[
            {"item_id":format!("{:032x}",2),"version":2},{"item_id":format!("{:032x}",1),"version":1}
        ]})
    );
    let first = route.ask(rig, DELETE_OP, params.clone()).await;
    let mut originally_issued = assert_sample_prepare(&first, fp);
    // Pin the random request id in the test store, then record the handler's idempotent reply.
    let pinned = pin_request_id(rig, first, number);
    let kept = capture(route, rig, DELETE_OP, params).await;
    let request = payload(&kept);
    let statement = assert_sample_prepare(request, fp);
    assert_ne!(originally_issued["request_id"], request["request_id"]);
    originally_issued["request_id"] = pinned["request_id"].clone();
    assert_eq!(statement, originally_issued);
    assert_eq!(
        pinned["statement_sha256"],
        sc_sha256_hex(&base64_bytes(&request["statement_b64url"]))
    );
    kept
}

fn sample_commit(route: Route, request: &Value) -> (Value, String, String) {
    let params = route.commit(&[request]);
    let statement = base64_bytes(&request["statement_b64url"]);
    let envelope = base64_bytes(&params["envelope_b64url"]);
    assert_eq!(
        envelope,
        canonical(json!({
            "v":"ck-secret-use-envelope/v1","decision":"delete","duration":"none",
            "device_fingerprint":route.fingerprint(),"issued_at_ms":NOW,"grant_expires_at_ms":NOW + 600_000,
            "items":[{"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&statement)}],
        }))
    );
    if matches!(route, Route::Trusted) {
        assert!(params.get("signature_b64url").is_none());
    } else {
        agent_secret::verify_approval_signature(
            &envelope,
            &base64_bytes(&params["signature_b64url"]),
            signing_key()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        )
        .unwrap();
    }
    (params, exact_json(statement), exact_json(envelope))
}

fn seed_list_passwords(rig: &Rig) {
    rig.store.settle_local_programs(Some(OWN_BOX)).unwrap();
    rig.store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let scope = sample_scope();
    seed::agent_secret(&rig.store, "sudo", SAMPLE_SUDO_INCARNATION, &scope);
    let key = MasterKey::from_bytes([FIXTURE_SEED; MASTER_KEY_LEN]);
    let local = SecretMaterial::LocalProgram("fixture-local-password".to_owned().into());
    let sealed = agent_secret::seal(&key, SAMPLE_SUDO_INCARNATION, "sudo", &scope, &local).unwrap();
    let sql = db(rig);
    sql.execute(
        "UPDATE agent_secrets SET key_id=?1,envelope=?2 WHERE incarnation=?3",
        rusqlite::params![key.key_id().to_hex(), sealed, SAMPLE_SUDO_INCARNATION],
    )
    .unwrap();
    sql.execute("INSERT INTO settings (name,value,updated_at_ms) VALUES ('secret.local_program_rows',?1,?2)",
        rusqlite::params![json!({SAMPLE_SUDO_INCARNATION:OWN_BOX}).to_string(), NOW]).unwrap();
    apply_sample_generation(
        rig,
        TARGET_BOX,
        STORED_FP,
        1,
        vec![sample_item(1, TARGET_BOX, 1), sample_item(2, TARGET_BOX, 2)],
    );
}

fn assert_listing(list: &Value, mode: &str, fp: &str) {
    if mode == "fleet" {
        assert_eq!(list["mode"], "fleet", "{list}");
    } else {
        assert!(list.get("mode").is_none(), "{list}");
    }
    assert!(
        list["secrets"].as_array().unwrap().iter().any(|entry| {
            entry["name"] == "sudo"
                && entry["kind"] == "local_program"
                && entry["state"] == "active"
        }),
        "{list}"
    );
    assert_eq!(list["programs_elsewhere"][0]["computer"], computer(fp));
    assert_eq!(list["programs_elsewhere"][0]["secrets"][0]["name"], "sudo");
}

fn assert_sample_delete_audit(rig: &Rig, envelope: &str) {
    let audits: Vec<_> = rig
        .store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == "secret_delete")
        .collect();
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].credential_id.as_deref(),
        Some(format!("secret|sudo@{TARGET_BOX}").as_str())
    );
    assert_eq!(
        audits[0].payload_hash.as_deref(),
        Some(sc_sha256_hex(envelope.as_bytes()).as_str())
    );
}

fn sample_route(route: Route) -> &'static str {
    match route {
        Route::Phone => "attested_android",
        Route::App => "paired_desktop",
        Route::Trusted => "trusted_local_desktop",
    }
}

async fn sample_grant(route: Route, fleet: bool, unpaired: bool, number: u8) -> Value {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (outbound, _root) = callosum(&rig).await;
    seed_list_passwords(&rig);
    if fleet {
        seed::switched(&rig.store, FLEET, true);
        add_fresh_copy(&rig);
    }
    let named = roster(vec![target("Birch")]);
    if unpaired {
        assert_eq!(
            db(&rig)
                .execute("DELETE FROM sync_peers WHERE box=?1", [TARGET_BOX])
                .unwrap(),
            1
        );
    }
    let fp = if unpaired {
        TARGET_BOX
    } else if fleet {
        ROSTER_FP
    } else {
        STORED_FP
    };
    let mode = if fleet { "fleet" } else { "forwarded" };
    answer(
        &outbound,
        COMPUTERS,
        Reply::Ok(if unpaired { roster(vec![]) } else { named }),
    );
    let list = capture(route, &rig, LIST_OP, json!({})).await;
    assert_listing(payload(&list), mode, fp);
    let prepare = capture_sample_prepare(route, &rig, &list, fp, number).await;
    let (request, statement, envelope) = sample_commit(route, payload(&prepare));
    let commit = capture(route, &rig, DELETE_OP, request.clone()).await;
    assert_granted(payload(&commit), payload(&prepare));
    let replay = capture(route, &rig, DELETE_OP, request).await;
    assert_eq!(replay, commit);
    let summary = if matches!(route, Route::Trusted) {
        let label = if unpaired {
            computer(TARGET_BOX)
        } else {
            "Birch".into()
        };
        let shown = one_summary(&confirmation);
        assert_eq!(
            shown,
            format!("Delete all synced copies of the saved password sudo for {label}?")
        );
        assert_eq!(name_reads(&outbound), 1);
        Some(shown)
    } else {
        no_prompt(&confirmation);
        assert_eq!(name_reads(&outbound), 0);
        None
    };
    assert!(outbound
        .methods(&federation::remote_read::fed_provider_module(&computer(fp)))
        .is_empty());
    assert_sample_delete_audit(&rig, &envelope);
    let after = capture(route, &rig, LIST_OP, json!({})).await;
    let mut expected = payload(&list).clone();
    expected
        .as_object_mut()
        .unwrap()
        .remove("programs_elsewhere");
    assert_eq!(payload(&after), &expected);
    assert_eq!(
        db(&rig)
            .query_row(
                "SELECT count(*) FROM agent_secrets WHERE kind='local_program' AND incarnation=?1",
                [SAMPLE_SUDO_INCARNATION],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
    json!({"route":sample_route(route),"list":list,"prepare":prepare,"statement_utf8":statement,
        "envelope_utf8":envelope,"confirmation_summary":summary,"commit":commit,
        "repeat_after_lost_reply":replay,"list_after":after})
}

fn sample_item(id: u8, writer: &str, version: u64) -> Value {
    let password = SecretMaterial::LocalProgram("fixture-password".to_owned().into());
    json!({"item_id":format!("{id:032x}"),"owner":writer,"created_at_ms":NOW,
        "name":{"domain":"secret","id":format!("sudo@{TARGET_BOX}")},"version":version,
        "value":{"kind":"local_program","scope":{"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]},
            "material":base64::engine::general_purpose::STANDARD.encode(agent_secret::deposit_plaintext(&password).expose())}})
}

fn apply_sample_generation(
    rig: &Rig,
    writer: &str,
    fingerprint: &str,
    generation: u64,
    items: Vec<Value>,
) {
    let list = json!({"kind":"list","generation":generation.to_string(),"items":items,
        "notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    assert_eq!(
        rig.store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint,
                    stream_key: "fixture",
                    writer_box: writer,
                    own_box: OWN_BOX,
                    generation
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

async fn sample_refusals() -> [(&'static str, Value); 4] {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (_outbound, _root) = callosum(&rig).await;
    seed_list_passwords(&rig);
    let route = Route::Phone;
    let list = capture(route, &rig, LIST_OP, json!({})).await;
    let params = reviewed(payload(&list), STORED_FP);
    let mut stale = params.clone();
    stale["items"][0]["version"] = json!(1);
    let bad_version = capture(route, &rig, DELETE_OP, stale).await;
    assert_eq!(payload(&bad_version), &SecretError::NotFound.body());

    let prepare = capture_sample_prepare(route, &rig, &list, STORED_FP, 7).await;
    let (commit_params, statement, envelope) = sample_commit(route, payload(&prepare));
    apply_sample_generation(
        &rig,
        TARGET_BOX,
        STORED_FP,
        2,
        vec![sample_item(1, TARGET_BOX, 1), sample_item(2, TARGET_BOX, 3)],
    );
    let changed = capture(route, &rig, LIST_OP, json!({})).await;
    assert_eq!(
        reviewed(payload(&changed), STORED_FP)["items"][0]["version"],
        3
    );
    let stale_prepare = capture(route, &rig, DELETE_OP, params).await;
    assert_eq!(payload(&stale_prepare), &SecretError::NotFound.body());
    let commit = capture(route, &rig, DELETE_OP, commit_params).await;
    assert_eq!(payload(&commit), &SecretError::NotFound.body());
    assert_eq!(capture(route, &rig, LIST_OP, json!({})).await, changed);
    assert_eq!(
        db(&rig)
            .query_row(
                "SELECT consumed FROM secret_pending_requests WHERE request_id=?1",
                [payload(&prepare)["request_id"].as_str().unwrap()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );

    let mut unreadable = sample_item(9, FLEET, 1);
    unreadable["value"]["newer_member"] = json!(true);
    apply_sample_generation(&rig, FLEET, FLEET, 1, vec![unreadable]);
    let update = capture(route, &rig, LIST_OP, json!({})).await;
    assert_eq!(
        payload(&update)["programs_elsewhere"][0]["secrets"][0]["sync"]["update_needed"],
        true
    );
    let update_needed = capture(
        route,
        &rig,
        DELETE_OP,
        reviewed(payload(&update), STORED_FP),
    )
    .await;
    let mut expected = SecretError::SyncUpdateNeeded.body();
    expected["error"]["detail"] = json!({"causes":[{
        "code":"sync_update_needed", "group":"update", "started":"no"
    }]});
    assert_eq!(payload(&update_needed), &expected);
    assert_eq!(capture(route, &rig, LIST_OP, json!({})).await, update);
    assert!(!rig
        .store
        .read_audit(None)
        .unwrap()
        .iter()
        .any(|entry| entry.op == "secret_delete"));
    no_prompt(&confirmation);

    [
        ("stale_version", json!({"list":list,"prepare":bad_version})),
        (
            "stale_prepare",
            json!({"list":list,"current_list":changed,"prepare":stale_prepare}),
        ),
        (
            "change_between_prepare_and_commit",
            json!({"list":list,"prepare":prepare,
            "statement_utf8":statement,"envelope_utf8":envelope,"list_before_commit":changed,"commit":commit}),
        ),
        (
            "update_needed",
            json!({"list":update,"prepare":update_needed}),
        ),
    ]
}

async fn invalid_reader_sample(valid_prepare: &Value) -> Value {
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    let valid_commit = signer_commit(&[valid_prepare], &public, NOW);
    let mut decoded = statement(valid_prepare, V3);
    let name = "su\u{200b}do";
    decoded["secret"]["name"] = json!(name);
    let bytes = canonical(decoded);
    let mut invalid_prepare = valid_prepare.clone();
    invalid_prepare["statement_b64url"] = json!(sc_b64(&bytes));
    let invalid = signer_commit(&[&invalid_prepare], &public, NOW);
    let invalid_params = sign_params(&invalid, &[&invalid_prepare]);
    let old = APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let (kind, body) = signer
        .call_on(SIGNER_DESKTOP, SIGN, invalid_params.clone())
        .await;
    APPROVAL_TEST_CLOCK_MS.set(old);
    assert_eq!(kind, FrameType::Response);
    assert_eq!(
        body["result"],
        json!({"error":{"code":"text_not_signable","class":"permanent"}})
    );
    assert!(signer.asked().is_empty());
    let valid = signer_call(
        &mut signer,
        sign_params(&valid_commit, &[valid_prepare]),
        NOW,
    )
    .await;
    verify_signed_reply(&valid, &valid_commit, &public);
    assert_eq!(signer.asked().len(), 1);
    json!({"derived_from":"forwarded_android","issued_by_vault":false,
        "change":"U+200B in secret.name; envelope digest recomputed",
        "statement_utf8":exact_json(bytes),"envelope_utf8":exact_json(base64_bytes(&invalid["envelope_b64url"])),
        "approver_sign":exchange(SIGN, invalid_params, body)})
}

#[test]
fn secret_delete_elsewhere_samples_regenerate_byte_for_byte() {
    crate::test_support::run_recording(record_elsewhere_samples);
}

async fn record_elsewhere_samples() {
    let mut cases = serde_json::Map::new();
    for (number, name, route, fleet, unpaired) in [
        (1, "forwarded_android", Route::Phone, false, false),
        (2, "forwarded_paired_desktop", Route::App, false, false),
        (3, "fleet_android", Route::Phone, true, false),
        (4, "fleet_paired_desktop", Route::App, true, false),
        (5, "unreachable_named_target", Route::Trusted, false, false),
        (6, "unpaired_unnamed_target", Route::Trusted, false, true),
    ] {
        cases.insert(
            name.into(),
            sample_grant(route, fleet, unpaired, number).await,
        );
    }
    for (name, mut exchange) in sample_refusals().await {
        exchange["route"] = json!(sample_route(Route::Phone));
        cases.insert(name.into(), exchange);
    }

    let forwarded = &cases["forwarded_android"];
    let invalid = invalid_reader_sample(payload(&forwarded["prepare"])).await;
    let inputs = json!({"profile":SAMPLE_PROFILE,"clock_ms":NOW,"serving_member_id":SELF_MEMBER,
        "listing_machine_id":OWN_BOX,"target_machine_id":TARGET_BOX,"stored_target_fingerprint":STORED_FP,
        "fleet_target_fingerprint":ROSTER_FP,"fleet_id":FLEET,"local_sudo_incarnation":SAMPLE_SUDO_INCARNATION,
        "synthetic_target_items":[{"item_id":format!("{:032x}",1),"version":1},{"item_id":format!("{:032x}",2),"version":2}],
        "changed_item_version":3,"callosum_paired_devices_read":device_roster(),
        "callosum_peer_keys_read":{"peers":[{"class":"computer","fingerprint":ROSTER_FP,"machine_id":TARGET_BOX}]},
        "callosum_computers_read":{"named":roster(vec![target("Birch")]),"unnamed":roster(vec![])},
        "trusted_desktop_fingerprint":COMPUTER_FP,
        "paired_device_approval_public_key_sec1_b64url":sc_b64(signing_key().verifying_key().to_encoded_point(false).as_bytes())});
    let missing_capability = json!({"derived_from":"forwarded_android","issued_by_this_build":false,
        "list":forwarded["list"],"catalog_entry":{"computer":SELF_MEMBER,"module":"claustrum",
            "offered_operations":["secret.list","secret.delete"],"capabilities":{"provides":[]}}});
    let samples = json!({"profile":SAMPLE_PROFILE,"recorded":cases,"derived":{
        "invisible_character_in_password_name":invalid,"listing_vault_without_capability":missing_capability}});
    pin(&inputs, &samples);
}

const TRIAL_STREAM: &str = "fixture-two-vaults";

fn trial_start(rig: &Rig, machine: &str) {
    rig.store.ensure_sync_key().unwrap();
    crate::tests::set_member_mapping(&rig.store, true);
    assert!(rig.store.sync_off().unwrap().is_none());
    // Both vaults are fresh; there is no previous stream to check for recovery.
    db(rig)
        .execute(
            "UPDATE sync_state SET recovery_id=NULL WHERE singleton=1",
            [],
        )
        .unwrap();
    rig.store.settle_local_programs(Some(machine)).unwrap();
    rig.store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
}

fn trial_put_password(rig: &Rig, password: &str) {
    let material = SecretMaterial::LocalProgram(password.to_owned().into());
    rig.store
        .secret_put_audited(
            &agent_secret::SecretPut {
                name: "sudo".into(),
                kind: "local_program".into(),
                port: None,
                host: None,
                path_prefix: None,
                location: None,
                origin: None,
                rules: None,
                origins: None,
                program: Some("sudo".into()),
                r#use: Some("sudo_password".into()),
                targets: Some(json!([{"user":"root"}])),
                material_b64url: sc_b64(agent_secret::deposit_plaintext(&material).expose()),
            },
            "synthetic-offline-trial",
        )
        .unwrap();
}

fn trial_meet(rig: &Rig, peer: &Rig, peer_box: &str) {
    rig.store
        .record_verified_sync_target(
            &credentials_core::store::SyncWriteTarget {
                fingerprint: peer_box,
                stream_key: TRIAL_STREAM,
                box_id: peer_box,
                key: &peer.store.ensure_sync_key().unwrap(),
            },
            None,
            || true,
        )
        .unwrap();
    rig.store
        .record_sync_peer_features(
            vec![(
                peer_box.into(),
                TRIAL_STREAM.into(),
                vec![credentials_core::sync_seal::LOCAL_PROGRAM_CAPABILITY.into()],
            )],
            || true,
        )
        .unwrap();
}

fn trial_exchange(writer: &Rig, writer_box: &str, peer: &Rig, peer_box: &str) -> Value {
    let key = peer.store.ensure_sync_key().unwrap();
    let target = credentials_core::store::SyncWriteTarget {
        fingerprint: peer_box,
        stream_key: TRIAL_STREAM,
        box_id: peer_box,
        key: &key,
    };
    let own_key = writer.store.ensure_sync_key().unwrap().key_id();
    let write = writer
        .store
        .prepare_sync_write(&target, writer_box, &own_key, true, false)
        .unwrap()
        .unwrap();
    let _reservation = writer
        .store
        .reserve_sync_write(&target, writer_box, &write)
        .unwrap()
        .unwrap();
    let outcome = peer
        .store
        .apply_current_sync_list(
            &SyncReadContext {
                fingerprint: writer_box,
                stream_key: TRIAL_STREAM,
                writer_box,
                own_box: peer_box,
                generation: write.generation().get() as u64,
            },
            write.plaintext(),
            || true,
        )
        .unwrap();
    assert_eq!(outcome, Some(SyncApplyOutcome::Applied));
    writer
        .store
        .record_sync_delivery(&target, writer_box, &write)
        .unwrap();
    let decoded: Value = serde_json::from_slice(write.plaintext()).unwrap();
    // Never preserve the item plaintext, even in the fixture output.
    decoded["notes"].clone()
}

fn trial_sudo() -> SecretUse {
    SecretUse {
        name: "sudo".into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "scope".into(),
            epoch: 1,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: None,
        target: UseTarget::LocalProgram(
            agent_secret::LocalUse::from_value(&json!({
                "program":"sudo", "use":"sudo_password", "target":{"user":"root"},
                "command":"apt upgrade", "workdir":"/home/u", "purpose":"update",
                "expects":"password prompt", "undoable":"no",
            }))
            .unwrap(),
        ),
    }
}

fn trial_allow_sudo(rig: &Rig, call: &SecretUse) {
    let incarnation: String = db(rig)
        .query_row(
            "SELECT incarnation FROM agent_secrets WHERE kind='local_program' AND name='sudo'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let UseTarget::LocalProgram(local) = &call.target else {
        unreachable!()
    };
    seed::local_secret_grant(
        &rig.store,
        "fixture-sudo-grant",
        "sudo",
        &incarnation,
        "once",
        None,
        Some(seed::LocalUseRequest::Program(&local.members())),
        NOW + 60_000,
        None,
    );
}

fn trial_sudo_value(rig: &Rig, call: &SecretUse, expected: &str) {
    let released = rig.store.secret_use(call, || NOW).unwrap().reply;
    assert_eq!(released["status"], "released");
    assert!(released["value"].as_str() == Some(expected));
}

fn trial_ssh(rig: &Rig, sudo: &SecretUse) -> agent_secret::SecretSshSign {
    use crate::tests::{sc_ssh_call, sc_ssh_seed, SC_SSH_KEY};
    let public = sc_ssh_seed(&rig.store);
    let wire = sc_ssh_call(&public);
    let local = json!({"program":"ssh", "use":"ssh_sign", "target":wire["target"],
        "command":wire["command"], "workdir":wire["workdir"]});
    let incarnation: String = db(rig)
        .query_row(
            "SELECT incarnation FROM credentials WHERE credential_id=?1",
            [SC_SSH_KEY],
            |row| row.get(0),
        )
        .unwrap();
    let pem =
        crate::tests::catalog_vectors::trusted_key_pem(&crate::tests::catalog_vectors::fixture());
    let fingerprint = seed::ssh_fingerprint(&pem);
    seed::local_secret_grant(
        &rig.store,
        "fixture-ssh-grant",
        SC_SSH_KEY,
        &incarnation,
        "once",
        None,
        Some(seed::LocalUseRequest::Ssh {
            request: &local,
            fingerprint: &fingerprint,
        }),
        NOW + 60_000,
        None,
    );
    agent_secret::SecretSshSign {
        key: SC_SSH_KEY.into(),
        sender: SecretSender::Aft,
        scope: sudo.scope.clone(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: None,
        local_use: agent_secret::LocalUse::from_value(&local).unwrap(),
        data: agent_secret::SshUserauth::parse(base64_bytes(&wire["data"])).unwrap(),
    }
}

fn trial_secret_grants(rig: &Rig, name: &str) -> i64 {
    db(rig)
        .query_row(
            "SELECT count(*) FROM secret_grants WHERE secret_name=?1",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn secret_delete_elsewhere_samples_two_vault_trials() {
    const OWN_PASSWORD: &str = "synthetic-listing-password";
    const TARGET_PASSWORD: &str = "synthetic-target-password";
    const OFFLINE_PASSWORD: &str = "synthetic-newer-password";
    for (route, offline_change, sync_off) in [
        (Route::Phone, false, false),
        (Route::Trusted, false, false),
        (Route::App, true, false),
        (Route::Phone, false, true),
    ] {
        let (listing, confirmation) = setup(true, true, confirmed()).await;
        let (outbound, _root) = callosum(&listing).await;
        let target_vault = Rig::new(FIXTURE_SEED.wrapping_add(1)).await;
        target_vault.set_self(&computer(TARGET_BOX));
        trial_start(&listing, OWN_BOX);
        trial_start(&target_vault, TARGET_BOX);
        trial_meet(&listing, &target_vault, TARGET_BOX);
        trial_meet(&target_vault, &listing, OWN_BOX);
        trial_put_password(&listing, OWN_PASSWORD);
        trial_put_password(&target_vault, TARGET_PASSWORD);
        trial_exchange(&listing, OWN_BOX, &target_vault, TARGET_BOX);
        trial_exchange(&target_vault, TARGET_BOX, &listing, OWN_BOX);

        let sudo = trial_sudo();
        trial_allow_sudo(&listing, &sudo);
        trial_allow_sudo(&target_vault, &sudo);
        trial_sudo_value(&target_vault, &sudo, TARGET_PASSWORD);
        trial_allow_sudo(&target_vault, &sudo);
        let ssh = trial_ssh(&listing, &sudo);
        seed_api(&listing, "unrelated-key", 75);
        let unrelated = route
            .ask(&listing, DELETE_OP, json!({"name":"unrelated-key"}))
            .await;
        let namesake = route.ask(&listing, DELETE_OP, json!({"name":"sudo"})).await;
        statement(&namesake, agent_secret::SYNC_DELETE_STATEMENT_TAG);

        let list = route.ask(&listing, LIST_OP, json!({})).await;
        assert_listing(&list, "forwarded", TARGET_BOX);
        let item = &list["programs_elsewhere"][0]["secrets"][0]["sync"]["items"][0];
        let reviewed = json!({"name":"sudo", "computer":computer(TARGET_BOX),
            "items":[{"item_id":item["item_id"],"version":item["version"]}]});
        let request = route.ask(&listing, DELETE_OP, reviewed.clone()).await;
        let signed = statement(&request, V3);
        assert_eq!(
            signed["secret"],
            json!({"name":"sudo","kind":"local_program","computer":computer(TARGET_BOX)})
        );
        assert_eq!(signed["items"], reviewed["items"]);
        let commit = route.commit(&[&request]);
        if matches!(route, Route::Trusted) {
            answer(
                &outbound,
                COMPUTERS,
                Reply::Ok(roster(vec![json!({
                    "fingerprint":TARGET_BOX, "machine_id":TARGET_BOX, "name":"Birch", "online":false,
                })])),
            );
        }

        let target_before = snapshot(&target_vault);
        if sync_off {
            listing.store.record_secrets_sync(false).unwrap();
        }
        assert_granted(
            &route.ask(&listing, DELETE_OP, commit.clone()).await,
            &request,
        );
        assert_eq!(
            snapshot(&target_vault),
            target_before,
            "target stayed offline"
        );
        assert_eq!(trial_secret_grants(&target_vault, "sudo"), 1);
        assert_eq!(listing.store.secrets_sync().unwrap(), !sync_off);
        if matches!(route, Route::Trusted) {
            assert_eq!(
                one_summary(&confirmation),
                "Delete all synced copies of the saved password sudo for Birch?"
            );
        } else {
            no_prompt(&confirmation);
        }
        assert_sample_delete_audit(
            &listing,
            &exact_json(base64_bytes(&commit["envelope_b64url"])),
        );
        let after = route.ask(&listing, LIST_OP, json!({})).await;
        assert!(after.get("programs_elsewhere").is_none());
        assert_eq!(trial_secret_grants(&listing, "sudo"), 1);
        trial_sudo_value(&listing, &sudo, OWN_PASSWORD);
        assert_eq!(trial_secret_grants(&listing, &ssh.key), 1);
        let signature = listing.store.secret_ssh_sign(&ssh, || NOW).unwrap().reply;
        assert_eq!(signature["status"], "signed");
        assert_eq!(base64_bytes(&signature["signature_b64url"]).len(), 64);
        for pending in [&namesake, &unrelated] {
            assert_eq!(
                db(&listing)
                    .query_row(
                        "SELECT consumed FROM secret_pending_requests WHERE request_id=?1",
                        [pending["request_id"].as_str().unwrap()],
                        |row| row.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
        }

        if offline_change {
            target_vault
                .store
                .secret_operator_delete_audited("sudo", "synthetic-offline-trial")
                .unwrap();
            trial_put_password(&target_vault, OFFLINE_PASSWORD);
            trial_allow_sudo(&target_vault, &sudo);
        }
        if sync_off {
            let key = target_vault.store.ensure_sync_key().unwrap();
            let target = credentials_core::store::SyncWriteTarget {
                fingerprint: TARGET_BOX,
                stream_key: TRIAL_STREAM,
                box_id: TARGET_BOX,
                key: &key,
            };
            let own_key = listing.store.ensure_sync_key().unwrap().key_id();
            if let Some(write) = listing
                .store
                .prepare_sync_write(&target, OWN_BOX, &own_key, true, false)
                .unwrap()
            {
                let encoded: Value = serde_json::from_slice(write.plaintext()).unwrap();
                assert_eq!(
                    encoded,
                    json!({"kind":"ended"}),
                    "the delete note cannot be published with sync off"
                );
            }
            assert_eq!(snapshot(&target_vault), target_before);
            listing.store.record_secrets_sync(true).unwrap();
        }
        let notes = trial_exchange(&listing, OWN_BOX, &target_vault, TARGET_BOX);
        assert_eq!(
            notes,
            json!([{"owner":TARGET_BOX,"item_id":item["item_id"],"version":item["version"]}])
        );
        if offline_change {
            trial_sudo_value(&target_vault, &sudo, OFFLINE_PASSWORD);
            trial_exchange(&target_vault, TARGET_BOX, &listing, OWN_BOX);
            let relisted = route.ask(&listing, LIST_OP, json!({})).await;
            assert_listing(&relisted, "forwarded", TARGET_BOX);
            assert_ne!(
                relisted["programs_elsewhere"][0]["secrets"][0]["sync"]["items"][0]["item_id"],
                item["item_id"]
            );
        } else {
            assert_eq!(trial_secret_grants(&target_vault, "sudo"), 0);
            assert!(
                matches!(target_vault.store.secret_use(&sudo, || NOW), Err(refusal) if refusal.error == SecretError::NotFound)
            );
            let final_list = target_vault.store.secret_desktop_list(|| NOW).unwrap();
            assert_eq!(final_list["secrets"], json!([]));
            assert_eq!(
                final_list["programs_elsewhere"][0]["computer"],
                computer(OWN_BOX)
            );
        }
        assert_granted(
            &route
                .ask(&listing, DELETE_OP, route.commit(&[&unrelated]))
                .await,
            &unrelated,
        );
    }
}
