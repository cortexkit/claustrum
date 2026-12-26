use super::*;

use cingulate_grant::{GrantPayload, RecordFacts};

use crate::agent_secret::{
    FlowIdentity, LocalProgram, LocalProgramTarget, LocalProgramUse, SecretError, SecretScope,
};

const TEST_HOST: &str = "x.test";

pub(super) fn decode_payload(
    record: &Record,
    payload: &[u8],
) -> Result<GrantPayload, cingulate_grant::Refusal> {
    let Record::Grant(grant) = record else {
        panic!("expected a grant")
    };
    let Computers::Listed(computers) = &grant.computers else {
        panic!("expected listed computers")
    };
    GrantPayload::decode(
        payload,
        RecordFacts {
            id: &grant.id,
            computers,
            payload_digest: &grant.payload_digest,
            issued_at_ms: grant.issued_at_ms.try_into().unwrap(),
        },
    )
}

fn decode_built(built: &BuiltSecretPermission) -> (cortexkit_fleet_records::Grant, GrantPayload) {
    let record = Record::decode(&built.record_bytes).unwrap();
    let payload = decode_payload(&record, &built.payload_bytes).unwrap();
    let Record::Grant(grant) = record else {
        panic!("expected a grant")
    };
    assert_eq!(grant.id, built.record_id);
    assert_eq!(grant.payload_digest, built.payload_digest);
    assert_eq!(
        records::fingerprint(&built.record_bytes),
        built.record_digest
    );
    assert_eq!(grant.issuer, "claustrum");
    assert_eq!(payload.issuer(), "claustrum");
    assert_eq!(payload.decision(), Decision::Use);
    assert_eq!(grant.computers, Computers::Listed(vec![MACHINE.into()]));
    assert_eq!(payload.computers(), [MACHINE]);
    assert_eq!(payload.expires_at_ms(), built.expires_at_ms);
    assert_eq!(
        grant.deliver_until_ms,
        u64::try_from(built.deliver_until_ms).unwrap()
    );
    assert_eq!(payload.rows().len(), 1);
    assert!(payload.rows()[0].resource().is_none());
    assert_eq!(
        payload.rows()[0].actions(),
        [crate::agent_policy::secret_vocabulary::load()
            .unwrap()
            .only_use]
    );
    (grant, payload)
}

fn api_scope() -> SecretScope {
    SecretScope::ApiKey {
        host: TEST_HOST.into(),
        path_prefix: None,
        location: "header:X-Api-Key".into(),
    }
}

fn login_scope() -> SecretScope {
    SecretScope::SiteLogin {
        origin: format!("https://{TEST_HOST}"),
    }
}

fn flow_identity() -> FlowIdentity {
    FlowIdentity {
        flow_id: "flow-test".into(),
        install_id: "install-test".into(),
        version: 7,
        code_hash: "f".repeat(64),
    }
}

#[test]
fn permission_agent_records_pin_holder_keys_and_lifetimes() {
    let guard = FleetRecordGuard::new(MACHINE.into());
    let scope = api_scope();
    let issued = 1_800_000_000_000;
    assert_eq!(SECRET_GRANT_DELIVER_WINDOW_MS, 86_400_000);
    for (duration, workers, holder_key, lifetime) in [
        (
            AgentPermissionDuration::Hour,
            false,
            "agent",
            Some(3_600_000),
        ),
        (
            AgentPermissionDuration::Permanent { workers: false },
            false,
            "agent",
            None,
        ),
        (
            AgentPermissionDuration::Permanent { workers: true },
            true,
            "agent+workers",
            None,
        ),
    ] {
        let built = guard
            .build_secret_permission(
                FLEET,
                issued,
                vec![id(22)],
                SecretPermissionInput::Agent {
                    name: "sample",
                    agent_id: AGENT,
                    duration,
                    destination: &scope,
                    sign_in: false,
                },
            )
            .unwrap();
        let (grant, payload) = decode_built(&built);
        let row = &payload.rows()[0];
        assert_eq!(grant.issued_at_ms, u64::try_from(issued).unwrap());
        assert_eq!(built.expires_at_ms, lifetime.map(|ms| issued + ms));
        assert_eq!(
            built.deliver_until_ms,
            issued + lifetime.unwrap_or(86_400_000)
        );
        assert_eq!(payload.replaces(), [id(22)]);
        assert_eq!(
            row.row_key(),
            format!("{holder_key}:{AGENT}|secret:sample|*")
        );
        assert_eq!(
            serde_json::to_value(row.holder()).unwrap(),
            json!({"kind":"agent", "agent_id":AGENT, "workers":workers})
        );
        assert!(row.methods().is_none());
        assert_eq!(row.subject().destination.as_ref(), Some(&built.destination));
        assert_eq!(built.destination.r#use, scope.use_fields());
    }
}

/// Only a saved login has a website to sign in to. Its row then has the one action that
/// covers both, in the place of `use` and under the same row key.
#[test]
fn a_permission_covers_signing_in_only_for_a_saved_login() {
    let guard = FleetRecordGuard::new(MACHINE.into());
    let build = |scope: &SecretScope, sign_in| {
        guard.build_secret_permission(
            FLEET,
            1,
            vec![],
            SecretPermissionInput::Agent {
                name: "sample",
                agent_id: AGENT,
                duration: AgentPermissionDuration::Permanent { workers: false },
                destination: scope,
                sign_in,
            },
        )
    };
    let published = crate::agent_policy::secret_vocabulary::load().unwrap();
    let several = SecretScope::SiteLoginOrigins {
        origins: vec!["https://a.example".into(), "https://b.example".into()],
    };
    for scope in [login_scope(), several] {
        for (sign_in, action) in [(true, &published.sign_in), (false, &published.only_use)] {
            let built = build(&scope, sign_in).unwrap();
            let payload: Value = serde_json::from_slice(&built.payload_bytes).unwrap();
            assert_eq!(payload["rows"][0]["actions"], json!([action]));
            assert_eq!(
                payload["rows"][0]["subject"]["destination"]["use"],
                scope.use_fields()
            );
        }
    }
    assert!(build(&api_scope(), false).is_ok());
    assert!(matches!(
        build(&api_scope(), true),
        Err(SecretError::InvalidParams)
    ));
}

#[test]
fn permission_flow_records_bind_the_vault_box_and_exact_destinations() {
    let guard = FleetRecordGuard::new(MACHINE.into());
    let flow = flow_identity();
    let methods = ["POST".into(), "GET".into()];
    let api = api_scope();
    let login = login_scope();
    let issued = 1_800_000_000_000;
    for (input, subject_kind, subject_id, signed_methods, destination) in [
        (
            SecretPermissionInput::FlowSecret {
                name: "key",
                flow: &flow,
                destination: &api,
                methods: Some(&methods),
            },
            SubjectKind::Secret,
            "key",
            Some(vec!["GET".into(), "POST".into()]),
            api.use_fields(),
        ),
        (
            SecretPermissionInput::FlowSecret {
                name: "login",
                flow: &flow,
                destination: &login,
                methods: None,
            },
            SubjectKind::Secret,
            "login",
            None,
            login.use_fields(),
        ),
        (
            SecretPermissionInput::FlowCredential {
                credential_id: "provider:key",
                flow: &flow,
                destination: CredentialPermissionDestination {
                    host: TEST_HOST,
                    path_prefix: "/approved",
                    location: "authorization_bearer",
                },
                methods: &methods,
            },
            SubjectKind::Credential,
            "credential:provider:key",
            Some(vec!["GET".into(), "POST".into()]),
            json!({"host":TEST_HOST, "path_prefix":"/approved", "location":"authorization_bearer"}),
        ),
    ] {
        let built = guard
            .build_secret_permission(FLEET, issued, vec![], input)
            .unwrap();
        let (_, payload) = decode_built(&built);
        let row = &payload.rows()[0];
        assert_eq!(built.expires_at_ms, None);
        assert_eq!(built.deliver_until_ms, issued + 86_400_000);
        assert_eq!(
            serde_json::to_value(row.holder()).unwrap(),
            json!({"kind":"flow", "machine_id":MACHINE,
            "flow_id":flow.flow_id, "install_id":flow.install_id, "version":flow.version, "code_hash":flow.code_hash})
        );
        assert_eq!(row.subject().kind, subject_kind);
        assert_eq!(row.subject().id, subject_id);
        assert_eq!(row.methods(), signed_methods.as_deref());
        assert_eq!(built.destination.r#use, destination);
        // Since cingulate-grant 0.4.0 a flow-held credential signs its destination too.
        assert_eq!(row.subject().destination.as_ref(), Some(&built.destination));
    }
}

fn altered_payload(input: GrantInput, alter: impl FnOnce(&mut Value)) -> (Record, Vec<u8>) {
    let (Record::Grant(mut record), payload) = grant(input, 1, UNTIL) else {
        panic!("expected a grant")
    };
    let mut value: Value = serde_json::from_slice(&payload).unwrap();
    alter(&mut value);
    let payload = cingulate_grant::canonicalize(&serde_json::to_vec(&value).unwrap()).unwrap();
    record.payload_digest = records::fingerprint(&payload);
    (Record::Grant(record), payload)
}

async fn assert_not_staged(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    record: &Record,
    payload: &[u8],
    code: &str,
) {
    let signer = key(52);
    let bytes = signed(record, Some(payload), &device(&signer), &signer);
    assert_eq!(
        guard
            .deliver(
                store,
                &bytes,
                || 2,
                unexpected_keybook(),
                &Reports::default()
            )
            .await
            .unwrap(),
        answer(code)
    );
    assert!(store
        .fleet_held_record(&record_key(record))
        .unwrap()
        .is_none());
    assert_no_effect(store, record);
}

#[tokio::test]
async fn permission_addressing_verifies_unprepared_addresses_without_reserving_the_id() {
    let (_dir, _, store) = secret_rig();
    let local = FleetRecordGuard::new(MACHINE.into());
    let outside = FleetRecordGuard::new(id(23));
    let mut multi = secret_input(11);
    multi.computers.push(OTHER.into());
    let (record, payload) = grant(multi, 1, UNTIL);
    assert_not_staged(&outside, &store, &record, &payload, "wrong_computer").await;
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let signed_multi = signed(&record, Some(&payload), &device(&signer), &signer);
    assert_answer(
        deliver(&local, &store, &signed_multi, 2, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert_no_effect(&store, &record);
    assert_eq!(
        local
            .deliver(&store, &signed_multi, || 3, unexpected_keybook(), &reports)
            .await
            .unwrap(),
        answer("not_prepared")
    );

    let (destination, genuine, payload) = known_secret(11);
    let Record::Grant(mut copied_header) = genuine.clone() else {
        unreachable!()
    };
    copied_header.id = id(21);
    assert_not_staged(
        &local,
        &store,
        &Record::Grant(copied_header),
        &payload,
        "payload_mismatch",
    )
    .await;
    let mut different_holder = secret_input(11);
    different_holder.rows[0].holder = Holder::Agent {
        agent_id: "agent_example_b".into(),
        workers: Some(false),
    };
    let (different, mismatched_payload) = grant(different_holder, 1, UNTIL);
    prepare(&store, &genuine, &payload, None, &destination);
    let signed_different = signed(
        &different,
        Some(&mismatched_payload),
        &device(&signer),
        &signer,
    );
    assert_answer(
        deliver(&local, &store, &signed_different, 3, &book, &reports).await,
        ResultState::Refused,
        "not_prepared",
    );
    assert_no_effect(&store, &different);
    let signed_genuine = signed(&genuine, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&local, &store, &signed_genuine, 3, &book, &reports).await,
        applied()
    );
    assert_eq!(
        local
            .deliver(
                &store,
                &signed_genuine,
                || 4,
                unexpected_keybook(),
                &reports
            )
            .await
            .unwrap(),
        applied()
    );
    assert_eq!(
        local
            .deliver(
                &store,
                &signed_different,
                || 4,
                unexpected_keybook(),
                &reports
            )
            .await
            .unwrap(),
        answer("record_conflict")
    );

    let mut wrong_flow_box = credential_input(12);
    let Holder::Flow { machine_id, .. } = &mut wrong_flow_box.rows[0].holder else {
        unreachable!()
    };
    *machine_id = OTHER.into();
    let (record, payload) = grant(wrong_flow_box, 1, UNTIL);
    assert_not_staged(&local, &store, &record, &payload, "payload_mismatch").await;
}

#[tokio::test]
async fn permission_forbids_unsupported_holders_and_keep_existing() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut package_secret = secret_input(13);
    package_secret.rows[0].holder = Holder::Package {
        name: "plugin".into(),
    };
    let (record, payload) = grant(package_secret, 1, UNTIL);
    assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;

    let mut agent_credential = credential_input(14);
    agent_credential.rows[0].holder = Holder::Agent {
        agent_id: AGENT.into(),
        workers: None,
    };
    agent_credential.rows[0].methods = None;
    // A credential held by anything but an automation has no destination.
    agent_credential.rows[0].subject.destination = None;
    let (record, payload) = grant(agent_credential, 1, UNTIL);
    assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;

    for mut input in [secret_input(15), grant_input(16)] {
        input.decision = Decision::KeepExisting;
        let (record, payload) = grant(input, 1, UNTIL);
        assert_not_staged(
            &guard,
            &store,
            &record,
            &payload,
            "keep_existing_not_covered",
        )
        .await;
    }
}

#[tokio::test]
async fn permission_invalid_signed_rows_use_the_pinned_decoder() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let mut flow_api = secret_input(20);
    flow_api.rows[0].holder = credential_input(20).rows.remove(0).holder;
    flow_api.rows[0].methods = Some(vec!["GET".into()]);
    let mut flow_login = flow_api.clone();
    flow_login.rows[0].subject.destination = Some(SecretDestination {
        kind: SecretKind::SiteLogin,
        r#use: login_scope().use_fields(),
        machine_id: None,
    });
    flow_login.rows[0].methods = None;

    for (input, methods, field) in [
        (flow_api, None, "rows[0].methods"),
        (credential_input(21), None, "rows[0].methods"),
        (
            credential_input(22),
            Some(json!(["POST", "GET"])),
            "rows[0].methods[1]",
        ),
        (
            credential_input(23),
            Some(json!(["GET", "GET"])),
            "rows[0].methods[1]",
        ),
        (flow_login, Some(json!(["GET"])), "rows[0].methods"),
        (secret_input(24), Some(json!(["GET"])), "rows[0].methods"),
    ] {
        let (record, payload) = altered_payload(input, |value| {
            let row = value["rows"][0].as_object_mut().unwrap();
            if let Some(methods) = methods {
                row.insert("methods".into(), methods);
            } else {
                row.remove("methods");
            }
        });
        assert_eq!(decode_payload(&record, &payload).unwrap_err().field, field);
        assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;
    }

    let (record, payload) = altered_payload(secret_input(25), |value| {
        value["rows"][0]["resource"] = Value::Null;
    });
    assert_eq!(
        decode_payload(&record, &payload).unwrap_err().field,
        "rows[0].resource"
    );
    assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;

    let (record, payload) = altered_payload(secret_input(26), |value| {
        let mut both = value["rows"][0].clone();
        both["holder"]["workers"] = json!(true);
        value["rows"].as_array_mut().unwrap().insert(0, both);
    });
    assert_eq!(
        decode_payload(&record, &payload).unwrap_err().field,
        "rows[1].holder.workers"
    );
    assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;
}

fn sudo_targets(len: usize) -> Value {
    Value::Array(
        (0..len)
            .map(|i| json!({"user":format!("user{i:02}")}))
            .collect(),
    )
}

#[tokio::test]
async fn permission_local_program_bounds_match_decoder_but_valid_rows_are_never_prepared() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let reports = Reports::default();
    let local_scope = SecretScope::LocalProgram {
        program: LocalProgram::Sudo,
        r#use: LocalProgramUse::SudoPassword,
        targets: vec![LocalProgramTarget::Sudo {
            user: "user".into(),
        }],
    };
    assert!(matches!(
        guard.build_secret_permission(
            FLEET,
            1,
            vec![],
            SecretPermissionInput::Agent {
                name: "sample",
                agent_id: AGENT,
                duration: AgentPermissionDuration::Hour,
                destination: &local_scope,
                sign_in: false,
            }
        ),
        Err(SecretError::InvalidParams)
    ));

    let mut limit = sudo_targets(16);
    limit[15] = json!({"user":"z".repeat(64)});
    for (n, targets, valid) in [
        (30, json!([{"user":"A"}]), true),
        (31, limit, true),
        (32, sudo_targets(0), false),
        (33, sudo_targets(17), false),
        (34, json!([{"user":"z".repeat(65)}]), false),
        (35, json!([{"user":""}]), false),
        (36, json!([{"user":"-user"}]), false),
        (37, json!([{"user":"two users"}]), false),
        (38, json!([{"user":"é"}]), false),
        (39, json!([{"user":"z"},{"user":"a"}]), false),
        (40, json!([{"user":"a"},{"user":"a"}]), false),
        (41, json!([{"user":"user","other":true}]), false),
        (42, json!([{}]), false),
    ] {
        let destination = json!({"kind":"local_program", "machine_id":MACHINE,
            "use":{"program":"sudo", "use":"sudo_password", "targets":targets}});
        let (record, payload) = altered_payload(secret_input(n), |value| {
            value["rows"][0]["subject"]["destination"] = destination.clone();
        });
        assert_eq!(
            decode_payload(&record, &payload).is_ok(),
            valid,
            "{destination}"
        );
        if valid {
            // Even a matching stored preparation cannot authorize a local program.
            prepare(&store, &record, &payload, None, &destination.to_string());
            let bytes = signed(&record, Some(&payload), &device(&signer), &signer);
            assert_answer(
                deliver(&guard, &store, &bytes, 2, &book, &reports).await,
                ResultState::Refused,
                "not_prepared",
            );
            assert_no_effect(&store, &record);
        } else {
            assert_not_staged(&guard, &store, &record, &payload, "payload_mismatch").await;
        }
    }
}

#[tokio::test]
async fn permission_revoke_received_after_grant_window_retries_without_narrowing_until_verified() {
    let (_dir, descriptor, store) = secret_rig();
    let signer = key(52);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let reports = Reports::default();
    let book = Book {
        keys: vec![public(&signer, None)],
        calls: &Cell::new(0),
    };
    let (destination, grant, payload) = known_secret(43);
    prepare(&store, &grant, &payload, None, &destination);
    let bytes = signed(&grant, Some(&payload), &device(&signer), &signer);
    assert_eq!(
        deliver(&guard, &store, &bytes, 2, &book, &reports).await,
        applied()
    );

    let revoke = machine_revoke(44, UNTIL + 1, vec![cancel(43)]);
    let bytes = signed(&revoke, None, &device(&signer), &signer);
    let revoke_key = record_key(&revoke);
    let grant_key = record_key(&grant);
    let now = UNTIL + 2;
    let outage = || ready(None::<Book<'_>>);
    assert_answer(
        guard
            .deliver(&store, &bytes, || now, outage(), &reports)
            .await
            .unwrap(),
        ResultState::Waiting,
        "keybook_unavailable",
    );

    let store = restart(store, &descriptor);
    let later = now + 86_400_000;
    let guard = FleetRecordGuard::new(MACHINE.into());
    guard
        .recheck(&store, || later, Recheck::Retry, outage(), &reports)
        .await
        .unwrap();
    let held = store.fleet_held_record(&revoke_key).unwrap().unwrap();
    assert_eq!(held.header.deliver_until_ms, None);
    assert_answer(held.answer, ResultState::Waiting, "keybook_unavailable");
    assert_eq!(
        guard.recheck_work(&store, later).unwrap(),
        RecheckWork {
            retry: true,
            next_deadline_ms: None,
            awaiting_catch_up: false
        }
    );
    assert_eq!(
        store.fleet_held_record(&grant_key).unwrap().unwrap().answer,
        applied()
    );
    assert!(store
        .with_fleet_record_transaction(|tx| tx.removals(FLEET))
        .unwrap()
        .is_empty());

    recheck(&guard, &store, later, book.keys.clone()).await;
    assert_eq!(
        store
            .fleet_held_record(&revoke_key)
            .unwrap()
            .unwrap()
            .answer,
        applied()
    );
    assert_answer(
        store.fleet_held_record(&grant_key).unwrap().unwrap().answer,
        ResultState::Removed,
        "cancelled",
    );
    assert!(!guard.recheck_work(&store, later).unwrap().retry);
}
