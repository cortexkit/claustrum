use super::*;
use credentials_core::fleet::{BUS_KEY_ID, RECORD_KEY_ID, WRAP_KEY_ID};

#[tokio::test]
async fn account_move_signed_out_read_is_visible_only_to_connected_devices() {
    use crate::federation::sharing::tests::{account_move_case, RosterReplay, ACCOUNT_BEFORE};

    let (surface, admin, store, _, root) = scoped_rig_with_db(246);
    let fleet = "a".repeat(32);
    store.fleet_name_current(&fleet).unwrap();
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    admin.record_bind_at(121, 1, reserved("entorhinal"), "");
    assert_eq!(store.fleet_list_for_callosum().unwrap().1, None);

    let case = account_move_case("confirmed_account_signed_out");
    let _roster = RosterReplay::start(root.path(), Arc::clone(&store), case["reply"].clone()).await;
    for (channel, expected) in [(120, Some(ACCOUNT_BEFORE)), (121, None)] {
        let response = routed_json(&surface, &admin, channel, "fleet.list", json!({})).await;
        let mut entry = json!({"fleet":fleet,"current_epoch":null,"epochs":[]});
        if let Some(account) = expected {
            entry["confirmed_account_id"] = json!(account);
        }
        assert_eq!(response, json!({"result":{"current":fleet,"fleets":[entry]}}));
    }
}

#[tokio::test]
async fn fleet_list_account_copy_samples_pin_the_two_callers() {
    let (surface, admin, store) = scoped_rig(246);
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    admin.record_bind_at(121, 1, reserved("entorhinal"), "");
    let fleet = "a".repeat(32);
    store.fleet_name_current(&fleet).unwrap();
    let base = json!({"result":{"current":fleet,"fleets":[{"fleet":fleet,"current_epoch":null,"epochs":[]}]}});
    let mut cases = Vec::new();
    for (name, caller, channel, account) in [
        ("callosum_before_confirmation", "callosum", 120, None),
        ("callosum_after_confirmation", "callosum", 120, Some("fixture-account-alpha")),
        ("entorhinal_after_confirmation", "entorhinal", 121, None),
    ] {
        let mut expected = base.clone();
        if let Some(account) = account {
            store.record_confirmed_account(account).unwrap();
            expected["result"]["fleets"][0]["confirmed_account_id"] = json!(account);
        }
        let response = routed_json(&surface, &admin, channel, "fleet.list", json!({})).await;
        assert_eq!(response, expected, "{name}");
        cases.push(json!({"name":name,"caller":format!("reserved:{caller}"),"method":"fleet.list","params":{},"response":response}));
    }
    // Neither a paired computer nor an app can borrow the reserved route.
    for caller in [
        federation::RouteCaller::Member("fed-computer:11111111111111111111111111111111".into()),
        federation::RouteCaller::Phone("11".repeat(32).into()),
    ] {
        assert!(callosum_fleet::admission(&caller, "fleet.list").is_none());
    }

    let mut recorded = serde_json::to_string_pretty(&json!({"version":"fleet-account-copy-v1","cases":cases})).unwrap();
    recorded.push('\n');
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/fleet-account-copy-v1/cases.json");
    if std::env::var_os("CK_EMIT_FLEET_ACCOUNT_COPY_SAMPLES").is_some() {
        std::fs::write(&path, &recorded).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), recorded);
}

#[tokio::test]
async fn fleet_guard_routes_admit_only_callosum_and_require_closed_params() {
    let (surface, admin, store) = scoped_rig(232);
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    for (channel, module) in [(121, "entorhinal"), (122, "prefrontal"), (123, "magic-context")] {
        admin.record_bind_at(channel, 1, reserved(module), "");
    }
    let before = store.audit_tip().unwrap();
    for (op, params) in [
        (callosum_fleet::DELIVER, json!({"container_b64url":"!", "extra":true})),
        (callosum_fleet::SHOWN, json!({"container_b64url":"!", "extra":true})),
        (callosum_fleet::HELD, json!({"extra":true})),
        (callosum_fleet::CAUGHT_UP, json!({"through":0, "extra":true})),
    ] {
        assert!(!fleet_ops::OPS.contains(&op) && !federation::is_federation_op(op));
        for channel in [119, 121, 122, 123] {
            assert_eq!(routed_json(&surface, &admin, channel, op, params.clone()).await, uniform_not_found());
        }
        assert_invalid_fleet_params(&surface, &admin, 120, op, params).await;
    }
    for invalid in [json!({}), json!({"through": -1}), json!({"through": "1"}), json!({"through": 1.5}),
        json!({"through": 1, "fleet_id": null}), json!({"through": 1, "fleet_id": 0}),
        json!({"through": 1, "fleet_id": "a".repeat(31)}), json!({"through": 1, "fleet_id": "a".repeat(33)}),
        json!({"through": 1, "fleet_id": "A".repeat(32)}), json!({"through": 1, "fleet_id": "g".repeat(32)}),
        json!({"through": 1, "request": null}), json!({"through": 1, "request": 7}),
        json!({"through": 1, "fleet_id": "a".repeat(32), "extra": true}),
    ] {
        assert_invalid_fleet_params(&surface, &admin, 120, callosum_fleet::CAUGHT_UP, invalid).await;
    }
    for invalid in [json!({"cursor": null}), json!({"cursor": 1}), json!({"cursor":"bad"})] {
        assert_invalid_fleet_params(&surface, &admin, 120, callosum_fleet::HELD, invalid).await;
    }
    for invalid in [json!(null), json!([]), json!({}), json!({"container_b64url":null}), json!({"container_b64url":1})] {
        assert_invalid_fleet_params(&surface, &admin, 120, callosum_fleet::SHOWN, invalid).await;
    }
    assert_eq!(routed_json(&surface, &admin, 120, callosum_fleet::CAUGHT_UP, json!({"through":u64::MAX})).await, wrap_result(json!({})));
    assert_eq!(routed_json(&surface, &admin, 120, callosum_fleet::CAUGHT_UP, json!({"through":u64::MAX,"request":"unknown"})).await, wrap_result(json!({})));
    assert_eq!(routed_json(&surface, &admin, 120, callosum_fleet::DELIVER, json!({"container_b64url":"!"})).await, wrap_result(json!({})));
    assert_eq!(routed_json(&surface, &admin, 120, callosum_fleet::HELD, json!({})).await, wrap_result(json!({"containers_b64url":[]})));
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn fleet_guard_manifest_declares_grant_and_revoke() {
    let manifest = serde_json::to_value(manifest("claustrum", None)).unwrap();
    assert_eq!(manifest["role_declarations"]["fleet-guard/v1"], json!({"kinds":["fleet-revoke/v1", "fleet-grant/v1"]}));
}

#[test]
fn recovery_inventory_capability_follows_the_build_gate() {
    let m = manifest("claustrum", None);
    assert_eq!(
        m.capabilities
            .unwrap()
            .provides
            .iter()
            .filter(|name| *name == "record-hold/v1")
            .count(),
        usize::from(cfg!(feature = "record-hold"))
    );
}

#[test]
fn fleet_guard_manifest_declares_shown_operation_and_advertises_the_capability() {
    let m = manifest("claustrum", None);
    let operations: Vec<_> = m
        .provides
        .iter()
        .filter_map(|role| match role {
            ProviderRole::ManagementSurface { operations, .. } => Some(operations),
            _ => None,
        })
        .flatten()
        .filter(|op| op.name == "fleet.record_shown")
        .collect();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].kind, ManagementOperationKind::Mutate);
    assert_eq!(
        m.capabilities
            .unwrap()
            .provides
            .iter()
            .filter(|name| *name == "fleet-guard-shown/v1")
            .count(),
        1
    );
}

#[tokio::test]
async fn fleet_record_sign_admits_only_local_callosum_before_decoding() {
    let (surface, admin, _) = scoped_rig(229);
    let op = "fleet.record_sign";
    assert!(!fleet_ops::OPS.contains(&op));
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    for (channel, module) in [(121, "entorhinal"), (122, "prefrontal"), (123, "magic-context"), (124, "cingulate"), (125, "plexus"), (126, "unknown-module")] {
        admin.record_bind_at(channel, 1, reserved(module), "");
    }
    for channel in [119, 121, 122, 123, 124, 125, 126] {
        assert_eq!(routed_json(&surface, &admin, channel, op, json!(null)).await, uniform_not_found());
    }
    for caller in [
        federation::RouteCaller::Refused,
        federation::RouteCaller::Member("fed-computer:11111111111111111111111111111111".into()),
        federation::RouteCaller::Phone("11".repeat(32).into()),
    ] {
        assert!(matches!(callosum_fleet::admission(&caller, op), Some(callosum_fleet::Admission::Refuse)));
    }
    for params in [json!({"record_b64url":"", "signer":null}), json!([""]), json!({})] {
        assert_invalid_fleet_params(&surface, &admin, 120, op, params).await;
    }
    assert_eq!(
        routed_json(&surface, &admin, 120, op, json!({"record_b64url":"!"})).await,
        wrap_result(json!({"error":{"code":"record_invalid","class":"permanent"}}))
    );
}

#[tokio::test]
async fn fleet_record_sign_forwards_callosums_foreign_revoke_without_a_local_intent() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let machine = "0123456789abcdef0123456789abcdef";
    let fleet = "a".repeat(32);
    let (surface, admin, store) = scoped_rig(230);
    let surface = Arc::new(Arc::try_unwrap(surface).ok().unwrap().with_fleet_record_machine(Some(machine)));
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    store.fleet_name_current(&fleet).unwrap();
    store.ensure_fleet_keys(1).unwrap();
    let record = json!({
        "cancels":[{"grant_id":"11".repeat(16)}], "computers":"fleet", "fleet_id":fleet,
        "id":"22".repeat(16), "issued_at_ms":1, "issuer":"plexus", "kind":"fleet-revoke/v1"
    });
    let bytes = serde_json::to_vec(&record).unwrap();
    let reply = routed_json(&surface, &admin, 120, "fleet.record_sign",
        json!({"record_b64url":URL_SAFE_NO_PAD.encode(bytes)})).await;
    let signed = reply["result"].as_object().unwrap();
    assert_eq!(signed.len(), 2);
    assert_eq!(signed["signer"], json!({"key":"computer","box_id":machine}));
    assert_eq!(URL_SAFE_NO_PAD.decode(signed["signature_b64url"].as_str().unwrap()).unwrap().len(), 64);
}

#[tokio::test]
async fn fleet_record_sign_uses_the_local_machine_and_allows_subc_results() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let machine = "0123456789abcdef0123456789abcdef";
    let fleet = "a".repeat(32);
    let (surface, admin, store) = scoped_rig(230);
    let surface = Arc::new(Arc::try_unwrap(surface).ok().unwrap().with_fleet_record_machine(Some(machine)));
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    store.fleet_name_current(&fleet).unwrap();
    store.ensure_fleet_keys(1).unwrap();

    let record = json!({
        "at_ms":1, "fleet_id":fleet, "guard":"subc", "kind":"fleet-record-result/v1",
        "machine_id":machine, "record_digest":"11".repeat(32), "record_id":"22".repeat(16),
        "revision":1, "state":"applied"
    });
    let params = |record| json!({"record_b64url":URL_SAFE_NO_PAD.encode(serde_json::to_vec(&record).unwrap())});
    let op = "fleet.record_sign";
    let reply = routed_json(&surface, &admin, 120, op, params(record.clone())).await;
    let signed = reply["result"].as_object().unwrap();
    assert_eq!(signed.len(), 2);
    assert_eq!(signed["signer"], json!({"key":"computer","box_id":machine}));
    assert_eq!(URL_SAFE_NO_PAD.decode(signed["signature_b64url"].as_str().unwrap()).unwrap().len(), 64);

    for (field, value, code) in [
        ("fleet_id", "b".repeat(32), "fleet_mismatch"),
        ("machine_id", "1".repeat(32), "machine_mismatch"),
        ("guard", "claustrum".into(), "result_not_reported"),
    ] {
        let mut wrong = record.clone();
        wrong[field] = json!(value);
        assert_eq!(routed_json(&surface, &admin, 120, op, params(wrong)).await,
            wrap_result(json!({"error":{"code":code,"class":"permanent"}})));
    }
}

#[tokio::test]
async fn fleet_record_sign_admission_gives_callosum_only_the_query_list_of_epoch_ops() {
    let (surface, admin, store) = scoped_rig(231);
    admin.record_bind_at(120, 1, reserved("callosum"), "");
    assert!(!fleet_ops::admitted(Some(&reserved("callosum")), "fleet.list"));
    let fleet = "b".repeat(32);
    store.fleet_name_current(&fleet).unwrap();
    let before = store.audit_tip().unwrap();
    assert_eq!(
        routed_json(&surface, &admin, 120, "fleet.list", json!({})).await,
        wrap_result(json!({"current":fleet,"fleets":[{"fleet":fleet,"current_epoch":null,"epochs":[]}]})),
    );
    assert_invalid_fleet_params(&surface, &admin, 120, "fleet.list", json!({"extra":true})).await;
    for op in fleet_ops::OPS.into_iter().filter(|op| *op != "fleet.list") {
        assert_eq!(routed_json(&surface, &admin, 120, op, json!(null)).await, uniform_not_found(), "{op}");
    }
    assert_eq!(store.audit_tip().unwrap(), before);
}

fn valid_fleet_open_params() -> serde_json::Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    json!({"epoch":1,"nonce":URL_SAFE_NO_PAD.encode([0;24]),
        "ciphertext":URL_SAFE_NO_PAD.encode([0;16]),"aad":""})
}

#[tokio::test]
async fn fleet_refusal_log_pins_only_op_code_and_class_once() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let (surface, admin, store) = scoped_rig(228);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let own = "fed-computer:00000000000000000000000000000001";
    let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
    logs.follow(fleet_ops::TEST_REFUSAL_LOG
        .scope(Default::default(), async {
            let aad = URL_SAFE_NO_PAD.encode(b"test-only aad marker");
            let plaintext = URL_SAFE_NO_PAD.encode(b"test-only plaintext marker");
            for _ in 0..2 {
                assert_eq!(
                    routed_json(&surface, &admin, 119, "fleet.epoch_mint", json!({"members": [own]})).await,
                    uniform_not_found()
                );
                assert_eq!(
                    routed_json(&surface, &admin, 120, "fleet.epoch_seal", json!({"aad": aad, "plaintext": plaintext})).await,
                    json!({"result":{"error":{"code":"fleet_epoch_unavailable","class":"transient"}}})
                );
            }
            assert_invalid_fleet_params(&surface, &admin, 120, "fleet.epoch_open", json!({"nonce":"test-only invalid nonce marker"})).await;

            store.ensure_fleet_keys(1).unwrap();
            store.set_federation_self_member_audited(own, credentials_core::audit::AuditCtx::vault(credentials_core::audit::AuditOp::FederationSelfSet)).unwrap();
            let mint = store.fleet_epoch_mint(&[own.into()], &[]).unwrap();
            store.fleet_epoch_commit(mint.epoch, &mint.mint_id).unwrap();
            let missing = json!({"epoch": mint.epoch + 1, "aad": aad,
                "nonce": URL_SAFE_NO_PAD.encode([1; 24]), "ciphertext": URL_SAFE_NO_PAD.encode([2; 16])});
            for _ in 0..2 {
                let reply = routed_json(&surface, &admin, 120, "fleet.epoch_open_batch", json!({"items": [missing, missing]})).await;
                let missing = json!({"error":{"code":"fleet_epoch_unavailable","class":"transient"}});
                assert_eq!(reply, json!({"result":{"items":[missing, missing]}}));
            }
        }))
        .await;

    let refusals = logs.lines_where(|line| line.target == "fleet");
    assert!(refusals.iter().all(|line| line.level == tracing::Level::WARN));
    assert_eq!(
        refusals.iter().map(|line| line.fields_text()).collect::<Vec<_>>(),
        [
            "message=fleet operation refused;op=fleet.epoch_mint;code=not_found;class=permanent;",
            "message=fleet operation refused;op=fleet.epoch_seal;code=fleet_epoch_unavailable;class=transient;",
            "message=fleet operation refused;op=fleet.epoch_open;code=invalid_params;class=permanent;",
            "message=fleet item refused;op=fleet.epoch_open_batch;code=fleet_epoch_unavailable;class=transient;",
        ]
    );
}

async fn assert_invalid_fleet_params(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    channel: u16,
    op: &str,
    params: serde_json::Value,
) {
    let (ty, bytes) = routed_reply(surface, admin, channel, op, params).await;
    assert_eq!(ty, FrameType::Error, "{op}");
    let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reply["code"], "invalid_params", "{op}");
    assert_eq!(reply["message"], "params not decodable: invalid fleet parameters", "{op}");
}

async fn assert_fleet_open_requires_entorhinal(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    channel: u16,
) {
    for (op, mut params) in [
        ("fleet.epoch_open", valid_fleet_open_params()),
        ("fleet.epoch_open_batch", json!({"items":[valid_fleet_open_params()]})),
    ] {
        let reply = routed_json(surface, admin, channel, op, params.clone()).await;
        assert_eq!(reply["result"]["error"]["code"], "fleet_epoch_unavailable", "{op}");
        params["fleet"] = json!("a".repeat(32));
        assert_invalid_fleet_params(surface, admin, channel, op, params).await;
    }
}

#[tokio::test]
async fn fleet_magic_context_routes_admit_only_single_and_batch_crypto() {
    let (surface, admin, _) = scoped_rig(227);
    admin.record_bind_at(120, 1, reserved("magic-context"), "");
    admin.record_bind_at(122, 1, reserved("unknown"), "");
    for op in [
        "fleet.epoch_status", "fleet.epoch_mint", "fleet.epoch_commit",
        "fleet.epoch_discard", "fleet.epoch_import", "fleet.epoch_wrap_for",
        "fleet.name_current", "fleet.list", "fleet.adopt", "fleet.drop", "fleet.begin",
    ] {
        let unknown = routed_reply(&surface, &admin, 122, op, json!(null)).await;
        assert_eq!(unknown.0, FrameType::Response);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&unknown.1).unwrap(), uniform_not_found());
        let actual = routed_reply(&surface, &admin, 120, op, json!(null)).await;
        assert_eq!(actual, unknown, "magic-context {op}");
    }
    for op in [
        "fleet.epoch_seal", "fleet.epoch_open", "fleet.epoch_seal_batch", "fleet.epoch_open_batch",
    ] {
        let actual = routed_reply(&surface, &admin, 120, op, json!(null)).await;
        assert_eq!(actual.0, FrameType::Error, "admitted malformed {op}");
    }
    assert_fleet_open_requires_entorhinal(&surface, &admin, 120).await;
}

#[tokio::test]
async fn fleet_prefrontal_routes_admit_only_single_and_batch_crypto() {
    let (surface, admin, _) = scoped_rig(227);
    admin.record_bind_at(120, 1, reserved("prefrontal"), "");
    admin.record_bind_at(121, 1, reserved("prefrontal-core"), "");
    admin.record_bind_at(122, 1, reserved("unknown"), "");
    let crypto = [
        "fleet.epoch_seal", "fleet.epoch_open",
        "fleet.epoch_seal_batch", "fleet.epoch_open_batch",
    ];
    for op in crypto.into_iter().chain([
        "fleet.epoch_status", "fleet.epoch_mint", "fleet.epoch_commit",
        "fleet.epoch_discard", "fleet.epoch_import", "fleet.epoch_wrap_for",
        "fleet.name_current", "fleet.list", "fleet.adopt", "fleet.drop", "fleet.begin",
    ]) {
        let unknown = routed_reply(&surface, &admin, 122, op, json!(null)).await;
        assert_eq!(unknown.0, FrameType::Response);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&unknown.1).unwrap(), uniform_not_found());
        let alias = routed_reply(&surface, &admin, 121, op, json!(null)).await;
        assert_eq!(alias, unknown, "prefrontal-core {op}");
        let actual = routed_reply(&surface, &admin, 120, op, json!(null)).await;
        if crypto.contains(&op) {
            assert_eq!(actual.0, FrameType::Error, "admitted malformed {op}");
        } else {
            assert_eq!(actual, unknown, "prefrontal {op}");
        }
    }
    assert_fleet_open_requires_entorhinal(&surface, &admin, 120).await;
}

#[test]
fn fleet_manifest_pins_all_kinds_and_contract_names() {
    let manifest = manifest(credentials_core::MODULE_ID, None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("management surface")
    };
    let contract = include_str!("../../../docs/wire-contract-v1.md");
    let queries = [
        "fleet.epoch_seal",
        "fleet.epoch_open",
        "fleet.epoch_seal_batch",
        "fleet.epoch_open_batch",
        "fleet.epoch_status",
        "fleet.list",
    ];
    let mutations = [
        "fleet.epoch_mint",
        "fleet.epoch_commit",
        "fleet.epoch_discard",
        "fleet.epoch_import",
        "fleet.epoch_wrap_for",
        "fleet.name_current",
        "fleet.adopt",
        "fleet.drop",
        "fleet.begin",
    ];
    assert_eq!(fleet_ops::OPS.len(), queries.len() + mutations.len());
    for (op, kind) in queries.into_iter().map(|op| (op, ManagementOperationKind::Query))
        .chain(mutations.into_iter().map(|op| (op, ManagementOperationKind::Mutate))) {
        assert!(fleet_ops::is_op(op), "unrouted {op}");
        let declarations: Vec<_> = operations.iter().filter(|entry| entry.name == op).collect();
        assert_eq!(declarations.len(), 1, "{op}");
        assert_eq!(declarations[0].kind, kind, "{op}");
        assert!(contract.contains(&format!("`{op}`")), "undocumented {op}");
    }
}

#[tokio::test]
async fn fleet_routes_hide_all_ops_before_parameter_parsing_from_other_identities() {
    let (surface, admin, _) = scoped_rig(223);
    for (channel, principal) in [
        (120, subc_protocol::Principal::Direct),
        (121, subc_protocol::Principal::Unverified),
        (122, reserved("callosum")),
        (123, reserved("aft")),
        (124, reserved("entorhinal")),
    ] {
        admin.record_bind_at(channel, 1, principal, "");
    }
    for op in fleet_ops::OPS {
        for channel in [119, 120, 121, 122, 123] {
            // Connected Devices (channel 122) may list fleets, as pinned by
            // fleet_record_sign_admission_gives_callosum_only_the_query_list_of_epoch_ops.
            if channel == 122 && op == "fleet.list" {
                continue;
            }
            let (ty, bytes) = routed_reply(&surface, &admin, channel, op, json!(null)).await;
            assert_eq!(ty, FrameType::Response, "{op} {channel}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                uniform_not_found()
            );
        }
        let (ty, _) = routed_reply(
            &surface,
            &admin,
            124,
            op,
            json!({"unexpected":"never echo"}),
        )
        .await;
        assert_eq!(ty, FrameType::Error, "admitted malformed {op}");
    }
    assert_eq!(
        routed_json(&surface, &admin, 124, "fleet.epoch_status", json!({})).await,
        json!({"result":{"current":null,"held":[],"pending":null,"sealing_blocked_by":[]}})
    );
    assert_eq!(
        routed_json(
            &surface,
            &admin,
            124,
            "fleet.epoch_seal",
            json!({"aad":"","plaintext":""})
        )
        .await,
        json!({"result":{"error":{"code":"fleet_epoch_unavailable","class":"transient"}}})
    );
    assert_eq!(
        routed_json(
            &surface,
            &admin,
            124,
            "fleet.epoch_mint",
            json!({"members":[]})
        )
        .await,
        json!({"result":{"error":{"code":"fleet_peer_keys_unavailable","class":"transient"}}})
    );
}

#[tokio::test]
async fn fleet_read_fence_allows_only_announce_and_entorhinal_signing_even_with_persisted_authority(
) {
    use base64::Engine as _;
    let (surface, store, db_path, _root) = tmp_surface_with_store(224);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let key = MasterKey::from_bytes([224; MASTER_KEY_LEN]);
    let admin = Arc::new(admin_surface::AdminSurface::new(
        engine,
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap(),
        key.key_id(),
    ));
    let conn = rusqlite::Connection::open(db_path).unwrap();
    for module in ["callosum", "entorhinal", "broca"] {
        for id in [RECORD_KEY_ID, WRAP_KEY_ID] {
            for operation in ["read", "list", "sign", "open", "seal"] {
                conn.execute("INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) VALUES ('reserved', ?1, 'exact', ?2, ?3, 0)", rusqlite::params![module,id,operation]).unwrap();
            }
        }
    }
    let callosum = federation::ingress::ScopedCaller::hand_only(Some(reserved("callosum")));
    let entorhinal = federation::ingress::ScopedCaller::hand_only(Some(reserved("entorhinal")));
    let watch = serde_json::from_value(json!({})).unwrap();
    let callosum_before = surface.watch_scoped(&callosum, &watch).unwrap();
    let entorhinal_before = surface.watch_scoped(&entorhinal, &watch).unwrap();
    store.ensure_fleet_keys(1).unwrap();
    assert_eq!(
        surface.watch_scoped(&entorhinal, &watch).unwrap(),
        entorhinal_before
    );
    assert_ne!(
        surface.watch_scoped(&callosum, &watch).unwrap(),
        callosum_before
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    let fleet_payload = b64.encode(ENTO_FLEET_SIGNING_TEST_PAYLOAD);
    let recipient =
        credentials_core::kem::public_half(&credentials_core::kem::generate_key().unwrap())
            .unwrap()
            .0;
    for (channel, module) in [(120, "callosum"), (121, "entorhinal"), (122, "broca")] {
        admin.record_bind_at(channel, 1, reserved(module), "");
        for id in [RECORD_KEY_ID, WRAP_KEY_ID] {
            for (method, params, allowed) in [
                (
                    OP_PUBLIC_KEY,
                    json!({"credential_id":id}),
                    module == "callosum" || (module == "entorhinal" && id == RECORD_KEY_ID),
                ),
                (
                    OP_SIGN,
                    json!({"credential_id":id,"payload_b64":fleet_payload}),
                    module == "entorhinal" && id == RECORD_KEY_ID,
                ),
                (OP_STATUS, json!({"credential_id":id}), module == "callosum"),
                (OP_GET_SCOPED, json!({"credential_id":id}), false),
                (
                    OP_OPEN,
                    json!({"credential_id":id,"enc_b64":b64.encode([0;32]),"ciphertext_b64":b64.encode([0;16]),"info_b64":"","aad_b64":""}),
                    false,
                ),
                (
                    OP_SEAL,
                    json!({"credential_id":id,"recipient_public_key_b64":b64.encode(&recipient),"plaintext_b64":b64.encode(b"x"),"info_b64":"","aad_b64":""}),
                    false,
                ),
                (
                    OP_REPORT_AUTH_FAILURE,
                    json!({"credential_id":id,"provider_status":401,"record_version":1}),
                    false,
                ),
            ] {
                let mut unknown = params.clone();
                unknown["credential_id"] = json!("unknown:fleet-control");
                let reply = routed_json(&surface, &admin, channel, method, params).await;
                if allowed {
                    assert!(
                        reply["result"].get("error").is_none(),
                        "{module} {id} {method}: {reply}"
                    );
                    if method == OP_STATUS {
                        assert_eq!(reply["result"]["ready"], true);
                        assert_eq!(reply["result"]["record_version"], 1);
                    }
                    if method == OP_SIGN {
                        assert!(reply["result"]["signature_b64"].is_string());
                    }
                } else {
                    let expected = routed_json(&surface, &admin, channel, method, unknown).await;
                    assert_eq!(reply, expected, "{module} {id} {method}");
                }
            }
        }
        let listed = routed_json(&surface, &admin, channel, OP_LIST_SCOPED, json!({})).await;
        assert!(!listed["result"]["credentials"]
            .to_string()
            .contains(RECORD_KEY_ID));
        assert!(!listed["result"]["credentials"]
            .to_string()
            .contains(WRAP_KEY_ID));
    }
    for id in [RECORD_KEY_ID, WRAP_KEY_ID] {
        let handle = credentials_core::store::mint_handle().unwrap();
        conn.execute("INSERT INTO handles (handle_hash, credential_id, created_at_ms, revoked) VALUES (?1, ?2, 0, 0)", rusqlite::params![handle.hash, id]).unwrap();
        for (method, params) in [
            (OP_GET, json!({"handle":handle.raw})),
            (OP_STATUS, json!({"handle":handle.raw})),
            (OP_PUBLIC_KEY, json!({"handle":handle.raw})),
            (
                OP_SIGN,
                json!({"handle":handle.raw,"payload_b64":fleet_payload}),
            ),
        ] {
            let mut unknown = params.clone();
            unknown["handle"] = json!(credentials_core::store::mint_handle().unwrap().raw);
            let expected = routed_json(&surface, &admin, 121, method, unknown).await;
            assert_eq!(
                routed_json(&surface, &admin, 121, method, params).await,
                expected,
                "{id} {method}"
            );
        }
    }
}

#[tokio::test]
async fn fleet_daemon_start_creates_missing_keys_once_and_preserves_existing_envelopes() {
    let root = TestTempDir::new(format!("fleet-daemon-start-{}", std::process::id()));
    let data_dir = root.join("vault");
    credentials_core::resolver::bootstrap(&credentials_core::resolver::ResolverConfig {
        data_dir: data_dir.clone(),
        source: credentials_core::resolver::KeySource::OperatorPath {
            path: root.join("master.key"),
        },
    })
    .unwrap();
    let db_path = data_dir.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: credentials_core::MODULE_ID.into(),
        storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db_path.to_string_lossy().into_owned(),
        },
    };
    let ack: ModuleHelloAckBody = serde_json::from_value(json!({
        "negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": [],
        "storage": serde_json::to_value(descriptor).unwrap(),
    }))
    .unwrap();
    let mut originals = std::collections::BTreeMap::new();
    for _ in 0..2 {
        let (surface, admin, poll, _) = build_surface(
            &ack,
            root.join("claustrum.jsonc"),
        )
        .await
        .unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        for id in [
            RECORD_KEY_ID,
            WRAP_KEY_ID,
            BUS_KEY_ID,
            "signing:bus-federation-account:1",
        ] {
            let blob: Vec<u8> = conn.query_row("SELECT envelope FROM credentials WHERE credential_id = ?1 AND state = 'active'", [id], |r| r.get(0)).unwrap();
            if let Some(original) = originals.get(id) {
                assert_eq!(&blob, original);
            } else {
                originals.insert(id, blob);
            }
            assert_eq!(conn.query_row("SELECT count(*) FROM audit_log WHERE op = 'fleet_key_create' AND actor = 'vault' AND credential_id = ?1", [id], |r| r.get::<_, i64>(0)).unwrap(), 1);
        }
        drop((conn, surface, admin, poll));
    }
}

#[tokio::test]
async fn fleet_wire_grammar_checks_canonical_bytes_and_epoch_width_before_store_access() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let (surface, admin, _) = scoped_rig(225);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let valid_open = valid_fleet_open_params();
    let mut cases = vec![
        ("fleet.epoch_seal", json!({"aad":"","plaintext":"Zg=="})),
        ("fleet.epoch_seal", json!({"aad":"+w","plaintext":""})),
        ("fleet.epoch_seal", json!({"plaintext":""})),
        (
            "fleet.epoch_seal",
            json!({"aad":"","plaintext":URL_SAFE_NO_PAD.encode(vec![0;credentials_core::fleet::MAX_BYTES+1])}),
        ),
        (
            "fleet.epoch_seal",
            json!({"aad":URL_SAFE_NO_PAD.encode(vec![0;credentials_core::fleet::MAX_BYTES+1]),"plaintext":""}),
        ),
        (
            "fleet.epoch_commit",
            json!({"epoch":1,"mint_id":URL_SAFE_NO_PAD.encode([0;15])}),
        ),
        (
            "fleet.epoch_discard",
            json!({"epoch":1,"mint_id":format!("{}=",URL_SAFE_NO_PAD.encode([0;16]))}),
        ),
        ("fleet.epoch_mint", json!({"members":["not-a-member"]})),
        ("fleet.epoch_wrap_for", json!({"member_id":"not-a-member"})),
        (
            "fleet.epoch_import",
            json!({"wrap":{"enc":URL_SAFE_NO_PAD.encode([0;31]),"ct":"","from":"x","to":"y","v":"ck-fleet-epoch-wrap/v1"}}),
        ),
    ];
    for epoch in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!(4294967296u64),
        json!("1"),
    ] {
        let mut p = valid_open.clone();
        p["epoch"] = epoch;
        cases.push(("fleet.epoch_open", p));
    }
    for (field, value) in [
        ("nonce", URL_SAFE_NO_PAD.encode([0; 23])),
        ("nonce", URL_SAFE_NO_PAD.encode([0; 25])),
        ("ciphertext", URL_SAFE_NO_PAD.encode([0; 15])),
    ] {
        let mut p = valid_open.clone();
        p[field] = json!(value);
        cases.push(("fleet.epoch_open", p));
    }
    for (op, params) in cases {
        assert_invalid_fleet_params(&surface, &admin, 120, op, params).await;
    }
    let accepted = routed_json(
        &surface,
        &admin,
        120,
        "fleet.epoch_seal",
        json!({
            "aad":URL_SAFE_NO_PAD.encode(vec![0;credentials_core::fleet::MAX_BYTES]),
            "plaintext":URL_SAFE_NO_PAD.encode(vec![0;credentials_core::fleet::MAX_BYTES]),
        }),
    )
    .await;
    assert_eq!(
        accepted["result"]["error"]["code"],
        "fleet_epoch_unavailable"
    );
}

#[tokio::test]
async fn fleet_wire_scope_keeps_targets_and_selectors_closed() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let (surface, admin, _) = scoped_rig(228);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let targets = ["fleet.name_current", "fleet.adopt", "fleet.drop"];
    for op in targets {
        assert_invalid_fleet_params(&surface, &admin, 120, op, json!({})).await;
    }
    let valid_open = valid_fleet_open_params();
    let selectors = [
        ("fleet.epoch_open", valid_open.clone()),
        ("fleet.epoch_open_batch", json!({"items":[valid_open]})),
        ("fleet.epoch_status", json!({})),
        ("fleet.epoch_import", well_formed_fleet_import_params()),
    ];
    for (op, params) in targets.into_iter().map(|op| (op, json!({}))).chain(selectors) {
        for fleet in [json!(null), json!(42), json!("a".repeat(31)), json!("a".repeat(65)),
            json!("A".repeat(32)), json!("g".repeat(32))] {
            let mut params = params.clone();
            params["fleet"] = fleet;
            assert_invalid_fleet_params(&surface, &admin, 120, op, params).await;
        }
    }
    let fleet = "a".repeat(32);
    let mint_id = URL_SAFE_NO_PAD.encode([0; 16]);
    let member_id = format!("fed-computer:{}", "a".repeat(32));
    let mut scoped_item = valid_open.clone();
    scoped_item["fleet"] = json!(fleet);
    for (op, params) in [
        ("fleet.epoch_open_batch", json!({"fleet":fleet,"items":[valid_open,scoped_item]})),
        ("fleet.epoch_seal", json!({"fleet":fleet,"aad":"","plaintext":""})),
        ("fleet.epoch_seal_batch", json!({"fleet":fleet,"items":[{"aad":"","plaintext":""}]})),
        ("fleet.epoch_seal_batch", json!({"items":[{"fleet":fleet,"aad":"","plaintext":""}]})),
        ("fleet.epoch_mint", json!({"fleet":fleet,"members":[member_id]})),
        ("fleet.epoch_commit", json!({"fleet":fleet,"epoch":1,"mint_id":mint_id})),
        ("fleet.epoch_discard", json!({"fleet":fleet,"epoch":1,"mint_id":mint_id})),
        ("fleet.epoch_wrap_for", json!({"fleet":fleet,"member_id":member_id})),
    ] {
        assert_invalid_fleet_params(&surface, &admin, 120, op, params).await;
    }
}

fn well_formed_fleet_import_params() -> serde_json::Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    json!({"wrap":{"enc":URL_SAFE_NO_PAD.encode([0;32]),"ct":URL_SAFE_NO_PAD.encode([0;16]),
        "from":format!("fed-computer:{}", "a".repeat(32)),
        "to":format!("fed-computer:{}", "b".repeat(32)),"v":"ck-fleet-epoch-wrap/v1"}})
}

#[tokio::test]
async fn fleet_scoped_import_checks_wire_then_peer_view_before_store() {
    let (surface, admin, _) = scoped_rig(231);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let mut params = well_formed_fleet_import_params();
    params["fleet"] = json!("a".repeat(32));
    let mut malformed = params.clone();
    malformed["wrap"]["enc"] = json!("");
    let op = "fleet.epoch_import";
    assert_invalid_fleet_params(&surface, &admin, 120, op, malformed).await;

    // This vault is unnamed and has no Callosum client. A well-formed request
    // reaches the peer read before the store can refuse the foreign selector.
    assert_eq!(routed_json(&surface, &admin, 120, op, params).await,
        json!({"result":{"error":{"code":"fleet_peer_keys_unavailable","class":"transient"}}}));
}

#[tokio::test]
async fn fleet_scope_routes_dispatch_management_on_an_empty_vault() {
    let (surface, admin, _) = scoped_rig(229);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let current = "a".repeat(32);
    let unknown = "b".repeat(64);
    for (op, params, result) in [
        ("fleet.list", json!({}), json!({"current":null,"fleets":[{"fleet":null,"current_epoch":null,"epochs":[]}]})),
        ("fleet.name_current", json!({"fleet":current}), json!({"fleet":current,"named":true})),
        ("fleet.list", json!({}), json!({"current":current,"fleets":[{"fleet":current,"current_epoch":null,"epochs":[]}]})),
        ("fleet.epoch_status", json!({"fleet":current}), json!({"current":null,"held":[],"pending":null,"sealing_blocked_by":[]})),
        ("fleet.adopt", json!({"fleet":current}), json!({"fleet":current,"adopted":false})),
        ("fleet.drop", json!({"fleet":unknown}), json!({"fleet":unknown,"dropped":false})),
        ("fleet.drop", json!({"fleet":current}), json!({"error":{"code":"fleet_is_current","class":"permanent"}})),
    ] {
        let reply = routed_json(&surface, &admin, 120, op, params).await;
        assert_eq!(reply, json!({"result":result}), "{op}");
    }
}

#[tokio::test]
async fn fleet_scope_routes_resolve_unknown_selectors_before_self() {
    let (surface, admin, _) = scoped_rig(230);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    for (op, mut params) in [
        ("fleet.epoch_status", json!({})),
        ("fleet.epoch_open", valid_fleet_open_params()),
        ("fleet.epoch_open_batch", json!({"items":[valid_fleet_open_params()]})),
    ] {
        params["fleet"] = json!("a".repeat(32));
        let reply = routed_json(&surface, &admin, 120, op, params).await;
        assert_eq!(reply, json!({"result":{"error":{"code":"fleet_not_held","class":"permanent"}}}), "{op}");
    }
}

#[tokio::test]
async fn fleet_member_phone_and_refused_routes_cannot_borrow_entorhinal_identity() {
    let (surface, admin, _) = scoped_rig(226);
    for op in fleet_ops::OPS {
        for caller in [
            federation::RouteCaller::Member("reserved:entorhinal".into()),
            federation::RouteCaller::Phone("entorhinal".into()),
            federation::RouteCaller::Refused,
        ] {
            let (writer, mut receiver) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                120,
                1,
                1,
                serde_json::to_vec(&json!({"method":op,"params":null})).unwrap(),
            )
            .unwrap();
            dispatch_route_request(frame, &writer, &surface, &admin, caller)
                .await
                .unwrap();
            let reply = receiver.recv().await.unwrap();
            assert_eq!(reply.header.ty, FrameType::Response);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap(),
                uniform_not_found()
            );
        }
    }
}

#[tokio::test]
async fn fleet_begin_goes_through_the_route_and_keeps_its_parameters_closed() {
    let (surface, admin, _) = scoped_rig(232);
    admin.record_bind_at(120, 1, reserved("entorhinal"), "");
    let op = "fleet.begin";
    let former = "a".repeat(32);
    let successor = "c".repeat(32);
    let params = json!({"expected_fleet":former,"request_key":"run-1"});
    for (field, value) in [
        ("expected_fleet", json!("A".repeat(32))), ("expected_fleet", json!(null)),
        ("request_key", json!("")), ("request_key", json!("a".repeat(129))),
        ("request_key", json!("with space")), ("request_key", json!(1)), ("fleet", json!(former)),
    ] {
        let mut wrong = params.clone();
        wrong[field] = value;
        assert_invalid_fleet_params(&surface, &admin, 120, op, wrong).await;
    }
    for (op, params, result) in [
        (op, params.clone(), json!({"begun":false})),
        ("fleet.name_current", json!({"fleet":former}), json!({"fleet":former,"named":true})),
        (op, json!({"expected_fleet":successor,"request_key":"run-1"}),
            json!({"error":{"code":"fleet_name_conflict","class":"permanent"}})),
        (op, params.clone(), json!({"begun":true})),
        ("fleet.list", json!({}), json!({"current":null,"fleets":[{"fleet":null,"current_epoch":null,"epochs":[]}]})),
        ("fleet.name_current", json!({"fleet":successor}), json!({"fleet":successor,"named":true})),
        (op, params, json!({"begun":false})),
    ] {
        let reply = routed_json(&surface, &admin, 120, op, params).await;
        assert_eq!(reply, json!({"result":result}), "{op}");
    }
}
