use super::*;
use crate::{
    audit::{self, AuditCtx, AuditOp},
    gateway::gateway_settings_digest,
    plan_detection::DetectedPlan,
    store::{
        charge_basis_store::sync_charge_setting,
        gateway::insert_gateway_settings_tx,
        gateway_create_tests::settings as gateway_fixture,
        hex32, now_ms, sync_local,
        sync_local::tests::{item_meta, item_value},
        DeclaredGrantSet, GrantOperation, SelectorKind, SyncName, TokenKeyReadRequest,
        TokenKeyWriteMode,
    },
    test_support::open_ready_sqlite,
};
use serde_json::json;

const SHARED: &str = "apikey:openrouter:shared-id-sentinel";
const GATEWAY: &str = "apikey:anthropic-gw-acme:gateway-id-sentinel";
const PRIVATE: &str = "apikey:openrouter:private-id-sentinel";
const CHAT: &str = "opaque:broca-deployment:0";
const TAKEN: &str = "opaque:taken-id-sentinel";
const GRANTEE: &str = "restore-probe";

fn grant(store: &EncryptedStore, id: &str, principal: &str) {
    store
        .create_read_grant_audited(
            "enrolled",
            principal,
            SelectorKind::Exact,
            id,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn text_column(store: &EncryptedStore, statement: &str) -> Vec<String> {
    sql(store, |conn| {
        conn.prepare(statement)?
            .query_map([], |row| row.get(0))?
            .collect()
    })
}

fn credential_lifetime(store: &EncryptedStore, id: &str) -> (String, i64, i64, String) {
    sql(store, |conn| {
        conn.query_row(
        "SELECT incarnation, record_version, created_at_ms, key_id FROM credentials WHERE credential_id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    })
}

fn restore_fixture(store: &EncryptedStore) -> VaultRecord {
    let mut record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "provenance-sentinel",
        PAYLOAD.to_vec(),
        Some(500),
    );
    record.record_version = 7;
    record.resource = Some("resource-sentinel".into());
    record.identity.account_id = Some("not an id sync publishes".into());
    record.identity.person_id = Some("person-sentinel".into());
    record.identity.org_name = Some("org-sentinel".into());
    record.issuer = Some("old-issuer-sentinel".into());
    record.granted_scopes = Some(vec!["old-scope-sentinel".into()]);
    record.detected_plan = Some(DetectedPlan {
        tier: Some("plus".into()),
        raw: Some("plan-sentinel".into()),
        observed_at_ms: 21,
    });
    record.detected_plan_tier_observed_at_ms = Some(20);
    for id in [SHARED, GATEWAY, PRIVATE] {
        put_record(store, id, "active", &record);
    }
    let mut chat =
        VaultRecord::new_static(CredentialKind::Opaque, "chat", PAYLOAD.to_vec(), Some(501));
    chat.record_version = 9;
    put_record(store, CHAT, "active", &chat);
    put_key(store, TAKEN, CredentialKind::Opaque, "active", PAYLOAD);
    put_secret(store, SECRET_A);
    put_module(store, MODULE_A, MODULE_NAME, false);
    grant(store, GATEWAY, GRANTEE);
    sql(store, |conn| {
        for (id, group) in [
            (SHARED, "reset"),
            (GATEWAY, "llm-gateway"),
            (CHAT, "speech"),
        ] {
            conn.execute(
                "INSERT INTO credential_categories VALUES (?1, ?2)",
                params![id, group],
            )?;
            conn.execute(
                "INSERT INTO sync_credential_labels VALUES (?1, ?2)",
                params![id, LABEL],
            )?;
        }
        for (id, provider) in [
            (SHARED, "openrouter"),
            (SHARED, "together"),
            (GATEWAY, "anthropic-gw-acme"),
        ] {
            conn.execute(
                "INSERT INTO credential_provider_ids VALUES (?1, ?2)",
                params![id, provider],
            )?;
        }
        conn.execute(
            "UPDATE credentials SET this_computer_only=1 WHERE credential_id=?1",
            [PRIVATE],
        )?;
        conn.execute(
            "UPDATE agent_secrets SET this_computer_only=1 WHERE name=?1",
            [SECRET_A],
        )?;
        conn.execute("INSERT INTO credential_plan_tiers (credential_id, plan_tier, observed_at_ms, since_ms) VALUES (?1,'plus',9,3)", [GATEWAY])?;
        conn.execute("INSERT INTO credential_charge_basis (credential_id, incarnation, basis, allowance_amount, allowance_unit)
                      VALUES (?1,'source-incarnation','metered_api','42','usd')", [GATEWAY])?;
        Ok(())
    });
    let settings = gateway_fixture();
    store
        .fenced_write(|tx| {
            insert_gateway_settings_tx(
                tx,
                GATEWAY,
                &settings,
                &serde_json::to_string(&settings.headers).unwrap(),
            )
        })
        .unwrap();
    record
}

fn prefix_map() -> BTreeMap<String, Vec<String>> {
    BTreeMap::from([(MODULE_A.into(), vec!["probe.".into()])])
}

#[test]
fn a_backup_keeps_its_confirmed_account_but_restoring_items_does_not_import_it() {
    let (source_dir, source) = rig("restore-confirmed-account-source", 155);
    let (_dest_dir, dest) = rig("restore-confirmed-account-dest", 156);
    let source_fleet = "a".repeat(32);
    let dest_fleet = "b".repeat(32);
    source.fleet_name_current(&source_fleet).unwrap();
    source
        .record_confirmed_account("fixture-source-account")
        .unwrap();
    put_key(
        &source,
        "opaque:restore-account-probe",
        CredentialKind::Opaque,
        "active",
        PAYLOAD,
    );
    dest.fleet_name_current(&dest_fleet).unwrap();
    dest.record_confirmed_account("fixture-destination-account")
        .unwrap();

    let copy = WorkingCopy::from_source(source_dir.path(), source);
    let conn = Connection::open(&copy.db).unwrap();
    let account_setting = format!("fleet.confirmed_account_id.{source_fleet}");
    let stored: String = conn
        .query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [&account_setting],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "fixture-source-account");
    drop(conn);

    copy.run(
        &dest,
        &context(37, BTreeMap::new()).unwrap(),
        RestoreMode::Apply,
    )
    .unwrap();
    assert!(dest.get("opaque:restore-account-probe").is_ok());
    let (list, account) = dest.fleet_list_for_callosum().unwrap();
    assert_eq!(list.current.as_deref(), Some(dest_fleet.as_str()));
    assert_eq!(account.as_deref(), Some("fixture-destination-account"));
    assert!(!sql(&dest, |conn| conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE name = ?1)",
        [&account_setting],
        |row| row.get::<_, bool>(0)
    )));
}

#[test]
fn restored_chat_keys_keep_their_categories_but_need_destination_read_access() {
    let (source_root, source) = rig("chat-coverage-source", 171);
    let (_dest_root, dest) = rig("chat-coverage-destination", 172);
    let other = "opaque:broca-deployment:23";
    for id in [CHAT, other] {
        put_key(&source, id, CredentialKind::Opaque, "active", PAYLOAD);
        source
            .create_read_grant_audited(
                "reserved",
                "broca",
                SelectorKind::Exact,
                id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    sql(&source, |conn| {
        conn.execute(
            "INSERT INTO credential_categories VALUES (?1, 'llm-runner')",
            [CHAT],
        )
    });
    let copy = WorkingCopy::from_source(source_root.path(), source);
    let ctx = context(5, BTreeMap::new()).unwrap();
    let preview = copy.check(&dest, &ctx).unwrap();
    assert_eq!(copy.run(&dest, &ctx, RestoreMode::Apply).unwrap(), preview);
    for id in [CHAT, other] {
        assert_eq!(credential_lifetime(&dest, id).3, dest.key_id().to_hex());
    }
    let (category, _) = crate::store::parse_declared_grants(
        "broca",
        &json!({"v":1,"grants":[{"category":"llm-runner","operation":"read"}]}),
    );
    let empty = DeclaredGrantSet::empty();
    let visible = |declared: &DeclaredGrantSet| {
        let snapshot = dest
            .list_scoped_snapshot("reserved", "broca", declared)
            .unwrap();
        for id in [CHAT, other] {
            assert_eq!(
                dest.read_grant_covers("reserved", "broca", id, GrantOperation::Read, declared)
                    .unwrap(),
                snapshot.rows.iter().any(|row| row.id == id),
            );
        }
        snapshot
            .rows
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>()
    };
    assert!(visible(&empty).is_empty());
    assert_eq!(visible(&category), [CHAT]);
    dest.create_read_grant_audited(
        "reserved",
        "broca",
        SelectorKind::Exact,
        other,
        GrantOperation::Read,
        AuditCtx::admin(AuditOp::GrantCreate),
    )
    .unwrap();
    assert_eq!(visible(&empty), [other]);
    assert_eq!(visible(&category), [CHAT, other]);
}

#[test]
fn mixed_restore_reopens_with_metadata_and_only_intended_audit_and_sync() {
    let (source_root, source) = rig("restore-apply-mixed-source", 171);
    let (dest_root, dest) = rig("restore-apply-mixed-dest", 172);
    let source_key_id = source.key_id();
    let expected = restore_fixture(&source);
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    assert_eq!(
        source
            .put_module_secret(&owner, MODULE_NAME, PAYLOAD, Some(1), None)
            .unwrap()
            .version,
        2
    );
    let source_secret_incarnation: String = sql(&source, |conn| {
        conn.query_row(
            "SELECT incarnation FROM agent_secrets WHERE name=?1",
            [SECRET_A],
            |r| r.get(0),
        )
    });
    let copy = WorkingCopy::from_source(source_root.path(), source);
    let prepared = fs::read(source_root.join("store.db")).unwrap();
    let dest_key_id = dest.key_id();
    let audit_key = Zeroizing::new(*dest.audit_key);
    let dest_recovery = RecoveryKey::new([181; 32]);
    dest.publish_recovery_wrap(dest_root.path(), &dest_recovery)
        .unwrap();
    let taken = VaultRecord::new_static(
        CredentialKind::Opaque,
        "dest",
        b"already here".to_vec(),
        None,
    );
    dest.create(TAKEN, &taken).unwrap();
    grant(&dest, SHARED, GRANTEE);
    let grants = text_column(&dest, "SELECT selector FROM read_grants ORDER BY selector");
    let existing = credential_lifetime(&dest, TAKEN);
    let dest_audit = dest.read_audit(None).unwrap();
    let context = context(5, prefix_map()).unwrap();
    let mut watch = dest.subscribe_writes();
    let before = destination_state(&dest);
    let checked = copy.check(&dest, &context).unwrap();
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());

    let started = now_ms();
    let report = capture_restore_logs(|| copy.run(&dest, &context, RestoreMode::Apply)).unwrap();
    assert_eq!(report, checked);
    assert!(!report.replay);
    assert!(watch.has_changed().unwrap());
    watch.borrow_and_update();
    assert_eq!(destination_state(&dest).1, before.1);
    assert_eq!(destination_state(&dest).3, 1);
    assert_eq!(dest.key_id(), dest_key_id);
    assert!(dest.audit_key.as_slice() == audit_key.as_slice());
    assert!(fs::read(source_root.join("store.db")).unwrap() == prepared);
    let WrapRead::Present(wrap) = read_wrap_file(dest_root.path(), dest_key_id).unwrap() else {
        panic!("lost destination wrap")
    };
    assert_eq!(wrap.open(&dest_recovery).unwrap().key_id(), dest_key_id);

    let actor = format!("restore:{}", source_key_id.to_hex());
    let after_audit = dest.read_audit(None).unwrap();
    assert_eq!(&after_audit[..dest_audit.len()], dest_audit);
    let entries = &after_audit[dest_audit.len()..];
    let digest = gateway_settings_digest(&gateway_fixture());
    let expected_rows = [
        ("restore_item", GATEWAY.to_owned()),
        ("gateway_create", format!("gateway:{GATEWAY}|{digest}")),
        (
            "set_this_computer_only",
            format!("this_computer_only:{PRIVATE}|0|1"),
        ),
        ("restore_item", PRIVATE.to_owned()),
        ("restore_item", SHARED.to_owned()),
        (
            "set_this_computer_only",
            format!("this_computer_only:{CHAT}|0|1"),
        ),
        ("restore_item", CHAT.to_owned()),
        (
            "set_this_computer_only",
            format!("this_computer_only:secret:{SECRET_A}|0|1"),
        ),
        ("restore_item", format!("secret|{SECRET_A}")),
        (
            "restore_item",
            format!("module-secret|{MODULE_A}|{MODULE_NAME}"),
        ),
    ];
    assert_eq!(entries.len(), expected_rows.len());
    for (entry, (op, target)) in entries.iter().zip(expected_rows) {
        assert_eq!(
            (entry.op.as_str(), entry.credential_id.as_deref()),
            (op, Some(target.as_str()))
        );
        assert_eq!(entry.actor, actor);
        let audit_text = format!("{entry:?}");
        for value in [
            RUN,
            OLD_MACHINE,
            NEW_MACHINE,
            LABEL,
            "payload-sentinel",
            "resource-sentinel",
            "plan-sentinel",
        ] {
            assert!(!audit_text.contains(value));
        }
        if op == "restore_item" && [GATEWAY, PRIVATE, SHARED, CHAT].contains(&target.as_str()) {
            assert_eq!(
                entry.payload_hash,
                Some(hex32(&audit::payload_fingerprint(&audit_key, PAYLOAD)))
            );
        }
    }
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
    assert_eq!(
        text_column(&dest, "SELECT selector FROM read_grants ORDER BY selector"),
        grants
    );
    let declared = DeclaredGrantSet::empty();
    assert!(dest
        .read_grant_covers("enrolled", GRANTEE, SHARED, GrantOperation::Read, &declared)
        .unwrap());
    assert!(!dest
        .read_grant_covers(
            "enrolled",
            GRANTEE,
            GATEWAY,
            GrantOperation::Read,
            &declared
        )
        .unwrap());
    assert_eq!(credential_lifetime(&dest, TAKEN), existing);
    assert!(dest.get(TAKEN).unwrap().payload.expose() == taken.payload.expose());
    assert_eq!(
        text_column(
            &dest,
            "SELECT credential_id FROM credentials ORDER BY credential_id"
        ),
        [GATEWAY, PRIVATE, SHARED, CHAT, TAKEN]
    );
    assert_eq!(
        text_column(&dest, "SELECT name FROM agent_secrets"),
        [SECRET_A]
    );
    assert_eq!(
        text_column(&dest, "SELECT name FROM module_secrets"),
        [MODULE_NAME]
    );
    assert_eq!(
        text_column(&dest, "SELECT name FROM sync_owned_items ORDER BY name"),
        [GATEWAY, SHARED, TAKEN]
    );
    assert_no_extra_effects(&dest);
    let mut outgoing = Vec::new();
    for (id, categories, providers) in [
        (SHARED, json!(["reset"]), json!(["openrouter", "together"])),
        (
            GATEWAY,
            json!(["llm-gateway"]),
            json!(["anthropic-gw-acme"]),
        ),
    ] {
        let name = SyncName::Credential(id);
        assert_eq!(item_meta(&dest, name).unwrap().1, 1);
        let value = item_value(&dest, name);
        assert_eq!(value["categories"], categories);
        assert_eq!(value["provider_ids"], providers);
        assert_eq!(value["label"], LABEL);
        assert_eq!(value["expires_at_ms"], 500);
        assert!(value.get("account_id").is_none());
        outgoing.push(value);
    }
    assert_eq!(
        outgoing[1]["gateway"],
        serde_json::to_value(gateway_fixture()).unwrap()
    );
    assert_eq!(outgoing[1]["plan"]["since_ms"], 3);

    let before = destination_state(&dest);
    let replay = copy.run(&dest, &context, RestoreMode::Apply).unwrap();
    assert!(replay.replay);
    assert_eq!(replay.summary, report.summary);
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());

    drop(dest);
    let dest = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&descriptor(&dest_root.join("store.db"))).unwrap(),
        crate::MasterKey::from_bytes([172; 32]),
    )
    .unwrap();
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
    assert!(dest.audit_key.as_slice() == audit_key.as_slice());
    for id in [SHARED, GATEWAY, PRIVATE, CHAT] {
        let (incarnation, version, created, key_id) = credential_lifetime(&dest, id);
        assert_ne!(incarnation, "source-incarnation");
        assert_eq!(version, 1);
        assert!(created >= started && created <= now_ms());
        assert_eq!(key_id, dest_key_id.to_hex());
        let key = dest.get(id).unwrap();
        assert!(key.payload.expose() == PAYLOAD);
        assert_eq!(
            dest.is_this_computer_only(id).unwrap(),
            [PRIVATE, CHAT].contains(&id)
        );
        if id == CHAT {
            assert_eq!(key.expires_at_ms, Some(501));
            assert_eq!(
                sql(&dest, |conn| sync_local::credential_categories(conn, id)),
                ["speech"]
            );
        } else {
            assert_eq!(key.kind, expected.kind);
            assert!(key.identity == expected.identity && key.source == expected.source);
            assert!(
                key.resource == expected.resource && key.expires_at_ms == expected.expires_at_ms
            );
            assert!(key.detected_plan == expected.detected_plan);
            assert_eq!(key.detected_plan_tier_observed_at_ms, Some(21));
            assert!(key.issuer.is_none() && key.granted_scopes.is_none());
        }
    }
    assert!(sql(&dest, |conn| sync_local::credential_categories(
        conn, PRIVATE
    ))
    .is_empty());
    let payment = sql(&dest, |conn| sync_charge_setting(conn, GATEWAY)).unwrap();
    let allowance = payment.allowance.unwrap();
    assert!(allowance.amount() == "42" && allowance.unit() == "usd");
    assert!(dest.gateway_settings(GATEWAY).unwrap().unwrap().settings == gateway_fixture());
    let item = dest.get_module_secret(&owner, MODULE_NAME).unwrap();
    assert!(item.value.expose() == PAYLOAD && item.version == 1 && !item.protected);
    let (incarnation, version, marked, sealed, created): (String, i64, bool, Vec<u8>, i64) = sql(
        &dest,
        |conn| {
            conn.query_row(
        "SELECT incarnation, record_version, this_computer_only, envelope, created_at_ms FROM agent_secrets WHERE name=?1",
        [SECRET_A], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
        },
    );
    assert!(
        incarnation != source_secret_incarnation && version == 1 && marked && created >= started
    );
    let scope = SecretScope::ApiKey {
        host: "localhost".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    assert!(
        matches!(agent_secret::open(&dest.key, &incarnation, SECRET_A, &scope, &sealed).unwrap(),
        SecretMaterial::ApiKey(key) if key.expose() == PAYLOAD)
    );
}

fn assert_no_extra_effects(dest: &EncryptedStore) {
    sql(dest, |conn| {
        for table in [
            "secret_pending_requests",
            "secret_grants",
            "sync_replace_notes",
            "sync_retired_items",
            "sync_deletion_memory",
        ] {
            let count: i64 =
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
            assert_eq!(count, 0, "{table}");
        }
        Ok(())
    });
}

#[test]
fn check_and_apply_leave_all_connected_devices_items_behind_and_receipt_only_apply_is_silent() {
    let (root, source) = rig("restore-apply-excluded-source", 171);
    let (_dest_root, dest) = rig("restore-apply-excluded-dest", 172);
    for name in [
        "device-token",
        "enroll-transition",
        "identity",
        "identity.current",
        "pending-enrollment",
        "push-seal.17",
        "push-seal.current",
    ] {
        put_module(&source, "callosum", name, false);
    }
    let owner = ModuleSecretOwner::new("callosum").unwrap();
    let checked = source
        .check_module_secret_set_aside(&owner, "identity", Some(1))
        .unwrap();
    assert_eq!(
        source
            .set_aside_module_secret(&checked, || Some(()))
            .unwrap()
            .unwrap()
            .set_aside
            .as_deref(),
        Some("identity.before-1")
    );
    put_module(&source, "callosum", "identity", true);
    put_module(&source, "engram", "backup.token", false);
    let copy = WorkingCopy::from_source(root.path(), source);
    // The `identity.` prefix matches the archive and the legacy `identity.current`,
    // but neither may be restored, even when the source has a portable prefix.
    let prefixes = BTreeMap::from([
        (
            "callosum".into(),
            ["device-", "enroll-", "identity.", "pending-", "push-seal."]
                .map(str::to_owned)
                .into(),
        ),
        ("engram".into(), vec!["backup.".into()]),
    ]);
    let requested = context(5, prefixes.clone()).unwrap();
    let watch = dest.subscribe_writes();
    let before = destination_state(&dest);
    let checked = copy.check(&dest, &requested).unwrap();
    assert_eq!(destination_state(&dest), before);
    assert_eq!(
        checked.summary.count(
            RestoreItemType::ModuleItem,
            RestoreOutcome::Skipped,
            Some(RestoreReason::NotPortable)
        ),
        9
    );
    assert!(checked.summary.entries().is_empty());
    assert_eq!(copy.run(&dest, &requested, RestoreMode::Apply), Ok(checked));
    let after = destination_state(&dest);
    assert_eq!(
        (&after.1, after.2, after.3),
        (&before.1, before.2, before.3 + 1)
    );
    for table in [
        "credentials",
        "agent_secrets",
        "module_secrets",
        "sync_owned_items",
        "read_grants",
    ] {
        let count = sql(&dest, |conn| {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })
        });
        assert_eq!(count, 0, "{table}");
    }
    assert_no_extra_effects(&dest);
    assert!(!watch.has_changed().unwrap());
    let mismatch = context(6, prefixes).unwrap();
    for mode in [RestoreMode::Check, RestoreMode::Apply] {
        assert_eq!(
            copy.run(&dest, &mismatch, mode),
            Err(RestoreError::ReceiptBindingMismatch)
        );
        assert_eq!(destination_state(&dest), after);
        assert!(!watch.has_changed().unwrap());
    }
}

#[tokio::test]
async fn restored_token_key_works_through_ordinary_token_read() {
    use p256::{
        ecdsa::SigningKey,
        pkcs8::{EncodePrivateKey, LineEnding},
    };

    let (root, source) = rig("restore-apply-token-source", 171);
    let (dest_root, dest) = rig("restore-apply-token-dest", 172);
    let id = "tokenkey:appstoreconnect";
    let test_key = SigningKey::from_slice(&[42; 32]).unwrap();
    let pem = test_key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let fields = serde_json::to_vec(&json!({
        "issuer_id": "00000000-0000-0000-0000-000000000001", "key_id": "FIXTURE001", "private_key": pem.as_str(),
    })).unwrap();
    let (original, _, _) = source
        .store_token_key_audited(
            id,
            fields,
            &[],
            &[],
            TokenKeyWriteMode::Create { media: None },
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    let copy = WorkingCopy::from_source(root.path(), source);
    let report = copy
        .run(
            &dest,
            &context(5, BTreeMap::new()).unwrap(),
            RestoreMode::Apply,
        )
        .unwrap();
    assert_eq!(
        report
            .summary
            .count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
        1
    );
    drop(dest);
    let dest = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&descriptor(&dest_root.join("store.db"))).unwrap(),
        crate::MasterKey::from_bytes([172; 32]),
    )
    .unwrap();
    let (restored, version, _, _) = credential_lifetime(&dest, id);
    assert!(restored != original && version == 1);
    let minted = dest
        .read_token_key(
            crate::catalog::PROVIDER_CATALOG,
            TokenKeyReadRequest {
                id,
                incarnation: &restored,
                scope: None,
                force_refresh: false,
                settings_only: false,
                min_ttl_ms: None,
                actor: "fixture",
            },
            now_ms,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(minted.expires_at_ms > 0);
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
}

#[test]
fn apply_preserves_live_conflicting_held_and_backing_only_names() {
    let (root, source) = rig("restore-apply-peer-source", 171);
    let (_dest_root, dest) = rig("restore-apply-peer-dest", 172);
    for (id, kind) in [
        ("apikey:held", CredentialKind::ApiKey),
        ("apikey:live", CredentialKind::ApiKey),
        ("apikey:backing", CredentialKind::ApiKey),
        (CHAT, CredentialKind::Opaque),
        (PRIVATE, CredentialKind::ApiKey),
    ] {
        put_key(&source, id, kind, "active", PAYLOAD);
    }
    put_secret(&source, SECRET_A);
    sql(&source, |conn| {
        conn.execute_batch(
            "UPDATE credentials SET this_computer_only=1 WHERE credential_id <> 'apikey:backing';
        UPDATE agent_secrets SET this_computer_only=1;",
        )
    });
    sql(&dest, |conn| {
        conn.execute_batch(
            "INSERT INTO sync_held_rows VALUES ('credential', 'apikey:held', 'peer', 'pair');
            INSERT INTO sync_live_peer_refs VALUES ('credential', 'apikey:live', 'live', 1, 'peer');
             INSERT INTO sync_name_backing (domain, name, item_id) VALUES ('credential', 'apikey:backing', 'unreadable');",
        )?;
        for (domain, name, item, peer) in [
            ("credential", CHAT, "conflict-a", "peer-a"),
            ("credential", CHAT, "conflict-b", "peer-b"),
            ("secret", SECRET_A, "held-secret", "peer"),
        ] {
            conn.execute(
                "INSERT INTO sync_live_peer_refs VALUES (?1, ?2, ?3, 1, ?4)",
                params![domain, name, item, peer],
            )?;
        }
        Ok(())
    });
    let selectors = [
        "SELECT domain||'|'||name||'|'||fingerprint||'|'||stream_key FROM sync_held_rows ORDER BY name",
        "SELECT domain||'|'||name||'|'||item_id||'|'||version||'|'||owner FROM sync_live_peer_refs ORDER BY item_id",
        "SELECT domain||'|'||name||'|'||item_id FROM sync_name_backing ORDER BY name",
    ];
    let reserved = selectors.map(|select| text_column(&dest, select));
    let copy = WorkingCopy::from_source(root.path(), source);
    let requested = context(5, BTreeMap::new()).unwrap();
    let check = copy.check(&dest, &requested).unwrap();
    assert_eq!(copy.run(&dest, &requested, RestoreMode::Apply), Ok(check));
    assert_eq!(selectors.map(|select| text_column(&dest, select)), reserved);
    assert_eq!(
        text_column(&dest, "SELECT credential_id FROM credentials"),
        [PRIVATE]
    );
    assert!(text_column(&dest, "SELECT name FROM agent_secrets").is_empty());
    assert!(text_column(&dest, "SELECT name FROM sync_owned_items").is_empty());
    assert_no_extra_effects(&dest);
}

#[test]
fn late_gateway_audit_failure_rolls_back_items_and_receipt_without_a_signal() {
    let (root, source) = rig("restore-apply-fault-source", 171);
    let (_dest_root, dest) = rig("restore-apply-fault-dest", 172);
    // At least one row (including the gateway itself) has been written before this fails.
    restore_fixture(&source);
    let copy = WorkingCopy::from_source(root.path(), source);
    let requested = context(5, prefix_map()).unwrap();
    sql(&dest, |conn| {
        conn.execute_batch(
            "CREATE TRIGGER refuse_gateway_restore_audit BEFORE INSERT ON audit_log
         WHEN NEW.op = 'gateway_create' BEGIN SELECT RAISE(ABORT, 'diagnostic-sentinel'); END;",
        )
    });
    let watch = dest.subscribe_writes();
    let before = destination_state(&dest);
    let error =
        capture_restore_logs(|| copy.run(&dest, &requested, RestoreMode::Apply)).unwrap_err();
    assert_eq!(error, RestoreError::Storage);
    assert!(!format!("{error} {error:?}").contains("diagnostic-sentinel"));
    let after = destination_state(&dest);
    assert!(after.0 > before.0, "the failure must follow real writes");
    assert_eq!(
        (&after.1, after.2, after.3),
        (&before.1, before.2, before.3)
    );
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
    assert!(!watch.has_changed().unwrap());
    for select in [
        "SELECT credential_id FROM credentials",
        "SELECT name FROM sync_owned_items",
        "SELECT name FROM sync_name_backing",
    ] {
        assert!(text_column(&dest, select).is_empty());
    }
    assert_no_extra_effects(&dest);
    sql(&dest, |conn| {
        conn.execute_batch("DROP TRIGGER refuse_gateway_restore_audit;")
    });
    assert!(
        !copy
            .run(&dest, &requested, RestoreMode::Apply)
            .unwrap()
            .replay
    );
    assert!(watch.has_changed().unwrap());
}

#[test]
fn fenced_pass_uses_the_current_names_and_capacity_and_rechecks_the_receipt() {
    use crate::store::module_secrets::MODULE_SECRET_MAX_ITEMS;

    let (root, source) = rig("restore-apply-recheck-source", 171);
    let (_dest_root, dest) = rig("restore-apply-recheck-dest", 172);
    let owner = ModuleSecretOwner::new(MODULE_A).unwrap();
    for name in ["probe.a", "probe.b", "probe.c"] {
        put_module(&source, MODULE_A, name, false);
    }
    for index in 0..MODULE_SECRET_MAX_ITEMS {
        put_module(&dest, MODULE_A, &format!("existing.{index}"), false);
    }
    let copy = WorkingCopy::from_source(root.path(), source);
    let requested = context(5, prefix_map()).unwrap();
    dest.with_restore_source(
        &descriptor(&copy.db),
        &copy.wrap,
        &copy.recovery_key,
        false,
        |view| {
            let preflight = sql(&dest, |conn| {
                let tx = conn.unchecked_transaction()?;
                Ok(dest.classify_restore(&view, &tx, &requested, None).unwrap())
            });
            assert_eq!(
                preflight.count(
                    RestoreItemType::ModuleItem,
                    RestoreOutcome::Skipped,
                    Some(RestoreReason::ModuleFull)
                ),
                3
            );

            for name in ["existing.0", "existing.1"] {
                dest.delete_module_secret(&owner, name, Some(1)).unwrap();
            }
            dest.put_module_secret(
                &owner,
                "probe.b",
                b"created here between passes",
                None,
                None,
            )
            .unwrap();
            let mut watch = dest.subscribe_writes();
            let applied = dest.apply_restore(&view, &requested).unwrap();
            assert!(watch.has_changed().unwrap());
            watch.borrow_and_update();
            let entries = applied.summary.entries();
            assert_eq!(
                entries
                    .iter()
                    .map(|e| (e.position(), e.outcome(), e.reason()))
                    .collect::<Vec<_>>(),
                [
                    (3, RestoreOutcome::Skipped, Some(RestoreReason::ModuleFull)),
                    (2, RestoreOutcome::AlreadyHere, None),
                    (1, RestoreOutcome::Restored, None),
                ]
            );
            assert!(
                dest.get_module_secret(&owner, "probe.a")
                    .unwrap()
                    .value
                    .expose()
                    == PAYLOAD
            );
            assert!(
                dest.get_module_secret(&owner, "probe.b")
                    .unwrap()
                    .value
                    .expose()
                    == b"created here between passes"
            );
            assert!(dest.get_module_secret(&owner, "probe.c").is_err());

            // A caller whose early receipt lookup missed can still see the winning receipt here.
            let before = destination_state(&dest);
            let replay = dest.apply_restore(&view, &requested).unwrap();
            assert!(replay.replay);
            assert_eq!(replay.summary, applied.summary);
            assert_eq!(
                dest.apply_restore(&view, &context(6, prefix_map()).unwrap()),
                Err(RestoreError::ReceiptBindingMismatch)
            );
            assert_eq!(destination_state(&dest), before);
            assert!(!watch.has_changed().unwrap());
        },
    )
    .unwrap();
}
