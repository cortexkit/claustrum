use super::{
    live::WITHOUT_PORT_RULES,
    transport::{SyncWrite, SyncWriteTarget},
    *,
};
use crate::{
    admin_ops::SecretPutBody,
    agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
    store::{
        secret_program_places::{SecretProgramFile, SecretProgramPlaceOwner},
        taxonomy_tests::rig,
    },
    sync_seal::{FeaturesEntry, PublicKey},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};

const OWN: &str = "11111111111111111111111111111111";
const PEER: &str = "22222222222222222222222222222222";
const STREAM: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const OTHER_PEER: &str = "44444444444444444444444444444444";
const OTHER_STREAM: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const BEARER: &str = "authorization_bearer";

#[test]
fn recovery_lock_feature_is_optional_and_does_not_change_capabilities() {
    let mut body = serde_json::to_value(FeaturesEntry::own(OWN)).unwrap();
    let capabilities = FeaturesEntry::own(OWN).capabilities;
    assert!(body.get("recovery_lock").is_none());
    for malformed in [
        Value::Null,
        json!([]),
        json!({"recovery_key_id": OWN}),
        json!({"recovery_key_id": "A".repeat(32), "halves_sha256": "a".repeat(64)}),
        json!({"recovery_key_id": OWN, "halves_sha256": "A".repeat(64)}),
        json!({"recovery_key_id": OWN, "halves_sha256": "a".repeat(63)}),
    ] {
        body["recovery_lock"] = malformed;
        let entry: FeaturesEntry = serde_json::from_value(body.clone()).unwrap();
        assert!(entry.recovery_lock.is_none());
        assert_eq!(entry.capabilities_of(OWN), Some(capabilities.clone()));
    }
    body["recovery_lock"] = json!({"recovery_key_id": OWN, "halves_sha256": "a".repeat(64)});
    let entry: FeaturesEntry = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(entry.recovery_lock.as_ref().unwrap().recovery_key_id, OWN);
    assert_eq!(
        entry.recovery_lock.as_ref().unwrap().halves_sha256,
        "a".repeat(64)
    );
    assert_eq!(serde_json::to_value(entry).unwrap(), body);
}

fn setup(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore, PublicKey) {
    let (root, store) = rig(label, 53);
    let public = store.ensure_sync_key().unwrap();
    store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(
                tx,
                crate::federation::MEMBER_MAPPING_SETTING,
                "true",
            )?;
            let token = recovery_id_tx(tx)?.unwrap();
            assert!(end_sync_recovery_tx(tx, &token)?);
            Ok(())
        })
        .unwrap();
    store
        .record_verified_sync_target(&target(&public), None, || true)
        .unwrap();
    store.set_port_rules_ready(true);
    store
        .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
    (root, store, public)
}

fn target(key: &PublicKey) -> SyncWriteTarget<'_> {
    SyncWriteTarget {
        fingerprint: PEER,
        stream_key: STREAM,
        box_id: PEER,
        key,
    }
}

fn material() -> SecretMaterial {
    SecretMaterial::ApiKey(crate::secret::Secret::new(b"fixture-service-key".to_vec()))
}

fn save(store: &EncryptedStore, name: &str, fields: Value) {
    let put = SecretPut {
        kind: "agent_api_key".into(),
        name: name.into(),
        host: fields["host"].as_str().map(str::to_owned),
        path_prefix: None,
        port: fields["port"].as_u64().map(|port| port as u16),
        location: Some(BEARER.into()),
        origin: None,
        rules: fields.get("rules").cloned(),
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material()).expose()),
    };
    store.secret_put_audited(&put, "fixture").unwrap();
}

fn save_program_only(store: &EncryptedStore, name: &str, local_only: Option<bool>) -> Value {
    store
        .secret_put_from_admin_body_approved(
            SecretPutBody::programs_only(
                name.into(),
                URL_SAFE_NO_PAD.encode(deposit_plaintext(&material()).expose()),
                local_only,
            ),
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
}

fn declare(store: &EncryptedStore, capabilities: &[&str]) {
    declare_for(store, STREAM, capabilities);
}

fn declare_for(store: &EncryptedStore, stream: &str, capabilities: &[&str]) {
    let capabilities = capabilities.iter().map(|name| (*name).to_owned()).collect();
    store
        .record_sync_peer_features(vec![(PEER.into(), stream.into(), capabilities)], || true)
        .unwrap();
}

fn prepare(store: &EncryptedStore, key: &PublicKey) -> Option<SyncWrite> {
    store
        .prepare_sync_write(&target(key), OWN, &key.key_id(), true, false)
        .unwrap()
}

fn names(write: &SyncWrite) -> Vec<String> {
    let list: Value = serde_json::from_slice(write.plaintext()).unwrap();
    let mut names: Vec<_> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"]["id"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn deliver(store: &EncryptedStore, key: &PublicKey, write: &SyncWrite) {
    let _held = store
        .reserve_sync_write(&target(key), OWN, write)
        .unwrap()
        .unwrap();
    store
        .record_sync_delivery(&target(key), OWN, write)
        .unwrap();
}

fn rows(store: &EncryptedStore) -> Vec<Value> {
    let reply = store.secret_desktop_list(|| 1_000).unwrap();
    reply["secrets"].as_array().unwrap().clone()
}

fn waiting(store: &EncryptedStore, name: &str) -> Option<Value> {
    rows(store)
        .into_iter()
        .find(|row| row["name"] == name)
        .unwrap()
        .get("waiting_computers")
        .cloned()
}

fn incoming(items: Value, held: Value) -> Value {
    json!({"kind":"list","generation":"1","items":items,"notes":[],
        "for_you":{"floor":"0","held":held,"deleted":[],"regressed":[],"notes_done":[]}})
}

fn receive(store: &EncryptedStore, mut list: Value, generation: u64) -> SyncApplyOutcome {
    list["generation"] = json!(generation.to_string());
    store
        .apply_verified_sync_list(
            &SyncReadContext {
                fingerprint: PEER,
                stream_key: STREAM,
                writer_box: PEER,
                own_box: OWN,
                generation,
            },
            &serde_json::to_vec(&list).unwrap(),
        )
        .unwrap()
}

fn item(id: &str, name: &str, scope: Value) -> Value {
    json!({"item_id":id,"owner":PEER,"name":{"domain":"secret","id":name},"version":1,
        "created_at_ms":10,"value":{"kind":"agent_api_key","scope":scope,
            "material":STANDARD.encode(deposit_plaintext(&material()).expose())}})
}

#[test]
fn a_vault_that_does_not_declare_ports_gets_everything_but_them() {
    let (_root, store, key) = setup("sync-hold-back");
    save(&store, "plain", json!({"host":"x.test"}));
    save(
        &store,
        "port",
        json!({"host":"nas.home.example","port":8443}),
    );
    save(&store, "address", json!({"host":"192.0.2.10"}));
    save(
        &store,
        "mixed",
        json!({"rules":[{"host":"x.test"},{"host":"y.test","port":8443}]}),
    );
    save(
        &store,
        "several",
        json!({"rules":[{"host":"x.test"},{"host":"y.test"}]}),
    );
    // What the same computer declared for a former membership says nothing about this one.
    declare_for(&store, "former-stream", &["secret-rule-port/v1"]);
    let first = prepare(&store, &key).unwrap();
    assert_eq!(names(&first), ["plain", "several"]);
    deliver(&store, &key, &first);
    declare(&store, &["something-else/v1"]);
    assert!(
        prepare(&store, &key).is_none(),
        "nothing changed for this peer"
    );
    for name in ["port", "address", "mixed"] {
        assert_eq!(
            waiting(&store, name),
            Some(json!([format!("fed-computer:{PEER}")])),
            "{name}"
        );
    }
    assert_eq!(waiting(&store, "plain"), None);

    // The declaration alone sends what was held back.
    declare(&store, &["secret-rule-port/v1"]);
    let after = prepare(&store, &key).unwrap();
    assert_eq!(
        names(&after),
        ["address", "mixed", "plain", "port", "several"]
    );
    deliver(&store, &key, &after);
    assert_eq!(waiting(&store, "port"), None);
}

#[test]
fn phone_lists_sync_and_waiting_computers_for_a_program_only_key() {
    use crate::store::store_agent_secrets::PhoneOperation;

    const PHONE: &str = "66666666666666666666666666666666";
    const ITEM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (_root, store, key) = setup("phone-sync-program-only");
    let target = SyncWriteTarget {
        fingerprint: OTHER_PEER,
        stream_key: OTHER_STREAM,
        box_id: OTHER_PEER,
        key: &key,
    };
    store
        .record_verified_sync_target(&target, None, || true)
        .unwrap();
    store
        .record_sync_peer_features(
            vec![
                (PEER.into(), STREAM.into(), vec!["program-input/v1".into()]),
                (OTHER_PEER.into(), OTHER_STREAM.into(), vec![]),
            ],
            || true,
        )
        .unwrap();
    assert_eq!(
        receive(
            &store,
            incoming(
                json!([item(ITEM, "backup", json!({"rules":[]}))]),
                json!([])
            ),
            1
        ),
        SyncApplyOutcome::Applied
    );

    let sender = crate::kem::generate_key().unwrap();
    let (deposit_pub, _) = crate::kem::public_half(&sender).unwrap();
    let signer = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let approval_pub = signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let run = |op| {
        store
            .secret_phone_operation(PHONE, Some("pair-A"), 1_000, &op, || true, || 1_000)
            .unwrap()
    };
    assert_eq!(
        run(PhoneOperation::Register {
            deposit_pub,
            approval_pub
        }),
        json!({"status":"stored"})
    );
    let reply = run(PhoneOperation::List);
    let row = &reply["program_secrets"][0];
    assert_eq!(row["name"], "backup");
    assert_eq!(row["sync"]["items"][0]["item_id"], ITEM);
    assert_eq!(
        row["waiting_computers"],
        json!([format!("fed-computer:{OTHER_PEER}")])
    );
}

#[test]
fn only_peers_without_program_input_wait_for_a_program_only_key() {
    let (_root, store, _) = setup("sync-program-input-mixed-peers");
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    save_program_only(&store, "backup", None);
    store
        .record_sync_peer_features(
            vec![
                (
                    PEER.into(),
                    STREAM.into(),
                    FeaturesEntry::own(PEER).capabilities,
                ),
                (OTHER_PEER.into(), OTHER_STREAM.into(), Vec::new()),
            ],
            || true,
        )
        .unwrap();

    let list = store.secret_desktop_list(|| 1_000).unwrap();
    let backup = &list["program_secrets"][0];
    assert_eq!(backup["name"], "backup");
    assert_eq!(
        backup["waiting_computers"],
        json!([format!("fed-computer:{OTHER_PEER}")])
    );
}

#[test]
fn program_only_keys_wait_for_program_input_without_syncing_places() {
    let (root, sender, key) = setup("sync-program-input-sender");
    let (_receiver_root, receiver, _) = setup("sync-program-input-receiver");
    sender
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    receiver
        .set_secret_local_programs_audited(false, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    let created = save_program_only(&sender, "backup", None);
    save_program_only(&sender, "local-backup", Some(true));
    save(&sender, "website", json!({"host":"x.test"}));
    save(&sender, "port", json!({"host":"x.test", "port":8443}));
    let owner = SecretProgramPlaceOwner {
        machine_id: Some(OWN),
        name: "backup",
        incarnation: created["incarnation"].as_str().unwrap(),
    };
    let chosen = root.join("backup-program");
    let chosen = chosen.to_str().unwrap();
    let place = sender
        .add_secret_program_place(
            owner,
            chosen,
            &SecretProgramFile {
                file: chosen.into(),
                size: 37,
                sha256: "1a".repeat(32),
            },
            1,
        )
        .unwrap()
        .place;

    let receive_write = |write: &SyncWrite| {
        assert_eq!(
            receiver
                .apply_verified_sync_list(
                    &SyncReadContext {
                        fingerprint: OWN,
                        stream_key: STREAM,
                        writer_box: OWN,
                        own_box: PEER,
                        generation: write.generation().get().try_into().unwrap(),
                    },
                    write.plaintext(),
                )
                .unwrap(),
            SyncApplyOutcome::Applied
        );
    };
    declare_for(&sender, "former-stream", &["program-input/v1"]);
    let first = prepare(&sender, &key).unwrap();
    assert_eq!(names(&first), ["website"]);
    receive_write(&first);
    deliver(&sender, &key, &first);
    let list = receiver.secret_desktop_list(|| 1_000).unwrap();
    assert_eq!(list["secrets"][0]["name"], "website");
    assert!(list.get("program_secrets").is_none());

    declare(&sender, &["secret-rule-port/v1"]);
    let with_ports = prepare(&sender, &key).unwrap();
    assert_eq!(names(&with_ports), ["port", "website"]);
    let list = sender.secret_desktop_list(|| 1_000).unwrap();
    let programs = list["program_secrets"].as_array().unwrap();
    assert_eq!(programs.len(), 2);
    assert_eq!(programs[0]["name"], "backup");
    assert_eq!(
        programs[0]["waiting_computers"],
        json!([format!("fed-computer:{PEER}")])
    );
    assert_eq!(programs[1]["name"], "local-backup");
    assert!(programs[1].get("waiting_computers").is_none());

    sender
        .record_sync_peer_features(
            vec![(
                PEER.into(),
                STREAM.into(),
                FeaturesEntry::own(PEER).capabilities,
            )],
            || true,
        )
        .unwrap();
    let with_programs = prepare(&sender, &key).unwrap();
    assert_eq!(names(&with_programs), ["backup", "port", "website"]);
    let payload: Value = serde_json::from_slice(with_programs.plaintext()).unwrap();
    let backup = payload["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"]["id"] == "backup")
        .unwrap();
    assert_eq!(backup["value"]["scope"], json!({"rules": []}));
    let list = sender.secret_desktop_list(|| 1_000).unwrap();
    assert!(list["program_secrets"][0]
        .get("waiting_computers")
        .is_none());
    assert!(waiting(&sender, "port").is_none());

    receive_write(&with_programs);
    let list = receiver.secret_desktop_list(|| 1_000).unwrap();
    let program = &list["program_secrets"][0];
    assert_eq!(program["name"], "backup");
    assert_eq!(program["state"], "active");
    assert!(!rows(&receiver).iter().any(|row| row["name"] == "backup"));
    assert!(receiver
        .list_secret_program_places(SecretProgramPlaceOwner {
            machine_id: Some(PEER),
            incarnation: program["incarnation"].as_str().unwrap(),
            ..owner
        })
        .unwrap()
        .is_empty());
    assert_eq!(sender.list_secret_program_places(owner).unwrap(), [place]);
}

#[test]
fn first_website_syncs_to_old_readers_and_requires_new_places_on_other_computers() {
    use crate::store::{
        secret_program_places::SecretProgramPlaceError, SecretEdit, SecretEditOutcome,
        SyncInventory,
    };

    let (_root, sender, key) = setup("sync-first-website-sender");
    let (_old_root, older, _) = setup("sync-first-website-older");
    let (modern_root, modern, _) = setup("sync-first-website-modern");
    for store in [&sender, &modern] {
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
    }
    let created = save_program_only(&sender, "backup", None);
    save(&sender, "website", json!({"host":"x.test"}));
    let receive_write = |receiver: &EncryptedStore, write: &SyncWrite| {
        assert_eq!(
            receiver
                .apply_verified_sync_list(
                    &SyncReadContext {
                        fingerprint: OWN,
                        stream_key: STREAM,
                        writer_box: OWN,
                        own_box: PEER,
                        generation: write.generation().get().try_into().unwrap(),
                    },
                    write.plaintext(),
                )
                .unwrap(),
            SyncApplyOutcome::Applied
        );
    };

    let old_list = prepare(&sender, &key).unwrap();
    assert_eq!(names(&old_list), ["website"]);
    receive_write(&older, &old_list);
    deliver(&sender, &key, &old_list);

    let modern_features = [
        "program-input/v1",
        super::super::edit_backfill::SECRET_EDIT_CAPABILITY,
    ];
    declare(&sender, &modern_features);
    let program_list = prepare(&sender, &key).unwrap();
    assert_eq!(names(&program_list), ["backup", "website"]);
    receive_write(&modern, &program_list);
    deliver(&sender, &key, &program_list);
    let modern_page = modern.secret_desktop_list(|| 1_000).unwrap();
    let old_owner = SecretProgramPlaceOwner {
        incarnation: modern_page["program_secrets"][0]["incarnation"]
            .as_str()
            .unwrap(),
        name: "backup",
        machine_id: Some(PEER),
    };
    let path = modern_root.join("backup-tool");
    let path = path.to_str().unwrap();
    let file = SecretProgramFile {
        file: path.into(),
        size: 37,
        sha256: "1a".repeat(32),
    };
    let old_place = modern
        .add_secret_program_place(old_owner, path, &file, 1)
        .unwrap()
        .place;

    let page = sender.secret_desktop_list(|| 1_000).unwrap();
    let inventory: SyncInventory =
        serde_json::from_value(page["program_secrets"][0]["sync"].clone()).unwrap();
    let items = inventory.reviewed_items();
    let scope = json!({"host":"x.test", "path_prefix":"/backup", "location":BEARER});
    let edit = SecretEdit {
        edit_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        name: "backup",
        incarnation: created["incarnation"].as_str().unwrap(),
        revision: 1,
        scope: Some(&scope),
        material_b64url: None,
        items: Some(&items),
    };
    let admit = |_: &Connection| Ok(());
    let SecretEditOutcome::Confirm(review) =
        sender.review_secret_edit(&edit, "fixture", &admit).unwrap()
    else {
        panic!("a first website needs confirmation")
    };
    sender
        .commit_secret_edit(&edit, "fixture", &review, &admit)
        .unwrap();

    let edited = prepare(&sender, &key).unwrap();
    let backup_value = |write: &SyncWrite| {
        let payload: Value = serde_json::from_slice(write.plaintext()).unwrap();
        payload["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"]["id"] == "backup")
            .unwrap()["value"]
            .clone()
    };
    assert!(backup_value(&edited)["lineage"].is_string());
    assert!(backup_value(&edited)["rule_ids"][0].is_string());
    receive_write(&modern, &edited);
    let modern_rows = rows(&modern);
    let new_owner = SecretProgramPlaceOwner {
        incarnation: modern_rows[0]["incarnation"].as_str().unwrap(),
        ..old_owner
    };
    assert_eq!(modern_rows[0]["name"], "backup");
    assert_ne!(new_owner.incarnation, old_owner.incarnation);
    assert_eq!(
        modern.list_secret_program_places(old_owner),
        Err(SecretProgramPlaceError::RowChanged)
    );
    assert!(modern
        .list_secret_program_places(new_owner)
        .unwrap()
        .is_empty());
    let new_place = modern
        .add_secret_program_place(new_owner, path, &file, 2)
        .unwrap()
        .place;
    assert_ne!(new_place.place_id, old_place.place_id);
    assert_eq!(
        modern.list_secret_program_places(new_owner).unwrap(),
        [new_place]
    );

    declare(&sender, &[]);
    let legacy = prepare(&sender, &key).unwrap();
    assert_eq!(names(&legacy), ["backup", "website"]);
    let value = backup_value(&legacy);
    // Older readers allow only these members in a website secret's sync value.
    assert_eq!(
        value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["kind", "material", "scope"])
    );
    receive_write(&older, &legacy);
    let older_rows = rows(&older);
    assert_eq!(older_rows[0]["name"], "backup");
    assert_eq!(older_rows[0]["path_prefix"], "/backup");
}

#[test]
fn an_empty_rules_login_is_not_installed_or_held_back_as_a_program_key() {
    let (_root, store, key) = setup("sync-empty-rules-login");
    let mut login = item(&"a".repeat(32), "fixture-login", json!({"rules": []}));
    let material = SecretMaterial::SiteLogin {
        username: crate::secret::Secret::new("fixture-user".into()),
        password: crate::secret::Secret::new("fixture-password".into()),
        otpauth: None,
    };
    login["value"]["kind"] = json!("site_login");
    login["value"]["material"] = json!(STANDARD.encode(deposit_plaintext(&material).expose()));
    assert_eq!(
        receive(&store, incoming(json!([login]), json!([])), 1),
        SyncApplyOutcome::Applied
    );
    let list = store.secret_desktop_list(|| 1_000).unwrap();
    assert!(list["secrets"].as_array().unwrap().is_empty());
    assert!(list.get("program_secrets").is_none());

    // Handover preserves opaque items even when this vault can't install them.
    let removed = SyncRemovalTarget {
        fingerprint: PEER.into(),
        stream_key: STREAM.into(),
        box_id: PEER.into(),
        public: Some(key.clone()),
    };
    assert!(store.confirm_sync_removal(OWN, &removed, || true).unwrap());
    let next_peer = SyncWriteTarget {
        fingerprint: OTHER_PEER,
        stream_key: OTHER_STREAM,
        box_id: OTHER_PEER,
        key: &key,
    };
    store
        .record_verified_sync_target(&next_peer, None, || true)
        .unwrap();
    store
        .record_sync_peer_features(
            vec![(OTHER_PEER.into(), OTHER_STREAM.into(), vec![])],
            || true,
        )
        .unwrap();
    let write = store
        .prepare_sync_write(&next_peer, OWN, &key.key_id(), true, false)
        .unwrap()
        .unwrap();
    assert_eq!(names(&write), ["fixture-login"]);
}

#[test]
fn sync_requires_the_exact_empty_scope_for_program_only_keys() {
    let (_root, store, _) = setup("sync-program-input-scope");
    let mut invalid_value = item(&"a".repeat(32), "multiline", json!({"rules": []}));
    let multiline = SecretMaterial::ApiKey(crate::secret::Secret::new(b"one\ntwo".to_vec()));
    invalid_value["value"]["material"] =
        json!(STANDARD.encode(deposit_plaintext(&multiline).expose()));
    let mut website = invalid_value.clone();
    website["item_id"] = json!("b".repeat(32));
    website["name"]["id"] = json!("website");
    website["value"]["scope"] = json!({"host":"x.test","path_prefix":"","location":BEARER});

    let items = json!([
        invalid_value,
        website,
        item(&"c".repeat(32), "missing", json!({})),
        item(
            &"d".repeat(32),
            "null",
            json!({"rules": [], "location": null})
        ),
        item(
            &"e".repeat(32),
            "location",
            json!({"rules": [], "location": BEARER})
        ),
        item(&"f".repeat(32), "accepted", json!({"rules": []})),
    ]);
    assert_eq!(
        receive(&store, incoming(items, json!([])), 1),
        SyncApplyOutcome::Applied
    );
    let list = store.secret_desktop_list(|| 1_000).unwrap();
    assert_eq!(list["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(list["secrets"][0]["name"], "website");
    assert_eq!(list["program_secrets"].as_array().unwrap().len(), 1);
    assert_eq!(list["program_secrets"][0]["name"], "accepted");
    store
        .store
        .with_conn(|conn| {
            let (incarnation, scope) =
                fleet_records::secrets::secret_scope(conn, "website")?.unwrap();
            let envelope: Vec<u8> = conn.query_row(
                "SELECT envelope FROM agent_secrets WHERE incarnation = ?1",
                [&incarnation],
                |row| row.get(0),
            )?;
            let opened =
                crate::agent_secret::open(&store.key, &incarnation, "website", &scope, &envelope)
                    .unwrap();
            let SecretMaterial::ApiKey(value) = opened else {
                panic!("expected a synced API key")
            };
            assert!(value.expose() == b"one\ntwo");
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_withdrawn_declaration_deletes_nothing_the_peer_already_holds() {
    let (_root, store, key) = setup("sync-no-recall");
    save(
        &store,
        "port",
        json!({"host":"nas.home.example","port":8443}),
    );
    declare(&store, &["secret-rule-port/v1"]);
    let sent = prepare(&store, &key).unwrap();
    deliver(&store, &key, &sent);
    let list: Value = serde_json::from_slice(sent.plaintext()).unwrap();
    let held = json!([{"item_id":list["items"][0]["item_id"],"version":1}]);
    assert_eq!(
        receive(&store, incoming(json!([]), held), 1),
        SyncApplyOutcome::Applied
    );

    declare(&store, &[]);
    save(&store, "later", json!({"host":"192.0.2.10"}));
    save(&store, "plain", json!({"host":"x.test"}));
    assert_eq!(names(&prepare(&store, &key).unwrap()), ["plain", "port"]);
    assert_eq!(waiting(&store, "port"), None);
    assert!(waiting(&store, "later").is_some());
}

#[test]
fn a_computer_that_left_or_a_paused_sync_is_not_waited_for() {
    let (_root, store, _key) = setup("sync-not-waiting");
    save(
        &store,
        "port",
        json!({"host":"nas.home.example","port":8443}),
    );
    declare(&store, &[]);
    assert!(waiting(&store, "port").is_some());
    store
        .record_sync_peer_features(Vec::new(), || true)
        .unwrap();
    assert_eq!(waiting(&store, "port"), None);
    declare(&store, &[]);
    store.record_secrets_sync(false).unwrap();
    assert_eq!(waiting(&store, "port"), None);
}

#[test]
fn an_unreadable_secret_waits_and_is_taken_in_after_an_update() {
    let (_root, store, key) = setup("sync-waiting-item");
    let port = json!({"host":"nas.home.example","path_prefix":"","port":8443,"location":BEARER});
    let plain = json!({"host":"x.test","path_prefix":"","location":BEARER});
    let list = incoming(
        json!([
            item(&"a".repeat(32), "nas", port.clone()),
            item(&"b".repeat(32), "plain", plain),
        ]),
        json!([]),
    );
    WITHOUT_PORT_RULES.set(true);
    assert_eq!(receive(&store, list, 1), SyncApplyOutcome::Applied);
    let listed = || {
        rows(&store)
            .iter()
            .map(|row| row["name"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(), ["plain"], "the readable one is installed at once");
    let publish = || {
        store
            .prepare_sync_publish(&[(PEER, STREAM, PEER)], |_, _, _| true, || true)
            .unwrap()
    };
    publish();
    assert_eq!(listed(), ["plain"]);
    let feedback = serde_json::to_value(store.sync_feedback_for(PEER, STREAM).unwrap()).unwrap();
    assert_eq!(
        feedback["held"].as_array().unwrap().len(),
        2,
        "both count as received"
    );

    // The updated vault reads it from what it kept; the peer sends nothing again.
    WITHOUT_PORT_RULES.set(false);
    publish();
    assert_eq!(listed(), ["nas", "plain"]);
    let nas = &rows(&store)[0];
    assert_eq!((&nas["host"], &nas["port"]), (&port["host"], &port["port"]));
    let _ = key;
}

#[test]
fn a_secret_that_cannot_be_read_waits_whatever_is_wrong_with_its_value() {
    let (_root, store, _key) = setup("sync-waiting-limits");
    let scope = json!({"host":"x.test","path_prefix":"","tls":"private","location":BEARER});
    let later = item(&"a".repeat(32), "later", scope.clone());
    assert_eq!(
        receive(&store, incoming(json!([later]), json!([])), 1),
        SyncApplyOutcome::Applied
    );
    assert!(rows(&store).is_empty());
    let plain = json!({"host":"x.test","path_prefix":"","location":BEARER});
    for (generation, (member, value)) in (2..).zip([
        ("material", json!("AA==")),
        ("kind", json!("local_program")),
        ("scope", json!("x.test")),
    ]) {
        let mut bad = item(&format!("{generation:032x}"), "bad", plain.clone());
        let good_id = format!("{:032x}", 0xb0 + generation);
        bad["value"][member] = value;
        let name = format!("good-{generation}");
        let good = item(&good_id, &name, plain.clone());
        assert_eq!(
            receive(&store, incoming(json!([bad, good]), json!([])), generation),
            SyncApplyOutcome::Applied,
            "{member}"
        );
        let listed: Vec<_> = rows(&store).iter().map(|row| row["name"].clone()).collect();
        assert_eq!(
            listed,
            [json!(name)],
            "{member}: only the readable one is installed"
        );
    }
}

/// An older vault still sends an address that the present rules refuse. It isn't installed,
/// and no update would change that, so the person isn't asked for one.
#[test]
fn a_received_address_that_is_refused_now_asks_for_no_update() {
    let (_root, store, _key) = setup("sync-refused-received");
    let refused = json!({"host":"127.1","path_prefix":"","location":BEARER});
    let list = |id: &str, scope| incoming(json!([item(&id.repeat(32), "old", scope)]), json!([]));
    assert_eq!(
        receive(&store, list("a", refused), 1),
        SyncApplyOutcome::Applied
    );
    assert!(rows(&store).is_empty());
    assert!(store.active_sync_conditions().unwrap().is_empty());

    let later = json!({"host":"x.test","path_prefix":"","tls":"private","location":BEARER});
    receive(&store, list("b", later), 2);
    assert!(!store.active_sync_conditions().unwrap().is_empty());
}

#[test]
fn an_own_address_that_is_refused_now_neither_stops_the_list_nor_deletes_copies() {
    let (_root, store, key) = setup("sync-refused-own");
    save(&store, "old", json!({"host":"x.test"}));
    save(&store, "plain", json!({"host":"y.test"}));
    // What a vault from before the present rules stored and still publishes.
    store
        .fenced_write(|tx| {
            let (id, version): (String, u64) = tx.query_row(
                "SELECT item_id, version FROM sync_owned_items WHERE name='old'",
                [],
                |row| Ok((row.get(0)?, get_sql_uint(row, 1)?)),
            )?;
            let mut value = item(
                &id,
                "old",
                json!({"host":"127.1","path_prefix":"","location":BEARER}),
            );
            let value = serde_json::to_vec(&value["value"].take()).unwrap();
            let blob = seal_owned_value(&store.key, SyncName::Secret("old"), &id, version, &value)?;
            tx.execute(
                "UPDATE sync_owned_items SET envelope=?1 WHERE item_id=?2",
                rusqlite::params![blob, id],
            )?;
            tx.execute("UPDATE agent_secrets SET host='127.1' WHERE name='old'", [])
        })
        .unwrap();
    declare(&store, &[]);
    assert_eq!(names(&prepare(&store, &key).unwrap()), ["old", "plain"]);
    assert_eq!(rows(&store).len(), 2);
    // Deleting it here takes it off the list, which deletes it on the other computers.
    store
        .secret_operator_delete_audited("old", "fixture")
        .unwrap();
    assert_eq!(names(&prepare(&store, &key).unwrap()), ["plain"]);
}
