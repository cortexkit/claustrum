use super::*;
use credentials_core::{
    enrollment::{enrollment_secret_hash, EnrollmentPoll},
    federation::{NewRemoteRecord, RemoteHomeState},
    store::SetCategoryMode,
};
use serde_json::Value;
#[cfg(not(feature = "record-hold"))]
use sha2::{Digest, Sha256};
use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin};

const ID: &str = "opaque:broca-deployment:1";
const CATEGORY: &str = "connector";
const CHANNEL: u16 = 51;

struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    db_path: std::path::PathBuf,
    _root: TestTempDir,
}

fn attestation(claim: CallerClaim) -> CallerAttestation {
    CallerAttestation::new(
        "own-state-test",
        1,
        1,
        claim,
        true,
        CallerOrigin::Release,
        "approved",
    )
    .unwrap()
}

impl Rig {
    fn new() -> Self {
        let (surface, admin, store, db_path, _root) = scoped_rig_with_db(203);
        let rig = Self {
            surface,
            admin,
            store,
            db_path,
            _root,
        };
        rig.bind("broca", "self", &attestation(CallerClaim::Own));
        rig
    }

    fn bind(&self, module: &str, harness: &str, caller: &CallerAttestation) {
        self.admin.record_connector_bind(
            CHANNEL,
            1,
            reserved(module),
            harness,
            None,
            None,
            Some(caller),
            None,
        );
    }

    fn seed(&self, id: &str, kind: CredentialKind) {
        self.store
            .create(
                id,
                &VaultRecord::new_static(kind, "test", b"invented-payload".to_vec(), None),
            )
            .unwrap();
    }

    fn grant(&self, kind: &str, principal: &str, selector_kind: SelectorKind, selector: &str) {
        self.store
            .create_read_grant_audited(
                kind,
                principal,
                selector_kind,
                selector,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn categorize(&self, id: &str) {
        self.store
            .set_categories_audited(
                id,
                SetCategoryMode::Set,
                &[CATEGORY.into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
    }

    fn set_state(&self, id: &str, state: RecordState) {
        self.db()
            .execute(
                "UPDATE credentials SET state = ?1 WHERE credential_id = ?2",
                [state.as_str(), id],
            )
            .unwrap();
    }

    fn damage(&self, id: &str) {
        self.db()
            .execute(
                "UPDATE credentials SET envelope = X'00' WHERE credential_id = ?1",
                [id],
            )
            .unwrap();
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db_path).unwrap()
    }

    fn retire(&self, id: &str) {
        self.store
            .retire_and_revoke_all_audited(id, AuditCtx::admin(AuditOp::Invalidate))
            .unwrap();
    }

    async fn request(&self, params: Value) -> (FrameType, Vec<u8>) {
        routed_reply(
            &self.surface,
            &self.admin,
            CHANNEL,
            own_record_state::OP,
            params,
        )
        .await
    }

    async fn body(&self, id: &str) -> Value {
        let (ty, body) = self.request(json!({"credential_id": id})).await;
        assert_eq!(ty, FrameType::Response);
        serde_json::from_slice(&body).unwrap()
    }
}

fn state(value: &str) -> Value {
    json!({"result":{"state":value}})
}

fn not_found() -> Value {
    json!({"result":{"error":{"code":"not_found","class":"permanent"}}})
}

#[tokio::test]
async fn another_module_cannot_probe_the_name_even_with_its_read_grant() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.grant("reserved", "aft", SelectorKind::Exact, ID);
    rig.bind("aft", "self", &attestation(CallerClaim::Own));
    assert_eq!(rig.body(ID).await, not_found());
}

#[tokio::test]
async fn a_module_name_without_a_nonempty_hyphen_suffix_is_not_its_own_name() {
    let rig = Rig::new();
    for id in ["opaque:broca:1", "opaque:broca-:1"] {
        rig.seed(id, CredentialKind::Opaque);
        assert_eq!(rig.body(id).await, not_found());
    }
}

#[tokio::test]
async fn a_longer_module_name_with_the_same_prefix_is_not_its_own_name() {
    let rig = Rig::new();
    let id = "opaque:brocade-x:1";
    rig.seed(id, CredentialKind::Opaque);
    assert_eq!(rig.body(id).await, not_found());
}

#[tokio::test]
async fn the_method_must_be_opaque_and_vault_held_keys_are_not_found() {
    let rig = Rig::new();
    let api = "apikey:broca-lookalike:1";
    rig.seed(api, CredentialKind::ApiKey);
    assert_eq!(rig.body(api).await, not_found());
    rig.seed(ID, CredentialKind::SigningKey);
    rig.grant("reserved", "broca", SelectorKind::Exact, ID);
    assert_eq!(rig.body(ID).await, not_found());
}

#[tokio::test]
async fn vault_only_opaque_names_are_refused_before_lookup() {
    let rig = Rig::new();
    rig.bind("github", "self", &attestation(CallerClaim::Own));
    assert_eq!(
        rig.body("opaque:github-app-webhook:sample").await,
        not_found()
    );
}

#[tokio::test]
async fn a_valid_enrollment_token_cannot_probe_and_cannot_be_attached_to_an_own_route() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.grant("enrolled", "probe-consumer", SelectorKind::Exact, ID);
    let secret = "a1".repeat(32);
    let request = rig
        .store
        .propose_enrollment("probe-consumer", &enrollment_secret_hash(&secret).unwrap())
        .unwrap();
    rig.store
        .approve_enrollment_with_grants(&request.request_id, "probe-consumer", true, "operator")
        .unwrap();
    let EnrollmentPoll::Approved { token, .. } = rig
        .store
        .poll_enrollment(&request.request_id, &secret)
        .unwrap()
    else {
        panic!("expected an approved enrollment");
    };
    let params = json!({"credential_id": ID, "enrollment_token": token});
    let expected = (
        FrameType::Response,
        serde_json::to_vec(&not_found()).unwrap(),
    );
    assert_eq!(rig.request(params.clone()).await, expected);
    rig.admin
        .record_bind_at(CHANNEL, 1, subc_protocol::Principal::Direct, "host");
    assert_eq!(rig.request(params).await, expected);
}

#[tokio::test]
async fn a_handle_field_is_refused_even_on_an_own_route() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    let handle = mint_test_handle(&rig.store, ID);
    let expected = (
        FrameType::Response,
        serde_json::to_vec(&not_found()).unwrap(),
    );
    for handle in [json!(handle), Value::Null] {
        assert_eq!(
            rig.request(json!({"credential_id": ID, "handle": handle}))
                .await,
            expected
        );
    }
}

#[tokio::test]
async fn only_an_own_attestation_on_a_reserved_route_is_admitted() {
    let rig = Rig::new();
    rig.bind("broca", "self", &attestation(CallerClaim::Relay));
    assert_eq!(rig.body(ID).await, not_found());
    rig.admin
        .record_bind_at(CHANNEL, 1, reserved("broca"), "self");
    assert_eq!(rig.body(ID).await, not_found());
}

#[tokio::test]
async fn a_forwarded_computer_or_phone_cannot_probe_callosums_own_name() {
    let rig = Rig::new();
    let id = "opaque:callosum-pairing:1";
    let own = attestation(CallerClaim::Own);
    rig.seed(id, CredentialKind::Opaque);
    rig.grant("reserved", "callosum", SelectorKind::Exact, id);
    rig.bind("callosum", "callosum-self", &own);
    assert_eq!(rig.body(id).await, state("available"));
    for enabled in [false, true] {
        set_member_mapping(&rig.store, enabled);
        rig.store
            .set_secret_phone_mapping_audited(enabled, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        for harness in [MEMBER_HARNESS, "fed-phone:0123456789abcdef0123456789abcdef"] {
            rig.bind("callosum", harness, &own);
            assert_eq!(rig.body(id).await, not_found());
        }
    }
}

#[tokio::test]
async fn params_are_a_closed_object_with_one_string_credential_id() {
    let rig = Rig::new();
    for params in [
        json!([ID]),
        json!({}),
        json!({"credential_id": 1}),
        json!({"credential_id": ID, "unexpected":true}),
    ] {
        let (ty, body) = rig.request(params).await;
        assert_eq!(ty, FrameType::Error);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "invalid_params");
        assert!(body.get("class").is_none());
    }
}

#[tokio::test]
async fn a_missing_own_row_is_absent_even_with_an_exact_grant() {
    let rig = Rig::new();
    rig.grant("reserved", "broca", SelectorKind::Exact, ID);
    assert_eq!(rig.body(ID).await, state("absent"));
}

#[tokio::test]
async fn retirement_takes_precedence_over_a_missing_grant() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.retire(ID);
    assert_eq!(rig.body(ID).await, state("retired"));
}

#[tokio::test]
async fn an_active_own_record_without_read_coverage_is_no_permission() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.categorize(ID);
    rig.store
        .create_read_grant_audited(
            "reserved",
            "broca",
            SelectorKind::Category,
            CATEGORY,
            GrantOperation::List,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    assert_eq!(rig.body(ID).await, state("no_permission"));
}

#[tokio::test]
async fn an_exact_read_grant_makes_an_active_own_record_available() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.grant("reserved", "broca", SelectorKind::Exact, ID);
    assert_eq!(rig.body(ID).await, state("available"));
}

#[tokio::test]
async fn a_stored_category_read_grant_makes_an_active_own_record_available() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.categorize(ID);
    rig.grant("reserved", "broca", SelectorKind::Category, CATEGORY);
    assert_eq!(rig.body(ID).await, state("available"));
}

#[tokio::test]
async fn a_declared_category_read_grant_makes_an_active_own_record_available() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.categorize(ID);
    let declaration = json!({"v":1,"grants":[{"category":CATEGORY,"operation":"read"}]});
    let own = attestation(CallerClaim::Own)
        .with_declaration(declaration.as_object().unwrap().clone(), "digest");
    rig.bind("broca", "self", &own);
    assert_eq!(rig.body(ID).await, state("available"));
}

#[tokio::test]
async fn a_quarantined_row_is_unreadable_even_with_an_intact_envelope() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.set_state(ID, RecordState::Corrupt);
    assert_eq!(rig.body(ID).await, state("unreadable"));
}

#[tokio::test]
async fn needs_reauth_is_unreadable_for_an_own_name() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.set_state(ID, RecordState::NeedsReauth);
    assert_eq!(rig.body(ID).await, state("unreadable"));
}

#[tokio::test]
async fn a_damaged_row_is_unreadable_not_absent_or_retired() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    rig.damage(ID);
    assert_eq!(rig.body(ID).await, state("unreadable"));
    rig.set_state(ID, RecordState::Retired);
    assert_eq!(rig.body(ID).await, state("unreadable"));
}

#[tokio::test]
async fn a_remote_record_uses_local_grants_and_last_home_state_without_a_home_connection() {
    let rig = Rig::new();
    let record = rig
        .store
        .remote_add_audited(&NewRemoteRecord {
            credential_id: ID.into(),
            home_member: MEMBER_HARNESS.into(),
            refresh_adapter: None,
            identity: Default::default(),
            home_version: 1,
            categories: vec![CATEGORY.into()],
            provider_ids: Vec::new(),
            detected_plan: None,
        })
        .unwrap();
    assert_eq!(rig.body(ID).await, state("no_permission"));
    rig.grant("reserved", "broca", SelectorKind::Category, CATEGORY);
    assert_eq!(rig.body(ID).await, state("available"));
    rig.store
        .remote_record_apply_home_state(
            ID,
            &record.incarnation,
            RemoteHomeState::NeedsReauth,
            "needs_reauth",
        )
        .unwrap();
    assert_eq!(rig.body(ID).await, state("unreadable"));
}

#[tokio::test]
async fn failed_record_and_grant_lookups_are_store_errors_not_absent() {
    let rig = Rig::new();
    rig.seed(ID, CredentialKind::Opaque);
    let expected = json!({"result":{"error":{"code":"store_error","class":"transient"}}});
    rig.surface.force_scoped_grant_lookup_error_for_test();
    assert_eq!(rig.body(ID).await, expected);
    rig.db()
        .execute(
            "ALTER TABLE remote_records RENAME TO unavailable_records",
            [],
        )
        .unwrap();
    assert_eq!(rig.body(ID).await, expected);
}

#[tokio::test]
async fn probes_do_not_quarantine_or_record_grant_use_refusal_or_audit() {
    let rig = Rig::new();
    let allowed = "opaque:broca-allowed:1";
    let denied = "opaque:broca-denied:1";
    let damaged = "opaque:broca-damaged:1";
    for id in [allowed, denied, damaged] {
        rig.seed(id, CredentialKind::Opaque);
    }
    rig.grant("reserved", "broca", SelectorKind::Exact, allowed);
    rig.damage(damaged);
    let audit = rig.store.read_audit(None).unwrap();
    let events = || {
        rig.db()
            .query_row("SELECT count(*) FROM auth_events", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let before = events();
    assert_eq!(rig.body(allowed).await, state("available"));
    assert_eq!(rig.body(denied).await, state("no_permission"));
    assert_eq!(rig.body(damaged).await, state("unreadable"));
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(events(), before);
    let damaged_state: String = rig
        .db()
        .query_row(
            "SELECT state FROM credentials WHERE credential_id = ?1",
            [damaged],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(damaged_state, "active");
}

#[test]
fn the_manifest_exposes_one_own_record_state_query() {
    let manifest = manifest(DEFAULT_MODULE_ID, None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("expected a management surface");
    };
    let kinds: Vec<_> = operations
        .iter()
        .filter(|op| op.name == own_record_state::OP)
        .map(|op| &op.kind)
        .collect();
    assert_eq!(kinds, [&ManagementOperationKind::Query]);
}

#[tokio::test]
#[cfg(not(feature = "record-hold"))]
async fn own_record_state_samples_match_the_daemon_and_its_manifest() {
    let rig = Rig::new();
    let denied = "opaque:broca-denied:1";
    let retired = "opaque:broca-retired:1";
    let unreadable = "opaque:broca-damaged:1";
    for id in [ID, denied, retired, unreadable] {
        rig.seed(id, CredentialKind::Opaque);
    }
    rig.grant("reserved", "broca", SelectorKind::Exact, ID);
    rig.retire(retired);
    rig.damage(unreadable);
    let mut cases = Vec::new();
    for (name, id) in [
        ("absent", "opaque:broca-missing:1"),
        ("retired", retired),
        ("unreadable", unreadable),
        ("no_permission", denied),
        ("available", ID),
        ("foreign_name", "opaque:aft-key:1"),
    ] {
        if name == "foreign_name" {
            rig.seed(id, CredentialKind::Opaque);
        }
        cases.push(json!({
            "name": name,
            "request": {"method": own_record_state::OP, "params": {"credential_id": id}},
            "reply": rig.body(id).await,
        }));
    }
    let manifest = manifest(DEFAULT_MODULE_ID, None);
    let entry = json!({
        "module_id": DEFAULT_MODULE_ID,
        "capabilities": {"provides": manifest.capabilities.unwrap().provides},
    });
    pin_samples(&json!({"cases": cases}), &entry);
}

#[cfg(not(feature = "record-hold"))]
fn pin_samples(samples: &Value, entry: &Value) {
    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module/tests/fixtures/own-record-state-v1",
    ));
    let emit = std::env::var("CK_EMIT_OWN_RECORD_STATE_SAMPLES").as_deref() == Ok("1");
    let pin = |name, bytes: &str| {
        let path = dir.join(name);
        if emit {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(path).unwrap(),
                bytes,
                "{name} drifted"
            );
        }
    };
    let mut sums = String::new();
    for (name, value) in [("catalog-entry.json", entry), ("samples.json", samples)] {
        let bytes = format!("{}\n", serde_json::to_string_pretty(value).unwrap());
        pin(name, &bytes);
        use std::fmt::Write as _;
        writeln!(sums, "{:x}  {name}", Sha256::digest(bytes.as_bytes())).unwrap();
    }
    pin("SHA256SUMS", &sums);
}
